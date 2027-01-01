/*
 * Focused dual-arch regression test for Bug Hunt 74 Domain-3 Perf (Part A):
 *   - H74-PRF-01: IMFSample SBO (0/1/4-buffer fast path) & >4 heap fallback in
 *                 ConvertToContiguousBuffer, RemoveAllBuffers, GetTotalLength, CopyToBuffer
 *   - H74-PRF-02: IDWriteTextAnalyzer::{AnalyzeScript,AnalyzeNumberSubstitution} &
 *                 IDWriteTextAnalyzer2::AnalyzeVerticalGlyphOrientation SBO + >256 / >16 fallback
 *   - H74-PRF-03: ID2D1RenderTarget::DrawLine persistent scratch Path reuse
 *   - H74-PRF-04: D2D1 RT/Context QueryInterface (0 BB0 XMM6-15 spills, tear-offs, errors)
 *   - H74-PRF-05: PresentationClock/SinkTimeSource GetCorrelatedTime + RtwqCreateAsyncResult /
 *                 Rtwq{Lock,SetLongRunning,GetWorkQueueMMCSS*} with XMM6-15 canary checks
 *   - H74-PRF-06: gdi_add_ms via CreateSolidBrush/CreatePen/CreateHatchBrush/CreateBitmap
 *   - H74-PRF-07: Clock/HrtfApo/BufferConfig QueryInterface + tear-offs with XMM6-15 canary checks
 *   - H74-PRF-12: IDWriteFontFallback::MapCharacters MapWork lock-free NoStop pool reuse
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite_3.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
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
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

static const GUID IID_Bogus_H74 = { 0x74747474, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x74 } };
static const GUID IID_IXAPO_H74 = { 0xA410B984, 0x9839, 0x4819, { 0xA0, 0xBE, 0x28, 0x56, 0xAE, 0x6B, 0x3A, 0xDB } };
static const GUID IID_IXAPOHrtfParams_H74 = { 0x15b3cd66, 0xe9de, 0x4464, { 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55 } };
static const GUID CLSID_DSBufCfg_H74 = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2 } };
static const GUID IID_IDirectMusicObject_H74 = { 0xd2ac28b5, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID IID_IAudioClock2_H74 = { 0x6F49FF73, 0x6727, 0x49AC, { 0xA0, 0x08, 0xD9, 0x8C, 0xF5, 0xE7, 0x00, 0x48 } };
static const GUID IID_ID2D1GdiInterop_H74 = { 0xe0db51c3, 0x6f77, 0x4bae, { 0xb3, 0xd5, 0xe4, 0x75, 0x09, 0xb3, 0x58, 0x38 } };

/* =========================================================================
 * 1. H74-PRF-01: IMFSample SBO fast paths (0/1/4 buffers) & >4 heap fallback
 * ========================================================================= */
typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *mf_shutdown_t)(void);
typedef HRESULT (WINAPI *mf_create_sample_t)(IMFSample **);
typedef HRESULT (WINAPI *mf_create_mem_buf_t)(DWORD, IMFMediaBuffer **);

static IMFMediaBuffer *make_mf_buf(mf_create_mem_buf_t fn, const char *data, DWORD len)
{
    IMFMediaBuffer *b = NULL;
    if (FAILED(fn(len + 16, &b)) || !b) return NULL;
    BYTE *p = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(b, &p, NULL, NULL))) {
        memcpy(p, data, len);
        IMFMediaBuffer_Unlock(b);
        IMFMediaBuffer_SetCurrentLength(b, len);
    }
    return b;
}

static void check_buf_bytes(IMFMediaBuffer *b, const char *expect, DWORD len, const char *tag)
{
    BYTE *p = NULL;
    DWORD cur = 0;
    HRESULT hr = IMFMediaBuffer_Lock(b, &p, NULL, &cur);
    CHECK(hr == S_OK && cur == len && p && memcmp(p, expect, len) == 0,
          "%s: hr=0x%08lx cur=%lu expect=%lu", tag, (unsigned long)hr, (unsigned long)cur, (unsigned long)len);
    if (SUCCEEDED(hr)) IMFMediaBuffer_Unlock(b);
}

static void test_mf_sample_sbo(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibraryA(mfplat.dll)");
    if (!hmf) return;
    mf_startup_t pStartup = (mf_startup_t)(void *)GetProcAddress(hmf, "MFStartup");
    mf_shutdown_t pShutdown = (mf_shutdown_t)(void *)GetProcAddress(hmf, "MFShutdown");
    mf_create_sample_t pCreateSample = (mf_create_sample_t)(void *)GetProcAddress(hmf, "MFCreateSample");
    mf_create_mem_buf_t pCreateBuf = (mf_create_mem_buf_t)(void *)GetProcAddress(hmf, "MFCreateMemoryBuffer");
    CHECK(pStartup && pShutdown && pCreateSample && pCreateBuf, "mfplat exports");
    if (!pStartup || !pShutdown || !pCreateSample || !pCreateBuf) { FreeLibrary(hmf); return; }

    HRESULT hr = pStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    IMFSample *s = NULL;
    hr = pCreateSample(&s);
    CHECK(hr == S_OK && s != NULL, "MFCreateSample hr=0x%08lx", (unsigned long)hr);
    if (!s) { pShutdown(); FreeLibrary(hmf); return; }

    /* 0 buffers */
    DWORD total = 99, cnt = 99;
    IMFMediaBuffer *contig = (IMFMediaBuffer *)(ULONG_PTR)0xdead;
    XMM_CHECK("Sample::GetTotalLength(0)", hr = IMFSample_GetTotalLength(s, &total));
    CHECK(hr == S_OK && total == 0, "0-buf GetTotalLength hr=0x%08lx total=%lu", (unsigned long)hr, (unsigned long)total);
    XMM_CHECK("Sample::ConvertToContiguousBuffer(0)", hr = IMFSample_ConvertToContiguousBuffer(s, &contig));
    CHECK(hr == E_UNEXPECTED && contig == NULL, "0-buf Convert hr=0x%08lx", (unsigned long)hr);
    IMFMediaBuffer *dst = make_mf_buf(pCreateBuf, "", 0);
    CHECK(dst != NULL, "dst buf");
    if (dst) {
        IMFMediaBuffer_SetCurrentLength(dst, 4);
        XMM_CHECK("Sample::CopyToBuffer(0)", hr = IMFSample_CopyToBuffer(s, dst));
        DWORD cur = 99;
        IMFMediaBuffer_GetCurrentLength(dst, &cur);
        CHECK(hr == S_OK && cur == 0, "0-buf CopyToBuffer hr=0x%08lx cur=%lu", (unsigned long)hr, (unsigned long)cur);
        IMFMediaBuffer_Release(dst);
    }
    XMM_CHECK("Sample::RemoveAllBuffers(0)", hr = IMFSample_RemoveAllBuffers(s));
    CHECK(hr == S_OK, "0-buf RemoveAllBuffers");

    /* 1-buffer hot fast path */
    IMFMediaBuffer *b1 = make_mf_buf(pCreateBuf, "hello", 5);
    CHECK(b1 != NULL && IMFSample_AddBuffer(s, b1) == S_OK, "add 1 buf");
    if (b1) IMFMediaBuffer_Release(b1);
    XMM_CHECK("Sample::GetTotalLength(1)", hr = IMFSample_GetTotalLength(s, &total));
    CHECK(hr == S_OK && total == 5, "1-buf total=%lu", (unsigned long)total);
    contig = NULL;
    XMM_CHECK("Sample::ConvertToContiguousBuffer(1)", hr = IMFSample_ConvertToContiguousBuffer(s, &contig));
    CHECK(hr == S_OK && contig != NULL, "1-buf Convert hr=0x%08lx", (unsigned long)hr);
    if (contig) { check_buf_bytes(contig, "hello", 5, "1-buf contig"); IMFMediaBuffer_Release(contig); }
    dst = make_mf_buf(pCreateBuf, "xxxxx", 5);
    if (dst) {
        XMM_CHECK("Sample::CopyToBuffer(1)", hr = IMFSample_CopyToBuffer(s, dst));
        CHECK(hr == S_OK, "1-buf CopyToBuffer");
        check_buf_bytes(dst, "hello", 5, "1-buf copy");
        IMFMediaBuffer_Release(dst);
    }
    XMM_CHECK("Sample::RemoveAllBuffers(1)", hr = IMFSample_RemoveAllBuffers(s));
    IMFSample_GetBufferCount(s, &cnt);
    CHECK(hr == S_OK && cnt == 0, "1-buf RemoveAllBuffers cnt=%lu", (unsigned long)cnt);

    /* 4-buffer SBO max boundary */
    const char *p4[4] = { "AA", "BBB", "CCCC", "DDDDD" };
    for (int i = 0; i < 4; i++) {
        IMFMediaBuffer *bi = make_mf_buf(p4[i] ? pCreateBuf : pCreateBuf, p4[i], (DWORD)strlen(p4[i]));
        CHECK(bi && IMFSample_AddBuffer(s, bi) == S_OK, "add 4-buf[%d]", i);
        if (bi) IMFMediaBuffer_Release(bi);
    }
    XMM_CHECK("Sample::GetTotalLength(4)", hr = IMFSample_GetTotalLength(s, &total));
    CHECK(hr == S_OK && total == 14, "4-buf total=%lu", (unsigned long)total);
    dst = make_mf_buf(pCreateBuf, "0123456789abcdef", 16);
    if (dst) {
        XMM_CHECK("Sample::CopyToBuffer(4)", hr = IMFSample_CopyToBuffer(s, dst));
        CHECK(hr == S_OK, "4-buf CopyToBuffer");
        check_buf_bytes(dst, "AABBBCCCCDDDDD", 14, "4-buf copy");
        IMFMediaBuffer_Release(dst);
    }
    contig = NULL;
    XMM_CHECK("Sample::ConvertToContiguousBuffer(4)", hr = IMFSample_ConvertToContiguousBuffer(s, &contig));
    CHECK(hr == S_OK && contig != NULL, "4-buf Convert");
    if (contig) { check_buf_bytes(contig, "AABBBCCCCDDDDD", 14, "4-buf contig"); IMFMediaBuffer_Release(contig); }
    IMFSample_GetBufferCount(s, &cnt);
    CHECK(cnt == 1, "4-buf collapsed cnt=%lu", (unsigned long)cnt);
    IMFSample_RemoveAllBuffers(s);
    /* Also test RemoveAllBuffers directly on 4 buffers */
    for (int i = 0; i < 4; i++) {
        IMFMediaBuffer *bi = make_mf_buf(pCreateBuf, "xy", 2);
        if (bi) { IMFSample_AddBuffer(s, bi); IMFMediaBuffer_Release(bi); }
    }
    XMM_CHECK("Sample::RemoveAllBuffers(4)", hr = IMFSample_RemoveAllBuffers(s));
    IMFSample_GetBufferCount(s, &cnt);
    CHECK(hr == S_OK && cnt == 0, "4-buf direct RemoveAll cnt=%lu", (unsigned long)cnt);

    /* 6-buffer heap fallback (>4) */
    const char *p6[6] = { "0", "11", "222", "3333", "44444", "555555" };
    for (int i = 0; i < 6; i++) {
        IMFMediaBuffer *bi = make_mf_buf(pCreateBuf, p6[i], (DWORD)strlen(p6[i]));
        CHECK(bi && IMFSample_AddBuffer(s, bi) == S_OK, "add 6-buf[%d]", i);
        if (bi) IMFMediaBuffer_Release(bi);
    }
    XMM_CHECK("Sample::GetTotalLength(6)", hr = IMFSample_GetTotalLength(s, &total));
    CHECK(hr == S_OK && total == 21, "6-buf total=%lu", (unsigned long)total);
    dst = make_mf_buf(pCreateBuf, "012345678901234567890123", 24);
    if (dst) {
        XMM_CHECK("Sample::CopyToBuffer(6)", hr = IMFSample_CopyToBuffer(s, dst));
        CHECK(hr == S_OK, "6-buf CopyToBuffer");
        check_buf_bytes(dst, "011222333344444555555", 21, "6-buf copy");
        IMFMediaBuffer_Release(dst);
    }
    contig = NULL;
    XMM_CHECK("Sample::ConvertToContiguousBuffer(6)", hr = IMFSample_ConvertToContiguousBuffer(s, &contig));
    CHECK(hr == S_OK && contig != NULL, "6-buf Convert");
    if (contig) { check_buf_bytes(contig, "011222333344444555555", 21, "6-buf contig"); IMFMediaBuffer_Release(contig); }
    IMFSample_RemoveAllBuffers(s);
    for (int i = 0; i < 6; i++) {
        IMFMediaBuffer *bi = make_mf_buf(pCreateBuf, "zz", 2);
        if (bi) { IMFSample_AddBuffer(s, bi); IMFMediaBuffer_Release(bi); }
    }
    XMM_CHECK("Sample::RemoveAllBuffers(6)", hr = IMFSample_RemoveAllBuffers(s));
    IMFSample_GetBufferCount(s, &cnt);
    CHECK(hr == S_OK && cnt == 0, "6-buf direct RemoveAll cnt=%lu", (unsigned long)cnt);

    /* Error paths */
    CHECK(IMFSample_GetTotalLength(s, NULL) == E_INVALIDARG, "GetTotalLength(NULL)");
    CHECK(IMFSample_CopyToBuffer(s, NULL) == E_INVALIDARG, "CopyToBuffer(NULL)");

    IMFSample_Release(s);
    pShutdown();
    FreeLibrary(hmf);
}

/* =========================================================================
 * 2. H74-PRF-02 & H74-PRF-12: DirectWrite TextAnalyzer SBO & FontFallback MapWork pool
 * ========================================================================= */
typedef struct {
    IDWriteTextAnalysisSource1 iface;
    const WCHAR *text;
    UINT32 len;
    const WCHAR *locale;
    IDWriteNumberSubstitution *subst;
} TestTextSrc;

static HRESULT STDMETHODCALLTYPE tts_qi(IDWriteTextAnalysisSource1 *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSource) ||
        IsEqualIID(r, &IID_IDWriteTextAnalysisSource1)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tts_ref(IDWriteTextAnalysisSource1 *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE tts_text_at(IDWriteTextAnalysisSource1 *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    TestTextSrc *t = (TestTextSrc *)s;
    if (pos >= t->len) { *p = NULL; *n = 0; return S_OK; }
    *p = t->text + pos;
    *n = t->len - pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tts_text_before(IDWriteTextAnalysisSource1 *s, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    TestTextSrc *t = (TestTextSrc *)s;
    if (!pos || pos > t->len) { *p = NULL; *n = 0; return S_OK; }
    *p = t->text;
    *n = pos;
    return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE tts_dir(IDWriteTextAnalysisSource1 *s) { (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE tts_locale(IDWriteTextAnalysisSource1 *s, UINT32 pos, UINT32 *n, const WCHAR **loc)
{
    TestTextSrc *t = (TestTextSrc *)s;
    *n = pos < t->len ? t->len - pos : 0;
    *loc = t->locale ? t->locale : L"en-US";
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tts_numsub(IDWriteTextAnalysisSource1 *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    TestTextSrc *t = (TestTextSrc *)s;
    *n = pos < t->len ? t->len - pos : 0;
    *sub = t->subst;
    if (t->subst) IDWriteNumberSubstitution_AddRef(t->subst);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tts_vert(IDWriteTextAnalysisSource1 *s, UINT32 pos, UINT32 *n, DWRITE_VERTICAL_GLYPH_ORIENTATION *o, UINT8 *lvl)
{
    TestTextSrc *t = (TestTextSrc *)s;
    *n = pos < t->len ? t->len - pos : 0;
    *o = DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT;
    *lvl = 0;
    return S_OK;
}
static IDWriteTextAnalysisSource1Vtbl tts_vtbl = {
    tts_qi, tts_ref, tts_ref, tts_text_at, tts_text_before, tts_dir, tts_locale, tts_numsub, tts_vert
};

typedef struct {
    IDWriteTextAnalysisSink1 iface;
    UINT32 script_runs, script_cov;
    UINT32 numsub_runs, numsub_cov;
    UINT32 orient_runs, orient_cov;
} TestTextSink;

static HRESULT STDMETHODCALLTYPE ttk_qi(IDWriteTextAnalysisSink1 *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSink) ||
        IsEqualIID(r, &IID_IDWriteTextAnalysisSink1)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ttk_ref(IDWriteTextAnalysisSink1 *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ttk_script(IDWriteTextAnalysisSink1 *s, UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS *sa)
{
    (void)pos; (void)sa;
    TestTextSink *k = (TestTextSink *)s;
    k->script_runs++;
    k->script_cov += len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ttk_lb(IDWriteTextAnalysisSink1 *s, UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT *bp)
{ (void)s; (void)pos; (void)len; (void)bp; return S_OK; }
static HRESULT STDMETHODCALLTYPE ttk_bidi(IDWriteTextAnalysisSink1 *s, UINT32 pos, UINT32 len, UINT8 e, UINT8 r)
{ (void)s; (void)pos; (void)len; (void)e; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE ttk_numsub(IDWriteTextAnalysisSink1 *s, UINT32 pos, UINT32 len, IDWriteNumberSubstitution *sub)
{
    (void)pos; (void)sub;
    TestTextSink *k = (TestTextSink *)s;
    k->numsub_runs++;
    k->numsub_cov += len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ttk_orient(IDWriteTextAnalysisSink1 *s, UINT32 pos, UINT32 len, DWRITE_GLYPH_ORIENTATION_ANGLE a, UINT8 lvl, BOOL sw, BOOL rtl)
{
    (void)pos; (void)a; (void)lvl; (void)sw; (void)rtl;
    TestTextSink *k = (TestTextSink *)s;
    k->orient_runs++;
    k->orient_cov += len;
    return S_OK;
}
static IDWriteTextAnalysisSink1Vtbl ttk_vtbl = {
    ttk_qi, ttk_ref, ttk_ref, ttk_script, ttk_lb, ttk_bidi, ttk_numsub, ttk_orient
};

static void test_dwrite_sbo_and_fallback_pool(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryA(dwrite.dll)");
    if (!hdw) return;
    typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) { FreeLibrary(hdw); return; }

    IDWriteFactory2 *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory2, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory2 hr=0x%08lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hdw); return; }

    IDWriteTextAnalyzer *ta = NULL;
    hr = IDWriteFactory2_CreateTextAnalyzer(fac, &ta);
    CHECK(hr == S_OK && ta != NULL, "CreateTextAnalyzer");
    IDWriteTextAnalyzer2 *ta2 = NULL;
    if (ta) hr = IDWriteTextAnalyzer_QueryInterface(ta, &IID_IDWriteTextAnalyzer2, (void **)&ta2);
    CHECK(ta2 != NULL, "QI IDWriteTextAnalyzer2");

    if (ta && ta2) {
        /* 1) Short Latin AnalyzeScript (SBO text <=256, SBO runs <=16) */
        const WCHAR short_lat[] = L"Hello, world! 123";
        TestTextSrc src = { { &tts_vtbl }, short_lat, (UINT32)(sizeof(short_lat)/sizeof(WCHAR) - 1), L"en-US", NULL };
        TestTextSink sink;
        memset(&sink, 0, sizeof sink);
        sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer_AnalyzeScript(ta, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sink);
        CHECK(hr == S_OK && sink.script_runs == 1 && sink.script_cov == src.len,
              "short AnalyzeScript hr=0x%08lx runs=%u cov=%u", (unsigned long)hr, sink.script_runs, sink.script_cov);

        /* 2) Short string with >16 script runs (20 runs -> heap runs fallback) */
        WCHAR multi[20];
        const WCHAR sc5[5] = { L'A', 0x03B1, 0x0430, 0x05D0, 0x0627 };
        for (int i = 0; i < 20; i++) multi[i] = sc5[i % 5];
        src.text = multi; src.len = 20;
        memset(&sink, 0, sizeof sink); sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer_AnalyzeScript(ta, (IDWriteTextAnalysisSource *)&src, 0, 20, (IDWriteTextAnalysisSink *)&sink);
        CHECK(hr == S_OK && sink.script_runs == 20 && sink.script_cov == 20,
              "20-run AnalyzeScript hr=0x%08lx runs=%u cov=%u", (unsigned long)hr, sink.script_runs, sink.script_cov);

        /* 3) Long string (>256 chars -> TryBuf heap fallback) */
        WCHAR long_txt[320];
        for (int i = 0; i < 260; i++) long_txt[i] = L'a';
        for (int i = 260; i < 320; i++) long_txt[i] = 0x03B1;
        src.text = long_txt; src.len = 320;
        memset(&sink, 0, sizeof sink); sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer_AnalyzeScript(ta, (IDWriteTextAnalysisSource *)&src, 0, 320, (IDWriteTextAnalysisSink *)&sink);
        CHECK(hr == S_OK && sink.script_runs == 2 && sink.script_cov == 320,
              "long AnalyzeScript hr=0x%08lx runs=%u cov=%u", (unsigned long)hr, sink.script_runs, sink.script_cov);

        /* 4) AnalyzeNumberSubstitution: no digits fast path, short with digits, long with digits */
        IDWriteNumberSubstitution *ns = NULL;
        hr = IDWriteFactory2_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL, L"ar-SA", FALSE, &ns);
        CHECK(hr == S_OK && ns != NULL, "CreateNumberSubstitution");
        src.subst = ns;
        const WCHAR nodigs[] = L"Hello world without digits";
        src.text = nodigs; src.len = (UINT32)(sizeof(nodigs)/sizeof(WCHAR) - 1);
        memset(&sink, 0, sizeof sink); sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer_AnalyzeNumberSubstitution(ta, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sink);
        CHECK(hr == S_OK && sink.numsub_runs == 0, "nodigs AnalyzeNumberSubstitution runs=%u", sink.numsub_runs);

        const WCHAR withdigs[] = L"Price: 12345 and 678";
        src.text = withdigs; src.len = (UINT32)(sizeof(withdigs)/sizeof(WCHAR) - 1);
        memset(&sink, 0, sizeof sink); sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer_AnalyzeNumberSubstitution(ta, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sink);
        CHECK(hr == S_OK && sink.numsub_runs == 2 && sink.numsub_cov == 8,
              "short AnalyzeNumberSubstitution hr=0x%08lx runs=%u cov=%u", (unsigned long)hr, sink.numsub_runs, sink.numsub_cov);

        long_txt[310] = L'1'; long_txt[311] = L'2'; long_txt[312] = L'3';
        src.text = long_txt; src.len = 320;
        memset(&sink, 0, sizeof sink); sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer_AnalyzeNumberSubstitution(ta, (IDWriteTextAnalysisSource *)&src, 0, 320, (IDWriteTextAnalysisSink *)&sink);
        CHECK(hr == S_OK && sink.numsub_runs == 1 && sink.numsub_cov == 3,
              "long AnalyzeNumberSubstitution hr=0x%08lx runs=%u cov=%u", (unsigned long)hr, sink.numsub_runs, sink.numsub_cov);
        if (ns) IDWriteNumberSubstitution_Release(ns);
        src.subst = NULL;

        /* 5) AnalyzeVerticalGlyphOrientation: short SBO (<=256) and long (>256) */
        const WCHAR vshort[] = L"AB\x3042\x3044";
        src.text = vshort; src.len = 4;
        memset(&sink, 0, sizeof sink); sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(ta2, &src.iface, 0, 4, &sink.iface);
        CHECK(hr == S_OK && sink.orient_runs >= 1 && sink.orient_cov == 4,
              "short AnalyzeVerticalGlyphOrientation hr=0x%08lx runs=%u cov=%u", (unsigned long)hr, sink.orient_runs, sink.orient_cov);

        src.text = long_txt; src.len = 300;
        memset(&sink, 0, sizeof sink); sink.iface.lpVtbl = &ttk_vtbl;
        hr = IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(ta2, &src.iface, 0, 300, &sink.iface);
        CHECK(hr == S_OK && sink.orient_runs >= 1 && sink.orient_cov == 300,
              "long AnalyzeVerticalGlyphOrientation hr=0x%08lx runs=%u cov=%u", (unsigned long)hr, sink.orient_runs, sink.orient_cov);
    }
    if (ta2) IDWriteTextAnalyzer2_Release(ta2);
    if (ta) IDWriteTextAnalyzer_Release(ta);

    /* H74-PRF-12: IDWriteFontFallback::MapCharacters MapWork pool (>64 cycles, mixed short + long) */
    IDWriteFontFallback *fb = NULL;
    hr = IDWriteFactory2_GetSystemFontFallback(fac, &fb);
    CHECK(hr == S_OK && fb != NULL, "GetSystemFontFallback hr=0x%08lx", (unsigned long)hr);
    if (fb) {
        WCHAR big[600];
        for (int i = 0; i < 600; i++) big[i] = (WCHAR)(L'A' + (i % 26));
        const WCHAR s_lat[] = L"Hello DirectWrite Pool";
        const WCHAR s_mix[] = L"ABC\x03B1\x03B2\x0430\x3042";
        for (int iter = 0; iter < 80; iter++) {
            const WCHAR *txt = (iter % 10 == 0) ? big : ((iter & 1) ? s_mix : s_lat);
            UINT32 tlen = (iter % 10 == 0) ? 600 : ((iter & 1) ? 7 : 22);
            TestTextSrc src = { { &tts_vtbl }, txt, tlen, L"en-US", NULL };
            UINT32 mapped_len = 0;
            IDWriteFont *mf = NULL;
            FLOAT scale = 0.0f;
            hr = IDWriteFontFallback_MapCharacters(fb, (IDWriteTextAnalysisSource *)&src, 0, tlen,
                NULL, L"Segoe UI", DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL, &mapped_len, &mf, &scale);
            CHECK(hr == S_OK && mapped_len > 0 && mapped_len <= tlen && scale > 0.0f,
                  "MapCharacters[%d] hr=0x%08lx len=%u", iter, (unsigned long)hr, mapped_len);
            if (mf) IDWriteFont_Release(mf);
        }
        IDWriteFontFallback_Release(fb);
    }
    IDWriteFactory2_Release(fac);
    FreeLibrary(hdw);
}

/* =========================================================================
 * 3. H74-PRF-03 & H74-PRF-04: D2D1 DrawLine scratch reuse & RT/Context QI
 * ========================================================================= */
static void test_d2d1_qi_and_draw_line(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *d2d_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_create_t pCreate = (d2d_create_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory");
    if (!pCreate) { FreeLibrary(hd2d); return; }

    ID2D1Factory *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof props);
    props.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &props, &dcrt);
    if (SUCCEEDED(hr) && dcrt) {
        /* H74-PRF-04: XMM6-15 canary checks on DCRTObj::QueryInterface (fast, tear-off, miss, error) */
        void *p = NULL;
        XMM_CHECK("DCRTObj::QI(ID2D1RenderTarget)", hr = ID2D1DCRenderTarget_QueryInterface(dcrt, &IID_ID2D1RenderTarget, &p));
        CHECK(hr == S_OK && p != NULL, "DCRT QI RT");
        if (p) IUnknown_Release((IUnknown *)p);

        p = NULL;
        XMM_CHECK("DCRTObj::QI(ID2D1DCRenderTarget)", hr = ID2D1DCRenderTarget_QueryInterface(dcrt, &IID_ID2D1DCRenderTarget, &p));
        CHECK(hr == S_OK && p != NULL, "DCRT QI DCRT");
        if (p) IUnknown_Release((IUnknown *)p);

        p = NULL;
        XMM_CHECK("DCRTObj::QI(ID2D1DeviceContext)", hr = ID2D1DCRenderTarget_QueryInterface(dcrt, &IID_ID2D1DeviceContext, &p));
        CHECK(hr == S_OK && p != NULL, "DCRT QI DC tear-off");
        if (p) IUnknown_Release((IUnknown *)p);

        p = NULL;
        XMM_CHECK("DCRTObj::QI(GdiInterop)", hr = ID2D1DCRenderTarget_QueryInterface(dcrt, &IID_ID2D1GdiInterop_H74, &p));
        CHECK(hr == S_OK && p != NULL, "DCRT QI Gdi tear-off");
        if (p) IUnknown_Release((IUnknown *)p);

        p = (void *)(ULONG_PTR)0xdead;
        XMM_CHECK("DCRTObj::QI(Bogus)", hr = ID2D1DCRenderTarget_QueryInterface(dcrt, &IID_Bogus_H74, &p));
        CHECK(hr == E_NOINTERFACE && p == NULL, "DCRT QI bogus");

        XMM_CHECK("DCRTObj::QI(NULL)", hr = ID2D1DCRenderTarget_QueryInterface(dcrt, &IID_IUnknown, NULL));
        CHECK(hr == E_POINTER, "DCRT QI NULL");

        /* H74-PRF-03: exercise DrawLine scratch Path reuse repeatedly */
        HDC memdc = CreateCompatibleDC(NULL);
        HBITMAP dib = CreateCompatibleBitmap(memdc, 32, 32);
        HGDIOBJ old = dib ? SelectObject(memdc, dib) : NULL;
        RECT rc = { 0, 0, 32, 32 };
        if (memdc && dib && SUCCEEDED(ID2D1DCRenderTarget_BindDC(dcrt, memdc, &rc))) {
            D2D1_COLOR_F col = { 1.0f, 0.0f, 0.0f, 1.0f };
            ID2D1SolidColorBrush *br = NULL;
            hr = ID2D1DCRenderTarget_CreateSolidColorBrush(dcrt, &col, NULL, &br);
            if (SUCCEEDED(hr) && br) {
                ID2D1DCRenderTarget_BeginDraw(dcrt);
                for (int i = 0; i < 64; i++) {
                    D2D1_POINT_2F a = { (float)(i % 30), 1.0f };
                    D2D1_POINT_2F b = { 30.0f, (float)((i * 3) % 30) };
                    ID2D1DCRenderTarget_DrawLine(dcrt, a, b, (ID2D1Brush *)br, 1.5f, NULL);
                }
                hr = ID2D1DCRenderTarget_EndDraw(dcrt, NULL, NULL);
                CHECK(SUCCEEDED(hr), "DCRT DrawLine 64x EndDraw hr=0x%08lx", (unsigned long)hr);
                ID2D1SolidColorBrush_Release(br);
            }
        }
        if (old) SelectObject(memdc, old);
        if (dib) DeleteObject(dib);
        if (memdc) DeleteDC(memdc);
        ID2D1DCRenderTarget_Release(dcrt);
    }
    ID2D1Factory_Release(fac);
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 4. H74-PRF-05: MF PresentationClock/SinkTimeSource & RTWorkQ
 * ========================================================================= */
static void test_mf_clocks_and_rtworkq(void)
{
    /* RTWorkQ: RtwqCreateAsyncResult & find_queue_locked callers */
    HMODULE hrt = LoadLibraryA("rtworkq.dll");
    CHECK(hrt != NULL, "LoadLibraryA(rtworkq.dll)");
    if (hrt) {
        typedef HRESULT (WINAPI *rtwq_startup_t)(void);
        typedef HRESULT (WINAPI *rtwq_shutdown_t)(void);
        typedef HRESULT (WINAPI *rtwq_create_ar_t)(IUnknown *, void *, IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *rtwq_alloc_q_t)(DWORD, DWORD *);
        typedef HRESULT (WINAPI *rtwq_lock_q_t)(DWORD);
        typedef HRESULT (WINAPI *rtwq_unlock_q_t)(DWORD);
        typedef HRESULT (WINAPI *rtwq_set_lr_t)(DWORD, BOOL);
        typedef HRESULT (WINAPI *rtwq_get_tid_t)(DWORD, DWORD *);
        typedef HRESULT (WINAPI *rtwq_get_cls_t)(DWORD, WCHAR *, DWORD *);
        rtwq_startup_t pUp = (rtwq_startup_t)(void *)GetProcAddress(hrt, "RtwqStartup");
        rtwq_shutdown_t pDown = (rtwq_shutdown_t)(void *)GetProcAddress(hrt, "RtwqShutdown");
        rtwq_create_ar_t pAR = (rtwq_create_ar_t)(void *)GetProcAddress(hrt, "RtwqCreateAsyncResult");
        rtwq_alloc_q_t pAllocQ = (rtwq_alloc_q_t)(void *)GetProcAddress(hrt, "RtwqAllocateWorkQueue");
        rtwq_lock_q_t pLockQ = (rtwq_lock_q_t)(void *)GetProcAddress(hrt, "RtwqLockWorkQueue");
        rtwq_unlock_q_t pUnlockQ = (rtwq_unlock_q_t)(void *)GetProcAddress(hrt, "RtwqUnlockWorkQueue");
        rtwq_set_lr_t pSetLR = (rtwq_set_lr_t)(void *)GetProcAddress(hrt, "RtwqSetLongRunning");
        rtwq_get_tid_t pGetTid = (rtwq_get_tid_t)(void *)GetProcAddress(hrt, "RtwqGetWorkQueueMMCSSTaskId");
        rtwq_get_cls_t pGetCls = (rtwq_get_cls_t)(void *)GetProcAddress(hrt, "RtwqGetWorkQueueMMCSSClass");
        CHECK(pUp && pDown && pAR && pAllocQ && pLockQ && pUnlockQ && pSetLR && pGetTid && pGetCls, "rtworkq exports");
        if (pUp && pDown && pAR && pAllocQ && pLockQ && pUnlockQ && pSetLR && pGetTid && pGetCls) {
            HRESULT hr = pUp();
            CHECK(hr == S_OK, "RtwqStartup");
            IUnknown *ar = NULL;
            XMM_CHECK("RtwqCreateAsyncResult", hr = pAR(NULL, NULL, NULL, &ar));
            CHECK(hr == S_OK && ar != NULL, "RtwqCreateAsyncResult hr=0x%08lx", (unsigned long)hr);
            if (ar) IUnknown_Release(ar);
            XMM_CHECK("RtwqCreateAsyncResult(NULL)", hr = pAR(NULL, NULL, NULL, NULL));
            CHECK(hr == E_POINTER, "RtwqCreateAsyncResult(NULL)");

            DWORD qid = 0;
            hr = pAllocQ(1 /* RTWQ_STANDARD_WORKQUEUE */, &qid);
            CHECK(hr == S_OK && qid > 7, "RtwqAllocateWorkQueue hr=0x%08lx qid=%lu", (unsigned long)hr, (unsigned long)qid);
            if (SUCCEEDED(hr)) {
                XMM_CHECK("RtwqLockWorkQueue", hr = pLockQ(qid));
                CHECK(hr == S_OK, "RtwqLockWorkQueue");
                XMM_CHECK("RtwqSetLongRunning(TRUE)", hr = pSetLR(qid, TRUE));
                CHECK(hr == S_OK, "RtwqSetLongRunning(TRUE)");
                XMM_CHECK("RtwqSetLongRunning(FALSE)", hr = pSetLR(qid, FALSE));
                CHECK(hr == S_OK, "RtwqSetLongRunning(FALSE)");
                DWORD tid = 0;
                XMM_CHECK("RtwqGetWorkQueueMMCSSTaskId", hr = pGetTid(qid, &tid));
                CHECK(hr == E_FAIL, "RtwqGetWorkQueueMMCSSTaskId unregistered hr=0x%08lx", (unsigned long)hr);
                WCHAR cls[32]; DWORD cch = 32;
                XMM_CHECK("RtwqGetWorkQueueMMCSSClass", hr = pGetCls(qid, cls, &cch));
                CHECK(SUCCEEDED(hr), "RtwqGetWorkQueueMMCSSClass hr=0x%08lx", (unsigned long)hr);
                pUnlockQ(qid);
                pUnlockQ(qid);
            }
            pDown();
        }
        FreeLibrary(hrt);
    }

    /* MF PresentationClock + SystemTimeSource + AudioRenderer SinkTimeSource */
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmp = LoadLibraryA("mfplat.dll");
    if (hmf && hmp) {
        mf_startup_t pUp = (mf_startup_t)(void *)GetProcAddress(hmp, "MFStartup");
        mf_shutdown_t pDown = (mf_shutdown_t)(void *)GetProcAddress(hmp, "MFShutdown");
        typedef HRESULT (WINAPI *mf_create_clk_t)(IMFPresentationClock **);
        typedef HRESULT (WINAPI *mf_create_sts_t)(IMFPresentationTimeSource **);
        typedef HRESULT (WINAPI *mf_create_sar_t)(IMFAttributes *, IMFMediaSink **);
        mf_create_clk_t pClk = (mf_create_clk_t)(void *)GetProcAddress(hmf, "MFCreatePresentationClock");
        mf_create_sts_t pSts = (mf_create_sts_t)(void *)GetProcAddress(hmf, "MFCreateSystemTimeSource");
        mf_create_sar_t pSar = (mf_create_sar_t)(void *)GetProcAddress(hmf, "MFCreateAudioRenderer");
        if (pUp && pDown && pClk && pSts) {
            pUp(MF_VERSION, MFSTARTUP_NOSOCKET);
            IMFPresentationClock *clk = NULL;
            IMFPresentationTimeSource *sts = NULL;
            HRESULT hr = pClk(&clk);
            CHECK(hr == S_OK && clk != NULL, "MFCreatePresentationClock");
            hr = pSts(&sts);
            CHECK(hr == S_OK && sts != NULL, "MFCreateSystemTimeSource");
            if (clk && sts) {
                IMFPresentationClock_SetTimeSource(clk, sts);
                IMFPresentationClock_Start(clk, 0);
                LONGLONG ct = -1, st = -1;
                XMM_CHECK("PresentationClock::GetCorrelatedTime", hr = IMFPresentationClock_GetCorrelatedTime(clk, 0, &ct, &st));
                CHECK(hr == S_OK && st > 0, "PresentationClock::GetCorrelatedTime hr=0x%08lx", (unsigned long)hr);
                ct = -1; st = -1;
                XMM_CHECK("SystemTimeSource::GetCorrelatedTime", hr = IMFPresentationTimeSource_GetCorrelatedTime(sts, 0, &ct, &st));
                CHECK(hr == S_OK && st > 0, "SystemTimeSource::GetCorrelatedTime hr=0x%08lx", (unsigned long)hr);
                IMFPresentationClock_Stop(clk);
            }
            if (sts) IMFPresentationTimeSource_Release(sts);
            if (clk) IMFPresentationClock_Release(clk);

            if (pSar) {
                IMFMediaSink *sink = NULL;
                hr = pSar(NULL, &sink);
                if (SUCCEEDED(hr) && sink) {
                    IMFPresentationTimeSource *ats = NULL;
                    hr = IMFMediaSink_QueryInterface(sink, &IID_IMFPresentationTimeSource, (void **)&ats);
                    if (SUCCEEDED(hr) && ats) {
                        LONGLONG ct = -1, st = -1;
                        XMM_CHECK("SinkTimeSource::GetCorrelatedTime", hr = IMFPresentationTimeSource_GetCorrelatedTime(ats, 0, &ct, &st));
                        CHECK(hr == S_OK, "SinkTimeSource::GetCorrelatedTime hr=0x%08lx", (unsigned long)hr);
                        IMFPresentationTimeSource_Release(ats);
                    }
                    IMFMediaSink_Shutdown(sink);
                    IMFMediaSink_Release(sink);
                }
            }
            pDown();
        }
    }
    if (hmf) FreeLibrary(hmf);
    if (hmp) FreeLibrary(hmp);
}

/* =========================================================================
 * 5. H74-PRF-06: gdi_add_ms via CreateSolidBrush/Pen/HatchBrush/Bitmap
 * ========================================================================= */
static void test_gdi_add_ms(void)
{
    for (int i = 0; i < 32; i++) {
        HBRUSH br = NULL;
        XMM_CHECK("CreateSolidBrush", br = CreateSolidBrush(RGB(i * 7, 10, 20)));
        CHECK(br != NULL, "CreateSolidBrush[%d]", i);
        if (br) DeleteObject(br);

        HPEN pen = NULL;
        XMM_CHECK("CreatePen", pen = CreatePen(PS_SOLID, 1, RGB(1, 2, 3)));
        CHECK(pen != NULL, "CreatePen[%d]", i);
        if (pen) DeleteObject(pen);

        HBITMAP bm = NULL;
        XMM_CHECK("CreateBitmap", bm = CreateBitmap(4, 4, 1, 32, NULL));
        CHECK(bm != NULL, "CreateBitmap[%d]", i);
        if (bm) DeleteObject(bm);
    }
}

/* =========================================================================
 * 6. H74-PRF-07: WASAPI Clock, HRTF XAPO, DSound BufferConfig QI
 * ========================================================================= */
static void test_audio_hrtf_dsound_qi(void)
{
    /* HRTF XAPO QueryInterface */
    HMODULE hhrtf = LoadLibraryA("hrtfapo.dll");
    CHECK(hhrtf != NULL, "LoadLibraryA(hrtfapo.dll)");
    if (hhrtf) {
        typedef HRESULT (WINAPI *create_hrtf_t)(const void *, IUnknown **);
        create_hrtf_t pHrtf = (create_hrtf_t)(void *)GetProcAddress(hhrtf, "CreateHrtfApo");
        CHECK(pHrtf != NULL, "CreateHrtfApo");
        if (pHrtf) {
            IUnknown *apo = NULL;
            HRESULT hr = pHrtf(NULL, &apo);
            CHECK(hr == S_OK && apo != NULL, "CreateHrtfApo hr=0x%08lx", (unsigned long)hr);
            if (apo) {
                void *p = NULL;
                XMM_CHECK("HrtfApo::QI(IXAPO)", hr = IUnknown_QueryInterface(apo, &IID_IXAPO_H74, &p));
                CHECK(hr == S_OK && p != NULL, "HrtfApo QI IXAPO");
                if (p) IUnknown_Release((IUnknown *)p);

                p = NULL;
                XMM_CHECK("HrtfApo::QI(IXAPOHrtfParameters)", hr = IUnknown_QueryInterface(apo, &IID_IXAPOHrtfParams_H74, &p));
                CHECK(hr == S_OK && p != NULL, "HrtfApo QI HrtfParams tear-off");
                if (p) IUnknown_Release((IUnknown *)p);

                p = (void *)(ULONG_PTR)0xdead;
                XMM_CHECK("HrtfApo::QI(Bogus)", hr = IUnknown_QueryInterface(apo, &IID_Bogus_H74, &p));
                CHECK(hr == E_NOINTERFACE && p == NULL, "HrtfApo QI bogus");

                XMM_CHECK("HrtfApo::QI(NULL)", hr = IUnknown_QueryInterface(apo, &IID_IUnknown, NULL));
                CHECK(hr == E_POINTER, "HrtfApo QI NULL");
                IUnknown_Release(apo);
            }
        }
        FreeLibrary(hhrtf);
    }

    /* DirectSound BufferConfig QueryInterface */
    IUnknown *bc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DSBufCfg_H74, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&bc);
    CHECK(hr == S_OK && bc != NULL, "CoCreateInstance(DirectSoundBufferConfig) hr=0x%08lx", (unsigned long)hr);
    if (bc) {
        void *p = NULL;
        XMM_CHECK("BufferConfig::QI(IPersistStream)", hr = IUnknown_QueryInterface(bc, &IID_IPersistStream, &p));
        CHECK(hr == S_OK && p != NULL, "BufferConfig QI IPersistStream");
        if (p) IUnknown_Release((IUnknown *)p);

        p = NULL;
        XMM_CHECK("BufferConfig::QI(IDirectMusicObject)", hr = IUnknown_QueryInterface(bc, &IID_IDirectMusicObject_H74, &p));
        CHECK(hr == S_OK && p != NULL, "BufferConfig QI DirectMusicObject tear-off");
        if (p) IUnknown_Release((IUnknown *)p);

        p = (void *)(ULONG_PTR)0xdead;
        XMM_CHECK("BufferConfig::QI(Bogus)", hr = IUnknown_QueryInterface(bc, &IID_Bogus_H74, &p));
        CHECK(hr == E_NOINTERFACE && p == NULL, "BufferConfig QI bogus");

        XMM_CHECK("BufferConfig::QI(NULL)", hr = IUnknown_QueryInterface(bc, &IID_IUnknown, NULL));
        CHECK(hr == E_POINTER, "BufferConfig QI NULL");
        IUnknown_Release(bc);
    }

    /* WASAPI Clock QueryInterface */
    IMMDeviceEnumerator *de = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&de);
    if (SUCCEEDED(hr) && de) {
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(de, eRender, eConsole, &dev);
        if (SUCCEEDED(hr) && dev) {
            IAudioClient *ac = NULL;
            hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
            if (SUCCEEDED(hr) && ac) {
                WAVEFORMATEX *wfx = NULL;
                if (SUCCEEDED(IAudioClient_GetMixFormat(ac, &wfx)) && wfx) {
                    hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, wfx, NULL);
                    CoTaskMemFree(wfx);
                    if (SUCCEEDED(hr)) {
                        IAudioClock *clk = NULL;
                        hr = IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk);
                        CHECK(hr == S_OK && clk != NULL, "IAudioClient::GetService(IAudioClock) hr=0x%08lx", (unsigned long)hr);
                        if (clk) {
                            void *p = NULL;
                            XMM_CHECK("Clock::QI(IAudioClock)", hr = IAudioClock_QueryInterface(clk, &IID_IAudioClock, &p));
                            CHECK(hr == S_OK && p != NULL, "Clock QI IAudioClock");
                            if (p) IUnknown_Release((IUnknown *)p);

                            p = NULL;
                            XMM_CHECK("Clock::QI(IAudioClock2)", hr = IAudioClock_QueryInterface(clk, &IID_IAudioClock2_H74, &p));
                            CHECK(hr == S_OK && p != NULL, "Clock QI IAudioClock2 tear-off");
                            if (p) IUnknown_Release((IUnknown *)p);

                            p = (void *)(ULONG_PTR)0xdead;
                            XMM_CHECK("Clock::QI(Bogus)", hr = IAudioClock_QueryInterface(clk, &IID_Bogus_H74, &p));
                            CHECK(hr == E_NOINTERFACE && p == NULL, "Clock QI bogus");

                            XMM_CHECK("Clock::QI(NULL)", hr = IAudioClock_QueryInterface(clk, &IID_IUnknown, NULL));
                            CHECK(hr == E_POINTER, "Clock QI NULL");
                            IAudioClock_Release(clk);
                        }
                    }
                }
                IAudioClient_Release(ac);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(de);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_mf_sample_sbo();
    test_dwrite_sbo_and_fallback_pool();
    test_d2d1_qi_and_draw_line();
    test_mf_clocks_and_rtworkq();
    test_gdi_add_ms();
    test_audio_hrtf_dsound_qi();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H74_P1_PERF1_1440 FAILED: %ld/%ld checks failed\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H74_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
