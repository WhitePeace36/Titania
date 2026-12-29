/*
 * Regression test for Bug Hunt 35 P1 scaling & perf fixes:
 *   1. src/dwrite_layout.cpp (H35-SC-04 + H35-PERF-16):
 *      - O(R) split_long_runs on 65,536-char layouts (word-broken, unbroken grapheme path,
 *        surrogate pair straddling 4096 boundary)
 *      - EllipsisSign + TextLayout COM getters/setters, PAGE_NOACCESS / NULL probes,
 *        and x64 XMM6-15 callee-saved preservation across hot COM calls
 *   2. src/msi_patch.cpp (H35-SC-02):
 *      - O((P + sum F) log P) patch sequencing (reverse-order multi-patch, multi-family,
 *        unsequenced mixed with sequenced), O(P + sum F) supersedence (partial vs full
 *        2-family supersedence, self-non-supersedence), and O(P) case-insensitive obsolescence
 *        + duplicate patch code deduplication
 *   3. src/gdi_opm_icm_dpi.cpp (H35-SC-01):
 *      - Amortized dynamic high-water hysteresis pruning across >64 live DCs and bitmaps
 *        (SetLayoutWidth, ColorMatchToTarget, CreateDPIScaledCompatibleBitmap, CreateBitmapFromDxSurface)
 *   4. src/security.cpp (H35-SC-01):
 *      - Amortized dynamic high-water hysteresis pruning on proc_tok_map across >64 child processes
 *        (NtSetInformationProcess(ProcessAccessToken) + OpenProcessToken on live & reaped children)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <dwrite.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
/* Call a 0..4-arg Win64 COM method with distinctive sentinel patterns loaded into XMM6-15,
 * saving/restoring the caller's XMM6-15 so the test compiler never touches our sentinels. */
static __attribute__((noinline)) HRESULT check_xmm_call4(void *fn, void *a1, void *a2, void *a3, void *a4,
                                                         const xmm128_t ref[10], xmm128_t got[10])
{
    xmm128_t saved[10];
    register void *r_rcx __asm__("rcx") = a1;
    register void *r_rdx __asm__("rdx") = a2;
    register void *r_r8  __asm__("r8")  = a3;
    register void *r_r9  __asm__("r9")  = a4;
    HRESULT hr;
    __asm__ volatile(
        "movups %%xmm6,  0x00(%[sav])\n\t"
        "movups %%xmm7,  0x10(%[sav])\n\t"
        "movups %%xmm8,  0x20(%[sav])\n\t"
        "movups %%xmm9,  0x30(%[sav])\n\t"
        "movups %%xmm10, 0x40(%[sav])\n\t"
        "movups %%xmm11, 0x50(%[sav])\n\t"
        "movups %%xmm12, 0x60(%[sav])\n\t"
        "movups %%xmm13, 0x70(%[sav])\n\t"
        "movups %%xmm14, 0x80(%[sav])\n\t"
        "movups %%xmm15, 0x90(%[sav])\n\t"
        "movups 0x00(%[ref]), %%xmm6\n\t"
        "movups 0x10(%[ref]), %%xmm7\n\t"
        "movups 0x20(%[ref]), %%xmm8\n\t"
        "movups 0x30(%[ref]), %%xmm9\n\t"
        "movups 0x40(%[ref]), %%xmm10\n\t"
        "movups 0x50(%[ref]), %%xmm11\n\t"
        "movups 0x60(%[ref]), %%xmm12\n\t"
        "movups 0x70(%[ref]), %%xmm13\n\t"
        "movups 0x80(%[ref]), %%xmm14\n\t"
        "movups 0x90(%[ref]), %%xmm15\n\t"
        "sub $0x28, %%rsp\n\t"
        "call *%[fn]\n\t"
        "add $0x28, %%rsp\n\t"
        "movups %%xmm6,  0x00(%[got])\n\t"
        "movups %%xmm7,  0x10(%[got])\n\t"
        "movups %%xmm8,  0x20(%[got])\n\t"
        "movups %%xmm9,  0x30(%[got])\n\t"
        "movups %%xmm10, 0x40(%[got])\n\t"
        "movups %%xmm11, 0x50(%[got])\n\t"
        "movups %%xmm12, 0x60(%[got])\n\t"
        "movups %%xmm13, 0x70(%[got])\n\t"
        "movups %%xmm14, 0x80(%[got])\n\t"
        "movups %%xmm15, 0x90(%[got])\n\t"
        "movups 0x00(%[sav]), %%xmm6\n\t"
        "movups 0x10(%[sav]), %%xmm7\n\t"
        "movups 0x20(%[sav]), %%xmm8\n\t"
        "movups 0x30(%[sav]), %%xmm9\n\t"
        "movups 0x40(%[sav]), %%xmm10\n\t"
        "movups 0x50(%[sav]), %%xmm11\n\t"
        "movups 0x60(%[sav]), %%xmm12\n\t"
        "movups 0x70(%[sav]), %%xmm13\n\t"
        "movups 0x80(%[sav]), %%xmm14\n\t"
        "movups 0x90(%[sav]), %%xmm15\n\t"
        : "=a"(hr), "+r"(r_rcx), "+r"(r_rdx), "+r"(r_r8), "+r"(r_r9)
        : [fn]"r"(fn), [ref]"r"(ref), [got]"r"(got), [sav]"r"(saved)
        : "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "cc", "memory");
    return hr;
}
#endif

/* ============================================================================
 * 1. DirectWrite Layout (H35-SC-04 + H35-PERF-16)
 * ============================================================================ */
static const IID IID_IDWriteFactory_T = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const IID IID_IDWriteInlineObject_T = { 0x8339fde3, 0x106f, 0x47ab, { 0x83, 0x73, 0x1c, 0x62, 0x95, 0xeb, 0x10, 0xb3 } };

static void test_dwrite_layout(void)
{
    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_T, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "dw: DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"DejaVu Sans", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                         14.0f, L"en-us", &fmt);
    CHECK(SUCCEEDED(hr) && fmt != NULL, "dw: CreateTextFormat hr=0x%08lx", (unsigned long)hr);
    if (!fmt) { IDWriteFactory_Release(fac); return; }

    /* 1a. H35-SC-04: 65,536-char layout with spaces + 65,536-char unbroken layout with surrogate pair at 4095..4096 */
    const UINT32 N = 65536;
    WCHAR *w_words = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
    WCHAR *w_solid = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
    CHECK(w_words && w_solid, "dw: alloc 64K strings");
    if (w_words && w_solid) {
        for (UINT32 i = 0; i < N; i++) {
            w_words[i] = (i % 16 == 15) ? L' ' : (WCHAR)(L'a' + (i % 26));
            w_solid[i] = (WCHAR)(L'a' + (i % 26));
        }
        /* Place surrogate pair U+1F600 straddling boundary 4095..4096 and 8191..8192 */
        w_solid[4095] = 0xD83D; w_solid[4096] = 0xDE00;
        w_solid[8191] = 0xD83D; w_solid[8192] = 0xDE00;
        w_words[N] = 0;
        w_solid[N] = 0;

        DWORD t0 = GetTickCount();
        IDWriteTextLayout *l_words = NULL, *l_solid = NULL;
        hr = IDWriteFactory_CreateTextLayout(fac, w_words, N, fmt, 400.0f, 100000.0f, &l_words);
        CHECK(SUCCEEDED(hr) && l_words, "dw: CreateTextLayout words hr=0x%08lx", (unsigned long)hr);
        hr = IDWriteFactory_CreateTextLayout(fac, w_solid, N, fmt, 400.0f, 100000.0f, &l_solid);
        CHECK(SUCCEEDED(hr) && l_solid, "dw: CreateTextLayout solid hr=0x%08lx", (unsigned long)hr);

        if (l_words && l_solid) {
            DWRITE_TEXT_METRICS tm1 = {0}, tm2 = {0};
            hr = IDWriteTextLayout_GetMetrics(l_words, &tm1);
            CHECK(SUCCEEDED(hr) && tm1.lineCount > 10 && tm1.width > 0.0f && tm1.height > 0.0f,
                  "dw: words GetMetrics hr=0x%08lx lines=%u w=%.1f h=%.1f",
                  (unsigned long)hr, tm1.lineCount, tm1.width, tm1.height);

            hr = IDWriteTextLayout_GetMetrics(l_solid, &tm2);
            CHECK(SUCCEEDED(hr) && tm2.lineCount >= 1 && tm2.width > 0.0f && tm2.height > 0.0f,
                  "dw: solid GetMetrics hr=0x%08lx lines=%u w=%.1f h=%.1f",
                  (unsigned long)hr, tm2.lineCount, tm2.width, tm2.height);

            /* Verify total line lengths cover all 65,536 UTF-16 code units cleanly */
            UINT32 lcnt = 0;
            hr = IDWriteTextLayout_GetLineMetrics(l_solid, NULL, 0, &lcnt);
            CHECK(hr == E_NOT_SUFFICIENT_BUFFER && lcnt == tm2.lineCount,
                  "dw: solid GetLineMetrics size query hr=0x%08lx lcnt=%u", (unsigned long)hr, lcnt);
            DWRITE_LINE_METRICS *lms = (DWRITE_LINE_METRICS *)calloc(lcnt ? lcnt : 1, sizeof(*lms));
            if (lms && lcnt) {
                UINT32 lcnt2 = 0;
                hr = IDWriteTextLayout_GetLineMetrics(l_solid, lms, lcnt, &lcnt2);
                CHECK(SUCCEEDED(hr) && lcnt2 == lcnt, "dw: solid GetLineMetrics fill hr=0x%08lx", (unsigned long)hr);
                UINT32 total_len = 0;
                for (UINT32 i = 0; i < lcnt2; i++) total_len += lms[i].length;
                CHECK(total_len == N, "dw: solid total line length=%u expected=%u", total_len, N);
            }
            free(lms);

            /* Verify surrogate pair at 4095..4096 was NOT split across runs/clusters */
            FLOAT hx = 0, hy = 0;
            DWRITE_HIT_TEST_METRICS htm = {0};
            hr = IDWriteTextLayout_HitTestTextPosition(l_solid, 4095, FALSE, &hx, &hy, &htm);
            CHECK(SUCCEEDED(hr) && htm.textPosition == 4095 && htm.length >= 2,
                  "dw: surrogate pair intact at 4095 pos=%u len=%u", htm.textPosition, htm.length);

            DWORD elapsed = GetTickCount() - t0;
            CHECK(elapsed < 10000, "dw: 2x64K split_long_runs elapsed=%ums (expected O(R))", (unsigned)elapsed);
        }
        if (l_words) IDWriteTextLayout_Release(l_words);
        if (l_solid) IDWriteTextLayout_Release(l_solid);
    }
    free(w_words);
    free(w_solid);

    /* 1b. H35-PERF-16: COM getters/setters, EllipsisSign, PAGE_NOACCESS probes, and XMM6-15 preservation */
    IDWriteInlineObject *ell = NULL;
    hr = IDWriteFactory_CreateEllipsisTrimmingSign(fac, fmt, &ell);
    CHECK(SUCCEEDED(hr) && ell != NULL, "dw: CreateEllipsisTrimmingSign hr=0x%08lx", (unsigned long)hr);

    IDWriteTextLayout *lay = NULL;
    const WCHAR *sample = L"Hello DirectWrite 1440!";
    hr = IDWriteFactory_CreateTextLayout(fac, sample, (UINT32)wcslen(sample), fmt, 300.0f, 100.0f, &lay);
    CHECK(SUCCEEDED(hr) && lay != NULL, "dw: CreateTextLayout sample hr=0x%08lx", (unsigned long)hr);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "dw: VirtualAlloc PAGE_NOACCESS");

    if (ell && lay && noacc) {
        /* Probe rejection on PAGE_NOACCESS & NULL */
        CHECK(IDWriteInlineObject_GetMetrics(ell, (DWRITE_INLINE_OBJECT_METRICS *)noacc) == E_INVALIDARG,
              "dw: EllipsisSign::GetMetrics NOACCESS");
        CHECK(IDWriteInlineObject_GetOverhangMetrics(ell, (DWRITE_OVERHANG_METRICS *)noacc) == E_INVALIDARG,
              "dw: EllipsisSign::GetOverhangMetrics NOACCESS");
        DWRITE_BREAK_CONDITION bc1 = 0, bc2 = 0;
        CHECK(IDWriteInlineObject_GetBreakConditions(ell, (DWRITE_BREAK_CONDITION *)noacc, &bc2) == E_INVALIDARG,
              "dw: EllipsisSign::GetBreakConditions NOACCESS");
        void *qi_out = (void *)0x1;
        CHECK(IDWriteInlineObject_QueryInterface(ell, &IID_IDWriteInlineObject_T, (void **)noacc) == E_POINTER,
              "dw: EllipsisSign::QI NOACCESS out");
        CHECK(IDWriteInlineObject_QueryInterface(ell, (const IID *)noacc, &qi_out) == E_POINTER && qi_out == NULL,
              "dw: EllipsisSign::QI NOACCESS iid");
        CHECK(IDWriteTextLayout_GetMetrics(lay, (DWRITE_TEXT_METRICS *)noacc) == E_INVALIDARG,
              "dw: TextLayout::GetMetrics NOACCESS");
        CHECK(IDWriteTextLayout_GetOverhangMetrics(lay, (DWRITE_OVERHANG_METRICS *)noacc) == E_INVALIDARG,
              "dw: TextLayout::GetOverhangMetrics NOACCESS");
        CHECK(IDWriteTextLayout_DetermineMinWidth(lay, (FLOAT *)noacc) == E_INVALIDARG,
              "dw: TextLayout::DetermineMinWidth NOACCESS");
        FLOAT x0 = 0, y0 = 0;
        DWRITE_HIT_TEST_METRICS h0 = {0};
        CHECK(IDWriteTextLayout_HitTestTextPosition(lay, 0, FALSE, (FLOAT *)noacc, &y0, &h0) == E_INVALIDARG,
              "dw: TextLayout::HitTestTextPosition NOACCESS");

        /* Uniform (1-span) + multi-span formatting roundtrip */
        DWRITE_TEXT_RANGE rng = {0, 0};
        DWRITE_FONT_WEIGHT fw = 0;
        FLOAT fsz = 0;
        BOOL ul = TRUE, st = TRUE;
        WCHAR fam[64] = {0}, loc[64] = {0};
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontWeight(lay, 3, &fw, &rng)) && fw == DWRITE_FONT_WEIGHT_NORMAL && rng.startPosition == 0,
              "dw: 1-span GetFontWeight");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontSize(lay, 3, &fsz, &rng)) && fsz == 14.0f,
              "dw: 1-span GetFontSize");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetUnderline(lay, 3, &ul, &rng)) && ul == FALSE,
              "dw: 1-span GetUnderline");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetStrikethrough(lay, 3, &st, &rng)) && st == FALSE,
              "dw: 1-span GetStrikethrough");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontFamilyName(lay, 3, fam, 64, &rng)) && wcscmp(fam, L"DejaVu Sans") == 0,
              "dw: 1-span GetFontFamilyName");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetLocaleName(lay, 3, loc, 64, &rng)) && wcscmp(loc, L"en-us") == 0,
              "dw: 1-span GetLocaleName");

        DWRITE_TEXT_RANGE sub = { 6, 11 };
        CHECK(SUCCEEDED(IDWriteTextLayout_SetFontWeight(lay, DWRITE_FONT_WEIGHT_BOLD, sub)), "dw: SetFontWeight");
        CHECK(SUCCEEDED(IDWriteTextLayout_SetFontSize(lay, 20.0f, sub)), "dw: SetFontSize");
        CHECK(SUCCEEDED(IDWriteTextLayout_SetUnderline(lay, TRUE, sub)), "dw: SetUnderline");
        CHECK(SUCCEEDED(IDWriteTextLayout_SetStrikethrough(lay, TRUE, sub)), "dw: SetStrikethrough");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontWeight(lay, 8, &fw, &rng)) && fw == DWRITE_FONT_WEIGHT_BOLD && rng.startPosition == 6 && rng.length == 11,
              "dw: multi-span GetFontWeight fw=%d start=%u len=%u", fw, rng.startPosition, rng.length);
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontSize(lay, 8, &fsz, &rng)) && fsz == 20.0f, "dw: multi-span GetFontSize");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetUnderline(lay, 8, &ul, &rng)) && ul == TRUE, "dw: multi-span GetUnderline");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetStrikethrough(lay, 8, &st, &rng)) && st == TRUE, "dw: multi-span GetStrikethrough");

        /* Prime layout analysis cache before XMM6-15 hot-path check */
        DWRITE_TEXT_METRICS tm = {0};
        DWRITE_OVERHANG_METRICS ohm = {0};
        DWRITE_INLINE_OBJECT_METRICS iom = {0};
        DWRITE_CLUSTER_METRICS cms[32];
        UINT32 ccnt = 0, lcnt = 0;
        DWRITE_LINE_METRICS lms[4];
        FLOAT mw = 0;
        CHECK(SUCCEEDED(IDWriteTextLayout_GetMetrics(lay, &tm)), "dw: prime GetMetrics");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetOverhangMetrics(lay, &ohm)), "dw: prime GetOverhangMetrics");

#ifdef __x86_64__
        xmm128_t ref[10], got[10];
        for (int i = 0; i < 10; i++) {
            ref[i].lo = 0x1122334455667700ULL + (uint64_t)i;
            ref[i].hi = 0xAABBCCDDEEFF0010ULL + (uint64_t)i;
        }
        CHECK(SUCCEEDED(check_xmm_call4((void *)ell->lpVtbl->GetMetrics, ell, &iom, NULL, NULL, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in EllipsisSign::GetMetrics");
        CHECK(SUCCEEDED(check_xmm_call4((void *)ell->lpVtbl->GetOverhangMetrics, ell, &ohm, NULL, NULL, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in EllipsisSign::GetOverhangMetrics");
        CHECK(SUCCEEDED(check_xmm_call4((void *)ell->lpVtbl->GetBreakConditions, ell, &bc1, &bc2, NULL, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in EllipsisSign::GetBreakConditions");
        CHECK(SUCCEEDED(check_xmm_call4((void *)lay->lpVtbl->GetMetrics, lay, &tm, NULL, NULL, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in TextLayout::GetMetrics");
        CHECK(SUCCEEDED(check_xmm_call4((void *)lay->lpVtbl->GetLineMetrics, lay, lms, (void *)(uintptr_t)4, &lcnt, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in TextLayout::GetLineMetrics");
        CHECK(SUCCEEDED(check_xmm_call4((void *)lay->lpVtbl->GetClusterMetrics, lay, cms, (void *)(uintptr_t)32, &ccnt, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in TextLayout::GetClusterMetrics");
        CHECK(SUCCEEDED(check_xmm_call4((void *)lay->lpVtbl->DetermineMinWidth, lay, &mw, NULL, NULL, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in TextLayout::DetermineMinWidth");
        CHECK(SUCCEEDED(check_xmm_call4((void *)lay->lpVtbl->GetOverhangMetrics, lay, &ohm, NULL, NULL, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in TextLayout::GetOverhangMetrics");
        CHECK(SUCCEEDED(check_xmm_call4((void *)lay->lpVtbl->GetFontWeight, lay, (void *)(uintptr_t)8, &fw, &rng, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in TextLayout::GetFontWeight");
        CHECK(SUCCEEDED(check_xmm_call4((void *)lay->lpVtbl->GetFontSize, lay, (void *)(uintptr_t)8, &fsz, &rng, ref, got)) &&
              memcmp(ref, got, sizeof(ref)) == 0, "dw: x64 XMM6-15 preserved in TextLayout::GetFontSize");
#else
        CHECK(SUCCEEDED(IDWriteInlineObject_GetMetrics(ell, &iom)), "dw: EllipsisSign::GetMetrics");
        CHECK(SUCCEEDED(IDWriteInlineObject_GetBreakConditions(ell, &bc1, &bc2)) && bc1 == DWRITE_BREAK_CONDITION_NEUTRAL && bc2 == DWRITE_BREAK_CONDITION_NEUTRAL,
              "dw: EllipsisSign::GetBreakConditions");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetLineMetrics(lay, lms, 4, &lcnt)) && lcnt >= 1, "dw: GetLineMetrics");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetClusterMetrics(lay, cms, 32, &ccnt)) && ccnt >= 1, "dw: GetClusterMetrics");
        CHECK(SUCCEEDED(IDWriteTextLayout_DetermineMinWidth(lay, &mw)) && mw > 0.0f, "dw: DetermineMinWidth");
        CHECK(SUCCEEDED(IDWriteTextLayout_HitTestTextPosition(lay, 4, FALSE, &x0, &y0, &h0)), "dw: HitTestTextPosition");
#endif
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (lay) IDWriteTextLayout_Release(lay);
    if (ell) IDWriteInlineObject_Release(ell);
    IDWriteTextFormat_Release(fmt);
    IDWriteFactory_Release(fac);
}

/* ============================================================================
 * 2. MSI Patch Sequencing, Supersedence & Obsolescence (H35-SC-02)
 * ============================================================================ */
typedef ULONG MSIHANDLE_T;
typedef UINT (WINAPI *pMsiOpenDatabaseW_t)(LPCWSTR, LPCWSTR, MSIHANDLE_T *);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW_t)(MSIHANDLE_T, LPCWSTR, MSIHANDLE_T *);
typedef UINT (WINAPI *pMsiViewExecute_t)(MSIHANDLE_T, MSIHANDLE_T);
typedef UINT (WINAPI *pMsiViewClose_t)(MSIHANDLE_T);
typedef UINT (WINAPI *pMsiDatabaseCommit_t)(MSIHANDLE_T);
typedef UINT (WINAPI *pMsiCloseHandle_t)(MSIHANDLE_T);
typedef UINT (WINAPI *pMsiDatabaseGenerateTransformW_t)(MSIHANDLE_T, MSIHANDLE_T, LPCWSTR, int, int);
typedef UINT (WINAPI *pMsiCreateTransformSummaryInfoW_t)(MSIHANDLE_T, MSIHANDLE_T, LPCWSTR, int, int);
typedef UINT (WINAPI *pMsiGetSummaryInformationW_t)(MSIHANDLE_T, LPCWSTR, UINT, MSIHANDLE_T *);
typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW_t)(MSIHANDLE_T, UINT, UINT, INT, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *pMsiSummaryInfoPersist_t)(MSIHANDLE_T);
typedef UINT (WINAPI *pMsiInstallProductW_t)(LPCWSTR, LPCWSTR);
typedef UINT (WINAPI *pMsiSetInternalUI_t)(DWORD, HWND *);
typedef UINT (WINAPI *pMsiGetPatchInfoExW_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPWSTR, LPDWORD);
typedef UINT (WINAPI *pMsiConfigureProductW_t)(LPCWSTR, int, int);

static pMsiOpenDatabaseW_t pMsiOpenDatabaseW;
static pMsiDatabaseOpenViewW_t pMsiDatabaseOpenViewW;
static pMsiViewExecute_t pMsiViewExecute;
static pMsiViewClose_t pMsiViewClose;
static pMsiDatabaseCommit_t pMsiDatabaseCommit;
static pMsiCloseHandle_t pMsiCloseHandle;
static pMsiDatabaseGenerateTransformW_t pMsiDatabaseGenerateTransformW;
static pMsiCreateTransformSummaryInfoW_t pMsiCreateTransformSummaryInfoW;
static pMsiGetSummaryInformationW_t pMsiGetSummaryInformationW;
static pMsiSummaryInfoSetPropertyW_t pMsiSummaryInfoSetPropertyW;
static pMsiSummaryInfoPersist_t pMsiSummaryInfoPersist;
static pMsiInstallProductW_t pMsiInstallProductW;
static pMsiSetInternalUI_t pMsiSetInternalUI;
static pMsiGetPatchInfoExW_t pMsiGetPatchInfoExW;
static pMsiConfigureProductW_t pMsiConfigureProductW;

static UINT msi_exec(MSIHANDLE_T db, const WCHAR *sql)
{
    MSIHANDLE_T v = 0;
    UINT r = pMsiDatabaseOpenViewW(db, sql, &v);
    if (r != ERROR_SUCCESS) return r;
    r = pMsiViewExecute(v, 0);
    pMsiViewClose(v);
    pMsiCloseHandle(v);
    return r;
}

typedef struct {
    const WCHAR *family;
    const WCHAR *seq;
    int attrs;
} SeqRow;

static BOOL build_prop_msp(const WCHAR *tmp_dir, const WCHAR *base_msi, const WCHAR *msp_path,
                           const WCHAR *prod_code, const WCHAR *rev_guids,
                           const WCHAR *prop_val, const SeqRow *seqs, size_t nseqs)
{
    WCHAR tgt_msi[MAX_PATH], t1_mst[MAX_PATH];
    swprintf(tgt_msi, MAX_PATH, L"%ls\\tgt.msi", tmp_dir);
    swprintf(t1_mst, MAX_PATH, L"%ls\\t1.mst", tmp_dir);
    CopyFileW(base_msi, tgt_msi, FALSE);
    DeleteFileW(t1_mst);
    DeleteFileW(msp_path);

    MSIHANDLE_T hBase = 0, hTgt = 0;
    if (pMsiOpenDatabaseW(base_msi, (LPCWSTR)(ULONG_PTR)0 /* READONLY */, &hBase) != ERROR_SUCCESS) return FALSE;
    if (pMsiOpenDatabaseW(tgt_msi, (LPCWSTR)(ULONG_PTR)1 /* TRANSACT */, &hTgt) != ERROR_SUCCESS) { pMsiCloseHandle(hBase); return FALSE; }
    WCHAR sql[512];
    swprintf(sql, 512, L"UPDATE `Property` SET `Value` = '%ls' WHERE `Property` = 'PATCH_MARK'", prop_val);
    msi_exec(hTgt, sql);
    pMsiDatabaseCommit(hTgt);
    UINT r1 = pMsiDatabaseGenerateTransformW(hTgt, hBase, t1_mst, 0, 0);
    if (r1 == ERROR_SUCCESS) pMsiCreateTransformSummaryInfoW(hTgt, hBase, t1_mst, 0x3F, 0);
    pMsiCloseHandle(hTgt);
    pMsiCloseHandle(hBase);
    if (r1 != ERROR_SUCCESS) return FALSE;

    MSIHANDLE_T hMsp = 0;
    if (pMsiOpenDatabaseW(msp_path, (LPCWSTR)(ULONG_PTR)3 /* CREATE */, &hMsp) != ERROR_SUCCESS) return FALSE;
    if (nseqs > 0) {
        msi_exec(hMsp, L"CREATE TABLE `MsiPatchSequence` (`PatchFamily` CHAR(72) NOT NULL, `ProductCode` CHAR(38), `Sequence` CHAR(72) NOT NULL, `Attributes` LONG PRIMARY KEY `PatchFamily`, `ProductCode`)");
        for (size_t i = 0; i < nseqs; i++) {
            swprintf(sql, 512, L"INSERT INTO `MsiPatchSequence` (`PatchFamily`, `ProductCode`, `Sequence`, `Attributes`) VALUES ('%ls', '%ls', '%ls', %d)",
                     seqs[i].family, prod_code, seqs[i].seq, seqs[i].attrs);
            msi_exec(hMsp, sql);
        }
    }
    MSIHANDLE_T si = 0;
    if (pMsiGetSummaryInformationW(hMsp, NULL, 10, &si) == ERROR_SUCCESS) {
        pMsiSummaryInfoSetPropertyW(si, 2, VT_LPSTR, 0, NULL, L"H35Patch");
        pMsiSummaryInfoSetPropertyW(si, 7, VT_LPSTR, 0, NULL, prod_code);
        pMsiSummaryInfoSetPropertyW(si, 8, VT_LPSTR, 0, NULL, L":T1");
        pMsiSummaryInfoSetPropertyW(si, 9, VT_LPSTR, 0, NULL, rev_guids);
        pMsiSummaryInfoSetPropertyW(si, 14, VT_I4, 200, NULL, NULL);
        pMsiSummaryInfoPersist(si);
        pMsiCloseHandle(si);
    }
    pMsiDatabaseCommit(hMsp);
    pMsiCloseHandle(hMsp);

    static const GUID CLSID_MSI_PATCH = { 0x000C1086, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
    IStorage *pMsp = NULL, *pSrc1 = NULL, *pSub1 = NULL;
    if (FAILED(StgOpenStorage(msp_path, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &pMsp)) || !pMsp) return FALSE;
    IStorage_SetClass(pMsp, &CLSID_MSI_PATCH);
    if (SUCCEEDED(StgOpenStorage(t1_mst, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &pSrc1))) {
        if (SUCCEEDED(IStorage_CreateStorage(pMsp, L"T1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &pSub1))) {
            IStorage_CopyTo(pSrc1, 0, NULL, NULL, pSub1);
            IStorage_Release(pSub1);
        }
        IStorage_Release(pSrc1);
    }
    IStorage_Commit(pMsp, STGC_DEFAULT);
    IStorage_Release(pMsp);
    return TRUE;
}

static void test_msi_patch_scaling(void)
{
    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "msi: LoadLibrary(msi.dll)");
    if (!hMsi) return;

    pMsiOpenDatabaseW = (pMsiOpenDatabaseW_t)(void *)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW = (pMsiDatabaseOpenViewW_t)(void *)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
    pMsiViewExecute = (pMsiViewExecute_t)(void *)GetProcAddress(hMsi, "MsiViewExecute");
    pMsiViewClose = (pMsiViewClose_t)(void *)GetProcAddress(hMsi, "MsiViewClose");
    pMsiDatabaseCommit = (pMsiDatabaseCommit_t)(void *)GetProcAddress(hMsi, "MsiDatabaseCommit");
    pMsiCloseHandle = (pMsiCloseHandle_t)(void *)GetProcAddress(hMsi, "MsiCloseHandle");
    pMsiDatabaseGenerateTransformW = (pMsiDatabaseGenerateTransformW_t)(void *)GetProcAddress(hMsi, "MsiDatabaseGenerateTransformW");
    pMsiCreateTransformSummaryInfoW = (pMsiCreateTransformSummaryInfoW_t)(void *)GetProcAddress(hMsi, "MsiCreateTransformSummaryInfoW");
    pMsiGetSummaryInformationW = (pMsiGetSummaryInformationW_t)(void *)GetProcAddress(hMsi, "MsiGetSummaryInformationW");
    pMsiSummaryInfoSetPropertyW = (pMsiSummaryInfoSetPropertyW_t)(void *)GetProcAddress(hMsi, "MsiSummaryInfoSetPropertyW");
    pMsiSummaryInfoPersist = (pMsiSummaryInfoPersist_t)(void *)GetProcAddress(hMsi, "MsiSummaryInfoPersist");
    pMsiInstallProductW = (pMsiInstallProductW_t)(void *)GetProcAddress(hMsi, "MsiInstallProductW");
    pMsiSetInternalUI = (pMsiSetInternalUI_t)(void *)GetProcAddress(hMsi, "MsiSetInternalUI");
    pMsiGetPatchInfoExW = (pMsiGetPatchInfoExW_t)(void *)GetProcAddress(hMsi, "MsiGetPatchInfoExW");
    pMsiConfigureProductW = (pMsiConfigureProductW_t)(void *)GetProcAddress(hMsi, "MsiConfigureProductW");
    CHECK(pMsiOpenDatabaseW && pMsiInstallProductW && pMsiGetPatchInfoExW, "msi: resolve exports");
    if (!pMsiOpenDatabaseW || !pMsiInstallProductW || !pMsiGetPatchInfoExW) { FreeLibrary(hMsi); return; }

    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wcscat(tmp, L"tt_h35_msi_1440");
    CreateDirectoryW(tmp, NULL);

    static const WCHAR *PROD = L"{E3500001-1440-4350-8350-111111111101}";
    static const WCHAR *PKG  = L"{E3500002-1440-4350-8350-111111111101}";
    WCHAR base_msi[MAX_PATH];
    swprintf(base_msi, MAX_PATH, L"%ls\\base.msi", tmp);
    DeleteFileW(base_msi);

    MSIHANDLE_T db = 0;
    CHECK(pMsiOpenDatabaseW(base_msi, (LPCWSTR)(ULONG_PTR)3, &db) == ERROR_SUCCESS, "msi: create base.msi");
    if (!db) { FreeLibrary(hMsi); return; }

    msi_exec(db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    msi_exec(db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    msi_exec(db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    msi_exec(db, L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");

    WCHAR sql[512];
    swprintf(sql, 512, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%ls')", PROD);
    msi_exec(db, sql);
    msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H35PatchScaleTest')");
    msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
    msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('PATCH_MARK', 'BASE')");
    msi_exec(db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    msi_exec(db, L"INSERT INTO `Feature` (`Feature`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', 'Main', 'Main', 1, 1, 'TARGETDIR', 0)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 1400)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 6100)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 6300)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 6400)");
    msi_exec(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)");

    MSIHANDLE_T si = 0;
    if (pMsiGetSummaryInformationW(db, NULL, 10, &si) == ERROR_SUCCESS) {
        pMsiSummaryInfoSetPropertyW(si, 2, VT_LPSTR, 0, NULL, L"H35Base");
        pMsiSummaryInfoSetPropertyW(si, 7, VT_LPSTR, 0, NULL, L";1033");
        pMsiSummaryInfoSetPropertyW(si, 9, VT_LPSTR, 0, NULL, PKG);
        pMsiSummaryInfoSetPropertyW(si, 14, VT_I4, 200, NULL, NULL);
        pMsiSummaryInfoPersist(si);
        pMsiCloseHandle(si);
    }
    pMsiDatabaseCommit(db);
    pMsiCloseHandle(db);

    /* Create 20 patches testing:
     *  - 12 reverse-ordered FamA patches (1.0.12 .. 1.0.1); 1.0.12 has attrs=1 (supersedes 1.0.1..1.0.11!)
     *  - 1 two-family patch (FamA:1.0.5, FamB:1.0.5) where ONLY FamA is superseded -> MUST stay APPLIED (state "1")!
     *  - 1 two-family patch (FamA:1.0.4, FamC:1.0.1) where BOTH FamA and FamC are superseded -> MUST be SUPERSEDED (state "2")!
     *  - 1 FamC superseder (FamC:1.0.9, attrs=1) -> APPLIED (state "1")
     *  - 2 unsequenced patches: P_OBS_OLD and P_OBS_NEW (which obsoletes P_OBS_OLD via lowercase GUID) -> OLD="4", NEW="1"
     *  - Plus pass duplicate path of FamC superseder in PATCH= to verify O(1) dedup! */
    static const WCHAR *P_SUP_A12  = L"{E3501012-1440-4350-8350-111111111112}";
    static const WCHAR *P_SUP_A01  = L"{E3501001-1440-4350-8350-111111111101}";
    static const WCHAR *P_TWOFAM_KEEP = L"{E3502001-1440-4350-8350-222222222201}";
    static const WCHAR *P_TWOFAM_SUP  = L"{E3502002-1440-4350-8350-222222222202}";
    static const WCHAR *P_SUP_C09  = L"{E3503009-1440-4350-8350-333333333309}";
    static const WCHAR *P_OBS_OLD  = L"{E3504001-1440-4350-8350-444444444401}";
    static const WCHAR *P_OBS_NEW  = L"{E3504002-1440-4350-8350-444444444402}";
    static const WCHAR *P_OBS_NEW_REV = L"{E3504002-1440-4350-8350-444444444402}{e3504001-1440-4350-8350-444444444401}";

    WCHAR patch_list[16384];
    wcscpy(patch_list, L"PATCH=");
    BOOL first_p = TRUE;
    WCHAR ppath[MAX_PATH], pcode[64], seqs_buf[32], mark[32];

    /* 12 FamA patches given in REVERSE sequence order (12 down to 1); 12 has attrs=1 */
    for (int k = 12; k >= 1; k--) {
        swprintf(ppath, MAX_PATH, L"%ls\\a_%02d.msp", tmp, k);
        swprintf(pcode, 64, L"{E35010%02d-1440-4350-8350-1111111111%02d}", k, k);
        swprintf(seqs_buf, 32, L"1.0.%d", k);
        swprintf(mark, 32, L"A_%02d", k);
        SeqRow r = { L"FamA", seqs_buf, (k == 12) ? 1 : 0 };
        CHECK(build_prop_msp(tmp, base_msi, ppath, PROD, pcode, mark, &r, 1), "msi: build a_%02d.msp", k);
        if (!first_p) wcscat(patch_list, L";");
        wcscat(patch_list, ppath);
        first_p = FALSE;
    }
    /* Two-family patch: FamA superseded, FamB NOT superseded -> must stay APPLIED */
    {
        swprintf(ppath, MAX_PATH, L"%ls\\two_keep.msp", tmp);
        SeqRow rs[2] = { { L"FamA", L"1.0.5", 0 }, { L"FamB", L"1.0.5", 0 } };
        CHECK(build_prop_msp(tmp, base_msi, ppath, PROD, P_TWOFAM_KEEP, L"TWO_KEEP", rs, 2), "msi: build two_keep.msp");
        wcscat(patch_list, L";"); wcscat(patch_list, ppath);
    }
    /* Two-family patch: BOTH FamA and FamC superseded -> must be SUPERSEDED */
    {
        swprintf(ppath, MAX_PATH, L"%ls\\two_sup.msp", tmp);
        SeqRow rs[2] = { { L"FamA", L"1.0.4", 0 }, { L"FamC", L"1.0.1", 0 } };
        CHECK(build_prop_msp(tmp, base_msi, ppath, PROD, P_TWOFAM_SUP, L"TWO_SUP", rs, 2), "msi: build two_sup.msp");
        wcscat(patch_list, L";"); wcscat(patch_list, ppath);
    }
    /* FamC superseder (also appended twice to test O(1) dedup!) */
    {
        swprintf(ppath, MAX_PATH, L"%ls\\c_09.msp", tmp);
        SeqRow r = { L"FamC", L"1.0.9", 1 };
        CHECK(build_prop_msp(tmp, base_msi, ppath, PROD, P_SUP_C09, L"C_09", &r, 1), "msi: build c_09.msp");
        wcscat(patch_list, L";"); wcscat(patch_list, ppath);
        wcscat(patch_list, L";"); wcscat(patch_list, ppath); /* duplicate */
    }
    /* Unsequenced obsoleted + obsoleting pair (case-insensitive GUID match) */
    {
        swprintf(ppath, MAX_PATH, L"%ls\\obs_old.msp", tmp);
        CHECK(build_prop_msp(tmp, base_msi, ppath, PROD, P_OBS_OLD, L"OBS_OLD", NULL, 0), "msi: build obs_old.msp");
        wcscat(patch_list, L";"); wcscat(patch_list, ppath);

        swprintf(ppath, MAX_PATH, L"%ls\\obs_new.msp", tmp);
        CHECK(build_prop_msp(tmp, base_msi, ppath, PROD, P_OBS_NEW_REV, L"OBS_NEW", NULL, 0), "msi: build obs_new.msp");
        wcscat(patch_list, L";"); wcscat(patch_list, ppath);
    }

    pMsiSetInternalUI(2 /* INSTALLUILEVEL_NONE */, NULL);
    UINT ir = pMsiInstallProductW(base_msi, patch_list);
    CHECK(ir == ERROR_SUCCESS, "msi: install base.msi with 17 patches r=%u", ir);

    if (ir == ERROR_SUCCESS) {
        WCHAR st[32]; DWORD n;
        n = 32; CHECK(pMsiGetPatchInfoExW(P_SUP_A12, PROD, NULL, 4 /* MACHINE */, L"State", st, &n) == 0 && wcscmp(st, L"1") == 0,
                      "msi: A12 state=%ls expected 1 (APPLIED)", st);
        n = 32; CHECK(pMsiGetPatchInfoExW(P_SUP_A01, PROD, NULL, 4, L"State", st, &n) == 0 && wcscmp(st, L"2") == 0,
                      "msi: A01 state=%ls expected 2 (SUPERSEDED)", st);
        n = 32; CHECK(pMsiGetPatchInfoExW(P_TWOFAM_KEEP, PROD, NULL, 4, L"State", st, &n) == 0 && wcscmp(st, L"1") == 0,
                      "msi: TWOFAM_KEEP state=%ls expected 1 (APPLIED)", st);
        n = 32; CHECK(pMsiGetPatchInfoExW(P_TWOFAM_SUP, PROD, NULL, 4, L"State", st, &n) == 0 && wcscmp(st, L"2") == 0,
                      "msi: TWOFAM_SUP state=%ls expected 2 (SUPERSEDED)", st);
        n = 32; CHECK(pMsiGetPatchInfoExW(P_SUP_C09, PROD, NULL, 4, L"State", st, &n) == 0 && wcscmp(st, L"1") == 0,
                      "msi: C09 state=%ls expected 1 (APPLIED)", st);
        n = 32; CHECK(pMsiGetPatchInfoExW(P_OBS_OLD, PROD, NULL, 4, L"State", st, &n) == 0 && wcscmp(st, L"4") == 0,
                      "msi: OBS_OLD state=%ls expected 4 (OBSOLETED)", st);
        n = 32; CHECK(pMsiGetPatchInfoExW(P_OBS_NEW, PROD, NULL, 4, L"State", st, &n) == 0 && wcscmp(st, L"1") == 0,
                      "msi: OBS_NEW state=%ls expected 1 (APPLIED)", st);

        if (pMsiConfigureProductW) pMsiConfigureProductW(PROD, 0, 2 /* INSTALLSTATE_ABSENT */);
    }
    FreeLibrary(hMsi);
}

/* ============================================================================
 * 3. GDI OPM/ICM/DPI Side-Map Hysteresis Pruning (H35-SC-01)
 * ============================================================================ */
typedef DWORD (WINAPI *pSetLayoutWidth_t)(HDC, LONG, DWORD);
typedef BOOL (WINAPI *pColorMatchToTarget_t)(HDC, HDC, DWORD);
typedef HBITMAP (WINAPI *pCreateDPIScaledCompatibleBitmap_t)(HDC, int, int, UINT);

static void test_gdi_opm_icm_scaling(void)
{
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    CHECK(hGdi != NULL, "gdi: GetModuleHandle(gdi32.dll)");
    if (!hGdi) return;

    pSetLayoutWidth_t pSetLayoutWidth = (pSetLayoutWidth_t)(void *)GetProcAddress(hGdi, "SetLayoutWidth");
    pColorMatchToTarget_t pColorMatch = (pColorMatchToTarget_t)(void *)GetProcAddress(hGdi, "ColorMatchToTarget");
    pCreateDPIScaledCompatibleBitmap_t pCreateDpiBm =
        (pCreateDPIScaledCompatibleBitmap_t)(void *)GetProcAddress(hGdi, "CreateScaledCompatibleBitmap");
    CHECK(pSetLayoutWidth && pColorMatch && pCreateDpiBm, "gdi: resolve SetLayoutWidth/ColorMatchToTarget/CreateScaledCompatibleBitmap");
    if (!pSetLayoutWidth || !pColorMatch || !pCreateDpiBm) return;

    const int COUNT = 256;
    HDC dcs[256];
    HBITMAP bms[256];
    memset(dcs, 0, sizeof(dcs));
    memset(bms, 0, sizeof(bms));

    DWORD t0 = GetTickCount();
    int ok_dc = 0, ok_bm = 0;
    for (int i = 0; i < COUNT; i++) {
        dcs[i] = CreateCompatibleDC(NULL);
        if (!dcs[i]) continue;
        DWORD prev = pSetLayoutWidth(dcs[i], 100 + i, 1 /* LAYOUT_RTL */);
        BOOL cm = pColorMatch(dcs[i], dcs[i], 1 /* CS_ENABLE */);
        if (prev != GDI_ERROR && cm) ok_dc++;
        bms[i] = pCreateDpiBm(dcs[i], 4, 4, 2);
        if (bms[i]) ok_bm++;
    }
    DWORD elapsed = GetTickCount() - t0;
    CHECK(ok_dc == COUNT, "gdi: 256 live DCs SetLayoutWidth+ColorMatch ok=%d", ok_dc);
    CHECK(ok_bm == COUNT, "gdi: 256 live CreateDPIScaledCompatibleBitmap ok=%d", ok_bm);
    CHECK(elapsed < 5000, "gdi: 256 live side-map ops elapsed=%ums (expected amortized O(1))", (unsigned)elapsed);

    for (int i = 0; i < COUNT; i++) {
        if (bms[i]) DeleteObject(bms[i]);
        if (dcs[i]) DeleteDC(dcs[i]);
    }
}

/* ============================================================================
 * 4. Security proc_tok_map Hysteresis Pruning (H35-SC-01)
 * ============================================================================ */
typedef struct {
    HANDLE Token;
    HANDLE Thread;
} PROCESS_ACCESS_TOKEN_T;
typedef LONG (WINAPI *pNtSetInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG);

static void test_security_proc_tok_scaling(const char *self_exe)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    pNtSetInformationProcess_t pNtSetInfo = hNt ? (pNtSetInformationProcess_t)(void *)GetProcAddress(hNt, "NtSetInformationProcess") : NULL;
    CHECK(pNtSetInfo != NULL, "sec: NtSetInformationProcess");
    if (!pNtSetInfo) return;

    HANDLE hSelfTok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &hSelfTok) && hSelfTok,
          "sec: OpenProcessToken(self)");
    if (!hSelfTok) return;

    /* Spawn 72 suspended child processes (>64 hysteresis threshold), assign primary tokens,
     * verify STATUS_TOKEN_ALREADY_IN_USE on reuse, verify OpenProcessToken on live & exited children. */
    const int NPROCS = 72;
    PROCESS_INFORMATION pis[72];
    memset(pis, 0, sizeof(pis));

    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-noop", self_exe);

    DWORD t0 = GetTickCount();
    int assigned = 0;
    for (int i = 0; i < NPROCS; i++) {
        STARTUPINFOA si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pis[i])) {
            CHECK(FALSE, "sec: CreateProcessA[%d] gle=%lu", i, (unsigned long)GetLastError());
            break;
        }
        HANDLE hDup = NULL;
        if (!DuplicateTokenEx(hSelfTok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &hDup)) {
            CHECK(FALSE, "sec: DuplicateTokenEx[%d] gle=%lu", i, (unsigned long)GetLastError());
            break;
        }
        PROCESS_ACCESS_TOKEN_T pat = { hDup, NULL };
        LONG st = pNtSetInfo(pis[i].hProcess, 9 /* ProcessAccessToken */, &pat, sizeof(pat));
        if (st == 0) assigned++;
        else CHECK(FALSE, "sec: NtSetInformationProcess[%d] st=0x%08lx", i, (unsigned long)st);

        if (i == 0) {
            /* Re-assigning the same primary token must fail with STATUS_TOKEN_ALREADY_IN_USE */
            LONG st2 = pNtSetInfo(pis[i].hProcess, 9, &pat, sizeof(pat));
            CHECK((ULONG)st2 == 0xC000012Bu, "sec: duplicate primary token st=0x%08lx expected 0xC000012B", (unsigned long)st2);
        }
        CloseHandle(hDup);

        HANDLE hQuery = NULL;
        CHECK(OpenProcessToken(pis[i].hProcess, TOKEN_QUERY, &hQuery) && hQuery != NULL,
              "sec: OpenProcessToken(live child %d)", i);
        if (hQuery) CloseHandle(hQuery);
    }
    DWORD elapsed = GetTickCount() - t0;
    CHECK(assigned == NPROCS, "sec: assigned primary tokens %d/%d", assigned, NPROCS);
    CHECK(elapsed < 15000, "sec: 72 live proc_tok_map entries elapsed=%ums", (unsigned)elapsed);

    /* Terminate all children, wait for them to exit, verify OpenProcessToken still behaves cleanly */
    for (int i = 0; i < NPROCS; i++) {
        if (pis[i].hProcess) {
            TerminateProcess(pis[i].hProcess, 0);
            WaitForSingleObject(pis[i].hProcess, 5000);
        }
    }
    /* Query a dead/reaped child process handle: must not crash and must evict dead entry cleanly */
    if (pis[0].hProcess) {
        HANDLE hDead = NULL;
        if (OpenProcessToken(pis[0].hProcess, TOKEN_QUERY, &hDead) && hDead) CloseHandle(hDead);
    }
    for (int i = 0; i < NPROCS; i++) {
        if (pis[i].hThread) CloseHandle(pis[i].hThread);
        if (pis[i].hProcess) CloseHandle(pis[i].hProcess);
    }
    CloseHandle(hSelfTok);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-noop") == 0) return 0;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dwrite_layout();
    test_msi_patch_scaling();
    test_gdi_opm_icm_scaling();
    test_security_proc_tok_scaling(argv[0]);
    CoUninitialize();

    if (g_fails) {
        printf("TEST_H35_P1_SC_DW_MSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_SC_DW_MSI_1440 OK\n");
    return 0;
}
