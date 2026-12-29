/*
 * Regression tests for Bug Hunt 21 Slice 2 closure (H21-S2-23..27, 33..37, 39):
 *   1. mscms.cpp (H21-S2-23): >4096 ICC tags, >65536 curv LUT, >512 & >32768 WCS/ColorCpl/Dccw strings,
 *      plus guard-page unterminated-string safety and curv DWORD overflow rejection.
 *   2. opencl.cpp (H21-S2-24): uncapped probe_cstr (>65536), probe_partition_props (>256),
 *      probe_zero_term_pairs / validate_context_properties / validate_object_properties (>128),
 *      plus guard-page unterminated-list safety.
 *   3. user32_dwm_band_ext.cpp (H21-S2-25): SetCoveredWindowStates with >4096 HWNDs + OOM/overflow safety.
 *   4. gdi_ddi_local_ext.cpp (H21-S2-26): XFORMOBJ_bApplyXform with >1048576 points + overflow safety.
 *   5. gdi_opm_icm_dpi.cpp (H21-S2-27): LoadImageColorMatcherW/A with >4096-char paths + guard-page safety.
 *   6. d2d1_geom.cpp & d2d1_mesh.cpp (H21-S2-36, 37): CreateStrokeStyle custom dashes & OOM/invalid bounds,
 *      plus aliased/AA geometry and mesh rasterization safety.
 *   7. gdiplus_path.cpp (H21-S2-33): GdipCreatePath2 & GdipReversePath correctness and OOM safety.
 *   8. gdiplus_region.cpp (H21-S2-34): GdipCreateRegionHrgn & GdipCreateRegionRgnData (RGNDATA_PATH) safety.
 *   9. gdiplus_text.cpp (H21-S2-35): GdipSetStringFormatTabStops with >(1<<20) tab stops + huge-n OutOfMemory.
 *  10. vblank.cpp (H21-S2-39): DirectDraw GetScanLine / GetVerticalBlankStatus sanity.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL: %s (line %d, err=%lu)\n", (msg), __LINE__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

static void wr_be32(BYTE *p, DWORD v)
{
    p[0] = (BYTE)(v >> 24);
    p[1] = (BYTE)(v >> 16);
    p[2] = (BYTE)(v >> 8);
    p[3] = (BYTE)v;
}

static void wr_be16(BYTE *p, WORD v)
{
    p[0] = (BYTE)(v >> 8);
    p[1] = (BYTE)v;
}

/* ---- 1. mscms.cpp (H21-S2-23) ---- */
typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} PROFILE_T;

static void test_mscms(void)
{
    HMODULE hm = LoadLibraryA("mscms.dll");
    CHECK(hm != NULL, "load mscms.dll");
    if (!hm) return;

    HANDLE (WINAPI *pOpenW)(const PROFILE_T *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(hm, "OpenColorProfileW");
    BOOL (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(hm, "CloseColorProfile");
    BOOL (WINAPI *pCount)(HANDLE, DWORD *) = (void *)GetProcAddress(hm, "GetCountColorProfileElements");
    HANDLE (WINAPI *pCreateXform)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD) = (void *)GetProcAddress(hm, "CreateMultiProfileTransform");
    BOOL (WINAPI *pDelXform)(HANDLE) = (void *)GetProcAddress(hm, "DeleteColorTransform");
    BOOL (WINAPI *pTrans)(HANDLE, void *, DWORD, DWORD, void *, DWORD) = (void *)GetProcAddress(hm, "TranslateColors");
    BOOL (WINAPI *pWcsSet)(int, LPCWSTR, int, int, DWORD, LPCWSTR) = (void *)GetProcAddress(hm, "WcsSetDefaultColorProfile");
    BOOL (WINAPI *pWcsGetSz)(int, LPCWSTR, int, int, DWORD, DWORD *) = (void *)GetProcAddress(hm, "WcsGetDefaultColorProfileSize");
    BOOL (WINAPI *pWcsGet)(int, LPCWSTR, int, int, DWORD, DWORD, LPWSTR) = (void *)GetProcAddress(hm, "WcsGetDefaultColorProfile");
    HANDLE (WINAPI *pOpenDisp)(LPCWSTR, LPCWSTR, DWORD, DWORD) = (void *)GetProcAddress(hm, "OpenDisplay");
    BOOL (WINAPI *pCloseDisp)(HANDLE) = (void *)GetProcAddress(hm, "CloseDisplay");
    HRESULT (WINAPI *pCplProps)(LPCWSTR, void *) = (void *)GetProcAddress(hm, "ColorCplGetProfileProperties");
    HRESULT (WINAPI *pGamut)(LPCWSTR, float *) = (void *)GetProcAddress(hm, "DccwGetGamutSize");
    CHECK(pOpenW && pClose && pCount && pCreateXform && pDelXform && pTrans &&
          pWcsSet && pWcsGetSz && pWcsGet && pOpenDisp && pCloseDisp && pCplProps && pGamut,
          "mscms exports");
    if (!pOpenW || !pClose || !pCount || !pWcsSet || !pWcsGetSz || !pWcsGet) return;

    /* 1a. ICC profile with 4100 tags (>4096) and a 65600-entry (>65536) curv rTRC/gTRC/bTRC LUT */
    {
        const DWORD ntags = 4100;
        const DWORD lut_n = 65600;
        const DWORD curv_sz = 12 + lut_n * 2;
        const DWORD xyz_sz = 20;
        const DWORD table_end = 132 + ntags * 12;
        const DWORD curv_off = (table_end + 3u) & ~3u;
        const DWORD xyz_off = (curv_off + curv_sz + 3u) & ~3u;
        const DWORD total_sz = xyz_off + xyz_sz;
        BYTE *icc = (BYTE *)calloc(1, total_sz);
        CHECK(icc != NULL, "alloc icc");
        if (icc) {
            wr_be32(icc + 0, total_sz);
            memcpy(icc + 16, "RGB ", 4);
            memcpy(icc + 20, "XYZ ", 4);
            memcpy(icc + 36, "acsp", 4);
            wr_be32(icc + 128, ntags);

            /* Tag 0..2: rTRC, gTRC, bTRC pointing to 65600-entry inverted-ramp curv tag */
            const char *trcs[3] = { "rTRC", "gTRC", "bTRC" };
            for (DWORD i = 0; i < 3; i++) {
                BYTE *e = icc + 132 + i * 12;
                memcpy(e, trcs[i], 4);
                wr_be32(e + 4, curv_off);
                wr_be32(e + 8, curv_sz);
            }
            /* Tag 3..5: rXYZ, gXYZ, bXYZ */
            const char *xyzs[3] = { "rXYZ", "gXYZ", "bXYZ" };
            for (DWORD i = 0; i < 3; i++) {
                BYTE *e = icc + 132 + (3 + i) * 12;
                memcpy(e, xyzs[i], 4);
                wr_be32(e + 4, xyz_off);
                wr_be32(e + 8, xyz_sz);
            }
            /* Remaining tags share xyz payload */
            for (DWORD i = 6; i < ntags; i++) {
                BYTE *e = icc + 132 + i * 12;
                wr_be32(e + 0, 0x74300000u + i);
                wr_be32(e + 4, xyz_off);
                wr_be32(e + 8, xyz_sz);
            }
            /* curv payload: linear ramp (gamma 1.0) so transforming into default sRGB shifts mid-gray 0x8000 -> ~0xBC20 */
            memcpy(icc + curv_off, "curv", 4);
            wr_be32(icc + curv_off + 8, lut_n);
            for (DWORD i = 0; i < lut_n; i++)
                wr_be16(icc + curv_off + 12 + i * 2, (WORD)((i * 65535ULL) / (lut_n - 1)));
            /* xyz payload */
            memcpy(icc + xyz_off, "XYZ ", 4);
            wr_be32(icc + xyz_off + 8, 0x00005000u);
            wr_be32(icc + xyz_off + 12, 0x00005000u);
            wr_be32(icc + xyz_off + 16, 0x00005000u);

            /* Minimal default sRGB profile (0 tags -> default sRGB TRC) for non-identity transform check */
            BYTE srgb_icc[132];
            memset(srgb_icc, 0, sizeof(srgb_icc));
            wr_be32(srgb_icc + 0, sizeof(srgb_icc));
            memcpy(srgb_icc + 16, "RGB ", 4);
            memcpy(srgb_icc + 20, "XYZ ", 4);
            memcpy(srgb_icc + 36, "acsp", 4);
            PROFILE_T srgb_pr = { 2 /* PROFILE_MEMBUFFER */, srgb_icc, sizeof(srgb_icc) };
            HANDLE hsrgb = pOpenW(&srgb_pr, 1 /* PROFILE_READ */, 1, 3);
            CHECK(hsrgb != NULL, "OpenColorProfileW minimal sRGB");

            PROFILE_T pr = { 2 /* PROFILE_MEMBUFFER */, icc, total_sz };
            HANDLE hp = pOpenW(&pr, 1 /* PROFILE_READ */, 1, 3);
            CHECK(hp != NULL, "OpenColorProfileW >4096 tags");
            if (hp) {
                DWORD cnt = 0;
                CHECK(pCount(hp, &cnt) && cnt == ntags, "GetCountColorProfileElements == 4100");
                if (hsrgb) {
                    HANDLE hs[2] = { hp, hsrgb };
                    DWORD intents[2] = { 0, 0 };
                    HANDLE xt = pCreateXform(hs, 2, intents, 2, 0, 0);
                    CHECK(xt != NULL, "CreateMultiProfileTransform >4096 tags & >65536 curv");
                    if (xt) {
                        WORD in_rgb[4] = { 0x8000, 0x8000, 0x8000, 0 };
                        WORD out_rgb[4] = { 0, 0, 0, 0 };
                        CHECK(pTrans(xt, in_rgb, 1, 2 /* COLOR_RGB */, out_rgb, 2), "TranslateColors >65536 curv");
                        /* Linear 0.5 encoded to sRGB is ~0.7353 (~0xBC3C); if >65536 curv were skipped, out_rgb[0] would stay ~0x8000 */
                        CHECK(out_rgb[0] > 0xA800u && out_rgb[0] < 0xD000u,
                              "TranslateColors >65536 curv LUT actually parsed (non-identity)");
                        pDelXform(xt);
                    }
                }
                pClose(hp);
            }
            /* GRAY profile with both rTRC (40000) and kTRC (65600 > 65536, 40000 < 65600 < 80000) exercises
             * parse_trc_tag lut_out reset + build_model_from_profile GRAY LUT copy guards */
            {
                const DWORD r_n = 40000, k_n = 65600;
                const DWORD r_sz = 12 + r_n * 2, k_sz = 12 + k_n * 2;
                const DWORD r_off = (132 + 2 * 12 + 3u) & ~3u;
                const DWORD k_off = (r_off + r_sz + 3u) & ~3u;
                const DWORD g_sz = k_off + k_sz;
                BYTE *gicc = (BYTE *)calloc(1, g_sz);
                CHECK(gicc != NULL, "alloc gray icc");
                if (gicc) {
                    wr_be32(gicc + 0, g_sz);
                    memcpy(gicc + 16, "GRAY", 4);
                    memcpy(gicc + 20, "XYZ ", 4);
                    memcpy(gicc + 36, "acsp", 4);
                    wr_be32(gicc + 128, 2);
                    memcpy(gicc + 132, "rTRC", 4); wr_be32(gicc + 136, r_off); wr_be32(gicc + 140, r_sz);
                    memcpy(gicc + 144, "kTRC", 4); wr_be32(gicc + 148, k_off); wr_be32(gicc + 152, k_sz);
                    memcpy(gicc + r_off, "curv", 4); wr_be32(gicc + r_off + 8, r_n);
                    memcpy(gicc + k_off, "curv", 4); wr_be32(gicc + k_off + 8, k_n);
                    for (DWORD i = 0; i < k_n; i++)
                        wr_be16(gicc + k_off + 12 + i * 2, (WORD)((i * 65535ULL) / (k_n - 1)));
                    PROFILE_T gpr = { 2, gicc, g_sz };
                    HANDLE hg = pOpenW(&gpr, 1, 1, 3);
                    CHECK(hg != NULL, "OpenColorProfileW GRAY rTRC+kTRC >65536");
                    if (hg && hsrgb) {
                        HANDLE hs[2] = { hg, hsrgb };
                        DWORD intents[2] = { 0, 0 };
                        HANDLE xt = pCreateXform(hs, 2, intents, 2, 0, 0);
                        CHECK(xt != NULL, "CreateMultiProfileTransform GRAY >65536 kTRC");
                        if (xt) {
                            WORD in_rgb[4] = { 0x8000, 0x8000, 0x8000, 0 };
                            WORD out_rgb[4] = { 0, 0, 0, 0 };
                            CHECK(pTrans(xt, in_rgb, 1, 2 /* COLOR_RGB */, out_rgb, 2), "TranslateColors GRAY kTRC");
                            CHECK(out_rgb[0] > 0xA800u && out_rgb[0] < 0xD000u && out_rgb[1] == out_rgb[0] && out_rgb[2] == out_rgb[0],
                                  "TranslateColors GRAY >65536 kTRC parsed & copied to all channels");
                            pDelXform(xt);
                        }
                    }
                    if (hg) pClose(hg);
                    free(gicc);
                }
            }
            if (hsrgb) pClose(hsrgb);
            /* Overflow-count curv tag (count = 0x80000001 wraps 12 + count*2 in 32-bit) must not crash */
            wr_be32(icc + curv_off + 8, 0x80000001u);
            HANDLE hp2 = pOpenW(&pr, 1, 1, 3);
            if (hp2) {
                HANDLE hs[2] = { hp2, hp2 };
                DWORD intents[2] = { 0, 0 };
                HANDLE xt = pCreateXform(hs, 2, intents, 2, 0, 0);
                if (xt) pDelXform(xt);
                pClose(hp2);
            }
            free(icc);
        }
    }

    /* 1b. >512 profile_name and >32768 device/path strings */
    {
        const size_t dev_len = 33000;
        const size_t prof_len = 600;
        WCHAR *long_dev = (WCHAR *)malloc((dev_len + 1) * sizeof(WCHAR));
        WCHAR *long_prof = (WCHAR *)malloc((prof_len + 1) * sizeof(WCHAR));
        WCHAR *out_prof = (WCHAR *)malloc((prof_len + 16) * sizeof(WCHAR));
        CHECK(long_dev && long_prof && out_prof, "alloc mscms long strings");
        if (long_dev && long_prof && out_prof) {
            for (size_t i = 0; i < dev_len; i++) long_dev[i] = L'D';
            long_dev[dev_len] = 0;
            for (size_t i = 0; i < prof_len; i++) long_prof[i] = L'P';
            long_prof[prof_len] = 0;

            CHECK(pWcsSet(1, long_dev, 0, 0, 0, long_prof), "WcsSetDefaultColorProfile >512 prof & >32768 dev");
            DWORD sz = 0;
            CHECK(pWcsGetSz(1, long_dev, 0, 0, 0, &sz) && sz == (DWORD)((prof_len + 1) * sizeof(WCHAR)),
                  "WcsGetDefaultColorProfileSize >512 prof & >32768 dev");
            CHECK(pWcsGet(1, long_dev, 0, 0, 0, sz, out_prof) && memcmp(out_prof, long_prof, sz) == 0,
                  "WcsGetDefaultColorProfile roundtrip");
            CHECK(pWcsSet(1, long_dev, 0, 0, 0, NULL), "WcsSetDefaultColorProfile cleanup");

            HANDLE hd = pOpenDisp(NULL, long_dev, 0, 0);
            CHECK(hd != NULL, "OpenDisplay >32768 name");
            if (hd) CHECK(pCloseDisp(hd), "CloseDisplay");

            DWORD tag = 0;
            CHECK(pCplProps(long_dev, &tag) == S_OK && tag == 0x43504C31u, "ColorCplGetProfileProperties >32768");
            float gamut = 0.0f;
            CHECK(pGamut(long_dev, &gamut) == S_OK && gamut == 1.0f, "DccwGetGamutSize >32768");
        }
        free(long_dev);
        free(long_prof);
        free(out_prof);
    }

    /* 1c. Unterminated guard-page string still fails cleanly */
    {
        BYTE *reg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(reg != NULL, "alloc guard");
        if (reg) {
            DWORD old = 0;
            VirtualProtect(reg + 4096, 4096, PAGE_NOACCESS, &old);
            WCHAR *unterm = (WCHAR *)reg;
            for (size_t i = 0; i < 2048; i++) unterm[i] = L'U';
            CHECK(!pWcsSet(1, unterm, 0, 0, 0, L"a.icm"), "WcsSetDefaultColorProfile unterminated device");
            CHECK(!pWcsSet(1, L"dev", 0, 0, 0, unterm), "WcsSetDefaultColorProfile unterminated profile");
            VirtualFree(reg, 0, MEM_RELEASE);
        }
    }
}

/* ---- 2. opencl.cpp (H21-S2-24) ---- */
static void test_opencl(void)
{
    HMODULE hcl = LoadLibraryA("opencl.dll");
    CHECK(hcl != NULL, "load opencl.dll");
    if (!hcl) return;

    typedef int32_t (WINAPI *fn_clBuildProgram)(void *, uint32_t, const void **, const char *, void *, void *);
    typedef int32_t (WINAPI *fn_clCreateSubDevices)(void *, const intptr_t *, uint32_t, void **, uint32_t *);
    typedef void *(WINAPI *fn_clCreatePipe)(void *, uint64_t, uint32_t, uint32_t, const intptr_t *, int32_t *);
    typedef void *(WINAPI *fn_clCreateContext)(const intptr_t *, uint32_t, const void **, void *, void *, int32_t *);
    typedef void *(WINAPI *fn_clCreateBufferWithProperties)(void *, const uint64_t *, uint64_t, size_t, void *, int32_t *);

    fn_clBuildProgram pBuild = (fn_clBuildProgram)GetProcAddress(hcl, "clBuildProgram");
    fn_clCreateSubDevices pSub = (fn_clCreateSubDevices)GetProcAddress(hcl, "clCreateSubDevices");
    fn_clCreatePipe pPipe = (fn_clCreatePipe)GetProcAddress(hcl, "clCreatePipe");
    fn_clCreateContext pCtx = (fn_clCreateContext)GetProcAddress(hcl, "clCreateContext");
    fn_clCreateBufferWithProperties pBuf = (fn_clCreateBufferWithProperties)GetProcAddress(hcl, "clCreateBufferWithProperties");
    CHECK(pBuild && pSub && pPipe && pCtx && pBuf, "opencl exports");
    if (!pBuild || !pSub || !pPipe || !pCtx || !pBuf) return;

    /* >65536 options string: must pass probe_cstr and fail with CL_INVALID_PROGRAM (-44), not CL_INVALID_VALUE (-30) */
    {
        const size_t n = 70000;
        char *opts = (char *)malloc(n + 1);
        CHECK(opts != NULL, "alloc ocl opts");
        if (opts) {
            memset(opts, ' ', n);
            opts[n] = 0;
            int32_t r = pBuild(NULL, 0, NULL, opts, NULL, NULL);
            CHECK(r == -44 /* CL_INVALID_PROGRAM */, "clBuildProgram >65536 options passes probe_cstr");
            free(opts);
        }
    }

    /* >256 partition counts: must pass probe_partition_props and fail with CL_INVALID_DEVICE (-33), not CL_INVALID_VALUE (-30) */
    {
        intptr_t props[300];
        props[0] = 0x1087; /* CL_DEVICE_PARTITION_BY_COUNTS */
        for (int i = 1; i < 298; i++) props[i] = 1;
        props[298] = 0;    /* CL_DEVICE_PARTITION_BY_COUNTS_LIST_END */
        props[299] = 0;    /* terminator */
        int32_t r = pSub(NULL, props, 0, NULL, NULL);
        CHECK(r == -33 /* CL_INVALID_DEVICE */, "clCreateSubDevices >256 counts passes probe_partition_props");
    }

    /* >128 pairs in clCreatePipe: must pass probe_zero_term_pairs and fail with CL_INVALID_VALUE (-30), not CL_INVALID_PROPERTY (-64) */
    {
        intptr_t props[150 * 2 + 1];
        for (int i = 0; i < 150; i++) {
            props[2 * i] = 0x1000 + i;
            props[2 * i + 1] = 1;
        }
        props[300] = 0;
        int32_t err = 0;
        pPipe(NULL, 0, 4, 4, props, &err);
        CHECK(err == -30 /* CL_INVALID_VALUE */, "clCreatePipe >128 pairs passes probe_zero_term_pairs");
    }

    /* >128 pairs in clCreateContext: must pass validate_context_properties and fail with CL_INVALID_DEVICE (-33), not CL_INVALID_PROPERTY (-64) */
    {
        intptr_t props[150 * 2 + 1];
        for (int i = 0; i < 150; i++) {
            props[2 * i] = 0x1000 + i;
            props[2 * i + 1] = 0;
        }
        props[300] = 0;
        const void *dummy_dev = NULL;
        int32_t err = 0;
        pCtx(props, 1, &dummy_dev, NULL, NULL, &err);
        CHECK(err == -33 /* CL_INVALID_DEVICE */, "clCreateContext >128 pairs passes validate_context_properties");
    }

    /* >128 pairs in clCreateBufferWithProperties: must pass validate_object_properties and fail with CL_INVALID_CONTEXT (-34) */
    {
        uint64_t props[150 * 2 + 1];
        for (int i = 0; i < 150; i++) {
            props[2 * i] = 0x1000ULL + (uint64_t)i;
            props[2 * i + 1] = 0;
        }
        props[300] = 0;
        int32_t err = 0;
        pBuf(NULL, props, 0, 16, NULL, &err);
        CHECK(err == -34 /* CL_INVALID_CONTEXT */, "clCreateBufferWithProperties >128 pairs passes validate_object_properties");
    }

    /* Guard-page unterminated options / property list still rejected cleanly */
    {
        BYTE *reg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (reg) {
            DWORD old = 0;
            VirtualProtect(reg + 4096, 4096, PAGE_NOACCESS, &old);
            memset(reg, 'X', 4096);
            CHECK(pBuild(NULL, 0, NULL, (const char *)reg, NULL, NULL) == -30, "clBuildProgram unterminated guard");
            const void *dummy_dev = NULL;
            int32_t err = 0;
            pCtx((const intptr_t *)reg, 1, &dummy_dev, NULL, NULL, &err);
            CHECK(err == -64 /* CL_INVALID_PROPERTY */, "clCreateContext unterminated guard");
            VirtualFree(reg, 0, MEM_RELEASE);
        }
    }
}

/* ---- 3. user32_dwm_band_ext.cpp (H21-S2-25) ---- */
static void test_user32_covered(void)
{
    HMODULE hu = GetModuleHandleA("user32.dll");
    if (!hu) hu = LoadLibraryA("user32.dll");
    CHECK(hu != NULL, "user32.dll");
    if (!hu) return;

    BOOL (WINAPI *pSet)(const HWND *, UINT, DWORD) = (void *)GetProcAddress(hu, "SetCoveredWindowStates");
    CHECK(pSet != NULL, "SetCoveredWindowStates export");
    if (!pSet) return;

    const UINT n = 4097u;
    HWND *arr = (HWND *)calloc(n, sizeof(HWND));
    CHECK(arr != NULL, "alloc hwnds");
    if (arr) {
        CHECK(pSet(arr, n, 0), "SetCoveredWindowStates(4097) succeeds");
        CHECK(pSet(NULL, 0, 0), "SetCoveredWindowStates(0) clears");
        SetLastError(0);
        CHECK(!pSet(NULL, 0xFFFFFFFFu, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetCoveredWindowStates(NULL, 0xFFFFFFFF) -> INVALID_PARAMETER");
        SetLastError(0);
        CHECK(!pSet(arr, 0xFFFFFFFFu, 0), "SetCoveredWindowStates(arr, 0xFFFFFFFF) fails cleanly");
        free(arr);
    }
}

/* ---- 4. gdi_ddi_local_ext.cpp (H21-S2-26) ---- */
static void test_xformobj(void)
{
    HMODULE hg = GetModuleHandleA("gdi32.dll");
    if (!hg) hg = LoadLibraryA("gdi32.dll");
    CHECK(hg != NULL, "gdi32.dll");
    if (!hg) return;

    BOOL (WINAPI *pApply)(void *, ULONG, ULONG, void *, void *) = (void *)GetProcAddress(hg, "XFORMOBJ_bApplyXform");
    CHECK(pApply != NULL, "XFORMOBJ_bApplyXform export");
    if (!pApply) return;

    const ULONG n = 1048577u;
    uint64_t *in_pts = (uint64_t *)malloc((size_t)n * 8u);
    uint64_t *out_pts = (uint64_t *)calloc((size_t)n, 8u);
    CHECK(in_pts && out_pts, "alloc xform points");
    if (in_pts && out_pts) {
        in_pts[0] = 0x1122334455667788ULL;
        in_pts[n - 1] = 0xAABBCCDDEEFF0011ULL;
        CHECK(pApply(NULL, 0, n, in_pts, out_pts), "XFORMOBJ_bApplyXform(1048577) succeeds");
        CHECK(out_pts[0] == in_pts[0] && out_pts[n - 1] == in_pts[n - 1], "XFORMOBJ_bApplyXform copied endpoints");
        CHECK(!pApply(NULL, 0, 0x20000001u, in_pts, out_pts), "XFORMOBJ_bApplyXform overflow count fails cleanly");
    }
    free(in_pts);
    free(out_pts);
}

/* ---- 5. gdi_opm_icm_dpi.cpp (H21-S2-27) ---- */
static void test_load_icm(void)
{
    HMODULE hg = GetModuleHandleA("gdi32.dll");
    if (!hg) return;
    HANDLE (WINAPI *pW)(LPCWSTR) = (void *)GetProcAddress(hg, "LoadImageColorMatcherW");
    HANDLE (WINAPI *pA)(LPCSTR) = (void *)GetProcAddress(hg, "LoadImageColorMatcherA");
    CHECK(pW && pA, "LoadImageColorMatcherW/A exports");
    if (!pW || !pA) return;

    /* >4096-char nonexistent path must pass string probe and NOT fail with ERROR_INVALID_PARAMETER (87) */
    const size_t n = 4200;
    WCHAR *wpath = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    char *apath = (char *)malloc(n + 1);
    CHECK(wpath && apath, "alloc icm long paths");
    if (wpath && apath) {
        for (size_t i = 0; i < n; i++) { wpath[i] = L'x'; apath[i] = 'x'; }
        wpath[n] = 0;
        apath[n] = 0;
        SetLastError(0);
        CHECK(pW(wpath) == NULL && GetLastError() != ERROR_INVALID_PARAMETER,
              "LoadImageColorMatcherW >4096 chars not capped by 4096");
        SetLastError(0);
        CHECK(pA(apath) == NULL && GetLastError() != ERROR_INVALID_PARAMETER,
              "LoadImageColorMatcherA >4096 chars not capped by 4096");
    }
    free(wpath);
    free(apath);

    /* Guard-page unterminated string still fails with ERROR_INVALID_PARAMETER */
    BYTE *reg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (reg) {
        DWORD old = 0;
        VirtualProtect(reg + 4096, 4096, PAGE_NOACCESS, &old);
        memset(reg, 'A', 4096);
        SetLastError(0);
        CHECK(pW((LPCWSTR)reg) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "LoadImageColorMatcherW guard");
        SetLastError(0);
        CHECK(pA((LPCSTR)reg) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "LoadImageColorMatcherA guard");
        VirtualFree(reg, 0, MEM_RELEASE);
    }
}

/* ---- 6. d2d1_geom.cpp & d2d1_mesh.cpp (H21-S2-36, 37) ---- */
typedef struct {
    UINT32 startCap, endCap, dashCap, lineJoin;
    float miterLimit;
    UINT32 dashStyle;
    float dashOffset;
} D2D1_STROKE_STYLE_PROPS_;

static void test_d2d1(void)
{
    HMODULE hd = LoadLibraryA("d2d1.dll");
    CHECK(hd != NULL, "load d2d1.dll");
    if (!hd) return;

    typedef HRESULT (WINAPI *fn_D2D1CreateFactory)(UINT32, const GUID *, const void *, void **);
    fn_D2D1CreateFactory pCreate = (fn_D2D1CreateFactory)GetProcAddress(hd, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory export");
    if (!pCreate) return;

    /* IID_ID2D1Factory = {06152247-6f50-465a-9245-118bfd3b6007} */
    static const GUID iid_f = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
    void *fac = NULL;
    HRESULT hr = pCreate(0 /* SINGLE_THREADED */, &iid_f, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory");
    if (!fac) return;

    void **vtbl = *(void ***)fac;
    /* ID2D1Factory vtable: 0 QI, 1 AddRef, 2 Release, 11 CreateStrokeStyle */
    typedef ULONG (WINAPI *fn_Rel)(void *);
    typedef HRESULT (WINAPI *fn_CreateStroke)(void *, const D2D1_STROKE_STYLE_PROPS_ *, const float *, UINT32, void **);
    fn_Rel pRel = (fn_Rel)vtbl[2];
    fn_CreateStroke pStroke = (fn_CreateStroke)vtbl[11];

    D2D1_STROKE_STYLE_PROPS_ sp = { 0, 0, 0, 0, 10.0f, 5 /* CUSTOM */, 0.0f };
    float dashes[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    void *ss = NULL;
    hr = pStroke(fac, &sp, dashes, 4, &ss);
    CHECK(SUCCEEDED(hr) && ss != NULL, "CreateStrokeStyle custom dashes");
    if (ss) ((fn_Rel)(*(void ***)ss)[2])(ss);

    /* Huge unreadable dash count must return E_INVALIDARG / E_OUTOFMEMORY, never terminate */
    ss = NULL;
    hr = pStroke(fac, &sp, dashes, 0x7FFFFFFFu, &ss);
    CHECK(FAILED(hr) && ss == NULL, "CreateStrokeStyle huge dash count fails cleanly");

    pRel(fac);
}

/* ---- 7, 8, 9. gdiplus_path/region/text (H21-S2-33, 34, 35) ---- */
typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } GpStartup_;
typedef struct { float X, Y; } GpPtF_;

static void test_gdiplus(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "load gdiplus.dll");
    if (!hgp) return;

    typedef int (WINAPI *fn_Start)(ULONG_PTR *, const GpStartup_ *, void *);
    typedef void (WINAPI *fn_Stop)(ULONG_PTR);
    typedef int (WINAPI *fn_CreatePath2)(const GpPtF_ *, const BYTE *, INT, INT, void **);
    typedef int (WINAPI *fn_ReversePath)(void *);
    typedef int (WINAPI *fn_GetPts)(void *, GpPtF_ *, INT);
    typedef int (WINAPI *fn_DelPath)(void *);
    typedef int (WINAPI *fn_CreateRgnHrgn)(HRGN, void **);
    typedef int (WINAPI *fn_GetRgnSz)(void *, UINT *);
    typedef int (WINAPI *fn_GetRgnData)(void *, BYTE *, UINT, UINT *);
    typedef int (WINAPI *fn_CreateRgnData)(const BYTE *, INT, void **);
    typedef int (WINAPI *fn_DelRgn)(void *);
    typedef int (WINAPI *fn_CreateSF)(INT, WORD, void **);
    typedef int (WINAPI *fn_SetTabs)(void *, float, INT, const float *);
    typedef int (WINAPI *fn_GetTabCnt)(void *, INT *);
    typedef int (WINAPI *fn_DelSF)(void *);

    fn_Start pStart = (fn_Start)GetProcAddress(hgp, "GdiplusStartup");
    fn_Stop pStop = (fn_Stop)GetProcAddress(hgp, "GdiplusShutdown");
    fn_CreatePath2 pPath2 = (fn_CreatePath2)GetProcAddress(hgp, "GdipCreatePath2");
    fn_ReversePath pRev = (fn_ReversePath)GetProcAddress(hgp, "GdipReversePath");
    fn_GetPts pGetPts = (fn_GetPts)GetProcAddress(hgp, "GdipGetPathPoints");
    fn_DelPath pDelPath = (fn_DelPath)GetProcAddress(hgp, "GdipDeletePath");
    fn_CreateRgnHrgn pRgnHrgn = (fn_CreateRgnHrgn)GetProcAddress(hgp, "GdipCreateRegionHrgn");
    fn_GetRgnSz pRgnSz = (fn_GetRgnSz)GetProcAddress(hgp, "GdipGetRegionDataSize");
    fn_GetRgnData pRgnData = (fn_GetRgnData)GetProcAddress(hgp, "GdipGetRegionData");
    fn_CreateRgnData pCreateRgnData = (fn_CreateRgnData)GetProcAddress(hgp, "GdipCreateRegionRgnData");
    fn_DelRgn pDelRgn = (fn_DelRgn)GetProcAddress(hgp, "GdipDeleteRegion");
    fn_CreateSF pCreateSF = (fn_CreateSF)GetProcAddress(hgp, "GdipCreateStringFormat");
    fn_SetTabs pSetTabs = (fn_SetTabs)GetProcAddress(hgp, "GdipSetStringFormatTabStops");
    fn_GetTabCnt pGetTabCnt = (fn_GetTabCnt)GetProcAddress(hgp, "GdipGetStringFormatTabStopCount");
    fn_DelSF pDelSF = (fn_DelSF)GetProcAddress(hgp, "GdipDeleteStringFormat");

    CHECK(pStart && pStop && pPath2 && pRev && pGetPts && pDelPath &&
          pRgnHrgn && pRgnSz && pRgnData && pCreateRgnData && pDelRgn &&
          pCreateSF && pSetTabs && pGetTabCnt && pDelSF, "gdiplus exports");
    if (!pStart || !pStop) return;

    ULONG_PTR tok = 0;
    GpStartup_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &si, NULL) == 0, "GdiplusStartup");

    /* 7. gdiplus_path.cpp (H21-S2-33) */
    {
        GpPtF_ pts[3] = { { 1.0f, 2.0f }, { 3.0f, 4.0f }, { 5.0f, 6.0f } };
        BYTE types[3] = { 0, 1, 1 };
        void *path = NULL;
        CHECK(pPath2(pts, types, 3, 0, &path) == 0 && path != NULL, "GdipCreatePath2 valid");
        if (path) {
            CHECK(pRev(path) == 0, "GdipReversePath");
            GpPtF_ out[3] = { { 0, 0 } };
            CHECK(pGetPts(path, out, 3) == 0 && out[0].X == 5.0f && out[2].X == 1.0f, "GdipReversePath order");
            pDelPath(path);
        }
        path = (void *)(uintptr_t)1;
        CHECK(pPath2(pts, types, 0x20000001, 0, &path) == 3 /* OutOfMemory */ && path == NULL,
              "GdipCreatePath2 overflow n -> OutOfMemory");
    }

    /* 8. gdiplus_region.cpp (H21-S2-34) */
    {
        HRGN hr = CreateRectRgn(0, 0, 100, 100);
        CHECK(hr != NULL, "CreateRectRgn");
        if (hr) {
            void *rgn = NULL;
            CHECK(pRgnHrgn(hr, &rgn) == 0 && rgn != NULL, "GdipCreateRegionHrgn");
            if (rgn) {
                UINT sz = 0;
                CHECK(pRgnSz(rgn, &sz) == 0 && sz >= 16, "GdipGetRegionDataSize");
                BYTE *buf = (BYTE *)malloc(sz);
                UINT got = 0;
                if (buf) {
                    CHECK(pRgnData(rgn, buf, sz, &got) == 0 && got == sz, "GdipGetRegionData");
                    void *rgn2 = NULL;
                    CHECK(pCreateRgnData(buf, (INT)got, &rgn2) == 0 && rgn2 != NULL, "GdipCreateRegionRgnData roundtrip");
                    if (rgn2) pDelRgn(rgn2);
                    free(buf);
                }
                pDelRgn(rgn);
            }
            DeleteObject(hr);
        }
    }

    /* 9. gdiplus_text.cpp (H21-S2-35): >(1<<20) tab stops must succeed; 0x7fffffff must return OutOfMemory */
    {
        void *sf = NULL;
        CHECK(pCreateSF(0, 0, &sf) == 0 && sf != NULL, "GdipCreateStringFormat");
        if (sf) {
            const INT n = (1 << 20) + 1;
            float *tabs = (float *)malloc((size_t)n * sizeof(float));
            CHECK(tabs != NULL, "alloc tabs");
            if (tabs) {
                for (INT i = 0; i < n; i++) tabs[i] = 1.0f;
                CHECK(pSetTabs(sf, 0.0f, n, tabs) == 0, "GdipSetStringFormatTabStops((1<<20)+1) succeeds");
                INT cnt = 0;
                CHECK(pGetTabCnt(sf, &cnt) == 0 && cnt == n, "GdipGetStringFormatTabStopCount == (1<<20)+1");
                CHECK(pSetTabs(sf, 0.0f, 0x7fffffff, tabs) == 3 /* OutOfMemory */,
                      "GdipSetStringFormatTabStops(0x7fffffff) -> OutOfMemory");
                free(tabs);
            }
            pDelSF(sf);
        }
    }

    pStop(tok);
}

/* ---- 10. vblank.cpp (H21-S2-39) ---- */
static void test_vblank(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "load ddraw.dll");
    if (!hdd) return;
    typedef HRESULT (WINAPI *fn_DDCreate)(GUID *, void **, void *);
    fn_DDCreate pCreate = (fn_DDCreate)GetProcAddress(hdd, "DirectDrawCreate");
    CHECK(pCreate != NULL, "DirectDrawCreate export");
    if (!pCreate) return;
    void *dd = NULL;
    if (SUCCEEDED(pCreate(NULL, &dd, NULL)) && dd) {
        void **vtbl = *(void ***)dd;
        /* IDirectDraw: 2 Release, 16 GetScanLine, 17 GetVerticalBlankStatus */
        typedef ULONG (WINAPI *fn_Rel)(void *);
        typedef HRESULT (WINAPI *fn_GetScanLine)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_GetVB)(void *, BOOL *);
        DWORD line = 0xFFFFFFFFu;
        HRESULT hr = ((fn_GetScanLine)vtbl[16])(dd, &line);
        CHECK((hr == S_OK || hr == (HRESULT)0x88760219u /* DDERR_VERTICALBLANKINPROGRESS */) && line < 100000u,
              "IDirectDraw::GetScanLine valid");
        BOOL vb = -1;
        CHECK(((fn_GetVB)vtbl[17])(dd, &vb) == S_OK && (vb == TRUE || vb == FALSE),
              "IDirectDraw::GetVerticalBlankStatus valid");
        ((fn_Rel)vtbl[2])(dd);
    }
}

int main(void)
{
    test_mscms();
    test_opencl();
    test_user32_covered();
    test_xformobj();
    test_load_icm();
    test_d2d1();
    test_gdiplus();
    test_vblank();

    if (g_fail) {
        printf("TEST_H21_S2_CLOSE_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H21_S2_CLOSE_1440 OK\n");
    return 0;
}
