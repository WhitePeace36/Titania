/*
 * Focused dual-arch regression test for Bug Hunt 85 Domain 4 P2/P3 (w1440-h85-p2-wsi2):
 *   - H85-WSI-04 (src/xaudio2_voice.cpp): IXAudio2Extension::GetProcessingQuantum/GetProcessor
 *     and IXAudio2Voice/IXAudio2SourceVoice getters & setters on valid/NULL/RO/NOACCESS pointers
 *   - H85-WSI-05 (src/gdi_draw.cpp): Polyline/PolylineTo/PolyPolyline/Polygon/PolyPolygon
 *     guarded vector growth & edge cases (invalid counts, overflow, unreadable pointers)
 *   - H85-WSI-06 (src/user32_display.cpp, src/display.cpp): EnumDisplayMonitors & SetDisplayConfig
 *   - H85-WSI-09 + H85-PRF-04 (src/mfbuffer.cpp, src/mfsinks.cpp): IMF2DBuffer &
 *     IMFVideoDisplayControl fault-safe getters (RO/NOACCESS -> E_POINTER) + SysvScopedLock paths
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <xaudio2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <evr.h>
#include <math.h>
#include <stddef.h>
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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* ------------------------------------------------------------------ 1. H85-WSI-04: XAudio2Extension + Voice getters/setters */
static void test_xaudio2_wsi04(void)
{
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hxa != NULL, "LoadLibrary(xaudio2_9.dll)");
    if (!hxa) return;

    typedef HRESULT (WINAPI *fn_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    fn_XAudio2Create pCreate = (fn_XAudio2Create)(void *)GetProcAddress(hxa, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress(XAudio2Create)");
    if (!pCreate) return;

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !xa) return;

    /* IXAudio2Extension::GetProcessingQuantum & GetProcessor */
    IXAudio2Extension *ext = NULL;
    hr = IXAudio2_QueryInterface(xa, &IID_IXAudio2Extension, (void **)&ext);
    CHECK(hr == S_OK && ext != NULL, "QI IXAudio2Extension hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && ext) {
        UINT32 num = 0, den = 0, proc = 0;
        {
            XMM_GUARD_BEGIN();
            IXAudio2Extension_GetProcessingQuantum(ext, &num, &den);
            IXAudio2Extension_GetProcessor(ext, &proc);
            XMM_GUARD_END("XAudio2Ext valid");
        }
        CHECK(num == 1 && den == 100, "GetProcessingQuantum num=%u den=%u", num, den);
        CHECK(proc == 1, "GetProcessor proc=%u", proc);

        /* NULL / RO / NOACCESS pointers must not fault */
        num = 99; den = 99;
        IXAudio2Extension_GetProcessingQuantum(ext, NULL, &den);
        CHECK(den == 100, "GetProcessingQuantum(NULL, &den) den=%u", den);
        IXAudio2Extension_GetProcessingQuantum(ext, &num, NULL);
        CHECK(num == 1, "GetProcessingQuantum(&num, NULL) num=%u", num);
        IXAudio2Extension_GetProcessingQuantum(ext, NULL, NULL);
        IXAudio2Extension_GetProcessingQuantum(ext, (UINT32 *)g_ro_page, (UINT32 *)g_na_page);
        IXAudio2Extension_GetProcessingQuantum(ext, (UINT32 *)g_na_page, (UINT32 *)g_ro_page);
        IXAudio2Extension_GetProcessor(ext, NULL);
        IXAudio2Extension_GetProcessor(ext, (UINT32 *)g_ro_page);
        IXAudio2Extension_GetProcessor(ext, (UINT32 *)g_na_page);
        CHECK(1, "XAudio2Ext fault-safe pokes survived");
        IXAudio2Extension_Release(ext);
    }

    IXAudio2MasteringVoice *mv = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && mv) {
        WAVEFORMATEX wf = {};
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 48000 * 4;

        XAUDIO2_SEND_DESCRIPTOR sd = { XAUDIO2_SEND_USEFILTER, (IXAudio2Voice *)mv };
        XAUDIO2_VOICE_SENDS sends = { 1, &sd };
        IXAudio2SourceVoice *sv = NULL;
        hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, XAUDIO2_VOICE_USEFILTER, 4.0f, NULL, &sends, NULL);
        CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && sv) {
            /* FilterParameters */
            XAUDIO2_FILTER_PARAMETERS fp_in = { LowPassFilter, 0.5f, 1.0f };
            XAUDIO2_FILTER_PARAMETERS fp_out = {};
            {
                XMM_GUARD_BEGIN();
                hr = IXAudio2SourceVoice_SetFilterParameters(sv, &fp_in, XAUDIO2_COMMIT_NOW);
                IXAudio2SourceVoice_GetFilterParameters(sv, &fp_out);
                XMM_GUARD_END("FilterParameters valid");
            }
            CHECK(hr == S_OK && fp_out.Type == LowPassFilter && fp_out.Frequency == 0.5f && fp_out.OneOverQ == 1.0f,
                  "FilterParameters roundtrip hr=0x%08lx", (unsigned long)hr);
            CHECK(IXAudio2SourceVoice_SetFilterParameters(sv, NULL, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetFilter NULL");
            CHECK(IXAudio2SourceVoice_SetFilterParameters(sv, (const XAUDIO2_FILTER_PARAMETERS *)g_na_page, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetFilter NOACCESS");
            IXAudio2SourceVoice_GetFilterParameters(sv, NULL);
            IXAudio2SourceVoice_GetFilterParameters(sv, (XAUDIO2_FILTER_PARAMETERS *)g_ro_page);
            IXAudio2SourceVoice_GetFilterParameters(sv, (XAUDIO2_FILTER_PARAMETERS *)g_na_page);

            /* OutputFilterParameters */
            XAUDIO2_FILTER_PARAMETERS ofp_in = { HighPassFilter, 0.25f, 0.75f };
            XAUDIO2_FILTER_PARAMETERS ofp_out = {};
            {
                XMM_GUARD_BEGIN();
                hr = IXAudio2SourceVoice_SetOutputFilterParameters(sv, (IXAudio2Voice *)mv, &ofp_in, XAUDIO2_COMMIT_NOW);
                IXAudio2SourceVoice_GetOutputFilterParameters(sv, (IXAudio2Voice *)mv, &ofp_out);
                XMM_GUARD_END("OutputFilterParameters valid");
            }
            CHECK(hr == S_OK && ofp_out.Type == HighPassFilter && ofp_out.Frequency == 0.25f && ofp_out.OneOverQ == 0.75f,
                  "OutputFilterParameters roundtrip hr=0x%08lx", (unsigned long)hr);
            CHECK(IXAudio2SourceVoice_SetOutputFilterParameters(sv, (IXAudio2Voice *)mv, NULL, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetOutFilter NULL");
            CHECK(IXAudio2SourceVoice_SetOutputFilterParameters(sv, (IXAudio2Voice *)mv, (const XAUDIO2_FILTER_PARAMETERS *)g_na_page, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetOutFilter NOACCESS");
            IXAudio2SourceVoice_GetOutputFilterParameters(sv, (IXAudio2Voice *)mv, NULL);
            IXAudio2SourceVoice_GetOutputFilterParameters(sv, (IXAudio2Voice *)mv, (XAUDIO2_FILTER_PARAMETERS *)g_ro_page);
            IXAudio2SourceVoice_GetOutputFilterParameters(sv, (IXAudio2Voice *)mv, (XAUDIO2_FILTER_PARAMETERS *)g_na_page);

            /* Volume & FrequencyRatio */
            float vol = 0.0f, ratio = 0.0f;
            {
                XMM_GUARD_BEGIN();
                hr = IXAudio2SourceVoice_SetVolume(sv, 0.75f, XAUDIO2_COMMIT_NOW);
                IXAudio2SourceVoice_GetVolume(sv, &vol);
                IXAudio2SourceVoice_SetFrequencyRatio(sv, 1.5f, XAUDIO2_COMMIT_NOW);
                IXAudio2SourceVoice_GetFrequencyRatio(sv, &ratio);
                XMM_GUARD_END("Volume/Ratio valid");
            }
            CHECK(hr == S_OK && vol == 0.75f && ratio == 1.5f, "vol=%f ratio=%f", vol, ratio);
            IXAudio2SourceVoice_GetVolume(sv, NULL);
            IXAudio2SourceVoice_GetVolume(sv, (float *)g_ro_page);
            IXAudio2SourceVoice_GetVolume(sv, (float *)g_na_page);
            IXAudio2SourceVoice_GetFrequencyRatio(sv, NULL);
            IXAudio2SourceVoice_GetFrequencyRatio(sv, (float *)g_ro_page);
            IXAudio2SourceVoice_GetFrequencyRatio(sv, (float *)g_na_page);

            /* ChannelVolumes */
            float ch_in[2] = { 0.4f, 0.8f }, ch_out[2] = {};
            {
                XMM_GUARD_BEGIN();
                hr = IXAudio2SourceVoice_SetChannelVolumes(sv, 2, ch_in, XAUDIO2_COMMIT_NOW);
                IXAudio2SourceVoice_GetChannelVolumes(sv, 2, ch_out);
                XMM_GUARD_END("ChannelVolumes valid");
            }
            CHECK(hr == S_OK && ch_out[0] == 0.4f && ch_out[1] == 0.8f, "ChannelVolumes roundtrip hr=0x%08lx", (unsigned long)hr);
            CHECK(IXAudio2SourceVoice_SetChannelVolumes(sv, 2, NULL, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetChVol NULL");
            CHECK(IXAudio2SourceVoice_SetChannelVolumes(sv, 2, (const float *)g_na_page, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetChVol NOACCESS");
            IXAudio2SourceVoice_GetChannelVolumes(sv, 2, NULL);
            IXAudio2SourceVoice_GetChannelVolumes(sv, 2, (float *)g_ro_page);
            IXAudio2SourceVoice_GetChannelVolumes(sv, 2, (float *)g_na_page);

            /* OutputMatrix */
            float mat_in[4] = { 0.9f, 0.1f, 0.2f, 0.8f }, mat_out[4] = {};
            {
                XMM_GUARD_BEGIN();
                hr = IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, mat_in, XAUDIO2_COMMIT_NOW);
                IXAudio2SourceVoice_GetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, mat_out);
                XMM_GUARD_END("OutputMatrix valid");
            }
            CHECK(hr == S_OK && mat_out[0] == 0.9f && mat_out[3] == 0.8f, "OutputMatrix roundtrip hr=0x%08lx", (unsigned long)hr);
            CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, NULL, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetMatrix NULL");
            CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, (const float *)g_na_page, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL, "SetMatrix NOACCESS");
            IXAudio2SourceVoice_GetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, NULL);
            IXAudio2SourceVoice_GetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, (float *)g_ro_page);
            IXAudio2SourceVoice_GetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, (float *)g_na_page);

            IXAudio2SourceVoice_DestroyVoice(sv);
        }
        IXAudio2MasteringVoice_DestroyVoice(mv);
    }
    IXAudio2_Release(xa);
}

/* ------------------------------------------------------------------ 2. H85-WSI-05: GDI Polyline/PolylineTo/PolyPolyline/Polygon/PolyPolygon */
static void test_gdi_wsi05(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 64;
    bmi.bmiHeader.biHeight = -64;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(bmp != NULL && bits != NULL, "CreateDIBSection");
    if (!bmp || !bits) { DeleteDC(dc); return; }
    HGDIOBJ old_bmp = SelectObject(dc, bmp);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(0x11, 0x22, 0x33));
    HGDIOBJ old_pen = SelectObject(dc, pen);

    /* Valid PolylineTo advances current position */
    CHECK(MoveToEx(dc, 2, 2, NULL), "MoveToEx");
    POINT pt_to[2] = { { 10, 2 }, { 10, 12 } };
    CHECK(PolylineTo(dc, pt_to, 2), "PolylineTo valid");
    POINT cur = {};
    CHECK(GetCurrentPositionEx(dc, &cur) && cur.x == 10 && cur.y == 12,
          "PolylineTo cur=(%ld,%ld)", (long)cur.x, (long)cur.y);

    /* Valid PolyPolyline & PolyPolygon */
    POINT pp_pts[5] = { { 4, 4 }, { 20, 4 }, { 4, 20 }, { 20, 20 }, { 12, 28 } };
    DWORD pp_cnt[2] = { 2, 3 };
    CHECK(PolyPolyline(dc, pp_pts, pp_cnt, 2), "PolyPolyline valid");
    INT pg_cnt[2] = { 2, 3 };
    CHECK(PolyPolygon(dc, pp_pts, pg_cnt, 2), "PolyPolygon valid");
    CHECK(Polygon(dc, pp_pts + 2, 3), "Polygon valid");

    /* Large-count Polyline (triggers polyline_slow > 64 points) */
    POINT big_pts[80];
    for (int i = 0; i < 80; i++) { big_pts[i].x = i % 60; big_pts[i].y = (i * 3) % 60; }
    CHECK(Polyline(dc, big_pts, 80), "Polyline(80) slow path");

    /* Invalid / overflow / NOACCESS edge cases */
    SetLastError(0);
    CHECK(!Polyline(dc, pp_pts, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "Polyline n<2");
    SetLastError(0);
    CHECK(!Polygon(dc, pp_pts, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "Polygon n<2");
    DWORD bad_cnt[2] = { 2, 1 };
    SetLastError(0);
    CHECK(!PolyPolyline(dc, pp_pts, bad_cnt, 2) && GetLastError() == ERROR_INVALID_PARAMETER, "PolyPolyline cnt<2");
    DWORD ovf_cnt[2] = { 0x80000000u, 0x80000000u };
    SetLastError(0);
    CHECK(!PolyPolyline(dc, pp_pts, ovf_cnt, 2), "PolyPolyline huge counts fails cleanly");
    CHECK(!PolyPolyline(dc, NULL, pp_cnt, 2), "PolyPolyline NULL pts");
    CHECK(!PolyPolyline(dc, (const POINT *)g_na_page, pp_cnt, 2), "PolyPolyline NOACCESS pts");
    CHECK(!PolylineTo(dc, (const POINT *)g_na_page, 2), "PolylineTo NOACCESS pts");

    SelectObject(dc, old_pen);
    DeleteObject(pen);
    SelectObject(dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ 3. H85-WSI-06: EnumDisplayMonitors & SetDisplayConfig */
static BOOL CALLBACK enum_mon_count_cb(HMONITOR h, HDC dc, LPRECT r, LPARAM lp)
{
    (void)h; (void)dc; (void)r;
    int *cnt = (int *)lp;
    (*cnt)++;
    return TRUE;
}
static BOOL CALLBACK enum_mon_stop_cb(HMONITOR h, HDC dc, LPRECT r, LPARAM lp)
{
    (void)h; (void)dc; (void)r;
    int *cnt = (int *)lp;
    (*cnt)++;
    return FALSE;
}
static void test_display_wsi06(void)
{
    int cnt = 0;
    CHECK(EnumDisplayMonitors(NULL, NULL, enum_mon_count_cb, (LPARAM)&cnt) && cnt >= 1,
          "EnumDisplayMonitors cnt=%d", cnt);
    int stop_cnt = 0;
    CHECK(!EnumDisplayMonitors(NULL, NULL, enum_mon_stop_cb, (LPARAM)&stop_cnt) && stop_cnt == 1,
          "EnumDisplayMonitors early stop stop_cnt=%d", stop_cnt);

    UINT32 np = 0, nm = 0;
    LONG r = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    CHECK(r == ERROR_SUCCESS && np >= 1 && nm >= 2, "GetDisplayConfigBufferSizes r=%ld np=%u nm=%u", r, np, nm);
    if (r == ERROR_SUCCESS && np && nm) {
        DISPLAYCONFIG_PATH_INFO *paths = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*paths));
        DISPLAYCONFIG_MODE_INFO *modes = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*modes));
        if (paths && modes) {
            r = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, paths, &nm, modes, NULL);
            CHECK(r == ERROR_SUCCESS && np >= 1, "QueryDisplayConfig r=%ld", r);
            if (r == ERROR_SUCCESS) {
                LONG rv = SetDisplayConfig(np, paths, nm, modes, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG);
                CHECK(rv == ERROR_SUCCESS, "SetDisplayConfig VALIDATE SUPPLIED rv=%ld", rv);
                LONG rt = SetDisplayConfig(np, paths, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_SUPPLIED);
                CHECK(rt == ERROR_SUCCESS, "SetDisplayConfig VALIDATE TOPOLOGY rv=%ld", rt);
                LONG rna = SetDisplayConfig(1, (DISPLAYCONFIG_PATH_INFO *)g_na_page, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_SUPPLIED);
                CHECK(rna == ERROR_NOACCESS, "SetDisplayConfig NOACCESS r=%ld", rna);
            }
        }
        free(paths);
        free(modes);
    }
}

/* Minimal mock IDirect3DSurface9 for MFCreateDXSurfaceBuffer (D3D9SurfaceBuffer/D3D9TwoD getters) */
static const GUID kIID_IDirect3DSurface9 = { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b } };
typedef struct { DWORD Format, Type, Usage, Pool, MultiSampleType, MultiSampleQuality; UINT Width, Height; } MockD3DSurfDesc;
typedef struct { INT Pitch; void *pBits; } MockD3DLockedRect;
typedef struct MockD3D9Surf MockD3D9Surf;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockD3D9Surf *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockD3D9Surf *);
    ULONG (WINAPI *Release)(MockD3D9Surf *);
    void *pad[9];
    HRESULT (WINAPI *GetDesc)(MockD3D9Surf *, MockD3DSurfDesc *);
    HRESULT (WINAPI *LockRect)(MockD3D9Surf *, MockD3DLockedRect *, const RECT *, DWORD);
    HRESULT (WINAPI *UnlockRect)(MockD3D9Surf *);
} MockD3D9SurfVtbl;
struct MockD3D9Surf { const MockD3D9SurfVtbl *vtbl; LONG refs; };
static HRESULT WINAPI mock_d3d9_qi(MockD3D9Surf *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IDirect3DSurface9) || IsEqualGUID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3d9_addref(MockD3D9Surf *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mock_d3d9_release(MockD3D9Surf *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mock_d3d9_getdesc(MockD3D9Surf *s, MockD3DSurfDesc *d) {
    (void)s; memset(d, 0, sizeof *d); d->Format = 22; /* D3DFMT_X8R8G8B8 */ d->Width = 16; d->Height = 16; return S_OK;
}
static HRESULT WINAPI mock_d3d9_lock(MockD3D9Surf *s, MockD3DLockedRect *r, const RECT *rc, DWORD fl) { (void)s; (void)r; (void)rc; (void)fl; return E_FAIL; }
static HRESULT WINAPI mock_d3d9_unlock(MockD3D9Surf *s) { (void)s; return S_OK; }
static const MockD3D9SurfVtbl kMockD3D9SurfVtbl = {
    mock_d3d9_qi, mock_d3d9_addref, mock_d3d9_release, { 0 },
    mock_d3d9_getdesc, mock_d3d9_lock, mock_d3d9_unlock
};

/* ------------------------------------------------------------------ 4. H85-WSI-09 + H85-PRF-04: MF Buffer2D & EVR DisplayControl */
#define FCC4(a,b,c,d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b) << 8) | ((DWORD)(BYTE)(c) << 16) | ((DWORD)(BYTE)(d) << 24))
static void test_mf_wsi09_prf04(void)
{
    HMODULE hplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hplat != NULL && hmf != NULL, "LoadLibrary mfplat/mf");
    if (!hplat || !hmf) return;

    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreate2DMediaBuffer)(DWORD, DWORD, DWORD, BOOL, IMFMediaBuffer **);
    typedef HRESULT (WINAPI *fn_MFCreateDXSurfaceBuffer)(REFIID, IUnknown *, BOOL, IMFMediaBuffer **);
    typedef HRESULT (WINAPI *fn_MFCreateVideoRenderer)(REFIID, void **);
    fn_MFStartup pMFStartup = (fn_MFStartup)(void *)GetProcAddress(hplat, "MFStartup");
    fn_MFShutdown pMFShutdown = (fn_MFShutdown)(void *)GetProcAddress(hplat, "MFShutdown");
    fn_MFCreate2DMediaBuffer pCreate2D = (fn_MFCreate2DMediaBuffer)(void *)GetProcAddress(hplat, "MFCreate2DMediaBuffer");
    fn_MFCreateDXSurfaceBuffer pCreateDX = (fn_MFCreateDXSurfaceBuffer)(void *)GetProcAddress(hplat, "MFCreateDXSurfaceBuffer");
    fn_MFCreateVideoRenderer pCreateVR = (fn_MFCreateVideoRenderer)(void *)GetProcAddress(hmf, "MFCreateVideoRenderer");
    CHECK(pMFStartup && pMFShutdown && pCreate2D && pCreateDX && pCreateVR, "MF exports present");
    if (!pMFStartup || !pMFShutdown || !pCreate2D || !pCreateDX || !pCreateVR) return;

    HRESULT hr = pMFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);

    /* Buffer2D & IMF2DBuffer (H85-WSI-09 + SysvScopedLock in Buffer2D::Lock/Unlock) */
    IMFMediaBuffer *buf = NULL;
    hr = pCreate2D(64, 64, FCC4('N','V','1','2'), FALSE, &buf);
    CHECK(hr == S_OK && buf != NULL, "MFCreate2DMediaBuffer hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && buf) {
        DWORD max_len = 0, cur_len = 0;
        CHECK(IMFMediaBuffer_GetMaxLength(buf, &max_len) == S_OK && max_len >= 64 * 64 * 3 / 2, "GetMaxLength=%lu", (unsigned long)max_len);
        CHECK(IMFMediaBuffer_SetCurrentLength(buf, 128) == S_OK, "SetCurrentLength(128)");
        CHECK(IMFMediaBuffer_GetCurrentLength(buf, &cur_len) == S_OK && cur_len == 128, "GetCurrentLength=%lu", (unsigned long)cur_len);

        CHECK(IMFMediaBuffer_GetCurrentLength(buf, NULL) == E_POINTER, "GetCurrentLength NULL");
        CHECK(IMFMediaBuffer_GetCurrentLength(buf, (DWORD *)g_ro_page) == E_POINTER, "GetCurrentLength RO");
        CHECK(IMFMediaBuffer_GetCurrentLength(buf, (DWORD *)g_na_page) == E_POINTER, "GetCurrentLength NOACCESS");
        CHECK(IMFMediaBuffer_GetMaxLength(buf, NULL) == E_POINTER, "GetMaxLength NULL");
        CHECK(IMFMediaBuffer_GetMaxLength(buf, (DWORD *)g_ro_page) == E_POINTER, "GetMaxLength RO");
        CHECK(IMFMediaBuffer_GetMaxLength(buf, (DWORD *)g_na_page) == E_POINTER, "GetMaxLength NOACCESS");

        /* Exercise SysvScopedLock in Buffer2D::Lock / Unlock */
        BYTE *lin = NULL; DWORD lmax = 0, lcur = 0;
        CHECK(IMFMediaBuffer_Lock(buf, &lin, &lmax, &lcur) == S_OK && lin != NULL, "Buffer2D::Lock");
        CHECK(IMFMediaBuffer_Unlock(buf) == S_OK, "Buffer2D::Unlock");

        IMF2DBuffer *b2d = NULL;
        hr = IMFMediaBuffer_QueryInterface(buf, &IID_IMF2DBuffer, (void **)&b2d);
        CHECK(hr == S_OK && b2d != NULL, "QI IMF2DBuffer hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && b2d) {
            BOOL contig = TRUE;
            DWORD clen = 0;
            CHECK(IMF2DBuffer_IsContiguousFormat(b2d, &contig) == S_OK && contig == FALSE, "IsContiguousFormat");
            CHECK(IMF2DBuffer_GetContiguousLength(b2d, &clen) == S_OK && clen == 64 * 64 * 3 / 2, "GetContiguousLength=%lu", (unsigned long)clen);
            CHECK(IMF2DBuffer_IsContiguousFormat(b2d, NULL) == E_POINTER, "IsContiguousFormat NULL");
            CHECK(IMF2DBuffer_IsContiguousFormat(b2d, (BOOL *)g_ro_page) == E_POINTER, "IsContiguousFormat RO");
            CHECK(IMF2DBuffer_IsContiguousFormat(b2d, (BOOL *)g_na_page) == E_POINTER, "IsContiguousFormat NOACCESS");
            CHECK(IMF2DBuffer_GetContiguousLength(b2d, NULL) == E_POINTER, "GetContiguousLength NULL");
            CHECK(IMF2DBuffer_GetContiguousLength(b2d, (DWORD *)g_ro_page) == E_POINTER, "GetContiguousLength RO");
            CHECK(IMF2DBuffer_GetContiguousLength(b2d, (DWORD *)g_na_page) == E_POINTER, "GetContiguousLength NOACCESS");

            /* 0-spill TwoD::Lock2D / GetScanline0AndPitch / Unlock2D */
            BYTE *s0 = NULL, *s0b = NULL; LONG pitch = 0, pitchb = 0;
            {
                XMM_GUARD_BEGIN();
                HRESULT h1 = IMF2DBuffer_Lock2D(b2d, &s0, &pitch);
                HRESULT h2 = IMF2DBuffer_GetScanline0AndPitch(b2d, &s0b, &pitchb);
                HRESULT h3 = IMF2DBuffer_Unlock2D(b2d);
                XMM_GUARD_END("IMF2DBuffer Lock2D/GetScanline/Unlock2D");
                CHECK(h1 == S_OK && h2 == S_OK && h3 == S_OK && s0 == s0b && pitch == pitchb && pitch >= 64,
                      "Lock2D/GetScanline/Unlock2D");
            }
            IMF2DBuffer_Release(b2d);
        }
        IMFMediaBuffer_Release(buf);
    }

    /* D3D9SurfaceBuffer & D3D9TwoD fault-safe getters (review #7134 finding #1) */
    {
        MockD3D9Surf ms = { &kMockD3D9SurfVtbl, 1 };
        IMFMediaBuffer *dxbuf = NULL;
        hr = pCreateDX(&kIID_IDirect3DSurface9, (IUnknown *)&ms, FALSE, &dxbuf);
        CHECK(hr == S_OK && dxbuf != NULL, "MFCreateDXSurfaceBuffer hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && dxbuf) {
            DWORD cur = 0, mx = 0;
            CHECK(IMFMediaBuffer_SetCurrentLength(dxbuf, 64) == S_OK, "D3D9 SetCurrentLength");
            CHECK(IMFMediaBuffer_GetCurrentLength(dxbuf, &cur) == S_OK && cur == 64, "D3D9 GetCurrentLength");
            CHECK(IMFMediaBuffer_GetMaxLength(dxbuf, &mx) == S_OK && mx == 16 * 16 * 4, "D3D9 GetMaxLength=%lu", (unsigned long)mx);
            CHECK(IMFMediaBuffer_GetCurrentLength(dxbuf, NULL) == E_POINTER, "D3D9 GetCurrentLength NULL");
            CHECK(IMFMediaBuffer_GetCurrentLength(dxbuf, (DWORD *)g_ro_page) == E_POINTER, "D3D9 GetCurrentLength RO");
            CHECK(IMFMediaBuffer_GetCurrentLength(dxbuf, (DWORD *)g_na_page) == E_POINTER, "D3D9 GetCurrentLength NA");
            CHECK(IMFMediaBuffer_GetMaxLength(dxbuf, NULL) == E_POINTER, "D3D9 GetMaxLength NULL");
            CHECK(IMFMediaBuffer_GetMaxLength(dxbuf, (DWORD *)g_ro_page) == E_POINTER, "D3D9 GetMaxLength RO");
            CHECK(IMFMediaBuffer_GetMaxLength(dxbuf, (DWORD *)g_na_page) == E_POINTER, "D3D9 GetMaxLength NA");
            IMF2DBuffer *dx2d = NULL;
            hr = IMFMediaBuffer_QueryInterface(dxbuf, &IID_IMF2DBuffer, (void **)&dx2d);
            CHECK(hr == S_OK && dx2d != NULL, "D3D9 QI IMF2DBuffer hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && dx2d) {
                BOOL c = TRUE; DWORD cl = 0;
                CHECK(IMF2DBuffer_IsContiguousFormat(dx2d, &c) == S_OK && c == FALSE, "D3D9 IsContiguousFormat");
                CHECK(IMF2DBuffer_GetContiguousLength(dx2d, &cl) == S_OK && cl == 16 * 16 * 4, "D3D9 GetContiguousLength");
                CHECK(IMF2DBuffer_IsContiguousFormat(dx2d, NULL) == E_POINTER, "D3D9 IsContiguousFormat NULL");
                CHECK(IMF2DBuffer_IsContiguousFormat(dx2d, (BOOL *)g_ro_page) == E_POINTER, "D3D9 IsContiguousFormat RO");
                CHECK(IMF2DBuffer_IsContiguousFormat(dx2d, (BOOL *)g_na_page) == E_POINTER, "D3D9 IsContiguousFormat NA");
                CHECK(IMF2DBuffer_GetContiguousLength(dx2d, NULL) == E_POINTER, "D3D9 GetContiguousLength NULL");
                CHECK(IMF2DBuffer_GetContiguousLength(dx2d, (DWORD *)g_ro_page) == E_POINTER, "D3D9 GetContiguousLength RO");
                CHECK(IMF2DBuffer_GetContiguousLength(dx2d, (DWORD *)g_na_page) == E_POINTER, "D3D9 GetContiguousLength NA");
                IMF2DBuffer_Release(dx2d);
            }
            IMFMediaBuffer_Release(dxbuf);
        }
        CHECK(ms.refs == 1, "MockD3D9Surf refcount balanced (%ld)", (long)ms.refs);
    }

    /* EVR DisplayControl (H85-WSI-09 + SysvScopedLock in mfsinks.cpp) */
    IMFMediaSink *sink = NULL;
    hr = pCreateVR(&IID_IMFMediaSink, (void **)&sink);
    CHECK(hr == S_OK && sink != NULL, "MFCreateVideoRenderer hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && sink) {
        IMFGetService *gs = NULL;
        hr = IMFMediaSink_QueryInterface(sink, &IID_IMFGetService, (void **)&gs);
        CHECK(hr == S_OK && gs != NULL, "QI IMFGetService hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && gs) {
            IMFVideoDisplayControl *dc = NULL;
            hr = IMFGetService_GetService(gs, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&dc);
            CHECK(hr == S_OK && dc != NULL, "GetService IMFVideoDisplayControl hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && dc) {
                /* Round-trip valid values */
                MFVideoNormalizedRect src_in = { 0.0f, 0.0f, 1.0f, 1.0f }, src_out = {};
                RECT dst_in = { 0, 0, 320, 240 }, dst_out = {};
                CHECK(IMFVideoDisplayControl_SetVideoPosition(dc, &src_in, &dst_in) == S_OK, "SetVideoPosition");
                CHECK(IMFVideoDisplayControl_GetVideoPosition(dc, &src_out, &dst_out) == S_OK &&
                      dst_out.right == 320 && dst_out.bottom == 240, "GetVideoPosition valid");
                CHECK(IMFVideoDisplayControl_SetAspectRatioMode(dc, MFVideoARMode_PreservePicture) == S_OK, "SetAspectRatioMode");
                DWORD ar = 0;
                CHECK(IMFVideoDisplayControl_GetAspectRatioMode(dc, &ar) == S_OK && ar == MFVideoARMode_PreservePicture, "GetAspectRatioMode valid");
                HWND hw = (HWND)(ULONG_PTR)0xdead;
                CHECK(IMFVideoDisplayControl_GetVideoWindow(dc, &hw) == S_OK && hw == NULL, "GetVideoWindow valid");
                CHECK(IMFVideoDisplayControl_SetBorderColor(dc, RGB(1, 2, 3)) == S_OK, "SetBorderColor");
                COLORREF bc = 0;
                CHECK(IMFVideoDisplayControl_GetBorderColor(dc, &bc) == S_OK && bc == RGB(1, 2, 3), "GetBorderColor valid");
                CHECK(IMFVideoDisplayControl_SetRenderingPrefs(dc, MFVideoRenderPrefs_DoNotClipToDevice) == S_OK, "SetRenderingPrefs");
                DWORD rp = 0;
                CHECK(IMFVideoDisplayControl_GetRenderingPrefs(dc, &rp) == S_OK && rp == MFVideoRenderPrefs_DoNotClipToDevice, "GetRenderingPrefs valid");
                BOOL fs = TRUE;
                CHECK(IMFVideoDisplayControl_GetFullscreen(dc, &fs) == E_NOTIMPL && fs == FALSE, "GetFullscreen valid");

                /* SetVideoPosition fault-safe peek & NaN rejection (review #7134 finding #2) */
                CHECK(IMFVideoDisplayControl_SetVideoPosition(dc, (const MFVideoNormalizedRect *)g_na_page, NULL) == E_POINTER, "SetVideoPosition NA src");
                CHECK(IMFVideoDisplayControl_SetVideoPosition(dc, NULL, (LPRECT)g_na_page) == E_POINTER, "SetVideoPosition NA dst");
                MFVideoNormalizedRect nan_rect = { NAN, 0.0f, 1.0f, 1.0f };
                CHECK(IMFVideoDisplayControl_SetVideoPosition(dc, &nan_rect, NULL) == E_INVALIDARG, "SetVideoPosition NaN left");
                MFVideoNormalizedRect nan_rect2 = { 0.0f, 0.0f, NAN, 1.0f };
                CHECK(IMFVideoDisplayControl_SetVideoPosition(dc, &nan_rect2, NULL) == E_INVALIDARG, "SetVideoPosition NaN right");

                /* Fault-safe NULL / RO / NOACCESS checks -> E_POINTER */
                CHECK(IMFVideoDisplayControl_GetVideoPosition(dc, NULL, &dst_out) == E_POINTER, "GetVideoPosition NULL src");
                CHECK(IMFVideoDisplayControl_GetVideoPosition(dc, &src_out, NULL) == E_POINTER, "GetVideoPosition NULL dst");
                CHECK(IMFVideoDisplayControl_GetVideoPosition(dc, (MFVideoNormalizedRect *)g_ro_page, &dst_out) == E_POINTER, "GetVideoPosition RO src");
                CHECK(IMFVideoDisplayControl_GetVideoPosition(dc, &src_out, (RECT *)g_ro_page) == E_POINTER, "GetVideoPosition RO dst");
                CHECK(IMFVideoDisplayControl_GetVideoPosition(dc, (MFVideoNormalizedRect *)g_na_page, &dst_out) == E_POINTER, "GetVideoPosition NA src");
                CHECK(IMFVideoDisplayControl_GetVideoPosition(dc, &src_out, (RECT *)g_na_page) == E_POINTER, "GetVideoPosition NA dst");

                CHECK(IMFVideoDisplayControl_GetAspectRatioMode(dc, NULL) == E_POINTER, "GetAspectRatioMode NULL");
                CHECK(IMFVideoDisplayControl_GetAspectRatioMode(dc, (DWORD *)g_ro_page) == E_POINTER, "GetAspectRatioMode RO");
                CHECK(IMFVideoDisplayControl_GetAspectRatioMode(dc, (DWORD *)g_na_page) == E_POINTER, "GetAspectRatioMode NA");

                CHECK(IMFVideoDisplayControl_GetVideoWindow(dc, NULL) == E_POINTER, "GetVideoWindow NULL");
                CHECK(IMFVideoDisplayControl_GetVideoWindow(dc, (HWND *)g_ro_page) == E_POINTER, "GetVideoWindow RO");
                CHECK(IMFVideoDisplayControl_GetVideoWindow(dc, (HWND *)g_na_page) == E_POINTER, "GetVideoWindow NA");

                CHECK(IMFVideoDisplayControl_GetBorderColor(dc, NULL) == E_POINTER, "GetBorderColor NULL");
                CHECK(IMFVideoDisplayControl_GetBorderColor(dc, (COLORREF *)g_ro_page) == E_POINTER, "GetBorderColor RO");
                CHECK(IMFVideoDisplayControl_GetBorderColor(dc, (COLORREF *)g_na_page) == E_POINTER, "GetBorderColor NA");

                CHECK(IMFVideoDisplayControl_GetRenderingPrefs(dc, NULL) == E_POINTER, "GetRenderingPrefs NULL");
                CHECK(IMFVideoDisplayControl_GetRenderingPrefs(dc, (DWORD *)g_ro_page) == E_POINTER, "GetRenderingPrefs RO");
                CHECK(IMFVideoDisplayControl_GetRenderingPrefs(dc, (DWORD *)g_na_page) == E_POINTER, "GetRenderingPrefs NA");

                CHECK(IMFVideoDisplayControl_GetFullscreen(dc, NULL) == E_POINTER, "GetFullscreen NULL");
                CHECK(IMFVideoDisplayControl_GetFullscreen(dc, (BOOL *)g_ro_page) == E_POINTER, "GetFullscreen RO");
                CHECK(IMFVideoDisplayControl_GetFullscreen(dc, (BOOL *)g_na_page) == E_POINTER, "GetFullscreen NA");

                IMFVideoDisplayControl_Release(dc);
            }
            IMFGetService_Release(gs);
        }
        CHECK(IMFMediaSink_Shutdown(sink) == S_OK, "IMFMediaSink::Shutdown");
        IMFMediaSink_Release(sink);
    }
    pMFShutdown();
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;

    test_xaudio2_wsi04();
    test_gdi_wsi05();
    test_display_wsi06();
    test_mf_wsi09_prf04();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P2_WSI2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P2_WSI2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
