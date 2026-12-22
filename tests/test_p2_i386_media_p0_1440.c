/*
 * Regression tests for Phase 2 Wave 2C (1440):
 * MFCreateVideoMediaTypeFromVideoInfoHeader / FromVideoInfoHeader2 / FromBitMapInfoHeaderEx
 * MFVideoFlag_* -> MF_MT_DRM_FLAGS / MF_MT_PAD_CONTROL_FLAGS / MF_MT_SOURCE_CONTENT_HINT /
 * MF_MT_PAN_SCAN_ENABLED parity, MFVIDEOFORMAT round-trip, and out-param probing on x86_64 & i386.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); g_fail++; } \
} while (0)

typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} TEST_VIH;

typedef struct {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    DWORD dwInterlaceFlags;
    DWORD dwCopyProtectFlags;
    DWORD dwPictAspectRatioX;
    DWORD dwPictAspectRatioY;
    DWORD dwControlFlags;
    DWORD dwReserved2;
    BITMAPINFOHEADER bmiHeader;
} TEST_VIH2;

typedef HRESULT (WINAPI *pfn_from_vih)(const void *, DWORD, DWORD, DWORD, DWORD, ULONGLONG, const GUID *, IMFVideoMediaType **);
typedef HRESULT (WINAPI *pfn_from_vih2)(const void *, DWORD, ULONGLONG, const GUID *, IMFVideoMediaType **);
typedef HRESULT (WINAPI *pfn_from_bmi_ex)(const BITMAPINFOHEADER *, UINT, DWORD, DWORD, DWORD, ULONGLONG, DWORD, DWORD, DWORD, IMFVideoMediaType **);

static void check_flags_attrs(IMFVideoMediaType *mt, ULONGLONG flags, const char *tag)
{
    UINT32 val = 0xdeadbeef;
    HRESULT hr;

    hr = IMFVideoMediaType_GetUINT32(mt, &MF_MT_DRM_FLAGS, &val);
    if (flags & (MFVideoFlag_AnalogProtected | MFVideoFlag_DigitallyProtected)) {
        UINT32 expect = (UINT32)((flags & (MFVideoFlag_AnalogProtected | MFVideoFlag_DigitallyProtected)) >> 5);
        CHECK(hr == S_OK && val == expect, tag);
    } else {
        CHECK(hr == MF_E_ATTRIBUTENOTFOUND, tag);
    }

    val = 0xdeadbeef;
    hr = IMFVideoMediaType_GetUINT32(mt, &MF_MT_PAD_CONTROL_FLAGS, &val);
    if (flags & 3ull) {
        CHECK(hr == S_OK && val == (UINT32)(flags & 3ull), tag);
    } else {
        CHECK(hr == MF_E_ATTRIBUTENOTFOUND, tag);
    }

    val = 0xdeadbeef;
    hr = IMFVideoMediaType_GetUINT32(mt, &MF_MT_SOURCE_CONTENT_HINT, &val);
    if (flags & 0x1cull) {
        CHECK(hr == S_OK && val == (UINT32)((flags & 0x1cull) >> 2), tag);
    } else {
        CHECK(hr == MF_E_ATTRIBUTENOTFOUND, tag);
    }

    val = 0xdeadbeef;
    hr = IMFVideoMediaType_GetUINT32(mt, &MF_MT_PAN_SCAN_ENABLED, &val);
    if (flags & MFVideoFlag_PanScanEnabled) {
        CHECK(hr == S_OK && val == 1, tag);
    } else {
        CHECK(hr == MF_E_ATTRIBUTENOTFOUND, tag);
    }
}

int main(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup");

    HMODULE mfplat = GetModuleHandleA("mfplat.dll");
    if (!mfplat) mfplat = LoadLibraryA("mfplat.dll");
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(mfplat != NULL, "mfplat.dll loaded");
    CHECK(evr != NULL, "evr.dll loaded");

    pfn_from_vih from_vih = (pfn_from_vih)(void *)GetProcAddress(mfplat, "MFCreateVideoMediaTypeFromVideoInfoHeader");
    pfn_from_vih evr_from_vih = evr ? (pfn_from_vih)(void *)GetProcAddress(evr, "MFCreateVideoMediaTypeFromVideoInfoHeader") : NULL;
    pfn_from_vih2 from_vih2 = (pfn_from_vih2)(void *)GetProcAddress(mfplat, "MFCreateVideoMediaTypeFromVideoInfoHeader2");
    pfn_from_bmi_ex from_bmi_ex = (pfn_from_bmi_ex)(void *)GetProcAddress(mfplat, "MFCreateVideoMediaTypeFromBitMapInfoHeaderEx");
    CHECK(from_vih && evr_from_vih && from_vih2 && from_bmi_ex, "video format helper exports resolved");
    if (!from_vih || !evr_from_vih || !from_vih2 || !from_bmi_ex) return 1;

    CHECK(sizeof(MFVIDEOFORMAT) == 176, "MFVIDEOFORMAT ABI size == 176");

    TEST_VIH vih;
    memset(&vih, 0, sizeof vih);
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = 16;
    vih.bmiHeader.biHeight = 32;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;

    TEST_VIH2 vih2;
    memset(&vih2, 0, sizeof vih2);
    vih2.dwPictAspectRatioX = 16;
    vih2.dwPictAspectRatioY = 9;
    vih2.bmiHeader = vih.bmiHeader;

    const ULONGLONG flag_cases[] = {
        0ull,
        MFVideoFlag_AnalogProtected,
        MFVideoFlag_DigitallyProtected,
        MFVideoFlag_AnalogProtected | MFVideoFlag_DigitallyProtected,
        MFVideoFlag_PAD_TO_16x9 | (1ull << 2) | MFVideoFlag_AnalogProtected | MFVideoFlag_PanScanEnabled,
    };

    for (size_t i = 0; i < sizeof(flag_cases) / sizeof(flag_cases[0]); i++) {
        ULONGLONG fl = flag_cases[i];
        IMFVideoMediaType *mt = NULL;

        hr = from_vih(&vih, sizeof vih, 3, 2, MFVideoInterlace_Progressive, fl, NULL, &mt);
        CHECK(hr == S_OK && mt != NULL, "FromVideoInfoHeader succeeded");
        if (mt) {
            check_flags_attrs(mt, fl, "FromVideoInfoHeader flags");
            const MFVIDEOFORMAT *vf = IMFVideoMediaType_GetVideoFormat(mt);
            CHECK(vf != NULL && vf->dwSize == sizeof(MFVIDEOFORMAT), "GetVideoFormat non-null");
            if (vf) {
                ULONGLONG mask = MFVideoFlag_AnalogProtected | MFVideoFlag_DigitallyProtected |
                                 3ull | 0x1cull | MFVideoFlag_PanScanEnabled;
                CHECK((vf->videoInfo.VideoFlags & mask) == (fl & mask), "MFVIDEOFORMAT VideoFlags round-trip");
            }
            IMFVideoMediaType_Release(mt);
        }

        mt = NULL;
        hr = evr_from_vih(&vih, sizeof vih, 3, 2, MFVideoInterlace_Progressive, fl, NULL, &mt);
        CHECK(hr == S_OK && mt != NULL, "evr!FromVideoInfoHeader succeeded");
        if (mt) {
            check_flags_attrs(mt, fl, "evr!FromVideoInfoHeader flags");
            IMFVideoMediaType_Release(mt);
        }

        mt = NULL;
        hr = from_vih2(&vih2, sizeof vih2, fl, NULL, &mt);
        CHECK(hr == S_OK && mt != NULL, "FromVideoInfoHeader2 succeeded");
        if (mt) {
            check_flags_attrs(mt, fl, "FromVideoInfoHeader2 flags");
            IMFVideoMediaType_Release(mt);
        }

        mt = NULL;
        hr = from_bmi_ex(&vih.bmiHeader, sizeof vih.bmiHeader, 1, 1, MFVideoInterlace_Progressive, fl, 30, 1, 0, &mt);
        CHECK(hr == S_OK && mt != NULL, "FromBitMapInfoHeaderEx succeeded");
        if (mt) {
            check_flags_attrs(mt, fl, "FromBitMapInfoHeaderEx flags");
            IMFVideoMediaType_Release(mt);
        }
    }

    /* Probe & out-param zeroing checks */
    IMFVideoMediaType *sentinel = (IMFVideoMediaType *)(ULONG_PTR)0x1234;
    CHECK(from_vih(&vih, sizeof vih, 3, 2, MFVideoInterlace_Progressive, 0, NULL, NULL) == E_POINTER,
          "FromVideoInfoHeader NULL out -> E_POINTER");
    CHECK(from_vih(NULL, 0, 0, 0, 0, 0, NULL, &sentinel) == E_INVALIDARG && sentinel == NULL,
          "FromVideoInfoHeader invalid args zeroes *out");

    sentinel = (IMFVideoMediaType *)(ULONG_PTR)0x1234;
    CHECK(from_bmi_ex(&vih.bmiHeader, sizeof vih.bmiHeader, 1, 1, 0, 0, 0, 0, 0, NULL) == E_POINTER,
          "FromBitMapInfoHeaderEx NULL out -> E_POINTER");
    CHECK(from_bmi_ex((const BITMAPINFOHEADER *)(ULONG_PTR)0x100, sizeof(BITMAPINFOHEADER), 1, 1, 0, 0, 0, 0, 0, &sentinel) == E_INVALIDARG && sentinel == NULL,
          "FromBitMapInfoHeaderEx bad input pointer -> E_INVALIDARG + zeroed *out");

    if (evr) FreeLibrary(evr);
    MFShutdown();

    printf("test_p2_i386_media_p0_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail) return 1;
    puts("TEST_P2_I386_MEDIA_P0_1440 OK");
    return 0;
}
