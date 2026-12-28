/*
 * Regression test for Steam Blur v4 3-link fix:
 *  1. SystemParametersInfo(SPI_GETFONTSMOOTHINGTYPE / SPI_GETFONTSMOOTHINGORIENTATION)
 *     lazily initializes from host Fontconfig FC_RGBA and preserves runtime SPI_SET* overrides.
 *  2. HKCU\SOFTWARE\Microsoft\Avalon.Graphics\DISPLAY1 is seeded empty by default
 *     so Chromium queries DirectWrite gamma/contrast while Fontconfig remains live
 *     and user DWORD overrides win.
 *  3. IDWriteFactory::CreateRenderingParams() delegates to CreateMonitorRenderingParams(NULL)
 *     (matching gamma=1.2, contrast=0.2, FLAT, clearType=0 on grayscale host; gray_contrast=1.0).
 */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <windows.h>
#include <dwrite_3.h>

#ifndef SPI_GETFONTSMOOTHINGTYPE
#define SPI_GETFONTSMOOTHINGTYPE        0x200A
#define SPI_SETFONTSMOOTHINGTYPE        0x200B
#endif
#ifndef SPI_GETFONTSMOOTHINGORIENTATION
#define SPI_GETFONTSMOOTHINGORIENTATION 0x2012
#define SPI_SETFONTSMOOTHINGORIENTATION 0x2013
#endif
#ifndef FE_FONTSMOOTHINGSTANDARD
#define FE_FONTSMOOTHINGSTANDARD        1
#define FE_FONTSMOOTHINGCLEARTYPE       2
#endif
#ifndef FE_FONTSMOOTHINGORIENTATIONBGR
#define FE_FONTSMOOTHINGORIENTATIONBGR  0
#define FE_FONTSMOOTHINGORIENTATIONRGB  1
#endif

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (", __LINE__, #c); \
        printf(__VA_ARGS__); printf(")\n"); \
        fails++; \
    } \
} while (0)

typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

int main(void)
{
    static const WCHAR kAvalon[] = L"SOFTWARE\\Microsoft\\Avalon.Graphics\\DISPLAY1";

    /* 1. Seeded empty HKCU\SOFTWARE\Microsoft\Avalon.Graphics\DISPLAY1 key */
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, kAvalon, 0, KEY_READ | KEY_WRITE, &hk);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "seeded Avalon.Graphics\\DISPLAY1 exists rc=%ld", rc);
    if (hk) {
        DWORD nvals = 99;
        CHECK(RegQueryInfoKeyW(hk, NULL, NULL, NULL, NULL, NULL, NULL, &nvals, NULL, NULL, NULL, NULL) == ERROR_SUCCESS &&
              nvals == 0, "seeded Avalon.Graphics\\DISPLAY1 has 0 values got=%lu", (unsigned long)nvals);
    }

    /* 2. IDWriteFactory::CreateRenderingParams() matches CreateMonitorRenderingParams(NULL) */
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    dw_create_t create_factory = dw ? (dw_create_t)(void *)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    CHECK(create_factory != NULL, "load DWriteCreateFactory");
    IDWriteFactory *f = NULL;
    if (create_factory)
        CHECK(create_factory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&f) == S_OK && f,
              "DWriteCreateFactory");

    int host_geo = DWRITE_PIXEL_GEOMETRY_FLAT;
    if (f) {
        IDWriteRenderingParams *rp = NULL, *mrp = NULL;
        IDWriteRenderingParams2 *rp2 = NULL;
        CHECK(IDWriteFactory_CreateRenderingParams(f, NULL) == E_INVALIDARG, "CreateRenderingParams NULL out");
        CHECK(IDWriteFactory_CreateRenderingParams(f, &rp) == S_OK && rp, "CreateRenderingParams");
        CHECK(IDWriteFactory_CreateMonitorRenderingParams(f, NULL, &mrp) == S_OK && mrp,
              "CreateMonitorRenderingParams(NULL)");
        if (rp && mrp) {
            host_geo = (int)IDWriteRenderingParams_GetPixelGeometry(rp);
            FLOAT g = IDWriteRenderingParams_GetGamma(rp);
            FLOAT c = IDWriteRenderingParams_GetEnhancedContrast(rp);
            FLOAT ct = IDWriteRenderingParams_GetClearTypeLevel(rp);
            DWRITE_RENDERING_MODE rm = IDWriteRenderingParams_GetRenderingMode(rp);

            CHECK(host_geo == (int)IDWriteRenderingParams_GetPixelGeometry(mrp) &&
                  g == IDWriteRenderingParams_GetGamma(mrp) &&
                  c == IDWriteRenderingParams_GetEnhancedContrast(mrp) &&
                  ct == IDWriteRenderingParams_GetClearTypeLevel(mrp) &&
                  rm == IDWriteRenderingParams_GetRenderingMode(mrp),
                  "CreateRenderingParams == CreateMonitorRenderingParams(NULL)");

            if (host_geo == DWRITE_PIXEL_GEOMETRY_FLAT) {
                CHECK(g == 1.2f && c == 0.2f && ct == 0.0f && rm == DWRITE_RENDERING_MODE_DEFAULT,
                      "grayscale host defaults g=%.2f c=%.2f ct=%.2f mode=%d", g, c, ct, (int)rm);
            } else {
                CHECK((host_geo == DWRITE_PIXEL_GEOMETRY_RGB || host_geo == DWRITE_PIXEL_GEOMETRY_BGR) &&
                      g == 1.8f && c == 0.5f && ct == 1.0f && rm == DWRITE_RENDERING_MODE_DEFAULT,
                      "subpixel host defaults geo=%d g=%.2f c=%.2f ct=%.2f", host_geo, g, c, ct);
            }

            CHECK(IDWriteRenderingParams_QueryInterface(rp, &IID_IDWriteRenderingParams2, (void **)&rp2) == S_OK && rp2,
                  "QI IDWriteRenderingParams2");
            if (rp2) {
                CHECK(IDWriteRenderingParams2_GetGrayscaleEnhancedContrast(rp2) == 1.0f &&
                      IDWriteRenderingParams2_GetGridFitMode(rp2) == DWRITE_GRID_FIT_MODE_DEFAULT,
                      "gray_contrast=%.2f grid_fit=%d",
                      IDWriteRenderingParams2_GetGrayscaleEnhancedContrast(rp2),
                      (int)IDWriteRenderingParams2_GetGridFitMode(rp2));
                IDWriteRenderingParams2_Release(rp2);
            }
        }
        if (rp) IDWriteRenderingParams_Release(rp);
        if (mrp) IDWriteRenderingParams_Release(mrp);

        /* 3. SPI_GETFONTSMOOTHINGTYPE / SPI_GETFONTSMOOTHINGORIENTATION match host Fontconfig */
        UINT sm_type = 99, sm_orient = 99;
        SetLastError(0);
        CHECK(!SystemParametersInfoW(SPI_GETFONTSMOOTHINGTYPE, 0, NULL, 0) &&
              GetLastError() == ERROR_NOACCESS, "SPI_GETFONTSMOOTHINGTYPE NULL");
        SetLastError(0);
        CHECK(!SystemParametersInfoW(SPI_GETFONTSMOOTHINGORIENTATION, 1, &sm_orient, 0) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "SPI_GETFONTSMOOTHINGORIENTATION uiParam!=0");
        CHECK(SystemParametersInfoW(SPI_GETFONTSMOOTHINGTYPE, 0, &sm_type, 0), "SPI_GETFONTSMOOTHINGTYPE");
        CHECK(SystemParametersInfoW(SPI_GETFONTSMOOTHINGORIENTATION, 0, &sm_orient, 0),
              "SPI_GETFONTSMOOTHINGORIENTATION");

        UINT exp_type = host_geo == DWRITE_PIXEL_GEOMETRY_FLAT ? FE_FONTSMOOTHINGSTANDARD : FE_FONTSMOOTHINGCLEARTYPE;
        UINT exp_orient = host_geo == DWRITE_PIXEL_GEOMETRY_BGR ? FE_FONTSMOOTHINGORIENTATIONBGR : FE_FONTSMOOTHINGORIENTATIONRGB;
        CHECK(sm_type == exp_type, "SPI_GETFONTSMOOTHINGTYPE=%u expected=%u (geo=%d)", sm_type, exp_type, host_geo);
        CHECK(sm_orient == exp_orient, "SPI_GETFONTSMOOTHINGORIENTATION=%u expected=%u (geo=%d)", sm_orient, exp_orient, host_geo);

        /* Runtime SPI_SET* overrides win and restore cleanly */
        UINT alt_type = (sm_type == FE_FONTSMOOTHINGSTANDARD) ? FE_FONTSMOOTHINGCLEARTYPE : FE_FONTSMOOTHINGSTANDARD;
        UINT alt_orient = (sm_orient == FE_FONTSMOOTHINGORIENTATIONRGB) ? FE_FONTSMOOTHINGORIENTATIONBGR : FE_FONTSMOOTHINGORIENTATIONRGB;
        UINT rd = 99;
        CHECK(SystemParametersInfoW(SPI_SETFONTSMOOTHINGTYPE, 0, (void *)(ULONG_PTR)alt_type, 0), "SPI_SETFONTSMOOTHINGTYPE");
        CHECK(SystemParametersInfoW(SPI_GETFONTSMOOTHINGTYPE, 0, &rd, 0) && rd == alt_type,
              "SPI_GETFONTSMOOTHINGTYPE after set=%u expected=%u", rd, alt_type);
        CHECK(SystemParametersInfoW(SPI_SETFONTSMOOTHINGORIENTATION, 0, (void *)(ULONG_PTR)alt_orient, 0),
              "SPI_SETFONTSMOOTHINGORIENTATION");
        CHECK(SystemParametersInfoW(SPI_GETFONTSMOOTHINGORIENTATION, 0, &rd, 0) && rd == alt_orient,
              "SPI_GETFONTSMOOTHINGORIENTATION after set=%u expected=%u", rd, alt_orient);
        CHECK(SystemParametersInfoW(SPI_SETFONTSMOOTHINGTYPE, 0, (void *)(ULONG_PTR)sm_type, 0), "restore smooth type");
        CHECK(SystemParametersInfoW(SPI_SETFONTSMOOTHINGORIENTATION, 0, (void *)(ULONG_PTR)sm_orient, 0), "restore smooth orient");

        /* 4. Explicit user DWORD overrides in Avalon.Graphics\DISPLAY1 still win in CreateRenderingParams() */
        if (hk) {
            DWORD v_ps = 2, v_g = 1900, v_c = 60, v_gc = 125, v_ct = 70;
            RegSetValueExW(hk, L"PixelStructure", 0, REG_DWORD, (const BYTE *)&v_ps, sizeof(v_ps));
            RegSetValueExW(hk, L"GammaLevel", 0, REG_DWORD, (const BYTE *)&v_g, sizeof(v_g));
            RegSetValueExW(hk, L"EnhancedContrastLevel", 0, REG_DWORD, (const BYTE *)&v_c, sizeof(v_c));
            RegSetValueExW(hk, L"GrayscaleEnhancedContrastLevel", 0, REG_DWORD, (const BYTE *)&v_gc, sizeof(v_gc));
            RegSetValueExW(hk, L"ClearTypeLevel", 0, REG_DWORD, (const BYTE *)&v_ct, sizeof(v_ct));

            rp = NULL;
            CHECK(IDWriteFactory_CreateRenderingParams(f, &rp) == S_OK && rp, "CreateRenderingParams with reg overrides");
            if (rp) {
                IDWriteRenderingParams1 *rp1 = NULL;
                CHECK(IDWriteRenderingParams_GetPixelGeometry(rp) == DWRITE_PIXEL_GEOMETRY_BGR &&
                      IDWriteRenderingParams_GetGamma(rp) == 1.9f &&
                      IDWriteRenderingParams_GetEnhancedContrast(rp) == 0.6f &&
                      IDWriteRenderingParams_GetClearTypeLevel(rp) == 0.7f,
                      "CreateRenderingParams reg override geo=%d g=%.2f c=%.2f ct=%.2f",
                      (int)IDWriteRenderingParams_GetPixelGeometry(rp),
                      IDWriteRenderingParams_GetGamma(rp),
                      IDWriteRenderingParams_GetEnhancedContrast(rp),
                      IDWriteRenderingParams_GetClearTypeLevel(rp));
                if (SUCCEEDED(IDWriteRenderingParams_QueryInterface(rp, &IID_IDWriteRenderingParams1, (void **)&rp1)) && rp1) {
                    CHECK(IDWriteRenderingParams1_GetGrayscaleEnhancedContrast(rp1) == 1.25f,
                          "CreateRenderingParams reg override gc=%.2f",
                          IDWriteRenderingParams1_GetGrayscaleEnhancedContrast(rp1));
                    IDWriteRenderingParams1_Release(rp1);
                }
                IDWriteRenderingParams_Release(rp);
            }

            RegDeleteValueW(hk, L"PixelStructure");
            RegDeleteValueW(hk, L"GammaLevel");
            RegDeleteValueW(hk, L"EnhancedContrastLevel");
            RegDeleteValueW(hk, L"GrayscaleEnhancedContrastLevel");
            RegDeleteValueW(hk, L"ClearTypeLevel");
        }
        IDWriteFactory_Release(f);
    }

    if (hk) RegCloseKey(hk);
    if (dw) FreeLibrary(dw);

    if (fails) {
        printf("TEST_STEAM_BLUR_V4_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_STEAM_BLUR_V4_1440 OK\n");
    return 0;
}
