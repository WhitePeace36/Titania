/*
 * Wave 1130: MSVC-vs-Titania struct layout parity regression test (x64 & x86).
 *
 * Pins the Win11 26100 MSVC sizeof/offsetof fixes discovered by the automated
 * struct-layout oracle:
 *   1. TreeView TVITEMW (56/40), TVITEMEXW (80/60), TVINSERTSTRUCTW (96/68)
 *      + TVIF_INTEGRAL/TVIF_STATEEX/TVIF_EXPANDEDIMAGE round-trip
 *      + no overrun past sizeof(TVITEMW) when extended flags are absent.
 *   2. ListView LVCOLUMNW Vista+ (56/44: cxMin, cxDefault, cxIdeal)
 *      + LVCF_MINWIDTH/LVCF_DEFAULTWIDTH/LVCF_IDEALWIDTH round-trip
 *      + no overrun past pre-Vista LVCOLUMNW when Vista flags are absent.
 *   3. DEVMODEW (220) / DEVMODEA (156) full layout while EnumDisplaySettings
 *      writes only the 188/124 display prefix up to dmICMMethod and
 *      ChangeDisplaySettingsExW enforces dmSize >= offsetof(DEVMODEW, dmICMMethod).
 */

#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "cc6_ctx.h"

#ifdef _WIN64
_Static_assert(sizeof(TVITEMW) == 56, "TVITEMW x64");
_Static_assert(sizeof(TVITEMEXW) == 80, "TVITEMEXW x64");
_Static_assert(sizeof(TVINSERTSTRUCTW) == 96, "TVINSERTSTRUCTW x64");
_Static_assert(sizeof(LVCOLUMNW) == 56, "LVCOLUMNW x64");
_Static_assert(offsetof(LVCOLUMNW, cxMin) == 40, "LVCOLUMNW.cxMin x64");
_Static_assert(offsetof(LVCOLUMNW, cxDefault) == 44, "LVCOLUMNW.cxDefault x64");
_Static_assert(offsetof(LVCOLUMNW, cxIdeal) == 48, "LVCOLUMNW.cxIdeal x64");
#else
_Static_assert(sizeof(TVITEMW) == 40, "TVITEMW x86");
_Static_assert(sizeof(TVITEMEXW) == 60, "TVITEMEXW x86");
_Static_assert(sizeof(TVINSERTSTRUCTW) == 68, "TVINSERTSTRUCTW x86");
_Static_assert(sizeof(LVCOLUMNW) == 44, "LVCOLUMNW x86");
_Static_assert(offsetof(LVCOLUMNW, cxMin) == 32, "LVCOLUMNW.cxMin x86");
_Static_assert(offsetof(LVCOLUMNW, cxDefault) == 36, "LVCOLUMNW.cxDefault x86");
_Static_assert(offsetof(LVCOLUMNW, cxIdeal) == 40, "LVCOLUMNW.cxIdeal x86");
#endif
_Static_assert(sizeof(DEVMODEW) == 220, "DEVMODEW size");
_Static_assert(sizeof(DEVMODEA) == 156, "DEVMODEA size");
_Static_assert(offsetof(DEVMODEW, dmICMMethod) == 188, "DEVMODEW.dmICMMethod");
_Static_assert(offsetof(DEVMODEA, dmICMMethod) == 124, "DEVMODEA.dmICMMethod");

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

static void test_treeview(void) {
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_POPUP | TVS_HASLINES | TVS_HASBUTTONS,
                              0, 0, 200, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(tv != NULL, "CreateWindowExW(WC_TREEVIEWW) failed gle=%lu", GetLastError());
    if (!tv) return;

    TVINSERTSTRUCTW tvis;
    memset(&tvis, 0, sizeof(tvis));
    tvis.hParent = TVI_ROOT;
    tvis.hInsertAfter = TVI_LAST;
    tvis.itemex.mask = TVIF_TEXT | TVIF_PARAM | TVIF_INTEGRAL | TVIF_STATEEX | TVIF_EXPANDEDIMAGE;
    tvis.itemex.pszText = (LPWSTR)L"root-node";
    tvis.itemex.lParam = (LPARAM)0x1234;
    tvis.itemex.iIntegral = 2;
    tvis.itemex.uStateEx = TVIS_EX_FLAT;
    tvis.itemex.iExpandedImage = 7;

    HTREEITEM h = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
    CHECK(h != NULL, "TVM_INSERTITEMW returned NULL");
    if (h) {
        TVITEMEXW got;
        WCHAR buf[64];
        memset(&got, 0, sizeof(got));
        memset(buf, 0, sizeof(buf));
        got.mask = TVIF_HANDLE | TVIF_TEXT | TVIF_PARAM | TVIF_INTEGRAL | TVIF_STATEEX | TVIF_EXPANDEDIMAGE;
        got.hItem = h;
        got.pszText = buf;
        got.cchTextMax = 64;
        BOOL ok = (BOOL)SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&got);
        CHECK(ok, "TVM_GETITEMW(TVITEMEXW) failed");
        CHECK(wcscmp(buf, L"root-node") == 0, "TVM_GETITEMW text mismatch");
        CHECK(got.lParam == (LPARAM)0x1234, "TVM_GETITEMW lParam=%p", (void *)got.lParam);
        CHECK(got.iIntegral == 2, "TVM_GETITEMW iIntegral=%d expected 2", got.iIntegral);
        CHECK(got.uStateEx == TVIS_EX_FLAT, "TVM_GETITEMW uStateEx=%u expected %u", got.uStateEx, (unsigned)TVIS_EX_FLAT);
        CHECK(got.iExpandedImage == 7, "TVM_GETITEMW iExpandedImage=%d expected 7", got.iExpandedImage);

        /* Tight TVITEMW + canary: must NOT touch bytes past sizeof(TVITEMW) */
        struct {
            TVITEMW item;
            DWORD canary[6];
        } tight;
        memset(&tight, 0, sizeof(tight));
        for (int i = 0; i < 6; i++) tight.canary[i] = 0xDEADBEEFu;
        tight.item.mask = TVIF_HANDLE | TVIF_TEXT | TVIF_PARAM;
        tight.item.hItem = h;
        tight.item.pszText = buf;
        tight.item.cchTextMax = 64;
        ok = (BOOL)SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&tight.item);
        CHECK(ok, "TVM_GETITEMW(tight TVITEMW) failed");
        CHECK(tight.item.lParam == (LPARAM)0x1234, "tight TVITEMW lParam mismatch");
        for (int i = 0; i < 6; i++) {
            CHECK(tight.canary[i] == 0xDEADBEEFu, "TVM_GETITEMW overran TVITEMW canary[%d]=0x%lx", i, tight.canary[i]);
        }
    }
    DestroyWindow(tv);
}

static void test_listview(BOOL v6) {   /* the three widths came with version 6: 0 before, this test on Windows 11 26100 (x64, x86) */
    if (v6) CHECK(cc6_begin(), "common controls 6");
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT,
                              0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (v6) cc6_end();
    CHECK(lv != NULL, "CreateWindowExW(WC_LISTVIEWW) failed gle=%lu", GetLastError());
    if (!lv) return;

    LVCOLUMNW col;
    memset(&col, 0, sizeof(col));
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_MINWIDTH | LVCF_DEFAULTWIDTH | LVCF_IDEALWIDTH;
    col.pszText = (LPWSTR)L"Name";
    col.cx = 100;
    col.cxMin = 40;
    col.cxDefault = 120;
    col.cxIdeal = 160;
    int idx = (int)SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    CHECK(idx == 0, "LVM_INSERTCOLUMNW returned %d", idx);

    LVCOLUMNW got;
    WCHAR buf[64];
    memset(&got, 0, sizeof(got));
    memset(buf, 0, sizeof(buf));
    got.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_MINWIDTH | LVCF_DEFAULTWIDTH | LVCF_IDEALWIDTH;
    got.pszText = buf;
    got.cchTextMax = 64;
    BOOL ok = (BOOL)SendMessageW(lv, LVM_GETCOLUMNW, 0, (LPARAM)&got);
    CHECK(ok, "LVM_GETCOLUMNW failed");
    CHECK(got.cx == 100, "LVM_GETCOLUMNW cx=%d", got.cx);
    CHECK(got.cxMin == (v6 ? 40 : 0), "LVM_GETCOLUMNW cxMin=%d expected 40, v5 0", got.cxMin);
    CHECK(got.cxDefault == (v6 ? 120 : 0), "LVM_GETCOLUMNW cxDefault=%d expected 120, v5 0", got.cxDefault);
    CHECK(got.cxIdeal == (v6 ? 160 : 0), "LVM_GETCOLUMNW cxIdeal=%d expected 160, v5 0", got.cxIdeal);

    col.mask = LVCF_MINWIDTH | LVCF_DEFAULTWIDTH | LVCF_IDEALWIDTH;
    col.cxMin = 55;
    col.cxDefault = 135;
    col.cxIdeal = 175;
    ok = (BOOL)SendMessageW(lv, LVM_SETCOLUMNW, 0, (LPARAM)&col);
    CHECK(ok, "LVM_SETCOLUMNW failed");
    memset(&got, 0, sizeof(got));
    got.mask = LVCF_MINWIDTH | LVCF_DEFAULTWIDTH | LVCF_IDEALWIDTH;
    ok = (BOOL)SendMessageW(lv, LVM_GETCOLUMNW, 0, (LPARAM)&got);
    CHECK(ok && got.cxMin == (v6 ? 55 : 0) && got.cxDefault == (v6 ? 135 : 0) && got.cxIdeal == (v6 ? 175 : 0),
          "LVM_SETCOLUMNW Vista widths mismatch (%d,%d,%d)", got.cxMin, got.cxDefault, got.cxIdeal);

    /* Legacy pre-Vista LVCOLUMNW prefix + canary: must NOT touch cxMin..cxIdeal */
    struct {
        BYTE prefix[offsetof(LVCOLUMNW, cxMin)];
        DWORD canary[4];
    } legacy;
    memset(&legacy, 0, sizeof(legacy));
    for (int i = 0; i < 4; i++) legacy.canary[i] = 0xCAFEBABEu;
    ((LVCOLUMNW *)legacy.prefix)->mask = LVCF_WIDTH | LVCF_ORDER;
    ok = (BOOL)SendMessageW(lv, LVM_GETCOLUMNW, 0, (LPARAM)legacy.prefix);
    CHECK(ok && ((LVCOLUMNW *)legacy.prefix)->cx == 100, "legacy LVM_GETCOLUMNW failed");
    for (int i = 0; i < 4; i++) {
        CHECK(legacy.canary[i] == 0xCAFEBABEu, "LVM_GETCOLUMNW overran pre-Vista canary[%d]=0x%lx", i, legacy.canary[i]);
    }
    DestroyWindow(lv);
}

static void test_devmode(void) {
    DEVMODEW dmW;
    memset(&dmW, 0xA5, sizeof(dmW));
    dmW.dmSize = sizeof(dmW);
    BOOL ok = EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dmW);
    CHECK(ok, "EnumDisplaySettingsW failed gle=%lu", GetLastError());
    CHECK(dmW.dmSize == offsetof(DEVMODEW, dmICMMethod),
          "EnumDisplaySettingsW dmSize=%u expected %u", (unsigned)dmW.dmSize, (unsigned)offsetof(DEVMODEW, dmICMMethod));
    CHECK(dmW.dmPelsWidth > 0 && dmW.dmPelsHeight > 0, "EnumDisplaySettingsW zero resolution");
    CHECK(dmW.dmICMMethod == 0xA5A5A5A5u && dmW.dmPanningHeight == 0xA5A5A5A5u,
          "EnumDisplaySettingsW overran past dmICMMethod (0x%lx, 0x%lx)", dmW.dmICMMethod, dmW.dmPanningHeight);

    /* ChangeDisplaySettingsExW accepts 188 (dmICMMethod) and 220 (full), rejects 187 */
    dmW.dmSize = offsetof(DEVMODEW, dmICMMethod);
    CHECK(ChangeDisplaySettingsExW(NULL, &dmW, NULL, CDS_TEST, NULL) == DISP_CHANGE_SUCCESSFUL,
          "ChangeDisplaySettingsExW(dmSize=188) failed");
    dmW.dmSize = sizeof(DEVMODEW);
    CHECK(ChangeDisplaySettingsExW(NULL, &dmW, NULL, CDS_TEST, NULL) == DISP_CHANGE_SUCCESSFUL,
          "ChangeDisplaySettingsExW(dmSize=220) failed");
    dmW.dmSize = offsetof(DEVMODEW, dmICMMethod) - 1;
    CHECK(ChangeDisplaySettingsExW(NULL, &dmW, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE,
          "ChangeDisplaySettingsExW(dmSize=187) did not return DISP_CHANGE_BADMODE");

    DEVMODEA dmA;
    memset(&dmA, 0x5A, sizeof(dmA));
    dmA.dmSize = sizeof(dmA);
    ok = EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dmA);
    CHECK(ok, "EnumDisplaySettingsA failed gle=%lu", GetLastError());
    CHECK(dmA.dmSize == offsetof(DEVMODEA, dmICMMethod),
          "EnumDisplaySettingsA dmSize=%u expected %u", (unsigned)dmA.dmSize, (unsigned)offsetof(DEVMODEA, dmICMMethod));
    CHECK(dmA.dmICMMethod == 0x5A5A5A5Au && dmA.dmPanningHeight == 0x5A5A5A5Au,
          "EnumDisplaySettingsA overran past dmICMMethod (0x%lx, 0x%lx)", dmA.dmICMMethod, dmA.dmPanningHeight);
}

int main(void) {
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    test_treeview();
    test_listview(TRUE);
    test_listview(FALSE);
    test_devmode();
    if (failures) {
        fprintf(stderr, "WAVE_1130 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_1130 OK\n");
    return 0;
}
