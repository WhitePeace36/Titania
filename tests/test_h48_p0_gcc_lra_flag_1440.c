/* Regression test for H48-P0-GCC-LRA: GCC 16.2.1 LRA (-mincoming-stack-boundary=3 + -fdefer-pop)
 * miscompiling SysV->ms_abi calls in src/devenum.cpp get_selected_driver() with a negative (%rsp)
 * spill that clobbered &SetRef across SetRef::SetRef and SIGSEGV'd in SetRef::reset() while
 * holding DevSet::mu (exact setupapi.c:1478 crash path), plus A/W V1/V2 & error paths.
 * Prints TEST_H48_P0_GCC_LRA_FLAG_1440 OK. */
#include <windows.h>
#include <setupapi.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); \
        fails++; \
    } \
} while (0)

int main(void)
{
    static const GUID g_sys = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };

    HDEVINFO set = SetupDiCreateDeviceInfoList(&g_sys, NULL);
    CHECK(set != INVALID_HANDLE_VALUE);
    if (set == INVALID_HANDLE_VALUE) return 1;

    SP_DEVINFO_DATA di = { sizeof di };
    CHECK(SetupDiCreateDeviceInfoA(set, "TITANIA_LRA_DEV", &g_sys, "Titania LRA Device", NULL, DICD_GENERATE_ID, &di));
    CHECK(SetupDiBuildDriverInfoList(set, &di, SPDIT_COMPATDRIVER));

    SP_DRVINFO_DATA_V2_A drv2_a = { sizeof drv2_a };
    SP_DRVINFO_DATA_V2_W drv2_w = { sizeof drv2_w };
    SP_DRVINFO_DATA_V1_A drv1_a = { sizeof drv1_a };
    SP_DRVINFO_DATA_V1_W drv1_w = { sizeof drv1_w };

    CHECK(SetupDiEnumDriverInfoA(set, &di, SPDIT_COMPATDRIVER, 0, &drv2_a) &&
          !strcmp(drv2_a.Description, "Titania LRA Device"));
    CHECK(SetupDiEnumDriverInfoW(set, &di, SPDIT_COMPATDRIVER, 0, (PSP_DRVINFO_DATA_W)&drv1_w) &&
          !lstrcmpW(drv1_w.Description, L"Titania LRA Device"));

    /* Exact setupapi.c:1478 crash path: valid writable out buffer, no driver selected */
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverA(set, &di, &drv2_a) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverW(set, &di, &drv2_w) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverA(set, &di, (PSP_DRVINFO_DATA_A)&drv1_a) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverW(set, &di, (PSP_DRVINFO_DATA_W)&drv1_w) && GetLastError() == ERROR_NO_DRIVER_SELECTED);

    /* Error paths: NULL out, invalid cbSize, read-only out buffer, invalid handle */
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverA(set, &di, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverW(set, &di, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    SP_DRVINFO_DATA_V2_A bad_cb_a = { 4 };
    SP_DRVINFO_DATA_V2_W bad_cb_w = { 4 };
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverA(set, &di, &bad_cb_a) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverW(set, &di, &bad_cb_w) && GetLastError() == ERROR_INVALID_USER_BUFFER);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL);
    if (ro_page) {
        DWORD old_prot = 0;
        ((SP_DRVINFO_DATA_V2_A *)ro_page)->cbSize = sizeof(SP_DRVINFO_DATA_V2_A);
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot));
        SetLastError(0);
        CHECK(!SetupDiGetSelectedDriverA(set, &di, (PSP_DRVINFO_DATA_A)ro_page) &&
              GetLastError() == ERROR_INVALID_USER_BUFFER);

        CHECK(VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot));
        ((SP_DRVINFO_DATA_V2_W *)ro_page)->cbSize = sizeof(SP_DRVINFO_DATA_V2_W);
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot));
        SetLastError(0);
        CHECK(!SetupDiGetSelectedDriverW(set, &di, (PSP_DRVINFO_DATA_W)ro_page) &&
              GetLastError() == ERROR_INVALID_USER_BUFFER);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverA(INVALID_HANDLE_VALUE, &di, &drv2_a) && GetLastError() == ERROR_INVALID_HANDLE);

    /* Select best compatible driver and query via A/W V2 & V1 */
    CHECK(SetupDiCallClassInstaller(DIF_SELECTBESTCOMPATDRV, set, &di));

    memset(&drv2_a, 0, sizeof drv2_a); drv2_a.cbSize = sizeof drv2_a;
    CHECK(SetupDiGetSelectedDriverA(set, &di, &drv2_a) && !strcmp(drv2_a.Description, "Titania LRA Device"));
    memset(&drv2_w, 0, sizeof drv2_w); drv2_w.cbSize = sizeof drv2_w;
    CHECK(SetupDiGetSelectedDriverW(set, &di, &drv2_w) && !lstrcmpW(drv2_w.Description, L"Titania LRA Device"));
    memset(&drv1_a, 0, sizeof drv1_a); drv1_a.cbSize = sizeof drv1_a;
    CHECK(SetupDiGetSelectedDriverA(set, &di, (PSP_DRVINFO_DATA_A)&drv1_a) && !strcmp(drv1_a.Description, "Titania LRA Device"));
    memset(&drv1_w, 0, sizeof drv1_w); drv1_w.cbSize = sizeof drv1_w;
    CHECK(SetupDiGetSelectedDriverW(set, &di, (PSP_DRVINFO_DATA_W)&drv1_w) && !lstrcmpW(drv1_w.Description, L"Titania LRA Device"));

    /* Clear selection -> ERROR_NO_DRIVER_SELECTED again, then re-select via W and verify both A and W */
    CHECK(SetupDiSetSelectedDriverA(set, &di, NULL));
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverA(set, &di, &drv2_a) && GetLastError() == ERROR_NO_DRIVER_SELECTED);
    SetLastError(0);
    CHECK(!SetupDiGetSelectedDriverW(set, &di, &drv2_w) && GetLastError() == ERROR_NO_DRIVER_SELECTED);

    CHECK(SetupDiSetSelectedDriverW(set, &di, &drv2_w));
    memset(&drv2_a, 0, sizeof drv2_a); drv2_a.cbSize = sizeof drv2_a;
    CHECK(SetupDiGetSelectedDriverA(set, &di, &drv2_a) && !strcmp(drv2_a.Description, "Titania LRA Device"));
    memset(&drv2_w, 0, sizeof drv2_w); drv2_w.cbSize = sizeof drv2_w;
    CHECK(SetupDiGetSelectedDriverW(set, &di, &drv2_w) && !lstrcmpW(drv2_w.Description, L"Titania LRA Device"));

    CHECK(SetupDiDestroyDriverInfoList(set, &di, SPDIT_COMPATDRIVER));
    CHECK(SetupDiDestroyDeviceInfoList(set));

    if (fails) {
        printf("TEST_H48_P0_GCC_LRA_FLAG_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H48_P0_GCC_LRA_FLAG_1440 OK\n");
    return 0;
}
