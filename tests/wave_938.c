/* Wave 938: Win11 10.0.26100 parity for DWM / User32 / GDI / SetupAPI / CfgMgr32 / KnownFolders / Variant / PropVariant / DeviceIoControl. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: " fmt, __LINE__, ##__VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

static FARPROC gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

static void test_dwm(HWND hwnd)
{
    typedef HRESULT (WINAPI *fn_DwmGet)(HWND, DWORD, PVOID, DWORD);
    fn_DwmGet pDwm = (fn_DwmGet)gpa("dwmapi.dll", "DwmGetWindowAttribute");
    CHECK(pDwm != NULL, "DwmGetWindowAttribute missing");
    if (!pDwm) return;

    BYTE buf[16];
    /* Gettable 4-byte attrs succeed */
    DWORD get4[] = { 1, 14, 15, 16, 19, 20, 33, 37, 38 };
    for (size_t i = 0; i < sizeof(get4) / sizeof(get4[0]); i++) {
        memset(buf, 0xAA, sizeof(buf));
        HRESULT hr = pDwm(hwnd, get4[i], buf, 4);
        CHECK(hr == S_OK, "DwmGet(%lu, hwnd, 4) = 0x%08lx", (unsigned long)get4[i], (unsigned long)hr);
        CHECK(pDwm(NULL, get4[i], buf, 4) == (HRESULT)0x80070006u, "DwmGet(%lu, NULL, 4)", (unsigned long)get4[i]);
    }
    /* Attr 37 requires exact cb == 4 (buf16 -> E_INVALIDARG even on NULL) */
    CHECK(pDwm(hwnd, 37, buf, 16) == E_INVALIDARG, "DwmGet(37, hwnd, 16)");
    CHECK(pDwm(NULL, 37, buf, 16) == E_INVALIDARG, "DwmGet(37, NULL, 16)");
    /* Attrs 5 & 9 return E_NOT_SUFFICIENT_BUFFER (0x8007007a) before HWND check when cb < 16 */
    CHECK(pDwm(NULL, 5, buf, 4) == (HRESULT)0x8007007Au, "DwmGet(5, NULL, 4)");
    CHECK(pDwm(NULL, 9, buf, 4) == (HRESULT)0x8007007Au, "DwmGet(9, NULL, 4)");
    CHECK(pDwm(hwnd, 5, buf, 16) == S_OK, "DwmGet(5, hwnd, 16)");
    CHECK(pDwm(hwnd, 9, buf, 16) == S_OK, "DwmGet(9, hwnd, 16)");
    /* Set-only attrs check HWND first (NULL -> E_HANDLE), then return E_INVALIDARG on valid HWND */
    DWORD setonly[] = { 2, 3, 4, 6, 7, 10, 11, 12, 13, 39 };
    for (size_t i = 0; i < sizeof(setonly) / sizeof(setonly[0]); i++) {
        memset(buf, 0xAA, sizeof(buf));
        CHECK(pDwm(NULL, setonly[i], buf, 4) == (HRESULT)0x80070006u, "DwmGet(%lu, NULL, 4)", (unsigned long)setonly[i]);
        CHECK(pDwm(hwnd, setonly[i], buf, 4) == E_INVALIDARG, "DwmGet(%lu, hwnd, 4)", (unsigned long)setonly[i]);
        CHECK(buf[0] == 0xAA, "DwmGet(%lu, hwnd, 4) mutated", (unsigned long)setonly[i]);
    }
    /* Attr 40: cb<16 -> 0x8007007a before HWND check, cb=16 -> E_HANDLE on NULL, E_INVALIDARG on hwnd */
    CHECK(pDwm(NULL, 40, buf, 4) == (HRESULT)0x8007007Au, "DwmGet(40, NULL, 4)");
    CHECK(pDwm(NULL, 40, buf, 16) == (HRESULT)0x80070006u, "DwmGet(40, NULL, 16)");
    CHECK(pDwm(hwnd, 40, buf, 16) == E_INVALIDARG, "DwmGet(40, hwnd, 16)");
    /* Unsupported attrs -> E_INVALIDARG even on NULL HWND */
    DWORD bad[] = { 0, 8, 17, 18, 21, 32, 34, 36, 41, 64 };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(pDwm(NULL, bad[i], buf, 4) == E_INVALIDARG, "DwmGet(%lu, NULL, 4)", (unsigned long)bad[i]);
        CHECK(pDwm(hwnd, bad[i], buf, 4) == E_INVALIDARG, "DwmGet(%lu, hwnd, 4)", (unsigned long)bad[i]);
    }
}

static void test_user32_gdi(HWND hwnd)
{
    /* GetWindowLongPtrW(-1, -2) succeed with non-zero and GLE unchanged */
    SetLastError(0x12345);
    CHECK(GetWindowLongPtrW(hwnd, -1) != 0 && GetLastError() == 0x12345, "GWLP(-1)");
    SetLastError(0x12345);
    CHECK(GetWindowLongPtrW(hwnd, -2) != 0 && GetLastError() == 0x12345, "GWLP(-2)");

    /* GetClassLongPtrW: STATIC has non-NULL HMODULE (-16) and HCURSOR (-12); -34..-1 keep GLE unchanged */
    SetLastError(0x12345);
    CHECK(GetClassLongPtrW(hwnd, GCLP_HMODULE) != 0 && GetLastError() == 0x12345, "GCLP_HMODULE");
    SetLastError(0x12345);
    CHECK(GetClassLongPtrW(hwnd, GCLP_HCURSOR) != 0 && GetLastError() == 0x12345, "GCLP_HCURSOR");
    SetLastError(0x12345);
    CHECK(GetClassLongPtrW(hwnd, -27) == 0 && GetLastError() == 0x12345, "GCLP(-27)");
    SetLastError(0x12345);
    CHECK(GetClassLongPtrW(hwnd, -1) != 0 && GetLastError() == 0x12345, "GCLP(-1)");
    SetLastError(0x12345);
    CHECK(GetClassLongPtrW(hwnd, -35) == 0 && GetLastError() == 1413, "GCLP(-35)");

    /* GetSystemMetrics */
    SetLastError(0x12345);
    CHECK(GetSystemMetrics(30) > 0 && GetLastError() == 0, "SM_CXSIZE clears GLE");
    CHECK(GetSystemMetrics(34) > 0 && GetSystemMetrics(35) > 0, "SM_CX/CYMINTRACK");
    CHECK(GetSystemMetrics(47) > 0 && GetSystemMetrics(48) > 0, "SM_CX/CYMINSPACING");
    CHECK(GetSystemMetrics(52) > 0 && GetSystemMetrics(53) > 0, "SM_CX/CYSMSIZE");
    CHECK(GetSystemMetrics(85) > 0 && GetSystemMetrics(93) > 0, "SM 85/93");
    CHECK(GetSystemMetrics(91) == 0, "SM_MOUSEHORIZONTALWHEELPRESENT");
    CHECK(GetSystemMetrics(92) == 0, "SM_CXPADDEDBORDER");   /* 0 below subsystem 6.0, as this program (Win11 26100, sweep136) */
    SetLastError(0x12345);
    CHECK(GetSystemMetrics(97) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SM 97 invalid");

    /* SystemParametersInfoW scalar NULL->998, missing GETs, grid granularity, struct bad cbSize GLE unchanged */
    DWORD v = 0xAAAAAAAAu;
    SetLastError(0x12345);
    CHECK(!SystemParametersInfoW(SPI_GETBEEP, 0, NULL, 0) && GetLastError() == ERROR_NOACCESS, "SPI_GETBEEP NULL");
    SetLastError(0x12345);
    CHECK(SystemParametersInfoW(SPI_GETBORDER, 4, &v, 0) && v != 0xAAAAAAAAu, "SPI_GETBORDER");
    v = 0xAAAAAAAAu;
    SetLastError(0x12345);
    CHECK(!SystemParametersInfoW(SPI_GETGRIDGRANULARITY, 4, &v, 0) && GetLastError() == 1439 && v == 0, "SPI_GETGRIDGRANULARITY");
    DWORD bad_fk[8]; memset(bad_fk, 0xAA, sizeof(bad_fk));
    SetLastError(0x12345);
    CHECK(!SystemParametersInfoW(SPI_GETFILTERKEYS, 4, bad_fk, 0) && GetLastError() == 0x12345, "SPI_GETFILTERKEYS bad cbSize");
    SetLastError(0x12345);
    CHECK(!SystemParametersInfoW(SPI_GETANIMATION, 0, NULL, 0) && GetLastError() == 0x12345, "SPI_GETANIMATION NULL");
    SetLastError(0x12345);
    if (sizeof(void *) == 4) {
        CHECK(!SystemParametersInfoW(0x0078, 4, &v, 0) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "SPI_GETHUNGAPPTIMEOUT x86");
    } else {
        v = 0xAAAAAAAAu;
        CHECK(SystemParametersInfoW(0x0078, 4, &v, 0) && v != 0xAAAAAAAAu, "SPI_GETHUNGAPPTIMEOUT x64");
    }

    /* GetDeviceCaps screen DC */
    HDC dc = GetDC(NULL);
    CHECK(dc != NULL, "GetDC(NULL)");
    if (dc) {
        CHECK(GetDeviceCaps(dc, 18) == -1, "NUMPENS=-1");
        CHECK(GetDeviceCaps(dc, 20) == 0, "NUMMARKERS=0");
        CHECK(GetDeviceCaps(dc, 22) == 0, "NUMFONTS=0");
        CHECK(GetDeviceCaps(dc, 120) == 0, "SHADEBLENDCAPS=0");
        CHECK(GetDeviceCaps(dc, 121) == 0, "COLORMGMTCAPS=0");
        ReleaseDC(NULL, dc);
    }

    /* GetGuiResources */
    SetLastError(0);
    CHECK(GetGuiResources(GetCurrentProcess(), 3) == 0 && GetLastError() == 0, "GetGuiResources(self, 3)");
    SetLastError(0);
    CHECK(GetGuiResources((HANDLE)(uintptr_t)0xdeadbeefULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetGuiResources(bad, 0)");
}

static void test_setupapi_cfgmgr(void)
{
    typedef struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } DEVINFO;
    typedef struct { GUID fmtid; ULONG pid; } DPK;
    typedef BOOL  (WINAPI *fn_GCRP)(const GUID *, DWORD, PDWORD, PBYTE, DWORD, PDWORD, PCWSTR, PVOID);
    typedef void *(WINAPI *fn_CDIL)(const GUID *, HWND);
    typedef BOOL  (WINAPI *fn_CDI)(void *, PCWSTR, const GUID *, PCWSTR, HWND, DWORD, DEVINFO *);
    typedef BOOL  (WINAPI *fn_GDRP)(void *, DEVINFO *, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
    typedef BOOL  (WINAPI *fn_GDP)(void *, DEVINFO *, const DPK *, ULONG *, PBYTE, DWORD, PDWORD, DWORD);
    typedef BOOL  (WINAPI *fn_DDIL)(void *);
    typedef DWORD (WINAPI *fn_CMDNP)(DWORD, const DPK *, ULONG *, PBYTE, PULONG, ULONG);

    fn_GCRP  pGCRP  = (fn_GCRP)gpa("setupapi.dll", "SetupDiGetClassRegistryPropertyW");
    fn_CDIL  pCDIL  = (fn_CDIL)gpa("setupapi.dll", "SetupDiCreateDeviceInfoList");
    fn_CDI   pCDI   = (fn_CDI)gpa("setupapi.dll", "SetupDiCreateDeviceInfoW");
    fn_GDRP  pGDRP  = (fn_GDRP)gpa("setupapi.dll", "SetupDiGetDeviceRegistryPropertyW");
    fn_GDP   pGDP   = (fn_GDP)gpa("setupapi.dll", "SetupDiGetDevicePropertyW");
    fn_DDIL  pDDIL  = (fn_DDIL)gpa("setupapi.dll", "SetupDiDestroyDeviceInfoList");
    fn_CMDNP pCMDNP = (fn_CMDNP)gpa("cfgmgr32.dll", "CM_Get_DevNode_PropertyW");
    CHECK(pGCRP && pCDIL && pCDI && pGDRP && pGDP && pDDIL && pCMDNP, "setupapi/cfgmgr32 exports");
    if (!pGCRP || !pCDIL || !pCDI || !pGDRP || !pGDP || !pDDIL || !pCMDNP) return;

    static const GUID guid_system = { 0x4d36e97du, 0xe325u, 0x11ceu, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    static const GUID guid_zero   = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    BYTE buf[256];
    DWORD rtype = 0, req = 0;

    /* Zero GUID -> ERROR_KEY_DOES_NOT_EXIST (0xe0000204) */
    CHECK(!pGCRP(&guid_zero, 23, &rtype, buf, sizeof(buf), &req, NULL, NULL) && GetLastError() == 0xe0000204u, "GCRP zero");
    /* System class SPCRP_SECURITY (23) and SPCRP_SECURITY_SDS (24) succeed */
    CHECK(pGCRP(&guid_system, 23, &rtype, buf, sizeof(buf), &req, NULL, NULL) && req > 0, "GCRP system 23");
    CHECK(pGCRP(&guid_system, 24, &rtype, buf, sizeof(buf), &req, NULL, NULL) && req > 0, "GCRP system 24");

    void *hdev = pCDIL(NULL, NULL);
    DEVINFO did; memset(&did, 0, sizeof(did)); did.cbSize = sizeof(did);
    CHECK(hdev && hdev != INVALID_HANDLE_VALUE && pCDI(hdev, L"W938Dummy", &guid_system, L"Dummy", NULL, 1, &did), "create dummy");
    /* Unregistered dummy: SPDRP_MFG (11) -> ERROR_INVALID_DATA; live PnP SPDRPs -> ERROR_NO_SUCH_DEVINST (0xe000020b) */
    CHECK(!pGDRP(hdev, &did, 11, &rtype, buf, sizeof(buf), &req) && GetLastError() == ERROR_INVALID_DATA, "GDRP 11");
    DWORD pnp_props[] = { 14, 19, 20, 21, 30, 31, 32, 34 };
    for (size_t i = 0; i < sizeof(pnp_props) / sizeof(pnp_props[0]); i++) {
        CHECK(!pGDRP(hdev, &did, pnp_props[i], &rtype, buf, sizeof(buf), &req) && GetLastError() == 0xe000020bu,
              "GDRP %lu", (unsigned long)pnp_props[i]);
    }
    /* Manufacturer DEVPKEY on dummy: ERROR_NOT_FOUND / CR_NO_SUCH_VALUE */
    static const DPK pk_mfg = { { 0xa45c254eu, 0xdf1cu, 0x4efdu, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 13 };
    ULONG pt = 0, sz = sizeof(buf);
    CHECK(!pGDP(hdev, &did, &pk_mfg, &pt, buf, sizeof(buf), &req, 0) && GetLastError() == ERROR_NOT_FOUND, "GDP Mfg");
    CHECK(pCMDNP(did.DevInst, &pk_mfg, &pt, buf, &sz, 0) == 0x25u && sz == 0, "CMDNP Mfg");
    pDDIL(hdev);
}

static void test_shell_variant_ioctl(void)
{
    /* KnownFolders */
    typedef HRESULT (WINAPI *fn_SHGKFP)(const GUID *, DWORD, HANDLE, PWSTR *);
    fn_SHGKFP pKF = (fn_SHGKFP)gpa("shell32.dll", "SHGetKnownFolderPath");
    static const GUID kfs[6] = {
        { 0x3d644c9bu,0x1fb8u,0x4f30u,{0x9b,0x45,0xf6,0x70,0x23,0x5f,0x79,0xc0} }, /* PublicDownloads */
        { 0x3214fab5u,0x9757u,0x4298u,{0xbb,0x61,0x92,0xa9,0xde,0xaa,0x44,0xff} }, /* PublicMusic */
        { 0xb6ebfb86u,0x6907u,0x413cu,{0x9a,0xf7,0x4f,0xc2,0xab,0xf0,0x7c,0xc5} }, /* PublicPictures */
        { 0x2400183au,0x6185u,0x49fbu,{0xa2,0xd8,0x4a,0x39,0x2a,0x60,0x2b,0xa3} }, /* PublicVideos */
        { 0x9e52ab10u,0xf80du,0x49dfu,{0xac,0xb8,0x43,0x30,0xf5,0x68,0x78,0x55} }, /* CDBurning */
        { 0x8ad10c31u,0x2adbu,0x4296u,{0xa8,0xf7,0xe4,0x70,0x12,0x32,0xc9,0x72} }, /* ResourceDir */
    };
    CHECK(pKF != NULL, "SHGetKnownFolderPath missing");
    if (pKF) {
        for (int i = 0; i < 6; i++) {
            PWSTR p = NULL;
            HRESULT hr = pKF(&kfs[i], 0, NULL, &p);
            CHECK(hr == S_OK && p && p[0] != 0, "KF[%d] hr=0x%08lx", i, (unsigned long)hr);
            if (p) CoTaskMemFree(p);
        }
    }

    /* VariantChangeTypeEx BSTR -> VT_NULL */
    VARIANT s, d;
    VariantInit(&s); VariantInit(&d);
    s.vt = VT_BSTR; s.bstrVal = SysAllocString(L"bad");
    CHECK(VariantChangeTypeEx(&d, &s, 0x0409, 0, VT_NULL) == S_OK && d.vt == VT_NULL, "Var BSTR->NULL");
    VariantClear(&s); VariantClear(&d);

    /* PropVariantChangeType VT_NULL -> R8 / BOOL */
    typedef struct { VARTYPE vt; WORD r1, r2, r3; union { double dbl; SHORT b; ULONGLONG u; }; } PV_;
    typedef HRESULT (WINAPI *fn_PVChg)(PV_ *, const PV_ *, int, VARTYPE);
    fn_PVChg pPV = (fn_PVChg)gpa("propsys.dll", "PropVariantChangeType");
    CHECK(pPV != NULL, "PropVariantChangeType missing");
    if (pPV) {
        PV_ ps, pd;
        memset(&ps, 0, sizeof(ps)); ps.vt = VT_NULL;
        memset(&pd, 0, sizeof(pd));
        CHECK(pPV(&pd, &ps, 0, VT_R8) == S_OK && pd.vt == VT_R8 && pd.dbl == 0.0, "PV NULL->R8");
        memset(&pd, 0, sizeof(pd));
        CHECK(pPV(&pd, &ps, 0, VT_BOOL) == S_OK && pd.vt == VT_BOOL && pd.b == 0, "PV NULL->BOOL");
    }

    /* DeviceIoControl Win11 parity */
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    HANDLE hf = CreateFileW(exe, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\W938Pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT, 1, 1024, 1024, 0, NULL);
    DWORD br = 0; BYTE in4[4] = {0}, out4[4] = {0};
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(DeviceIoControl(hf, 0x00090028 /* FSCTL_IS_VOLUME_MOUNTED */, NULL, 0, NULL, 0, &br, NULL), "IS_VOLUME_MOUNTED file");
        CHECK(!DeviceIoControl(hf, 0x00090064 /* FSCTL_GET_NTFS_VOLUME_DATA */, NULL, 0, out4, 4, &br, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "NTFS_VOL_DATA");
        CHECK(!DeviceIoControl(hf, 0x000900F4 /* FSCTL_QUERY_USN_JOURNAL */, NULL, 0, out4, 4, &br, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER, "QUERY_USN");
        CHECK(!DeviceIoControl(hf, 0x000900A8 /* FSCTL_GET_REPARSE_POINT */, in4, 4, out4, 4, &br, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_REPARSE in4");
        CHECK(!DeviceIoControl(hf, 0x00070000 /* IOCTL_DISK_GET_DRIVE_GEOMETRY */, NULL, 0, NULL, 0, &br, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "DISK_GEOM file");
        CHECK(!DeviceIoControl(hf, 0xDEADBEEFu, NULL, 0, NULL, 0, &br, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "0xDEADBEEF file");
        CloseHandle(hf);
    }
    if (hp != INVALID_HANDLE_VALUE) {
        CHECK(!DeviceIoControl(hp, 0x000900A8, NULL, 0, NULL, 0, &br, NULL) && GetLastError() == ERROR_NOT_SUPPORTED, "GET_REPARSE pipe");
        CHECK(!DeviceIoControl(hp, 0x002D1400, NULL, 0, NULL, 0, &br, NULL) && GetLastError() == ERROR_INVALID_FUNCTION, "STORAGE_QUERY pipe");
        CHECK(!DeviceIoControl(hp, 0xDEADBEEFu, NULL, 0, NULL, 0, &br, NULL) && GetLastError() == ERROR_INVALID_FUNCTION, "0xDEADBEEF pipe");
        CloseHandle(hp);
    }
}

int main(void)
{
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"W938", WS_POPUP, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (hwnd) {
        test_dwm(hwnd);
        test_user32_gdi(hwnd);
        DestroyWindow(hwnd);
    }
    test_setupapi_cfgmgr();
    test_shell_variant_ioctl();
    if (fails) {
        fprintf(stderr, "WAVE_938 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_938 OK\n");
    return 0;
}
