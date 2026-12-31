/*
 * Regression test for w1440-sib-cxa-api-direct14:
 * Exercises hot paths across the 14 modified source files where uncached
 * tt_builtin_lookup calls, local wrapper helpers, and guarded static lookup
 * locals were replaced with per-call-site compile-time-literal-enforced
 * tt_cached_builtin slots.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

/* ---- 1. src/registry.cpp: RegConnectRegistryW + sync RegNotifyChangeKeyValue ---- */
struct reg_notify_arg {
    HKEY hk;
    HANDLE ready;
};
static DWORD WINAPI reg_notify_writer(void *p)
{
    struct reg_notify_arg *a = (struct reg_notify_arg *)p;
    WaitForSingleObject(a->ready, 5000);
    Sleep(20);
    DWORD v = 12345;
    RegSetValueExW(a->hk, L"v", 0, REG_DWORD, (const BYTE *)&v, sizeof(v));
    return 0;
}
static void test_registry(void)
{
    WCHAR comp[128] = {0};
    DWORD n = 128;
    BOOL ok = GetComputerNameW(comp, &n);
    CHECK(ok && n > 0, "GetComputerNameW ok=%d n=%lu", ok, (unsigned long)n);
    WCHAR unc[140] = L"\\\\";
    lstrcatW(unc, comp);
    for (int i = 0; i < 4; i++) {
        HKEY hk = NULL;
        LONG r = RegConnectRegistryW(unc, HKEY_LOCAL_MACHINE, &hk);
        CHECK(r == ERROR_SUCCESS && hk != NULL, "RegConnectRegistryW iter=%d r=%ld", i, r);
        if (hk && hk != HKEY_LOCAL_MACHINE) RegCloseKey(hk);
    }
    HKEY bad = NULL;
    LONG rbad = RegConnectRegistryW(L"\\\\NO_SUCH_HOST_1440_XYZ", HKEY_LOCAL_MACHINE, &bad);
    CHECK(rbad == ERROR_BAD_NETPATH, "RegConnectRegistryW bad host r=%ld", rbad);

    HKEY k = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestDirect14_1440",
                              0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL);
    CHECK(rc == ERROR_SUCCESS && k != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (k) {
        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct reg_notify_arg arg = { k, ready };
        HANDLE th = CreateThread(NULL, 0, reg_notify_writer, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread reg_notify_writer");
        if (th) {
            SetEvent(ready);
            LONG rn = RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, NULL, FALSE);
            CHECK(rn == ERROR_SUCCESS, "sync RegNotifyChangeKeyValue rn=%ld", rn);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(ready);
        RegCloseKey(k);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestDirect14_1440");
    }
}

/* ---- 2. src/propsys.cpp: PropVariant/Variant/SafeArray/PSRefreshPropertySchema ---- */
typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    union {
        int32_t lVal;
        uint32_t ulVal;
        int64_t hVal;
        uint64_t uhVal;
        double dblVal;
        int16_t iVal;
        uint16_t uiVal;
        int16_t boolVal;
        FILETIME filetime;
        void *ptr;
    };
} PV_T;
static void test_propsys(void)
{
    HMODULE h = LoadLibraryA("propsys.dll");
    CHECK(h != NULL, "load propsys.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *pv_to_i16_t)(const PV_T *, SHORT *);
    typedef HRESULT (WINAPI *pv_to_u16_t)(const PV_T *, USHORT *);
    typedef ULONG (WINAPI *pv_to_u32d_t)(const PV_T *, ULONG);
    typedef HRESULT (WINAPI *pv_chg_t)(PV_T *, const PV_T *, int, WORD);
    typedef HRESULT (WINAPI *pv_clr_t)(PV_T *);
    typedef HRESULT (WINAPI *init_var_i32_arr_t)(const LONG *, ULONG, void *);
    typedef HRESULT (WINAPI *var_to_i32_t)(const void *, LONG *);
    typedef HRESULT (WINAPI *var_to_dos_t)(const void *, WORD *, WORD *);
    typedef HRESULT (WINAPI *ps_refresh_t)(void);

    pv_to_i16_t pToI16 = (pv_to_i16_t)GetProcAddress(h, "PropVariantToInt16");
    pv_to_u16_t pToU16 = (pv_to_u16_t)GetProcAddress(h, "PropVariantToUInt16");
    pv_to_u32d_t pToU32D = (pv_to_u32d_t)GetProcAddress(h, "PropVariantToUInt32WithDefault");
    pv_chg_t pChg = (pv_chg_t)GetProcAddress(h, "PropVariantChangeType");
    HMODULE hole32 = LoadLibraryA("ole32.dll");
    pv_clr_t pClr = hole32 ? (pv_clr_t)GetProcAddress(hole32, "PropVariantClear") : NULL;
    init_var_i32_arr_t pInitVArr = (init_var_i32_arr_t)GetProcAddress(h, "InitVariantFromInt32Array");
    var_to_i32_t pVarToI32 = (var_to_i32_t)GetProcAddress(h, "VariantToInt32");
    var_to_dos_t pVarToDos = (var_to_dos_t)GetProcAddress(h, "VariantToDosDateTime");
    ps_refresh_t pRefresh = (ps_refresh_t)GetProcAddress(h, "PSRefreshPropertySchema");
    CHECK(pToI16 && pToU16 && pToU32D && pChg && pClr && pInitVArr && pVarToI32 && pVarToDos && pRefresh,
          "propsys exports");
    if (!pToI16 || !pToU16 || !pToU32D || !pChg || !pClr || !pInitVArr || !pVarToI32 || !pVarToDos || !pRefresh)
        return;

    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    typedef HRESULT (WINAPI *vc_t)(void *);
    vc_t pVarClear = hoa ? (vc_t)GetProcAddress(hoa, "VariantClear") : NULL;

    for (int i = 0; i < 4; i++) {
        PV_T src = {0}, dst = {0};
        src.vt = 3 /* VT_I4 */;
        src.lVal = 42 + i;
        SHORT s16 = 0;
        USHORT u16 = 0;
        CHECK(SUCCEEDED(pToI16(&src, &s16)) && s16 == 42 + i, "ToInt16 iter=%d s=%d", i, s16);
        CHECK(SUCCEEDED(pToU16(&src, &u16)) && u16 == 42 + i, "ToUInt16 iter=%d u=%u", i, u16);
        CHECK(pToU32D(&src, 999) == (ULONG)(42 + i), "ToUInt32WithDefault iter=%d", i);

        CHECK(SUCCEEDED(pChg(&dst, &src, 0, 11 /* VT_BOOL */)) && dst.vt == 11 && dst.boolVal == -1,
              "Chg VT_BOOL iter=%d", i);
        pClr(&dst);
        CHECK(SUCCEEDED(pChg(&dst, &src, 0, 20 /* VT_I8 */)) && dst.vt == 20 && dst.hVal == 42 + i,
              "Chg VT_I8 iter=%d", i);
        pClr(&dst);
        CHECK(SUCCEEDED(pChg(&dst, &src, 0, 19 /* VT_UI4 */)) && dst.vt == 19 && dst.ulVal == (ULONG)(42 + i),
              "Chg VT_UI4 iter=%d", i);
        pClr(&dst);
        CHECK(SUCCEEDED(pChg(&dst, &src, 0, 5 /* VT_R8 */)) && dst.vt == 5 && dst.dblVal == (double)(42 + i),
              "Chg VT_R8 iter=%d", i);
        pClr(&dst);

        BYTE varbuf[32] = {0};
        LONG vals[3] = { 10, 20, 30 };
        CHECK(SUCCEEDED(pInitVArr(vals, 3, varbuf)), "InitVariantFromInt32Array iter=%d", i);
        if (pVarClear) pVarClear(varbuf);

        PV_T vdate = {0};
        vdate.vt = 7 /* VT_DATE */;
        vdate.dblVal = 44562.5; /* 2022-01-01 12:00 */
        WORD ddate = 0, dtime = 0;
        CHECK(SUCCEEDED(pVarToDos(&vdate, &ddate, &dtime)) && ddate != 0,
              "VariantToDosDateTime iter=%d d=%u t=%u", i, ddate, dtime);

        PV_T vi = {0};
        vi.vt = 3;
        vi.lVal = 777;
        LONG outi = 0;
        CHECK(SUCCEEDED(pVarToI32(&vi, &outi)) && outi == 777, "VariantToInt32 iter=%d", i);
        CHECK(SUCCEEDED(pRefresh()), "PSRefreshPropertySchema iter=%d", i);
    }
}

/* ---- 3. src/iphlpapi.cpp: AllocateAndGetIfTableFromStack, NhpAllocate*, CancelIPChangeNotify ---- */
static void test_iphlpapi(void)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "load iphlpapi.dll");
    if (!h) return;
    typedef DWORD (WINAPI *alloc_if_t)(void **, BOOL, HANDLE, DWORD);
    typedef DWORD (WINAPI *nhp_t)(void **, DWORD *, BOOL, HANDLE, DWORD);
    typedef BOOL (WINAPI *cancel_ip_t)(LPOVERLAPPED);
    alloc_if_t pAllocIf = (alloc_if_t)GetProcAddress(h, "AllocateAndGetIfTableFromStack");
    nhp_t pNhp = (nhp_t)GetProcAddress(h, "NhpAllocateAndGetInterfaceInfoFromStack");
    cancel_ip_t pCancel = (cancel_ip_t)GetProcAddress(h, "CancelIPChangeNotify");
    CHECK(pAllocIf && pNhp && pCancel, "iphlpapi exports");
    if (!pAllocIf || !pNhp || !pCancel) return;

    HANDLE heap = GetProcessHeap();
    for (int i = 0; i < 4; i++) {
        void *tbl = NULL;
        DWORD r = pAllocIf(&tbl, FALSE, heap, 0);
        CHECK(r == NO_ERROR && tbl != NULL, "AllocateAndGetIfTableFromStack iter=%d r=%lu", i, (unsigned long)r);
        if (tbl) HeapFree(heap, 0, tbl);

        void *info = NULL;
        DWORD cnt = 0;
        DWORD r2 = pNhp(&info, &cnt, TRUE, heap, 0);
        CHECK(r2 == NO_ERROR && info != NULL, "NhpAllocate iter=%d r=%lu cnt=%lu", i, (unsigned long)r2, (unsigned long)cnt);
        if (info) HeapFree(heap, 0, info);

        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        CHECK(pCancel(&ov) == FALSE, "CancelIPChangeNotify unknown ov iter=%d", i);
    }
}

/* ---- 4. src/dmusic.cpp: DirectMusicPerformance create & release ---- */
static const GUID CLSID_DirectMusic_t = {
    0x636b9f10, 0x0c7d, 0x11d1, { 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21 }
};
static const GUID CLSID_DirectMusicPerformance_t = {
    0xd2ac2881, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd }
};
static const GUID IID_IUnknown_t = {
    0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};
static void test_dmusic(void)
{
    for (int i = 0; i < 2; i++) {
        IUnknown *unk = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DirectMusic_t, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IUnknown_t, (void **)&unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "CoCreateInstance DirectMusic iter=%d hr=0x%08lx", i, (unsigned long)hr);
        if (unk) unk->lpVtbl->Release(unk);
#ifndef _WIN64
        /* dmime.dll (DirectMusicPerformance) is 32-bit-only on Win11 26100 */
        IUnknown *perf = NULL;
        hr = CoCreateInstance(&CLSID_DirectMusicPerformance_t, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IUnknown_t, (void **)&perf);
        CHECK(SUCCEEDED(hr) && perf != NULL, "CoCreateInstance DirectMusicPerformance iter=%d hr=0x%08lx", i, (unsigned long)hr);
        if (perf) perf->lpVtbl->Release(perf);
#endif
    }
}

/* ---- 5. src/dinput.cpp: DirectInput8Create + CreateDevice + SetCooperativeLevel ---- */
static const GUID IID_IDirectInput8W_t = {
    0xbf798031, 0x483a, 0x4da2, { 0xaa, 0x99, 0x5d, 0x64, 0xed, 0x36, 0x97, 0x00 }
};
static const GUID GUID_SysKeyboard_t = {
    0x6f1d2b61, 0xd5a0, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 }
};
static void test_dinput(void)
{
    HMODULE h = LoadLibraryA("dinput8.dll");
    CHECK(h != NULL, "load dinput8.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *di8c_t)(HINSTANCE, DWORD, REFIID, void **, LPUNKNOWN);
    di8c_t pCreate = (di8c_t)GetProcAddress(h, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create export");
    if (!pCreate) return;

    void *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), 0x0800, &IID_IDirectInput8W_t, &di, NULL);
    CHECK(SUCCEEDED(hr) && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    /* IDirectInput8W::CreateDevice is vtable slot 3 */
    typedef HRESULT (WINAPI *cd_t)(void *, REFGUID, void **, LPUNKNOWN);
    typedef ULONG (WINAPI *rel_t)(void *);
    void **vt = *(void ***)di;
    void *dev = NULL;
    hr = ((cd_t)vt[3])(di, &GUID_SysKeyboard_t, &dev, NULL);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice SysKeyboard hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        /* IDirectInputDevice8W::SetCooperativeLevel is vtable slot 13 */
        typedef HRESULT (WINAPI *scl_t)(void *, HWND, DWORD);
        void **dvt = *(void ***)dev;
        HWND hwnd = CreateWindowExW(0, L"STATIC", L"di14", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(hwnd != NULL, "CreateWindowExW for dinput");
        for (int i = 0; i < 4 && hwnd; i++) {
            /* DISCL_BACKGROUND (0x08) | DISCL_NONEXCLUSIVE (0x02) */
            hr = ((scl_t)dvt[13])(dev, hwnd, 0x08 | 0x02);
            CHECK(SUCCEEDED(hr), "SetCooperativeLevel iter=%d hr=0x%08lx", i, (unsigned long)hr);
        }
        if (hwnd) DestroyWindow(hwnd);
        ((rel_t)dvt[2])(dev);
    }
    ((rel_t)vt[2])(di);
}

/* ---- 6. src/gdi_text.cpp: CreateFontA + GetCharacterPlacementA ---- */
static void test_gdi_text(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;
    for (int i = 0; i < 4; i++) {
        HFONT f = CreateFontA(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              DEFAULT_QUALITY, DEFAULT_PITCH, "Arial");
        CHECK(f != NULL, "CreateFontA iter=%d", i);
        if (f) {
            HGDIOBJ old = SelectObject(dc, f);
            GCP_RESULTSA gcp;
            char outstr[32] = {0};
            memset(&gcp, 0, sizeof(gcp));
            gcp.lStructSize = sizeof(gcp);
            gcp.lpOutString = outstr;
            gcp.nGlyphs = 16;
            DWORD r = GetCharacterPlacementA(dc, "Hello14", 7, 0, &gcp, 0);
            CHECK(r != 0, "GetCharacterPlacementA iter=%d r=0x%lx", i, (unsigned long)r);
            SelectObject(dc, old);
            DeleteObject(f);
        }
    }
    DeleteDC(dc);
}

/* ---- 7 & 8. src/d2d1.cpp & src/d2d1_effect_render.cpp ---- */
static const GUID IID_ID2D1Factory_t = {
    0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 }
};
static void test_d2d1(void)
{
    HMODULE h = LoadLibraryA("d2d1.dll");
    CHECK(h != NULL, "load d2d1.dll");
    if (h) {
        typedef HRESULT (WINAPI *cf_t)(DWORD, REFIID, const void *, void **);
        cf_t pCf = (cf_t)GetProcAddress(h, "D2D1CreateFactory");
        CHECK(pCf != NULL, "D2D1CreateFactory export");
        if (pCf) {
            void *fac = NULL;
            HRESULT hr = pCf(0 /* SINGLE_THREADED */, &IID_ID2D1Factory_t, NULL, &fac);
            CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
            if (fac) {
                /* ID2D1Factory::GetDesktopDpi is vtable slot 4 */
                typedef void (WINAPI *gdpi_t)(void *, float *, float *);
                typedef ULONG (WINAPI *rel_t)(void *);
                void **vt = *(void ***)fac;
                for (int i = 0; i < 4; i++) {
                    float dx = 0.0f, dy = 0.0f;
                    ((gdpi_t)vt[4])(fac, &dx, &dy);
                    CHECK(dx >= 48.0f && dy >= 48.0f, "GetDesktopDpi iter=%d dx=%.1f dy=%.1f", i, dx, dy);
                }
                ((rel_t)vt[2])(fac);
            }
        }
    }
    /* Verify mscms exports used by d2d1_effect_render.cpp resolve */
    HMODULE hm = LoadLibraryA("mscms.dll");
    CHECK(hm != NULL, "load mscms.dll");
    if (hm) {
        CHECK(GetProcAddress(hm, "OpenColorProfileW") != NULL, "mscms OpenColorProfileW");
        CHECK(GetProcAddress(hm, "CloseColorProfile") != NULL, "mscms CloseColorProfile");
        CHECK(GetProcAddress(hm, "CreateMultiProfileTransform") != NULL, "mscms CreateMultiProfileTransform");
        CHECK(GetProcAddress(hm, "DeleteColorTransform") != NULL, "mscms DeleteColorTransform");
        CHECK(GetProcAddress(hm, "TranslateBitmapBits") != NULL, "mscms TranslateBitmapBits");
    }
}

/* ---- 9. src/com_runtime.cpp: CreateBindCtx, Get/SetErrorInfo, CoFreeUnusedLibrariesEx ---- */
static void test_com_runtime(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "load ole32.dll");
    if (!hole) return;
    typedef HRESULT (WINAPI *cbc_t)(DWORD, void **);
    typedef HRESULT (WINAPI *gei_t)(ULONG, IUnknown **);
    typedef HRESULT (WINAPI *sei_t)(ULONG, IUnknown *);
    typedef void (WINAPI *cful_t)(DWORD, DWORD);
    cbc_t pCbc = (cbc_t)GetProcAddress(hole, "CreateBindCtx");
    gei_t pGei = (gei_t)GetProcAddress(hole, "GetErrorInfo");
    sei_t pSei = (sei_t)GetProcAddress(hole, "SetErrorInfo");
    cful_t pCful = (cful_t)GetProcAddress(hole, "CoFreeUnusedLibrariesEx");
    CHECK(pCbc && pGei && pSei && pCful, "ole32 exports");
    if (!pCbc || !pGei || !pSei || !pCful) return;

    for (int i = 0; i < 4; i++) {
        void *bc = NULL;
        HRESULT hr = pCbc(0, &bc);
        CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx iter=%d hr=0x%08lx", i, (unsigned long)hr);
        if (bc) ((IUnknown *)bc)->lpVtbl->Release((IUnknown *)bc);

        IUnknown *ei = NULL;
        CHECK(SUCCEEDED(pSei(0, NULL)), "SetErrorInfo(NULL) iter=%d", i);
        HRESULT hrg = pGei(0, &ei);
        CHECK(hrg == S_FALSE && ei == NULL, "GetErrorInfo empty iter=%d hr=0x%08lx", i, (unsigned long)hrg);
        pCful(0, 0);
    }
}

/* ---- 10. src/kernel32_p3_ext.cpp: SetSearchPathMode, profapi, DeleteVolumeMountPointW ---- */
static void test_kernel32_p3_ext(void)
{
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *sspm_t)(DWORD);
    typedef BOOL (WINAPI *dvmp_t)(LPCWSTR);
    sspm_t pSspm = (sspm_t)GetProcAddress(hk, "SetSearchPathMode");
    dvmp_t pDvmp = (dvmp_t)GetProcAddress(hk, "DeleteVolumeMountPointW");
    CHECK(pSspm && pDvmp, "kernel32 p3 exports");
    if (pSspm) {
        for (int i = 0; i < 4; i++) {
            BOOL ok = pSspm(0x00000001 /* BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE */);
            CHECK(ok, "SetSearchPathMode iter=%d", i);
        }
    }
    if (pDvmp) {
        for (int i = 0; i < 4; i++) {
            BOOL ok = pDvmp(L"C:\\__no_such_mount_1440__\\");
            CHECK(!ok && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "DeleteVolumeMountPointW iter=%d ok=%d gle=%lu", i, ok, (unsigned long)GetLastError());
        }
    }
    HMODULE hp = LoadLibraryA("profapi.dll");
    CHECK(hp != NULL, "load profapi.dll");
    if (hp) {
        typedef HRESULT (WINAPI *gbpfp_t)(DWORD, LPCWSTR, LPWSTR, SIZE_T);
        gbpfp_t pGet = (gbpfp_t)GetProcAddress(hp, "GetBasicProfileFolderPath");
        if (!pGet) pGet = (gbpfp_t)GetProcAddress(hp, MAKEINTRESOURCEA(104));
        CHECK(pGet != NULL, "profapi GetBasicProfileFolderPath");
        if (pGet) {
            DWORD ids[3] = { 1, 2, 4 };
            for (int iter = 0; iter < 3; iter++) {
                for (int k = 0; k < 3; k++) {
                    WCHAR path[MAX_PATH] = {0};
                    HRESULT hr = pGet(ids[k], NULL, path, MAX_PATH);
                    CHECK(SUCCEEDED(hr) && path[0] != 0, "profapi id=%lu iter=%d hr=0x%08lx",
                          (unsigned long)ids[k], iter, (unsigned long)hr);
                }
            }
        }
    }
}

/* ---- 11 & 12. src/dcomp.cpp & src/directml.cpp ---- */
static void test_dcomp_and_directml(void)
{
    HMODULE hdc = LoadLibraryA("dcomp.dll");
    CHECK(hdc != NULL, "load dcomp.dll");
    if (hdc) {
        CHECK(GetProcAddress(hdc, "DCompositionCreateDevice") != NULL, "dcomp DCompositionCreateDevice");
    }
    HMODULE hdml = LoadLibraryA("DirectML.dll");
    CHECK(hdml != NULL, "load DirectML.dll");
    if (hdml) {
        typedef HRESULT (WINAPI *dml_create_t)(void *, DWORD, REFIID, void **);
        dml_create_t pCreate = (dml_create_t)GetProcAddress(hdml, "DMLCreateDevice");
        CHECK(pCreate != NULL, "DirectML DMLCreateDevice");
        if (pCreate) {
            void *out = NULL;
            HRESULT hr = pCreate(NULL, 0, &IID_IUnknown_t, &out);
            CHECK(FAILED(hr), "DMLCreateDevice(NULL) fails hr=0x%08lx", (unsigned long)hr);
        }
    }
}

/* ---- 13. src/services.cpp: OpenSCManagerW + QueryServiceObjectSecurity + NotifyBootConfigStatus ---- */
static void test_services(void)
{
    HMODULE ha = LoadLibraryA("advapi32.dll");
    CHECK(ha != NULL, "load advapi32.dll");
    if (!ha) return;
    typedef SC_HANDLE (WINAPI *oscm_t)(LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *csh_t)(SC_HANDLE);
    typedef BOOL (WINAPI *qsos_t)(SC_HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, DWORD, LPDWORD);
    typedef BOOL (WINAPI *nbcs_t)(BOOL);
    oscm_t pOpen = (oscm_t)GetProcAddress(ha, "OpenSCManagerW");
    csh_t pClose = (csh_t)GetProcAddress(ha, "CloseServiceHandle");
    qsos_t pQsos = (qsos_t)GetProcAddress(ha, "QueryServiceObjectSecurity");
    nbcs_t pNbcs = (nbcs_t)GetProcAddress(ha, "NotifyBootConfigStatus");
    CHECK(pOpen && pClose && pQsos && pNbcs, "services exports");
    if (!pOpen || !pClose || !pQsos || !pNbcs) return;

    SC_HANDLE scm = pOpen(NULL, NULL, READ_CONTROL | SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (scm) {
        for (int i = 0; i < 4; i++) {
            DWORD need = 0;
            BOOL ok = pQsos(scm, OWNER_SECURITY_INFORMATION, NULL, 0, &need);
            CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0,
                  "QueryServiceObjectSecurity size iter=%d need=%lu", i, (unsigned long)need);
            BYTE *sd = (BYTE *)malloc(need ? need : 64);
            if (sd) {
                DWORD got = 0;
                ok = pQsos(scm, OWNER_SECURITY_INFORMATION, sd, need, &got);
                CHECK(ok, "QueryServiceObjectSecurity iter=%d", i);
                free(sd);
            }
            (void)pNbcs(TRUE);
        }
        pClose(scm);
    }
}

/* ---- 14. src/msvcrt_str.cpp: towctrans (ucrtbase + msvcrt split), iswspace, _wgetenv ---- */
static void test_msvcrt_str(void)
{
    const char *dlls[2] = { "msvcrt.dll", "ucrtbase.dll" };
    for (int d = 0; d < 2; d++) {
        HMODULE hm = LoadLibraryA(dlls[d]);
        CHECK(hm != NULL, "load %s", dlls[d]);
        if (!hm) continue;
        typedef unsigned short (__cdecl *wctrans_t)(const char *);
        typedef WCHAR (__cdecl *towctrans_t)(WCHAR, unsigned short);
        typedef int (__cdecl *isw_t)(WCHAR);
        typedef WCHAR *(__cdecl *wgetenv_t)(const WCHAR *);
        wctrans_t pWct = (wctrans_t)GetProcAddress(hm, "wctrans");
        towctrans_t pTow = (towctrans_t)GetProcAddress(hm, "towctrans");
        isw_t pSpace = (isw_t)GetProcAddress(hm, "iswspace");
        isw_t pDigit = (isw_t)GetProcAddress(hm, "iswdigit");
        wgetenv_t pWge = (wgetenv_t)GetProcAddress(hm, "_wgetenv");
        CHECK(pWct && pTow && pSpace && pDigit && pWge, "%s exports", dlls[d]);
        if (!pWct || !pTow || !pSpace || !pDigit || !pWge) continue;

        unsigned short up = pWct("toupper");
        unsigned short lo = pWct("tolower");
        CHECK(up == 1 && lo == 2, "%s wctrans up=%u lo=%u", dlls[d], up, lo);
        for (int i = 0; i < 4; i++) {
            CHECK(pTow(L'a', up) == L'A', "%s towctrans up iter=%d", dlls[d], i);
            CHECK(pTow(L'Z', lo) == L'z', "%s towctrans lo iter=%d", dlls[d], i);
            CHECK(pSpace(0x00A0) != 0, "%s iswspace(0x00A0) iter=%d", dlls[d], i);
            CHECK(pDigit(0x0660) != 0, "%s iswdigit(0x0660) iter=%d", dlls[d], i);
        }
        SetEnvironmentVariableW(L"TT_DIRECT14_ENV", L"ok1440");
        WCHAR *ev = pWge(L"TT_DIRECT14_ENV");
        CHECK(ev && lstrcmpW(ev, L"ok1440") == 0, "%s _wgetenv", dlls[d]);
    }
}

/* ---- Concurrent multi-thread cached-slot stress ---- */
static DWORD WINAPI stress_worker(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hps = GetModuleHandleA("propsys.dll");
    typedef ULONG (WINAPI *pv_to_u32d_t)(const PV_T *, ULONG);
    pv_to_u32d_t pToU32D = hps ? (pv_to_u32d_t)GetProcAddress(hps, "PropVariantToUInt32WithDefault") : NULL;
    HMODULE huc = GetModuleHandleA("ucrtbase.dll");
    typedef WCHAR (__cdecl *towctrans_t)(WCHAR, unsigned short);
    towctrans_t pTow = huc ? (towctrans_t)GetProcAddress(huc, "towctrans") : NULL;
    for (int i = 0; i < 32; i++) {
        if (pToU32D) {
            PV_T v = {0};
            v.vt = 3;
            v.lVal = 100 + i;
            CHECK(pToU32D(&v, 0) == (ULONG)(100 + i), "stress propsys i=%d", i);
        }
        if (pTow) {
            CHECK(pTow(L'b', 1) == L'B' && pTow(L'Q', 2) == L'q', "stress towctrans i=%d", i);
        }
        HFONT f = CreateFontA(12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              DEFAULT_QUALITY, DEFAULT_PITCH, "Arial");
        CHECK(f != NULL, "stress CreateFontA i=%d", i);
        if (f) DeleteObject(f);
    }
    CoUninitialize();
    return 0;
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_registry();
    test_propsys();
    test_iphlpapi();
    test_dmusic();
    test_dinput();
    test_gdi_text();
    test_d2d1();
    test_com_runtime();
    test_kernel32_p3_ext();
    test_dcomp_and_directml();
    test_services();
    test_msvcrt_str();

    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, stress_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) if (ths[i]) CloseHandle(ths[i]);

    CoUninitialize();
    if (g_fails) {
        printf("TEST_SIB_CXA_API_DIRECT14_1440 FAIL (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT14_1440 OK\n");
    return 0;
}
