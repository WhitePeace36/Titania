/*
 * Wave 1377 regression test: Graphics, Vulkan, D3DKMT, Wayland, GDI/D2D1/DWrite/WIC/DDraw/DComp,
 * OLE/COM/Shell/SetupAPI/PDH Pass-2/Hunt-2/Pass-3B/3D fixes.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d2d1_1.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

static void *alloc_ro_page_with_dword(DWORD v)
{
    DWORD *p = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    p[0] = v;
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

/* ---- 1. D3DKMTQueryClockCalibration & D3DKMTGetSharedResourceAdapterLuid ---- */
typedef LONG NTSTATUS;

typedef struct {
    UINT hAdapter;
    LUID AdapterLuid;
    UINT NumOfSources;
    BOOL bPresentMoveRegionsPreferred;
} KMT_ADAPTERINFO_;

typedef struct {
    ULONG cAdapters;
    KMT_ADAPTERINFO_ Adapters[16];
} KMT_ENUMADAPTERS_;

typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCommandBuffer;
    UINT CommandBufferSize;
    void *pAllocationList;
    UINT AllocationListSize;
    void *pPatchLocationList;
    UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;

typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
    UINT64 GpuVirtualAddress;
    UINT Priority;
    ULONG_PTR Reserved[5];
} KMT_ALLOCATIONINFO2_;

typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCATIONINFO2_ *pAllocationInfo2;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOCATION_;

typedef struct {
    UINT hAdapter;
    UINT NodeOrdinal;
    UINT PhysicalAdapterIndex;
    UINT _pad;
    UINT64 GpuFrequency;
    UINT64 GpuClockCounter;
    UINT64 CpuClockCounter;
} KMT_CLOCK_CAL_;

typedef struct {
    UINT hGlobalShare;
    HANDLE hNtHandle;
    LUID AdapterLuid;
} KMT_GET_SHARED_LUID_;

static void test_d3dkmt(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32 loaded");
    if (!gdi) return;

    typedef NTSTATUS (WINAPI *pEnum)(KMT_ENUMADAPTERS_ *);
    typedef NTSTATUS (WINAPI *pCloseAd)(const UINT *);
    typedef NTSTATUS (WINAPI *pCreateDev)(KMT_CREATEDEVICE_ *);
    typedef NTSTATUS (WINAPI *pDestroyDev)(const UINT *);
    typedef NTSTATUS (WINAPI *pCreateAlloc)(KMT_CREATEALLOCATION_ *);
    typedef NTSTATUS (WINAPI *pShareObj)(UINT, const UINT *, void *, DWORD, HANDLE *);
    typedef NTSTATUS (WINAPI *pClockCal)(KMT_CLOCK_CAL_ *);
    typedef NTSTATUS (WINAPI *pGetSharedLuid)(KMT_GET_SHARED_LUID_ *);

    pEnum EnumAdapters = (pEnum)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    pCloseAd CloseAdapter = (pCloseAd)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pCreateDev CreateDevice = (pCreateDev)GetProcAddress(gdi, "D3DKMTCreateDevice");
    pDestroyDev DestroyDevice = (pDestroyDev)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    pCreateAlloc CreateAlloc = (pCreateAlloc)GetProcAddress(gdi, "D3DKMTCreateAllocation2");
    pShareObj ShareObjects = (pShareObj)GetProcAddress(gdi, "D3DKMTShareObjects");
    pClockCal QueryClockCal = (pClockCal)GetProcAddress(gdi, "D3DKMTQueryClockCalibration");
    pGetSharedLuid GetSharedLuid = (pGetSharedLuid)GetProcAddress(gdi, "D3DKMTGetSharedResourceAdapterLuid");

    CHECK(QueryClockCal != NULL && GetSharedLuid != NULL, "D3DKMT exports present");
    if (!QueryClockCal || !GetSharedLuid) return;

    /* Clock calibration: must match QPC (10 MHz, tt_qpc_fast_100ns) */
    LARGE_INTEGER q0, q1, freq;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&q0);
    KMT_CLOCK_CAL_ cal;
    memset(&cal, 0, sizeof(cal));
    NTSTATUS st = QueryClockCal(&cal);
    QueryPerformanceCounter(&q1);
    CHECK(st == 0, "D3DKMTQueryClockCalibration st=0x%lx", (unsigned long)st);
    CHECK(cal.GpuFrequency == 10000000ULL, "GpuFrequency=%llu", (unsigned long long)cal.GpuFrequency);
    CHECK(cal.GpuClockCounter == cal.CpuClockCounter, "GpuClockCounter == CpuClockCounter");
    CHECK(cal.CpuClockCounter >= (UINT64)q0.QuadPart && cal.CpuClockCounter <= (UINT64)q1.QuadPart + 500000ULL,
          "CpuClockCounter tracks QPC: q0=%lld cal=%llu q1=%lld",
          (long long)q0.QuadPart, (unsigned long long)cal.CpuClockCounter, (long long)q1.QuadPart);

    /* Shared resource adapter LUID (both global KMT handle and NT handle) */
    if (EnumAdapters && CreateDevice && CreateAlloc && ShareObjects) {
        KMT_ENUMADAPTERS_ ea;
        memset(&ea, 0, sizeof(ea));
        ea.cAdapters = 16;
        st = EnumAdapters(&ea);
        CHECK(st == 0 && ea.cAdapters >= 1, "EnumAdapters st=0x%lx count=%lu", (unsigned long)st, (unsigned long)ea.cAdapters);
        if (st == 0 && ea.cAdapters >= 1) {
            UINT hAd = ea.Adapters[0].hAdapter;
            LUID expected_luid = ea.Adapters[0].AdapterLuid;
            CHECK(expected_luid.LowPart != 0 || expected_luid.HighPart != 0, "adapter LUID non-zero");

            KMT_CREATEDEVICE_ cd;
            memset(&cd, 0, sizeof(cd));
            cd.hAdapter = hAd;
            st = CreateDevice(&cd);
            CHECK(st == 0 && cd.hDevice != 0, "CreateDevice st=0x%lx", (unsigned long)st);

            /* 1) Global KMT shared resource: Flags = CreateResource(1) | CreateShared(2) */
            KMT_ALLOCATIONINFO2_ ai;
            memset(&ai, 0, sizeof(ai));
            KMT_CREATEALLOCATION_ ca;
            memset(&ca, 0, sizeof(ca));
            ca.hDevice = cd.hDevice;
            ca.NumAllocations = 1;
            ca.pAllocationInfo2 = &ai;
            ca.Flags = 0x1u | 0x2u;
            st = CreateAlloc(&ca);
            CHECK(st == 0 && ca.hGlobalShare != 0, "CreateAllocation2 global shared st=0x%lx hGlobal=0x%x",
                  (unsigned long)st, ca.hGlobalShare);

            KMT_GET_SHARED_LUID_ ql;
            memset(&ql, 0, sizeof(ql));
            ql.hGlobalShare = ca.hGlobalShare;
            st = GetSharedLuid(&ql);
            CHECK(st == 0, "GetSharedResourceAdapterLuid(global) st=0x%lx", (unsigned long)st);
            CHECK(ql.AdapterLuid.LowPart == expected_luid.LowPart && ql.AdapterLuid.HighPart == expected_luid.HighPart,
                  "global shared LUID mismatch: got %lx:%lx expected %lx:%lx",
                  (unsigned long)ql.AdapterLuid.HighPart, (unsigned long)ql.AdapterLuid.LowPart,
                  (unsigned long)expected_luid.HighPart, (unsigned long)expected_luid.LowPart);

            /* 2) NT-shared resource: Flags = CreateResource(1) | CreateShared(2) | NtSecuritySharing(0x40) */
            memset(&ai, 0, sizeof(ai));
            memset(&ca, 0, sizeof(ca));
            ca.hDevice = cd.hDevice;
            ca.NumAllocations = 1;
            ca.pAllocationInfo2 = &ai;
            ca.Flags = 0x1u | 0x2u | 0x40u;
            st = CreateAlloc(&ca);
            CHECK(st == 0 && ca.hResource != 0, "CreateAllocation2 NT shared st=0x%lx", (unsigned long)st);
            HANDLE hNt = NULL;
            UINT objs[1] = { ca.hResource };
            st = ShareObjects(1, objs, NULL, GENERIC_ALL, &hNt);
            CHECK(st == 0 && hNt != NULL, "D3DKMTShareObjects st=0x%lx", (unsigned long)st);

            memset(&ql, 0, sizeof(ql));
            ql.hNtHandle = hNt;
            st = GetSharedLuid(&ql);
            CHECK(st == 0, "GetSharedResourceAdapterLuid(NT) st=0x%lx", (unsigned long)st);
            CHECK(ql.AdapterLuid.LowPart == expected_luid.LowPart && ql.AdapterLuid.HighPart == expected_luid.HighPart,
                  "NT shared LUID mismatch");

            /* Error paths: neither set, both set, invalid handle */
            memset(&ql, 0, sizeof(ql));
            CHECK(GetSharedLuid(&ql) != 0, "GetSharedResourceAdapterLuid(empty) rejects");
            ql.hGlobalShare = ca.hGlobalShare ? ca.hGlobalShare : 2;
            ql.hNtHandle = hNt;
            CHECK(GetSharedLuid(&ql) != 0, "GetSharedResourceAdapterLuid(both) rejects");

            CloseHandle(hNt);
            if (DestroyDevice) DestroyDevice(&cd.hDevice);
            for (ULONG i = 0; i < ea.cAdapters; i++)
                if (CloseAdapter) CloseAdapter(&ea.Adapters[i].hAdapter);
        }
    }
}

/* ---- 2. CreateIconIndirect TOCTOU & probe ---- */
typedef struct {
    ICONINFO *ii;
    HBITMAP color;
    volatile LONG stop;
} IconRaceCtx;

static DWORD WINAPI icon_race_thread(void *arg)
{
    IconRaceCtx *ctx = (IconRaceCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->ii->hbmColor = ctx->color;
        ctx->ii->hbmColor = NULL;
    }
    return 0;
}

static void test_cursoricon_toctou(void)
{
    void *noacc = alloc_noaccess_page();
    SetLastError(0);
    HICON hbad = CreateIconIndirect((ICONINFO *)noacc);
    CHECK(hbad == NULL && GetLastError() == ERROR_NOACCESS, "CreateIconIndirect(noaccess) err=%lu", GetLastError());
    VirtualFree(noacc, 0, MEM_RELEASE);

    HBITMAP mask = CreateBitmap(16, 16, 1, 1, NULL);
    HBITMAP color = CreateBitmap(16, 16, 1, 32, NULL);
    CHECK(mask != NULL && color != NULL, "created icon bitmaps");

    ICONINFO ii;
    memset(&ii, 0, sizeof(ii));
    ii.fIcon = TRUE;
    ii.hbmMask = mask;
    ii.hbmColor = color;

    IconRaceCtx ctx = { &ii, color, 0 };
    HANDLE th = CreateThread(NULL, 0, icon_race_thread, &ctx, 0, NULL);
    for (int i = 0; i < 400; i++) {
        HICON ic = CreateIconIndirect(&ii);
        if (ic) DestroyIcon(ic);
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    DeleteObject(mask);
    DeleteObject(color);
}

/* ---- 3. DirectInput GetCapabilities/GetObjectInfo/GetDeviceInfo TOCTOU + writable probe ---- */
typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwDevType;
    DWORD dwAxes;
    DWORD dwButtons;
    DWORD dwPOVs;
    DWORD dwFFSamplePeriod;
    DWORD dwFFMinTimeResolution;
    DWORD dwFirmwareRevision;
    DWORD dwHardwareRevision;
    DWORD dwFFDriverVersion;
} DIDEVCAPS_T_;

typedef struct {
    DWORD dwSize;
    GUID guidType;
    DWORD dwOfs;
    DWORD dwType;
    DWORD dwFlags;
    WCHAR tszName[260];
    DWORD dwFFMaxForce;
    DWORD dwFFForceResolution;
    WORD wCollectionNumber;
    WORD wDesignatorIndex;
    WORD wUsagePage;
    WORD wUsage;
    DWORD dwDimension;
    WORD wExponent;
    WORD wReportId;
} DIDEVOBJ_W_;

typedef struct {
    DWORD dwSize;
    GUID guidInstance;
    GUID guidProduct;
    DWORD dwDevType;
    WCHAR tszInstanceName[260];
    WCHAR tszProductName[260];
    GUID guidFFDriver;
    WORD wUsagePage;
    WORD wUsage;
} DIDEVINST_W_;

typedef struct {
    volatile DWORD *psz;
    DWORD good;
    volatile LONG stop;
} DwSizeRaceCtx;

static DWORD WINAPI dwsize_race_thread(void *arg)
{
    DwSizeRaceCtx *c = (DwSizeRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->psz = c->good;
        *c->psz = 0x7FFFFFFFu;
    }
    return 0;
}

static void test_dinput_toctou(void)
{
    HMODULE di = LoadLibraryA("dinput8.dll");
    CHECK(di != NULL, "dinput8.dll loaded");
    if (!di) return;
    typedef HRESULT (WINAPI *pDI8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
    pDI8Create create = (pDI8Create)GetProcAddress(di, "DirectInput8Create");
    CHECK(create != NULL, "DirectInput8Create found");
    if (!create) { FreeLibrary(di); return; }

    static const GUID IID_IDirectInput8W_ = { 0xbf798031, 0x483a, 0x4da2, { 0xaa, 0x99, 0x5d, 0x64, 0xed, 0x36, 0x97, 0x00 } };
    static const GUID GUID_SysKeyboard_   = { 0x6f1d2b61, 0xd5a0, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

    void *di8 = NULL;
    HRESULT hr = create(GetModuleHandleA(NULL), 0x0800, &IID_IDirectInput8W_, &di8, NULL);
    CHECK(SUCCEEDED(hr) && di8 != NULL, "DirectInput8Create hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !di8) { FreeLibrary(di); return; }

    void **vt = *(void ***)di8;
    typedef HRESULT (WINAPI *pCreateDev)(void *, const GUID *, void **, void *);
    typedef ULONG (WINAPI *pRel)(void *);
    void *dev = NULL;
    hr = ((pCreateDev)vt[3])(di8, &GUID_SysKeyboard_, &dev, NULL);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice(SysKeyboard) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dev) {
        void **dvt = *(void ***)dev;
        typedef HRESULT (WINAPI *pGetCaps)(void *, DIDEVCAPS_T_ *);
        typedef HRESULT (WINAPI *pGetObjInfo)(void *, DIDEVOBJ_W_ *, DWORD, DWORD);
        typedef HRESULT (WINAPI *pGetDevInfo)(void *, DIDEVINST_W_ *);
        pGetCaps GetCaps = (pGetCaps)dvt[3];
        pGetObjInfo GetObjInfo = (pGetObjInfo)dvt[14];
        pGetDevInfo GetDevInfo = (pGetDevInfo)dvt[15];

        void *noacc = alloc_noaccess_page();
        void *ro_caps = alloc_ro_page_with_dword(sizeof(DIDEVCAPS_T_));
        void *ro_obj = alloc_ro_page_with_dword(sizeof(DIDEVOBJ_W_));
        void *ro_inst = alloc_ro_page_with_dword(sizeof(DIDEVINST_W_));

        CHECK(GetCaps(dev, (DIDEVCAPS_T_ *)noacc) == E_POINTER, "GetCapabilities(noaccess)");
        CHECK(GetCaps(dev, (DIDEVCAPS_T_ *)ro_caps) == E_POINTER, "GetCapabilities(ro)");
        CHECK(GetObjInfo(dev, (DIDEVOBJ_W_ *)noacc, 0, 2 /* DIPH_BYID */) == E_POINTER, "GetObjectInfo(noaccess)");
        CHECK(GetObjInfo(dev, (DIDEVOBJ_W_ *)ro_obj, 0, 2) == E_POINTER, "GetObjectInfo(ro)");
        CHECK(GetDevInfo(dev, (DIDEVINST_W_ *)noacc) == E_POINTER, "GetDeviceInfo(noaccess)");
        CHECK(GetDevInfo(dev, (DIDEVINST_W_ *)ro_inst) == E_POINTER, "GetDeviceInfo(ro)");

        DIDEVCAPS_T_ caps;
        memset(&caps, 0, sizeof(caps));
        caps.dwSize = sizeof(caps);
        CHECK(GetCaps(dev, &caps) == S_OK && caps.dwSize == sizeof(caps), "GetCapabilities valid");

        DIDEVINST_W_ inst;
        memset(&inst, 0, sizeof(inst));
        inst.dwSize = sizeof(inst);
        CHECK(GetDevInfo(dev, &inst) == S_OK && inst.dwSize == sizeof(inst), "GetDeviceInfo valid");

        /* Race dwSize on GetDeviceInfo & GetCapabilities */
        DwSizeRaceCtx rc = { &inst.dwSize, sizeof(inst), 0 };
        HANDLE th = CreateThread(NULL, 0, dwsize_race_thread, &rc, 0, NULL);
        for (int i = 0; i < 1000; i++) GetDevInfo(dev, &inst);
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);

        VirtualFree(noacc, 0, MEM_RELEASE);
        VirtualFree(ro_caps, 0, MEM_RELEASE);
        VirtualFree(ro_obj, 0, MEM_RELEASE);
        VirtualFree(ro_inst, 0, MEM_RELEASE);
        ((pRel)dvt[2])(dev);
    }
    ((pRel)vt[2])(di8);
    FreeLibrary(di);
}

/* ---- 4. OleCreateMenuDescriptor / OleSetMenuDescriptor / OleDestroyMenuDescriptor ---- */
static void test_ole_menu_descriptor(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "ole32 loaded");
    if (!ole) return;
    typedef HANDLE (WINAPI *pCreate)(HMENU, const LONG *);
    typedef HRESULT (WINAPI *pSet)(HANDLE, HWND, HWND, void *, void *);
    typedef HRESULT (WINAPI *pDestroy)(HANDLE);
    pCreate OleCreateMenuDescriptor = (pCreate)GetProcAddress(ole, "OleCreateMenuDescriptor");
    pSet OleSetMenuDescriptor = (pSet)GetProcAddress(ole, "OleSetMenuDescriptor");
    pDestroy OleDestroyMenuDescriptor = (pDestroy)GetProcAddress(ole, "OleDestroyMenuDescriptor");
    CHECK(OleCreateMenuDescriptor && OleSetMenuDescriptor && OleDestroyMenuDescriptor, "Ole*MenuDescriptor exports");
    if (!OleCreateMenuDescriptor || !OleSetMenuDescriptor || !OleDestroyMenuDescriptor) { FreeLibrary(ole); return; }

    HMENU hm = CreateMenu();
    void *noacc = alloc_noaccess_page();
    CHECK(OleCreateMenuDescriptor(hm, (const LONG *)noacc) == NULL, "OleCreateMenuDescriptor(noaccess widths) returns NULL");
    VirtualFree(noacc, 0, MEM_RELEASE);

    /* Undersized HGLOBAL must not cause heap OOB in OleSetMenuDescriptor / OleDestroyMenuDescriptor */
    HGLOBAL tiny = GlobalAlloc(GHND, 4);
    HWND w1 = CreateWindowExA(0, "STATIC", "f", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HWND w2 = CreateWindowExA(0, "STATIC", "o", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(OleSetMenuDescriptor(tiny, w1, w2, NULL, NULL) == E_INVALIDARG, "OleSetMenuDescriptor(tiny HGLOBAL) returns E_INVALIDARG");
    CHECK(OleDestroyMenuDescriptor(tiny) == S_OK, "OleDestroyMenuDescriptor(tiny HGLOBAL) succeeds without OOB");

    LONG widths[6] = { 1, 0, 1, 0, 1, 0 };
    HANDLE desc = OleCreateMenuDescriptor(hm, widths);
    CHECK(desc != NULL, "OleCreateMenuDescriptor valid");
    if (desc) {
        CHECK(OleSetMenuDescriptor(desc, w1, w2, NULL, NULL) == S_OK, "OleSetMenuDescriptor install");
        CHECK(OleSetMenuDescriptor(NULL, w1, NULL, NULL, NULL) == S_OK, "OleSetMenuDescriptor uninstall");
        CHECK(OleDestroyMenuDescriptor(desc) == S_OK, "OleDestroyMenuDescriptor valid");
    }
    DestroyWindow(w2);
    DestroyWindow(w1);
    DestroyMenu(hm);
    FreeLibrary(ole);
}

/* ---- 5. GDI CreatePalette, EMF/WMF StretchDIBits/SetDIBitsToDevice, GdipCreateBitmapFromGdiDib ---- */
static void test_gdi_metafile_gdiplus(void)
{
    void *noacc = alloc_noaccess_page();

    /* CreatePalette with bad/unmapped pointer */
    CHECK(CreatePalette((const LOGPALETTE *)noacc) == NULL, "CreatePalette(noaccess) NULL");

    /* Valid palette */
    struct { WORD ver, cnt; PALETTEENTRY e[2]; } lp = { 0x0300, 2, { { 1, 2, 3, 0 }, { 4, 5, 6, 0 } } };
    HPALETTE hpal = CreatePalette((const LOGPALETTE *)&lp);
    CHECK(hpal != NULL, "CreatePalette valid");
    if (hpal) DeleteObject(hpal);

    /* EMF StretchDIBits / SetDIBitsToDevice with bad bits and overflowing dimensions */
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emf != NULL, "CreateEnhMetaFileW");
    if (emf) {
        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(bih);
        bih.biWidth = 4;
        bih.biHeight = 4;
        bih.biPlanes = 1;
        bih.biBitCount = 32;
        DWORD px[16];
        memset(px, 0x7F, sizeof(px));
        int r = StretchDIBits(emf, 0, 0, 4, 4, 0, 0, 4, 4, px, (const BITMAPINFO *)&bih, DIB_RGB_COLORS, SRCCOPY);
        CHECK(r == 4, "EMF StretchDIBits valid r=%d", r);
        r = SetDIBitsToDevice(emf, 0, 0, 4, 4, 0, 0, 0, 4, px, (const BITMAPINFO *)&bih, DIB_RGB_COLORS);
        CHECK(r == 4, "EMF SetDIBitsToDevice valid r=%d", r);

        /* Bad bits -> must fail safely (return 0) */
        r = StretchDIBits(emf, 0, 0, 4, 4, 0, 0, 4, 4, noacc, (const BITMAPINFO *)&bih, DIB_RGB_COLORS, SRCCOPY);
        CHECK(r == 0, "EMF StretchDIBits(noaccess bits) returns 0, got %d", r);
        r = SetDIBitsToDevice(emf, 0, 0, 4, 4, 0, 0, 0, 4, noacc, (const BITMAPINFO *)&bih, DIB_RGB_COLORS);
        CHECK(r == 0, "EMF SetDIBitsToDevice(noaccess bits) returns 0, got %d", r);

        /* Overflowing dimensions */
        BITMAPINFOHEADER big = bih;
        big.biWidth = 0x10000000;
        big.biHeight = 64;
        r = StretchDIBits(emf, 0, 0, 4, 4, 0, 0, 4, 4, px, (const BITMAPINFO *)&big, DIB_RGB_COLORS, SRCCOPY);
        CHECK(r == 0, "EMF StretchDIBits(overflow) returns 0, got %d", r);

        HENHMETAFILE hemf = CloseEnhMetaFile(emf);
        if (hemf) DeleteEnhMetaFile(hemf);
    }

    /* GdipCreateBitmapFromGdiDib */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "gdiplus loaded");
    if (gp) {
        typedef struct { UINT32 ver; void *cb; BOOL bg; BOOL ext; } GpStartupIn;
        typedef int (WINAPI *pStart)(ULONG_PTR *, const GpStartupIn *, void *);
        typedef void (WINAPI *pStop)(ULONG_PTR);
        typedef int (WINAPI *pFromDib)(const BITMAPINFOHEADER *, void *, void **);
        typedef int (WINAPI *pDispose)(void *);
        pStart start = (pStart)GetProcAddress(gp, "GdiplusStartup");
        pStop stop = (pStop)GetProcAddress(gp, "GdiplusShutdown");
        pFromDib from_dib = (pFromDib)GetProcAddress(gp, "GdipCreateBitmapFromGdiDib");
        pDispose dispose = (pDispose)GetProcAddress(gp, "GdipDisposeImage");
        ULONG_PTR tok = 0;
        GpStartupIn in = { 1, NULL, FALSE, FALSE };
        if (start && start(&tok, &in, NULL) == 0 && from_dib) {
            void *bmp = NULL;
            BITMAPINFOHEADER bih;
            memset(&bih, 0, sizeof(bih));
            bih.biSize = sizeof(bih);
            bih.biWidth = 4;
            bih.biHeight = 4;
            bih.biPlanes = 1;
            bih.biBitCount = 32;
            DWORD px[16] = { 0 };
            CHECK(from_dib(&bih, px, &bmp) == 0 && bmp != NULL, "GdipCreateBitmapFromGdiDib valid");
            if (bmp && dispose) dispose(bmp);

            CHECK(from_dib((const BITMAPINFOHEADER *)noacc, px, &bmp) == 2 /* InvalidParameter */, "GdipCreateBitmapFromGdiDib(noaccess info)");
            CHECK(from_dib(&bih, noacc, &bmp) == 2, "GdipCreateBitmapFromGdiDib(noaccess bits)");
            CHECK(from_dib(&bih, px, (void **)noacc) == 2, "GdipCreateBitmapFromGdiDib(noaccess out)");

            /* Overflowing stride*h (wraps size_t on i386!) */
            BITMAPINFOHEADER ovf = bih;
            ovf.biWidth = 0x10000000;
            ovf.biHeight = 64;
            CHECK(from_dib(&ovf, px, &bmp) == 2, "GdipCreateBitmapFromGdiDib(overflow) rejects");

            if (stop) stop(tok);
        }
        FreeLibrary(gp);
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ---- 6. D2D1 lock-held guest pointer probes ---- */
static void test_d2d1_lock_probes(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "d2d1.dll loaded");
    if (!d2d) return;
    typedef HRESULT (WINAPI *pCreateFactory)(UINT32, const GUID *, const void *, void **);
    pCreateFactory cf = (pCreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    static const GUID IID_ID2D1Factory1_ = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
    void *fac = NULL;
    HRESULT hr = cf ? cf(1 /* MULTI_THREADED */, &IID_ID2D1Factory1_, NULL, &fac) : E_FAIL;
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(Factory1) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fac) {
        void **vt = *(void ***)fac;
        /* ID2D1Factory1::GetRegisteredEffects is slot 25, GetEffectProperties is slot 26 */
        typedef HRESULT (WINAPI *pGetReg)(void *, GUID *, UINT32, UINT32 *, UINT32 *);
        typedef HRESULT (WINAPI *pGetProps)(void *, const GUID *, void **);
        typedef ULONG (WINAPI *pRel)(void *);
        pGetReg GetReg = (pGetReg)vt[25];
        pGetProps GetProps = (pGetProps)vt[26];

        void *ro = alloc_ro_page_with_dword(0);
        void *noacc = alloc_noaccess_page();
        UINT32 ret = 0, reg = 0;
        CHECK(GetReg(fac, (GUID *)ro, 4, &ret, &reg) == E_INVALIDARG, "GetRegisteredEffects(ro out)");
        CHECK(GetReg(fac, NULL, 0, (UINT32 *)ro, &reg) == E_INVALIDARG, "GetRegisteredEffects(ro returned)");
        CHECK(GetReg(fac, NULL, 0, &ret, (UINT32 *)ro) == E_INVALIDARG, "GetRegisteredEffects(ro registered)");
        CHECK(GetReg(fac, NULL, 0, &ret, &reg) == S_OK && reg > 0, "GetRegisteredEffects valid reg=%u", reg);

        GUID fake = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
        CHECK(GetProps(fac, &fake, (void **)noacc) == E_POINTER, "GetEffectProperties(noaccess out)");

        /* Headless WIC render target -> ID2D1DeviceContext5: SVG start > v.size() & CustomEffect::GetValue(n=0 / fail) */
        HMODULE ole = LoadLibraryA("ole32.dll");
        if (ole) {
            typedef HRESULT (WINAPI *pCoInit)(void *, DWORD);
            typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
            typedef HRESULT (WINAPI *pQI)(void *, const GUID *, void **);
            pCoInit ci = (pCoInit)GetProcAddress(ole, "CoInitializeEx");
            pCoCreate cc = (pCoCreate)GetProcAddress(ole, "CoCreateInstance");
            if (ci) ci(NULL, 0);
            static const GUID CLSID_WIC_ = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
            static const GUID IID_WIC_   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
            static const GUID PF_PBGRA_  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
            static const GUID IID_DC5_   = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
            void *wf = NULL;
            if (cc && SUCCEEDED(cc(&CLSID_WIC_, NULL, 1, &IID_WIC_, &wf)) && wf) {
                void **wvt = *(void ***)wf;
                /* IWICImagingFactory::CreateBitmap is slot 17 */
                typedef HRESULT (WINAPI *pCreateBmp)(void *, UINT, UINT, const GUID *, UINT, void **);
                void *wb = NULL;
                if (SUCCEEDED(((pCreateBmp)wvt[17])(wf, 16, 16, &PF_PBGRA_, 2 /* WICBitmapCacheOnLoad */, &wb)) && wb) {
                    /* ID2D1Factory::CreateWicBitmapRenderTarget is slot 13 */
                    typedef HRESULT (WINAPI *pCreateWicRT)(void *, void *, const D2D1_RENDER_TARGET_PROPERTIES *, void **);
                    D2D1_RENDER_TARGET_PROPERTIES rp;
                    memset(&rp, 0, sizeof(rp));
                    rp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                    rp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                    void *rt = NULL;
                    if (SUCCEEDED(((pCreateWicRT)vt[13])(fac, wb, &rp, &rt)) && rt) {
                        void **rvt = *(void ***)rt;
                        void *dc5 = NULL;
                        if (SUCCEEDED(((pQI)rvt[0])(rt, &IID_DC5_, &dc5)) && dc5) {
                            void **dcvt = *(void ***)dc5;
                            int dc_base = (int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *));
                            /* 1) SVG: start > v.size() must return E_INVALIDARG (even when start + n > MAX_ITEMS) */
                            typedef HRESULT (WINAPI *pCreateSvg)(void *, void *, D2D1_SIZE_F, void **);
                            D2D1_SIZE_F vp = { 16.0f, 16.0f };
                            void *doc = NULL;
                            HRESULT shr = ((pCreateSvg)dcvt[dc_base + 23])(dc5, NULL, vp, &doc);
                            CHECK(SUCCEEDED(shr) && doc != NULL, "CreateSvgDocument headless hr=0x%lx", (unsigned long)shr);
                            if (SUCCEEDED(shr) && doc) {
                                void **svt = *(void ***)doc;
                                typedef HRESULT (WINAPI *pMakeArr)(void *, const void *, UINT32, void **);
                                typedef HRESULT (WINAPI *pMakePath)(void *, const FLOAT *, UINT32, const UINT32 *, UINT32, void **);
                                typedef HRESULT (WINAPI *pUpd)(void *, const void *, UINT32, UINT32);
                                struct { FLOAT v; UINT32 u; } dl = { 2.0f, 0 };
                                void *da = NULL, *pc = NULL, *pd = NULL;
                                if (SUCCEEDED(((pMakeArr)svt[12])(doc, NULL, 0, &da)) && da) {
                                    void **avt = *(void ***)da;
                                    CHECK(((pUpd)avt[7])(da, &dl, 1, 0x10000000u) == E_INVALIDARG, "SVG UpdateDashesL(start > size) E_INVALIDARG");
                                    CHECK(((pUpd)avt[7])(da, &dl, 1, 1) == E_INVALIDARG, "SVG UpdateDashesL(start=1 > 0) E_INVALIDARG");
                                    ((pRel)avt[2])(da);
                                }
                                D2D1_POINT_2F pt = { 1.0f, 2.0f };
                                if (SUCCEEDED(((pMakeArr)svt[13])(doc, NULL, 0, &pc)) && pc) {
                                    void **pvt = *(void ***)pc;
                                    CHECK(((pUpd)pvt[7])(pc, &pt, 1, 0x10000000u) == E_INVALIDARG, "SVG UpdatePoints(start > size) E_INVALIDARG");
                                    CHECK(((pUpd)pvt[7])(pc, &pt, 1, 1) == E_INVALIDARG, "SVG UpdatePoints(start=1 > 0) E_INVALIDARG");
                                    ((pRel)pvt[2])(pc);
                                }
                                UINT32 cmd = 0;
                                if (SUCCEEDED(((pMakePath)svt[14])(doc, NULL, 0, NULL, 0, &pd)) && pd) {
                                    void **pdt = *(void ***)pd;
                                    CHECK(((pUpd)pdt[11])(pd, &cmd, 1, 0x10000000u) == E_INVALIDARG, "SVG UpdateCommands(start > size) E_INVALIDARG");
                                    ((pRel)pdt[2])(pd);
                                }
                                ((pRel)svt[2])(doc);
                            }

                            /* 2) CustomEffect::GetValue(n=0) & failed GetValue must not clobber output buffer */
                            static const GUID CLSID_FX1377_ = { 0x1377a001, 0x1377, 0x4377, { 0x80, 0x01, 0x13, 0x77, 0x00, 0x00, 0x00, 0x01 } };
                            typedef HRESULT (WINAPI *pRegStr)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *);
                            typedef HRESULT (WINAPI *pUnreg)(void *, const GUID *);
                            typedef HRESULT (WINAPI *pCreateFx)(void *, const GUID *, void **);
                            typedef HRESULT (WINAPI *pGetVal)(void *, UINT32, UINT32, BYTE *, UINT32);
                            extern HRESULT WINAPI fx1377_factory(void **out);
                            static const WCHAR fx_xml[] =
                                L"<?xml version='1.0'?><Effect>"
                                L"<Property name='DisplayName' type='string' value='FX1377'/>"
                                L"<Property name='Author' type='string' value='TT'/>"
                                L"<Property name='Category' type='string' value='Test'/>"
                                L"<Property name='Description' type='string' value='Test'/>"
                                L"<Inputs/></Effect>";
                            HRESULT rhr = ((pRegStr)vt[23])(fac, &CLSID_FX1377_, fx_xml, NULL, 0, (void *)fx1377_factory);
                            CHECK(SUCCEEDED(rhr), "RegisterEffectFromString hr=0x%lx", (unsigned long)rhr);
                            if (SUCCEEDED(rhr)) {
                                int rt_base = (int)(sizeof(ID2D1RenderTargetVtbl) / sizeof(void *));
                                void *fx = NULL;
                                HRESULT fhr = ((pCreateFx)dcvt[rt_base + 6])(dc5, &CLSID_FX1377_, &fx);
                                CHECK(SUCCEEDED(fhr) && fx != NULL, "CreateEffect(custom) hr=0x%lx", (unsigned long)fhr);
                                if (SUCCEEDED(fhr) && fx) {
                                    void **fxvt = *(void ***)fx;
                                    /* ID2D1Properties::GetValue is slot 11 */
                                    BYTE dummy = 0xEE;
                                    HRESULT g0 = ((pGetVal)fxvt[11])(fx, 0x80000001u /* D2D1_PROPERTY_DISPLAYNAME */, 0, &dummy, 0);
                                    CHECK(g0 == (HRESULT)0x8007007Au /* D2DERR_INSUFFICIENT_BUFFER */ && dummy == 0xEE,
                                          "CustomEffect::GetValue(n=0) insufficient buffer hr=0x%lx", (unsigned long)g0);
                                    BYTE sent[4] = { 0x5A, 0xA5, 0x3C, 0xC3 };
                                    HRESULT gbad = ((pGetVal)fxvt[11])(fx, 0x8000FFFFu, 0, sent, 4);
                                    CHECK(gbad == (HRESULT)0x88990029u /* D2DERR_INVALID_PROPERTY */,
                                          "CustomEffect::GetValue(invalid prop) hr=0x%lx", (unsigned long)gbad);
                                    CHECK(sent[0] == 0x5A && sent[1] == 0xA5 && sent[2] == 0x3C && sent[3] == 0xC3,
                                          "CustomEffect::GetValue(invalid prop) did not clobber out buffer");
                                    ((pRel)fxvt[2])(fx);
                                }
                                ((pUnreg)vt[24])(fac, &CLSID_FX1377_);
                            }
                            ((pRel)dcvt[2])(dc5);
                        }
                        ((pRel)rvt[2])(rt);
                    }
                    void **bvt = *(void ***)wb;
                    ((pRel)bvt[2])(wb);
                }
                ((pRel)wvt[2])(wf);
            }
            FreeLibrary(ole);
        }
        VirtualFree(ro, 0, MEM_RELEASE);
        VirtualFree(noacc, 0, MEM_RELEASE);
        ((pRel)vt[2])(fac);
    }
    FreeLibrary(d2d);
}

/* Minimal ID2D1EffectImpl for CustomEffect::GetValue regression test */
typedef struct { void **vtbl; LONG refs; } Fx1377Impl;
static HRESULT WINAPI fx1377_qi(void *self, const GUID *iid, void **out)
{
    static const GUID IID_IUnk_ = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID IID_Impl_ = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
    if (!out) return E_POINTER;
    if (memcmp(iid, &IID_IUnk_, 16) == 0 || memcmp(iid, &IID_Impl_, 16) == 0) {
        InterlockedIncrement(&((Fx1377Impl *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fx1377_addref(void *self) { return (ULONG)InterlockedIncrement(&((Fx1377Impl *)self)->refs); }
static ULONG WINAPI fx1377_release(void *self)
{
    LONG r = InterlockedDecrement(&((Fx1377Impl *)self)->refs);
    if (r == 0) free(self);
    return (ULONG)r;
}
static HRESULT WINAPI fx1377_init(void *s, void *ctx, void *g) { (void)s; (void)ctx; (void)g; return S_OK; }
static HRESULT WINAPI fx1377_prep(void *s, UINT32 t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI fx1377_setg(void *s, void *g) { (void)s; (void)g; return S_OK; }
static void *fx1377_vtbl[6] = { (void *)fx1377_qi, (void *)fx1377_addref, (void *)fx1377_release,
                                (void *)fx1377_init, (void *)fx1377_prep, (void *)fx1377_setg };
HRESULT WINAPI fx1377_factory(void **out)
{
    Fx1377Impl *p = (Fx1377Impl *)malloc(sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->vtbl = fx1377_vtbl;
    p->refs = 1;
    *out = p;
    return S_OK;
}

/* ---- 7. DWrite, WIC, OLEAUT32, PropSys, ShellLink lock-held guest pointer probes ---- */
static void test_com_lock_probes(void)
{
    void *noacc = alloc_noaccess_page();
    void *ro = alloc_ro_page_with_dword(0);
    typedef ULONG (WINAPI *pRel)(void *);
    typedef HRESULT (WINAPI *pQI)(void *, const GUID *, void **);

    /* DWrite Typography::GetFontFeature & FontFallbackBuilder::CreateFontFallback */
    HMODULE dw = LoadLibraryA("dwrite.dll");
    if (dw) {
        typedef HRESULT (WINAPI *pDWCreate)(UINT32, const GUID *, void **);
        pDWCreate dwc = (pDWCreate)GetProcAddress(dw, "DWriteCreateFactory");
        static const GUID IID_IDWriteFactory2_ = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
        void *f = NULL;
        if (dwc && SUCCEEDED(dwc(0, &IID_IDWriteFactory2_, &f)) && f) {
            void **fvt = *(void ***)f;
            /* CreateTypography is slot 16 on IDWriteFactory; CreateFontFallbackBuilder is slot 27 on IDWriteFactory2 */
            typedef HRESULT (WINAPI *pCreateTypo)(void *, void **);
            typedef HRESULT (WINAPI *pCreateFBB)(void *, void **);
            void *typo = NULL;
            if (SUCCEEDED(((pCreateTypo)fvt[16])(f, &typo)) && typo) {
                void **tvt = *(void ***)typo;
                typedef HRESULT (WINAPI *pAddFeat)(void *, UINT64);
                typedef HRESULT (WINAPI *pGetFeat)(void *, UINT32, void *);
                ((pAddFeat)tvt[3])(typo, 0x000000016167696cULL);
                CHECK(((pGetFeat)tvt[5])(typo, 0, ro) == E_INVALIDARG, "DWrite Typography::GetFontFeature(ro)");
                UINT64 out_f = 0;
                CHECK(((pGetFeat)tvt[5])(typo, 0, &out_f) == S_OK && out_f == 0x000000016167696cULL, "DWrite Typography::GetFontFeature valid");
                ((pRel)tvt[2])(typo);
            }
            void *fbb = NULL;
            if (SUCCEEDED(((pCreateFBB)fvt[27])(f, &fbb)) && fbb) {
                void **bvt = *(void ***)fbb;
                typedef HRESULT (WINAPI *pCreateFF)(void *, void **);
                CHECK(((pCreateFF)bvt[5])(fbb, (void **)ro) == E_INVALIDARG, "DWrite FallbackBuilder::CreateFontFallback(ro)");
                ((pRel)bvt[2])(fbb);
            }
            ((pRel)fvt[2])(f);
        }
        FreeLibrary(dw);
    }

    /* OLEAUT32: ErrorInfo, OleFont FindConnectionPoint, OlePicture get_Attributes */
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    if (oa) {
        typedef HRESULT (WINAPI *pCreateEI)(void **);
        pCreateEI cei = (pCreateEI)GetProcAddress(oa, "CreateErrorInfo");
        void *cei_obj = NULL;
        if (cei && SUCCEEDED(cei(&cei_obj)) && cei_obj) {
            void **cvt = *(void ***)cei_obj;
            typedef HRESULT (WINAPI *pSetGuid)(void *, const GUID *);
            CHECK(((pSetGuid)cvt[3])(cei_obj, (const GUID *)noacc) == E_INVALIDARG, "ICreateErrorInfo::SetGUID(noaccess)");
            static const GUID IID_IErrorInfo_ = { 0x1cf2b120, 0x547d, 0x101b, { 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19 } };
            void *ei = NULL;
            if (SUCCEEDED(((pQI)cvt[0])(cei_obj, &IID_IErrorInfo_, &ei)) && ei) {
                void **evt = *(void ***)ei;
                typedef HRESULT (WINAPI *pGetGuid)(void *, GUID *);
                typedef HRESULT (WINAPI *pGetHelp)(void *, DWORD *);
                CHECK(((pGetGuid)evt[3])(ei, (GUID *)ro) == E_POINTER, "IErrorInfo::GetGUID(ro)");
                CHECK(((pGetHelp)evt[7])(ei, (DWORD *)ro) == E_POINTER, "IErrorInfo::GetHelpContext(ro)");
                ((pRel)evt[2])(ei);
            }
            ((pRel)cvt[2])(cei_obj);
        }

        typedef HRESULT (WINAPI *pOleCreateFont)(void *, const GUID *, void **);
        pOleCreateFont ocf = (pOleCreateFont)GetProcAddress(oa, "OleCreateFontIndirect");
        static const GUID IID_ICPC_ = { 0xb196b284, 0xbab4, 0x101a, { 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07 } };
        static const GUID IID_IFontEventsDisp_ = { 0x4ef6100a, 0xaf88, 0x11d0, { 0x98, 0x46, 0x00, 0xc0, 0x4f, 0xc2, 0x99, 0x93 } };
        void *cpc = NULL;
        if (ocf && SUCCEEDED(ocf(NULL, &IID_ICPC_, &cpc)) && cpc) {
            void **vt = *(void ***)cpc;
            typedef HRESULT (WINAPI *pFindCP)(void *, const GUID *, void **);
            void *cp = NULL;
            CHECK(((pFindCP)vt[4])(cpc, (const GUID *)noacc, &cp) == E_POINTER, "FontPoints::FindConnectionPoint(noaccess iid)");
            CHECK(((pFindCP)vt[4])(cpc, &IID_IFontEventsDisp_, (void **)ro) == E_POINTER, "FontPoints::FindConnectionPoint(ro cp)");
            ((pRel)vt[2])(cpc);
        }

        typedef HRESULT (WINAPI *pOleCreatePic)(void *, const GUID *, BOOL, void **);
        pOleCreatePic ocp = (pOleCreatePic)GetProcAddress(oa, "OleCreatePictureIndirect");
        static const GUID IID_IPicture_ = { 0x7bf80980, 0xbf32, 0x101a, { 0x8b, 0xbb, 0x00, 0xaa, 0x00, 0x30, 0x0c, 0xab } };
        void *pic = NULL;
        if (ocp && SUCCEEDED(ocp(NULL, &IID_IPicture_, FALSE, &pic)) && pic) {
            void **vt = *(void ***)pic;
            typedef HRESULT (WINAPI *pGetAttr)(void *, DWORD *);
            CHECK(((pGetAttr)vt[16])(pic, (DWORD *)ro) == E_POINTER, "IPicture::get_Attributes(ro)");
            DWORD attr = 99;
            CHECK(((pGetAttr)vt[16])(pic, &attr) == S_OK && attr == 0, "IPicture::get_Attributes valid");
            ((pRel)vt[2])(pic);
        }
        FreeLibrary(oa);
    }

    /* PropSys: PSCreateMemoryPropertyStore */
    HMODULE ps = LoadLibraryA("propsys.dll");
    if (ps) {
        typedef HRESULT (WINAPI *pPSCreate)(const GUID *, void **);
        pPSCreate psc = (pPSCreate)GetProcAddress(ps, "PSCreateMemoryPropertyStore");
        static const GUID IID_IPropertyStore_ = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
        void *store = NULL;
        if (psc && SUCCEEDED(psc(&IID_IPropertyStore_, &store)) && store) {
            void **vt = *(void ***)store;
            typedef HRESULT (WINAPI *pGetAt)(void *, DWORD, void *);
            typedef HRESULT (WINAPI *pGetVal)(void *, const void *, void *);
            typedef HRESULT (WINAPI *pSetVal)(void *, const void *, const void *);
            CHECK(((pGetAt)vt[4])(store, 0, ro) == E_POINTER, "PropertyStore::GetAt(ro)");
            CHECK(((pGetVal)vt[5])(store, noacc, ro) == E_POINTER, "PropertyStore::GetValue(noaccess/ro)");
            CHECK(((pSetVal)vt[6])(store, noacc, noacc) == E_POINTER, "PropertyStore::SetValue(noaccess)");
            ((pRel)vt[2])(store);
        }
        FreeLibrary(ps);
    }

    /* ShellLink: CoCreateInstance(CLSID_ShellLink) */
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *pCoInit)(void *, DWORD);
        typedef HRESULT (WINAPI *pCoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
        pCoInit ci = (pCoInit)GetProcAddress(ole, "CoInitializeEx");
        pCoCreate cc = (pCoCreate)GetProcAddress(ole, "CoCreateInstance");
        if (ci) ci(NULL, 0);
        static const GUID CLSID_ShellLink_ = { 0x00021401, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID IID_IShellLinkW_ = { 0x000214f9, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        void *sl = NULL;
        if (cc && SUCCEEDED(cc(&CLSID_ShellLink_, NULL, 1, &IID_IShellLinkW_, &sl)) && sl) {
            void **vt = *(void ***)sl;
            typedef HRESULT (WINAPI *pGetPath)(void *, WCHAR *, int, void *, DWORD);
            typedef HRESULT (WINAPI *pGetIDList)(void *, void **);
            typedef HRESULT (WINAPI *pGetDesc)(void *, WCHAR *, int);
            typedef HRESULT (WINAPI *pSetDesc)(void *, const WCHAR *);
            typedef HRESULT (WINAPI *pGetIcon)(void *, WCHAR *, int, int *);
            CHECK(((pSetDesc)vt[7])(sl, L"hello-1377") == S_OK, "IShellLinkW::SetDescription");
            CHECK(((pGetPath)vt[3])(sl, (WCHAR *)ro, 32, NULL, 0) == E_INVALIDARG, "IShellLinkW::GetPath(ro)");
            CHECK(((pGetIDList)vt[4])(sl, (void **)ro) == E_INVALIDARG, "IShellLinkW::GetIDList(ro)");
            CHECK(((pGetDesc)vt[6])(sl, (WCHAR *)ro, 32) == E_INVALIDARG, "IShellLinkW::GetDescription(ro)");
            CHECK(((pGetIcon)vt[16])(sl, (WCHAR *)ro, 32, (int *)ro) == E_INVALIDARG, "IShellLinkW::GetIconLocation(ro)");
            WCHAR dbuf[32] = { 0 };
            CHECK(((pGetDesc)vt[6])(sl, dbuf, 32) == S_OK && wcscmp(dbuf, L"hello-1377") == 0, "IShellLinkW::GetDescription valid");
            ((pRel)vt[2])(sl);
        }
        FreeLibrary(ole);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ---- 8. LZExpand, SetupAPI, ATL, MSCMS, NetBIOS ---- */
static void test_misc_siblings(void)
{
    void *noacc = alloc_noaccess_page();
    void *ro = alloc_ro_page_with_dword(0);

    /* LZRead: invalid handle precedence + RO buffer + chunked read > 8192 bytes */
    HMODULE lz = LoadLibraryA("lz32.dll");
    if (lz) {
        typedef int (WINAPI *pLZRead)(int, char *, int);
        typedef int (WINAPI *pLZOpenA)(char *, OFSTRUCT *, WORD);
        typedef void (WINAPI *pLZClose)(int);
        pLZRead lz_read = (pLZRead)GetProcAddress(lz, "LZRead");
        pLZOpenA lz_open = (pLZOpenA)GetProcAddress(lz, "LZOpenFileA");
        pLZClose lz_close = (pLZClose)GetProcAddress(lz, "LZClose");
        CHECK(lz_read != NULL, "LZRead export");
        if (lz_read) {
            CHECK(lz_read(-1, NULL, 10) == -1 /* LZERROR_BADINHANDLE */, "LZRead(-1, NULL, 10) == LZERROR_BADINHANDLE");
            int r = lz_read(0, (char *)ro, 16);
            CHECK(r == -7 /* LZERROR_BADVALUE */, "LZRead(ro) got %d", r);
            if (lz_open && lz_close) {
                char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
                if (GetTempPathA(MAX_PATH, tmpdir) && GetTempFileNameA(tmpdir, "lz7", 0, tmpfile)) {
                    HANDLE hf = CreateFileA(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        enum { BIG_N = 20000 };
                        BYTE *src = (BYTE *)malloc(BIG_N);
                        BYTE *dst = (BYTE *)calloc(1, BIG_N);
                        if (src && dst) {
                            for (int i = 0; i < BIG_N; i++) src[i] = (BYTE)((i * 37 + 11) & 0xFF);
                            DWORD wr = 0;
                            WriteFile(hf, src, BIG_N, &wr, NULL);
                            CloseHandle(hf);
                            OFSTRUCT ofs;
                            memset(&ofs, 0, sizeof(ofs));
                            int lh = lz_open(tmpfile, &ofs, OF_READ);
                            CHECK(lh >= 0, "LZOpenFileA lh=%d", lh);
                            if (lh >= 0) {
                                int got = lz_read(lh, (char *)dst, BIG_N);
                                CHECK(got == BIG_N && memcmp(src, dst, BIG_N) == 0, "LZRead chunked 20000 bytes got=%d", got);
                                lz_close(lh);
                            }
                        } else {
                            CloseHandle(hf);
                        }
                        free(src);
                        free(dst);
                    }
                    DeleteFileA(tmpfile);
                }
            }
        }
        FreeLibrary(lz);
    }

    /* SetupDefaultQueueCallbackA/W SPFILENOTIFY_NEEDMEDIA with NULL & unmapped SourcePath */
    HMODULE sa = LoadLibraryA("setupapi.dll");
    if (sa) {
        typedef UINT (WINAPI *pDefCb)(void *, UINT, UINT_PTR, UINT_PTR);
        pDefCb cbA = (pDefCb)GetProcAddress(sa, "SetupDefaultQueueCallbackA");
        pDefCb cbW = (pDefCb)GetProcAddress(sa, "SetupDefaultQueueCallbackW");
        CHECK(cbA != NULL && cbW != NULL, "SetupDefaultQueueCallbackA/W exports");
        if (cbA) {
            CHECK(cbA(NULL, 14 /* SPFILENOTIFY_NEEDMEDIA */, 0, 0) == 1 /* FILEOP_DOIT */,
                  "SetupDefaultQueueCallbackA(NEEDMEDIA, NULL, NULL)");
            struct { const char *res, *tag, *desc, *src, *file; DWORD f; } m = { NULL, NULL, NULL, NULL, NULL, 0 };
            char out[MAX_PATH] = "orig";
            CHECK(cbA(NULL, 14, (UINT_PTR)&m, (UINT_PTR)out) == 1,
                  "SetupDefaultQueueCallbackA(NEEDMEDIA, SourcePath=NULL)");
        }
        if (cbW) {
            struct { const WCHAR *res, *tag, *desc, *src, *file; DWORD f; } mw = { NULL, NULL, NULL, (const WCHAR *)noacc, NULL, 0 };
            WCHAR wout[MAX_PATH] = L"keep";
            CHECK(cbW(NULL, 14, (UINT_PTR)&mw, (UINT_PTR)wout) == 1 && wcscmp(wout, L"keep") == 0,
                  "SetupDefaultQueueCallbackW(NEEDMEDIA, SourcePath=noaccess)");
            mw.src = NULL;
            CHECK(cbW(NULL, 14, (UINT_PTR)&mw, (UINT_PTR)wout) == 1 && wout[0] == 0,
                  "SetupDefaultQueueCallbackW(NEEDMEDIA, SourcePath=NULL)");
        }
        FreeLibrary(sa);
    }

    /* AtlCreateTargetDC with invalid/undersized tdSize */
    HMODULE atl = LoadLibraryA("atl.dll");
    if (atl) {
        typedef HDC (WINAPI *pAtlDC)(HDC, const void *);
        pAtlDC adc = (pAtlDC)GetProcAddress(atl, "AtlCreateTargetDC");
        if (adc) {
            struct { DWORD tdSize; WORD drv, dev, prt, dm; BYTE data[4]; } td = { 4, 0, 0, 0, 0, { 0 } };
            CHECK(adc(NULL, &td) == NULL, "AtlCreateTargetDC(small tdSize) returns NULL");
            CHECK(adc(NULL, noacc) == NULL, "AtlCreateTargetDC(noaccess) returns NULL");
        }
        FreeLibrary(atl);
    }

    /* OpenColorProfileW with unmapped PROFILE_FILENAME and bad PROFILE_MEMBUFFER */
    HMODULE cms = LoadLibraryA("mscms.dll");
    if (cms) {
        typedef HANDLE (WINAPI *pOpenProf)(const void *, DWORD, DWORD, DWORD);
        pOpenProf op = (pOpenProf)GetProcAddress(cms, "OpenColorProfileW");
        if (op) {
            struct { DWORD dwType; void *pProfileData; DWORD cbDataSize; } pr;
            pr.dwType = 1 /* PROFILE_FILENAME */;
            pr.pProfileData = noacc;
            pr.cbDataSize = 16;
            SetLastError(0);
            CHECK(op(&pr, 1, 1, 3) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "OpenColorProfileW(PROFILE_FILENAME noaccess)");
            pr.dwType = 2 /* PROFILE_MEMBUFFER */;
            pr.pProfileData = noacc;
            pr.cbDataSize = 256;
            CHECK(op(&pr, 1, 1, 3) == NULL, "OpenColorProfileW(PROFILE_MEMBUFFER noaccess)");
        }
        FreeLibrary(cms);
    }

    /* Netbios NCBENUM with RO buffer -> NRC_BADDR (0x13) and valid buffer -> NRC_GOODRET (0) */
    HMODULE net = LoadLibraryA("netapi32.dll");
    if (net) {
        typedef UCHAR (WINAPI *pNetbios)(void *);
        pNetbios nb = (pNetbios)GetProcAddress(net, "Netbios");
        if (nb) {
            typedef struct {
                UCHAR ncb_command, ncb_retcode, ncb_lsn, ncb_num;
                BYTE *ncb_buffer;
                WORD ncb_length;
                UCHAR ncb_callname[16], ncb_name[16];
                UCHAR ncb_rto, ncb_sto;
                void (WINAPI *ncb_post)(void *);
                UCHAR ncb_lana_num, ncb_cmd_cplt;
                UCHAR ncb_reserve[10];
                HANDLE ncb_event;
            } NCB_T_;
            NCB_T_ ncb;
            memset(&ncb, 0, sizeof(ncb));
            ncb.ncb_command = 0x37 /* NCBENUM */;
            ncb.ncb_buffer = (BYTE *)ro;
            ncb.ncb_length = 256;
            CHECK(nb(&ncb) == 0x07 /* NRC_BADDR */, "Netbios(NCBENUM, ro) -> NRC_BADDR");
            BYTE lbuf[256] = { 0 };
            ncb.ncb_buffer = lbuf;
            ncb.ncb_length = sizeof(lbuf);
            CHECK(nb(&ncb) == 0, "Netbios(NCBENUM, valid) -> NRC_GOODRET");
        }
        FreeLibrary(net);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ---- 9. PDH System Up Time / Process Elapsed Time, MSVCRT clock(), Shell32 live TEB->Peb AppUserModelID ---- */
static void test_clocks_and_shell_peb(void)
{
    /* HKEY_PERFORMANCE_DATA query for System(2) and Process(230) */
    DWORD sz = 262144;
    BYTE *buf = (BYTE *)malloc(sz);
    if (buf) {
        DWORD type = 0;
        LONG rc = RegQueryValueExW(HKEY_PERFORMANCE_DATA, L"2 230", NULL, &type, buf, &sz);
        CHECK(rc == ERROR_SUCCESS && sz > 64, "RegQueryValueExW(HKEY_PERFORMANCE_DATA, '2 230') rc=%ld sz=%lu", rc, (unsigned long)sz);
        free(buf);
    }

    /* msvcrt clock(): non-negative and monotonic */
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    if (crt) {
        typedef int (__cdecl *pClock)(void);
        pClock clk = (pClock)GetProcAddress(crt, "clock");
        if (clk) {
            int c0 = clk();
            Sleep(25);
            int c1 = clk();
            CHECK(c0 >= 0 && c1 >= c0, "msvcrt clock() monotonic: c0=%d c1=%d", c0, c1);
        }
        FreeLibrary(crt);
    }

    /* Shell32 Set/GetCurrentProcessExplicitAppUserModelID */
    HMODULE sh = LoadLibraryA("shell32.dll");
    if (sh) {
        typedef HRESULT (WINAPI *pSetId)(const WCHAR *);
        typedef HRESULT (WINAPI *pGetId)(WCHAR **);
        pSetId set_id = (pSetId)GetProcAddress(sh, "SetCurrentProcessExplicitAppUserModelID");
        pGetId get_id = (pGetId)GetProcAddress(sh, "GetCurrentProcessExplicitAppUserModelID");
        if (set_id && get_id) {
            CHECK(set_id(L"Titania.Wave1377.Test") == S_OK, "SetCurrentProcessExplicitAppUserModelID");
            WCHAR *got = NULL;
            CHECK(get_id(&got) == S_OK && got && wcscmp(got, L"Titania.Wave1377.Test") == 0,
                  "GetCurrentProcessExplicitAppUserModelID roundtrip");
            if (got) {
                HMODULE ole = LoadLibraryA("ole32.dll");
                if (ole) {
                    typedef void (WINAPI *pFree)(void *);
                    pFree cf = (pFree)GetProcAddress(ole, "CoTaskMemFree");
                    if (cf) cf(got);
                    FreeLibrary(ole);
                }
            }
        }
        FreeLibrary(sh);
    }
}

int main(void)
{
    test_d3dkmt();
    test_cursoricon_toctou();
    test_dinput_toctou();
    test_ole_menu_descriptor();
    test_gdi_metafile_gdiplus();
    test_d2d1_lock_probes();
    test_com_lock_probes();
    test_misc_siblings();
    test_clocks_and_shell_peb();

    if (g_failures == 0) {
        printf("WAVE_1377_GFX_COM_OLE_GDI OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1377_GFX_COM_OLE_GDI FAILED (%d failures)\n", g_failures);
    return 1;
}
