/* Regression test for Push-185 golden reds + Sweep 143/145 tail + SIB-VK-32-PNEXT-CYCLE:
 *   1. user32_display.cpp: lock-free get_dc_dpi_step() / set_dc_dpi_step() snapshot + concurrent readers
 *   2. user32_display.cpp (S145-OPEN-12): EnumDisplayDevicesW/A cb==0 returns TRUE (LastError preserved, 0 bytes written)
 *   3. crypt32.cpp (S145-OPEN-11): CertCreateCertificateContext/CRLContext truncated indefinite DER -> CRYPT_E_ASN1_BADTAG
 *   4. shlwapi.cpp (S145-OPEN-9): SHCreateMemStream LockRegion/UnlockRegion -> E_NOTIMPL vs CreateStreamOnHGlobal STG_E_INVALIDFUNCTION
 *   5. user32_geom.cpp (S143-OPEN-12): SetFocus on disabled window / disabled ancestor -> NULL + ERROR_INVALID_PARAMETER (87)
 *   6. vulkan32.h (SIB-VK-32-PNEXT-CYCLE): Floyd cycle guard on 32-bit/64-bit Vulkan pNext chains */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fail++; \
        printf("FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ---- 1. Lock-free get_dc_dpi_step / set_dc_dpi_step & concurrent readers ---- */
typedef struct {
    UINT32 type;
    UINT32 size;
    LUID adapterId;
    UINT32 id;
} DC_HDR_T;

typedef struct {
    DC_HDR_T header;
    INT32 minScaleRel;
    INT32 curScaleRel;
    INT32 maxScaleRel;
} DC_GET_DPI_T;

typedef struct {
    DC_HDR_T header;
    INT32 scaleRel;
} DC_SET_DPI_T;

static volatile LONG g_dpi_stop;
static DWORD WINAPI dpi_reader_thread(void *arg)
{
    (void)arg;
    HMONITOR m = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    while (!InterlockedCompareExchange(&g_dpi_stop, 0, 0)) {
        MONITORINFO mi = { sizeof mi };
        if (GetSystemMetrics(SM_CXSCREEN) <= 0) InterlockedIncrement((volatile LONG *)&g_fail);
        if (m && !GetMonitorInfoW(m, &mi)) InterlockedIncrement((volatile LONG *)&g_fail);
        if (MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY) == NULL)
            InterlockedIncrement((volatile LONG *)&g_fail);
    }
    return 0;
}

static void test_display_dpi_and_enum_cb0(void)
{
    /* S145-OPEN-12: EnumDisplayDevicesW & EnumDisplayDevicesA with cb == 0 */
    {
        DISPLAY_DEVICEW ddw;
        memset(&ddw, 0xA5, sizeof ddw);
        ddw.cb = 0;
        SetLastError(0x13572468u);
        BOOL ok = EnumDisplayDevicesW(NULL, 0, &ddw, 0);
        DWORD le = GetLastError();
        CHECK(ok == TRUE, "EnumDisplayDevicesW(cb=0) ok=%d", (int)ok);
        CHECK(le == 0x13572468u, "EnumDisplayDevicesW(cb=0) gle=%#lx", (unsigned long)le);
        CHECK(ddw.DeviceName[0] == 0xA5A5, "EnumDisplayDevicesW(cb=0) must not write past cb (got %#x)", (unsigned)ddw.DeviceName[0]);

        SetLastError(0x13572468u);
        ok = EnumDisplayDevicesW(NULL, 999, &ddw, 0);
        le = GetLastError();
        CHECK(ok == FALSE && le == 0x13572468u, "EnumDisplayDevicesW(cb=0, oob) ok=%d gle=%#lx", (int)ok, (unsigned long)le);

        SetLastError(0x13572468u);
        ok = EnumDisplayDevicesW(L"\\\\.\\DISPLAY1", 0, &ddw, 0);
        le = GetLastError();
        CHECK(ok == TRUE && le == 0x13572468u, "EnumDisplayDevicesW(DISPLAY1, cb=0) ok=%d gle=%#lx", (int)ok, (unsigned long)le);

        /* Sibling: EnumDisplayDevicesA with cb == 0 */
        DISPLAY_DEVICEA dda;
        memset(&dda, 0x5A, sizeof dda);
        dda.cb = 0;
        SetLastError(0x13572468u);
        ok = EnumDisplayDevicesA(NULL, 0, &dda, 0);
        le = GetLastError();
        CHECK(ok == TRUE && le == 0x13572468u, "EnumDisplayDevicesA(cb=0) ok=%d gle=%#lx", (int)ok, (unsigned long)le);
        CHECK((unsigned char)dda.DeviceName[0] == 0x5A, "EnumDisplayDevicesA(cb=0) must not write past cb");

        SetLastError(0x13572468u);
        ok = EnumDisplayDevicesA(NULL, 999, &dda, 0);
        le = GetLastError();
        CHECK(ok == FALSE && le == 0x13572468u, "EnumDisplayDevicesA(cb=0, oob) ok=%d gle=%#lx", (int)ok, (unsigned long)le);

        /* S146-OPEN-11: cb=4, cb=8, cb=sizeof-1 succeed with LastError preserved and bytes past cb untouched */
        memset(&ddw, 0xA5, sizeof ddw);
        ddw.cb = 4;
        SetLastError(0x13572468u);
        CHECK(EnumDisplayDevicesW(NULL, 0, &ddw, 0) == TRUE && GetLastError() == 0x13572468u && ddw.DeviceName[0] == 0xA5A5,
              "EnumDisplayDevicesW(cb=4)");
        memset(&dda, 0x5A, sizeof dda);
        dda.cb = 4;
        SetLastError(0x13572468u);
        CHECK(EnumDisplayDevicesA(NULL, 0, &dda, 0) == TRUE && GetLastError() == 0x13572468u && (unsigned char)dda.DeviceName[0] == 0x5A,
              "EnumDisplayDevicesA(cb=4)");
        memset(&dda, 0x5A, sizeof dda);
        dda.cb = 8;
        SetLastError(0x13572468u);
        CHECK(EnumDisplayDevicesA(NULL, 0, &dda, 0) == TRUE && GetLastError() == 0x13572468u &&
              dda.DeviceName[0] == '\\' && (unsigned char)dda.DeviceName[4] == 0x5A,
              "EnumDisplayDevicesA(cb=8)");
        memset(&dda, 0x5A, sizeof dda);
        dda.cb = sizeof(dda) - 1;
        SetLastError(0x13572468u);
        CHECK(EnumDisplayDevicesA(NULL, 0, &dda, 0) == TRUE && GetLastError() == 0x13572468u &&
              (unsigned char)((const BYTE *)&dda)[sizeof(dda) - 1] == 0x5A,
              "EnumDisplayDevicesA(cb=sizeof-1)");

        /* Read-only page containing DWORD cb = 0 or cb = 4 must succeed without writing */
        DWORD *ro = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc ro");
        if (ro) {
            DWORD oldp = 0;
            ro[0] = 0;
            ro[1] = 4;
            CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");
            SetLastError(0x13572468u);
            CHECK(EnumDisplayDevicesW(NULL, 0, (DISPLAY_DEVICEW *)ro, 0) == TRUE && GetLastError() == 0x13572468u,
                  "EnumDisplayDevicesW(ro cb=0)");
            CHECK(EnumDisplayDevicesA(NULL, 0, (DISPLAY_DEVICEA *)ro, 0) == TRUE && GetLastError() == 0x13572468u,
                  "EnumDisplayDevicesA(ro cb=0)");
            CHECK(EnumDisplayDevicesW(NULL, 0, (DISPLAY_DEVICEW *)(ro + 1), 0) == TRUE && GetLastError() == 0x13572468u,
                  "EnumDisplayDevicesW(ro cb=4)");
            CHECK(EnumDisplayDevicesA(NULL, 0, (DISPLAY_DEVICEA *)(ro + 1), 0) == TRUE && GetLastError() == 0x13572468u,
                  "EnumDisplayDevicesA(ro cb=4)");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    /* DisplayConfig DPI step roundtrip + concurrent lock-free readers */
    {
        UINT32 npaths = 0, nmodes = 0;
        if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &npaths, &nmodes) == ERROR_SUCCESS && npaths > 0) {
            DISPLAYCONFIG_PATH_INFO *paths = (DISPLAYCONFIG_PATH_INFO *)calloc(npaths, sizeof *paths);
            DISPLAYCONFIG_MODE_INFO *modes = (DISPLAYCONFIG_MODE_INFO *)calloc(nmodes ? nmodes : 1, sizeof *modes);
            if (paths && modes &&
                QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &npaths, paths, &nmodes, modes, NULL) == ERROR_SUCCESS && npaths > 0) {
                LUID luid = paths[0].sourceInfo.adapterId;
                UINT32 sid = paths[0].sourceInfo.id;
                DC_GET_DPI_T gd = { { (UINT32)-3, sizeof gd, luid, sid }, 0, 0, 0 };
                LONG rc = DisplayConfigGetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)&gd);
                CHECK(rc == ERROR_SUCCESS, "DisplayConfigGetDeviceInfo(-3) rc=%ld", rc);
                if (rc == ERROR_SUCCESS && gd.maxScaleRel > 0) {
                    g_dpi_stop = 0;
                    HANDLE th = CreateThread(NULL, 0, dpi_reader_thread, NULL, 0, NULL);
                    DC_SET_DPI_T sd = { { (UINT32)-4, sizeof sd, luid, sid }, 1 };
                    for (int k = 0; k < 20; k++) {
                        sd.scaleRel = (k & 1) ? 1 : 0;
                        CHECK(DisplayConfigSetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)&sd) == ERROR_SUCCESS,
                              "DisplayConfigSetDeviceInfo step=%ld", (long)sd.scaleRel);
                        DC_GET_DPI_T gd2 = { { (UINT32)-3, sizeof gd2, luid, sid }, 0, 0, 0 };
                        CHECK(DisplayConfigGetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)&gd2) == ERROR_SUCCESS &&
                              gd2.curScaleRel == sd.scaleRel,
                              "DPI step roundtrip cur=%ld want=%ld", (long)gd2.curScaleRel, (long)sd.scaleRel);
                    }
                    sd.scaleRel = 0;
                    DisplayConfigSetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)&sd);
                    InterlockedExchange(&g_dpi_stop, 1);
                    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                }
            }
            free(paths);
            free(modes);
        }
    }
}

/* ---- 2. S145-OPEN-11: crypt32 truncated indefinite DER ---- */
static void test_crypt32_indefinite_der(void)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibraryA(crypt32.dll)");
    if (!c32) return;
    typedef PCCERT_CONTEXT (WINAPI *pfn_cert)(DWORD, const BYTE *, DWORD);
    typedef PCCRL_CONTEXT (WINAPI *pfn_crl)(DWORD, const BYTE *, DWORD);
    pfn_cert create_cert = (pfn_cert)(void *)GetProcAddress(c32, "CertCreateCertificateContext");
    pfn_crl create_crl = (pfn_crl)(void *)GetProcAddress(c32, "CertCreateCRLContext");
    CHECK(create_cert && create_crl, "crypt32 exports");
    if (!create_cert || !create_crl) return;

    /* Exact S145-WO-28 vector: indefinite SEQUENCE with bad inner tag 0x01 -> CRYPT_E_ASN1_BADTAG (0x8009310B) */
    static const BYTE bad_indef[4] = { 0x30, 0x80, 0x01, 0x02 };
    SetLastError(0);
    CHECK(create_cert(X509_ASN_ENCODING, bad_indef, sizeof bad_indef) == NULL &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_BADTAG,
          "cert bad_indef gle=%#lx want=%#lx", (unsigned long)GetLastError(), (unsigned long)CRYPT_E_ASN1_BADTAG);
    SetLastError(0);
    CHECK(create_crl(X509_ASN_ENCODING, bad_indef, sizeof bad_indef) == NULL &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_BADTAG,
          "crl bad_indef gle=%#lx want=%#lx", (unsigned long)GetLastError(), (unsigned long)CRYPT_E_ASN1_BADTAG);

    /* Empty indefinite SEQUENCE { 30 80 00 00 } -> CRYPT_E_ASN1_EOD (0x80093102) */
    static const BYTE empty_indef[4] = { 0x30, 0x80, 0x00, 0x00 };
    SetLastError(0);
    CHECK(create_cert(X509_ASN_ENCODING, empty_indef, sizeof empty_indef) == NULL &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_EOD,
          "cert empty_indef gle=%#lx want=%#lx", (unsigned long)GetLastError(), (unsigned long)CRYPT_E_ASN1_EOD);

    /* Indefinite SEQUENCE with valid inner 0x30 tag but truncated -> CRYPT_E_ASN1_EOD */
    static const BYTE trunc_seq[4] = { 0x30, 0x80, 0x30, 0x02 };
    SetLastError(0);
    CHECK(create_cert(X509_ASN_ENCODING, trunc_seq, sizeof trunc_seq) == NULL &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_EOD,
          "cert trunc_seq gle=%#lx want=%#lx", (unsigned long)GetLastError(), (unsigned long)CRYPT_E_ASN1_EOD);

    /* 2-byte truncated indefinite header { 30 80 } -> CRYPT_E_ASN1_EOD */
    static const BYTE hdr_only[2] = { 0x30, 0x80 };
    SetLastError(0);
    CHECK(create_cert(X509_ASN_ENCODING, hdr_only, sizeof hdr_only) == NULL &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_EOD,
          "cert hdr_only gle=%#lx want=%#lx", (unsigned long)GetLastError(), (unsigned long)CRYPT_E_ASN1_EOD);

    /* Broken EOC { 30 80 00 01 } -> CRYPT_E_ASN1_CORRUPT (0x80093103) */
    static const BYTE bad_eoc[4] = { 0x30, 0x80, 0x00, 0x01 };
    SetLastError(0);
    CHECK(create_cert(X509_ASN_ENCODING, bad_eoc, sizeof bad_eoc) == NULL &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_CORRUPT,
          "cert bad_eoc gle=%#lx want=%#lx", (unsigned long)GetLastError(), (unsigned long)CRYPT_E_ASN1_CORRUPT);
}

/* ---- 3. S145-OPEN-9: SHCreateMemStream vs CreateStreamOnHGlobal LockRegion/UnlockRegion ---- */
static void test_shlwapi_memstream_lock(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(shl && ole, "LoadLibrary shlwapi/ole32");
    if (!shl || !ole) return;
    typedef IStream *(WINAPI *pfn_memstm)(const BYTE *, UINT);
    typedef HRESULT (WINAPI *pfn_hgstm)(HGLOBAL, BOOL, LPSTREAM *);
    pfn_memstm pSHCreateMemStream = (pfn_memstm)(void *)GetProcAddress(shl, "SHCreateMemStream");
    pfn_hgstm pCreateStreamOnHGlobal = (pfn_hgstm)(void *)GetProcAddress(ole, "CreateStreamOnHGlobal");
    CHECK(pSHCreateMemStream && pCreateStreamOnHGlobal, "stream factory exports");
    if (!pSHCreateMemStream || !pCreateStreamOnHGlobal) return;

    ULARGE_INTEGER off = { .QuadPart = 0 }, cb = { .QuadPart = 4 };
    static const BYTE init[6] = "hello";
    IStream *ms = pSHCreateMemStream(init, 6);
    CHECK(ms != NULL, "SHCreateMemStream");
    if (ms) {
        CHECK(IStream_Commit(ms, STGC_DEFAULT) == S_OK, "MemStream Commit");
        CHECK(IStream_Revert(ms) == E_NOTIMPL, "MemStream Revert");
        CHECK(IStream_LockRegion(ms, off, cb, LOCK_EXCLUSIVE) == E_NOTIMPL,
              "MemStream LockRegion hr=%#lx", (unsigned long)IStream_LockRegion(ms, off, cb, LOCK_EXCLUSIVE));
        CHECK(IStream_UnlockRegion(ms, off, cb, LOCK_EXCLUSIVE) == E_NOTIMPL,
              "MemStream UnlockRegion hr=%#lx", (unsigned long)IStream_UnlockRegion(ms, off, cb, LOCK_EXCLUSIVE));
        IStream_Release(ms);
    }

    IStream *hs = NULL;
    CHECK(pCreateStreamOnHGlobal(NULL, TRUE, &hs) == S_OK && hs != NULL, "CreateStreamOnHGlobal");
    if (hs) {
        CHECK(IStream_Commit(hs, STGC_DEFAULT) == S_OK, "HGlobalStream Commit");
        CHECK(IStream_Revert(hs) == S_OK, "HGlobalStream Revert");
        CHECK(IStream_LockRegion(hs, off, cb, LOCK_EXCLUSIVE) == STG_E_INVALIDFUNCTION,
              "HGlobalStream LockRegion hr=%#lx", (unsigned long)IStream_LockRegion(hs, off, cb, LOCK_EXCLUSIVE));
        CHECK(IStream_UnlockRegion(hs, off, cb, LOCK_EXCLUSIVE) == STG_E_INVALIDFUNCTION,
              "HGlobalStream UnlockRegion hr=%#lx", (unsigned long)IStream_UnlockRegion(hs, off, cb, LOCK_EXCLUSIVE));
        IStream_Release(hs);
    }
}

/* ---- 4. S143-OPEN-12: SetFocus on disabled window & disabled ancestor ---- */
static void test_setfocus_disabled(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S145SetFocusDisCls";
    RegisterClassW(&wc);

    HWND dis = CreateWindowExW(0, wc.lpszClassName, L"dis", WS_OVERLAPPEDWINDOW | WS_DISABLED,
                               10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(dis != NULL, "CreateWindowExW disabled");
    if (dis) {
        SetLastError(0x13572468u);
        HWND prev = SetFocus(dis);
        DWORD le = GetLastError();
        CHECK(prev == NULL && le == ERROR_INVALID_PARAMETER,
              "SetFocus(WS_DISABLED) prev=%p gle=%lu (want NULL/87)", (void *)prev, (unsigned long)le);

        /* Enabled child of disabled parent must also fail with ERROR_INVALID_PARAMETER */
        HWND child = CreateWindowExW(0, wc.lpszClassName, L"ch", WS_CHILD | WS_VISIBLE,
                                     0, 0, 50, 30, dis, NULL, wc.hInstance, NULL);
        CHECK(child != NULL, "CreateWindowExW child");
        if (child) {
            SetLastError(0x13572468u);
            prev = SetFocus(child);
            le = GetLastError();
            CHECK(prev == NULL && le == ERROR_INVALID_PARAMETER,
                  "SetFocus(child of disabled) prev=%p gle=%lu (want NULL/87)", (void *)prev, (unsigned long)le);
            DestroyWindow(child);
        }
        DestroyWindow(dis);
    }

    /* SetFocus(bad) -> 1400; SetFocus(NULL) -> kept */
    SetLastError(0x13572468u);
    CHECK(SetFocus((HWND)(ULONG_PTR)0xDEAD1234u) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "SetFocus(bad) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0x13572468u);
    SetFocus(NULL);
    CHECK(GetLastError() == 0x13572468u && GetFocus() == NULL, "SetFocus(NULL) gle=%#lx", (unsigned long)GetLastError());

    /* Message-only window still returns NULL */
    HWND mw = CreateWindowExW(0, wc.lpszClassName, L"mo", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    if (mw) {
        CHECK(SetFocus(mw) == NULL, "SetFocus(HWND_MESSAGE) must return NULL");
        DestroyWindow(mw);
    }
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---- 5. SIB-VK-32-PNEXT-CYCLE: Floyd cycle guard in vulkan32.h & vulkan.cpp ---- */
typedef struct VkBaseIn_T {
    uint32_t sType;
    const void *pNext;
} VkBaseIn_T;

typedef struct VkInstanceCreateInfo_T {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo_T;

static void test_vulkan_pnext_cycles(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return;
    typedef int32_t (WINAPI *pfn_ci)(const VkInstanceCreateInfo_T *, const void *, void **);
    pfn_ci create_inst = (pfn_ci)(void *)GetProcAddress(vk, "vkCreateInstance");
    CHECK(create_inst != NULL, "vkCreateInstance missing");
    if (!create_inst) return;

    void *inst = NULL;
    VkInstanceCreateInfo_T ci;
    memset(&ci, 0, sizeof ci);
    ci.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */

    /* 1-node self-cycle with unknown sType (verifies Floyd advances on unknown sType too!) */
    VkBaseIn_T a = { 0x7FFF0001u, NULL };
    a.pNext = &a;
    ci.pNext = &a;
    int32_t r = create_inst(&ci, NULL, &inst);
    CHECK(r == -1 /* VK_ERROR_OUT_OF_HOST_MEMORY */, "1-node unknown self-cycle r=%d", (int)r);

    /* 2-node cycle with unknown sTypes */
    VkBaseIn_T b = { 0x7FFF0002u, &a };
    a.pNext = &b;
    ci.pNext = &a;
    r = create_inst(&ci, NULL, &inst);
    CHECK(r == -1, "2-node unknown cycle r=%d", (int)r);

    /* Lasso cycle: c -> a -> b -> a */
    VkBaseIn_T c = { 0x7FFF0003u, &a };
    ci.pNext = &c;
    r = create_inst(&ci, NULL, &inst);
    CHECK(r == -1, "lasso unknown cycle r=%d", (int)r);

    /* Direct self-cycle on parent struct: ci.pNext = &ci */
    ci.pNext = &ci;
    r = create_inst(&ci, NULL, &inst);
    CHECK(r == -1, "parent self-cycle r=%d", (int)r);

    /* VkGraphicsPipelineCreateInfo (sType = 28) self-cycle in pNext must fail with VK_ERROR_OUT_OF_HOST_MEMORY */
    struct {
        uint32_t sType;
        const void *pNext;
        uint64_t pad[32];
    } g;
    memset(&g, 0, sizeof g);
    g.sType = 28; /* VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO */
    g.pNext = &g;
    ci.pNext = &g;
    r = create_inst(&ci, NULL, &inst);
    CHECK(r == -1, "VkGraphicsPipelineCreateInfo self-cycle r=%d", (int)r);
}

int main(void)
{
    test_display_dpi_and_enum_cb0();
    test_crypt32_indefinite_der();
    test_shlwapi_memstream_lock();
    test_setfocus_disabled();
    test_vulkan_pnext_cycles();
    if (g_fail) {
        printf("TEST_S145_REDS_TAIL_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S145_REDS_TAIL_1440 OK\n");
    return 0;
}
