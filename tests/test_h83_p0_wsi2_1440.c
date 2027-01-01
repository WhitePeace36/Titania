/*
 * Focused dual-arch regression test for Bug Hunt 83 Domain-4 Part B (w-h83-p0-wsi2):
 *   - H83-DLK-05 + H83-WSI-04 (vulkan.cpp): vk_nosuspend removed from unbounded waits and
 *     added to instance rollback/destroy & local vkReleaseSwapchainImagesKHR/EXT.
 *   - H83-WSI-06 #1/#7/#8 (dinput.cpp, user32_display.cpp, user32_input.cpp, wintab32.cpp):
 *     fault-safe guest peek/poke & single-snapshot elimination of post-probe raw memcpy/derefs.
 *   - H83-WSI-07 (user32_pointer.cpp, winmm_midi.cpp, winmm_wave.cpp, avicap32.cpp,
 *     amd_adl.cpp, amd_ags.cpp, amd_gpu.cpp): fault-safe peek/poke/zero migration.
 */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <dinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* ---- 1. Vulkan: rollback & destroy under vk_nosuspend ---- */
typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} T_VkInstanceCreateInfo;

static void test_vulkan_nosuspend_rollback(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return;
    typedef int32_t (WINAPI *vkCreateInstance_t)(const T_VkInstanceCreateInfo *, const void *, void **);
    typedef void (WINAPI *vkDestroyInstance_t)(void *, const void *);
    vkCreateInstance_t pCreate = (vkCreateInstance_t)(void *)GetProcAddress(vk, "vkCreateInstance");
    vkDestroyInstance_t pDestroy = (vkDestroyInstance_t)(void *)GetProcAddress(vk, "vkDestroyInstance");
    CHECK(pCreate != NULL && pDestroy != NULL, "vulkan-1 exports missing");
    if (!pCreate || !pDestroy) { FreeLibrary(vk); return; }

    T_VkInstanceCreateInfo ci;
    memset(&ci, 0, sizeof ci);
    ci.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */

    /* Read-only out pointer exercises vk_nosuspend rollback on tt_poke_copy failure (or loader error if no ICD). */
    int32_t r = pCreate(&ci, NULL, (void **)g_ro_page);
    CHECK(r != 0, "vkCreateInstance(ro out) must not succeed: r=%d", (int)r);

    void *inst = NULL;
    r = pCreate(&ci, NULL, &inst);
    if (r == 0 && inst) {
        pDestroy(inst, NULL);
    }
    FreeLibrary(vk);
}

/* ---- 2. DirectInput: Effect::GetParameters/SetParameters + JoyConfig::GetTypeInfo ---- */
static void test_dinput_fault_safe(void)
{
    HMODULE di_mod = LoadLibraryA("dinput8.dll");
    CHECK(di_mod != NULL, "LoadLibraryA(dinput8.dll)");
    if (!di_mod) return;
    typedef HRESULT (WINAPI *di8_create_t)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
    di8_create_t pCreate = (di8_create_t)(void *)GetProcAddress(di_mod, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create");
    if (!pCreate) { FreeLibrary(di_mod); return; }

    IDirectInput8A *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL);
    CHECK(SUCCEEDED(hr) && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) { FreeLibrary(di_mod); return; }

    /* BuildActionMap on keyboard with unmapped rgoAction -> E_POINTER, no crash. */
    IDirectInputDevice8A *kb = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL);
    CHECK(SUCCEEDED(hr) && kb != NULL, "CreateDevice(SysKeyboard) hr=0x%08lx", (unsigned long)hr);
    if (kb) {
        DIACTIONFORMATA af;
        memset(&af, 0, sizeof af);
        af.dwSize = sizeof af;
        af.dwActionSize = sizeof(DIACTIONA);
        af.dwNumActions = 1;
        af.dwDataSize = 4;
        af.rgoAction = (DIACTIONA *)g_na_page;
        hr = IDirectInputDevice8_BuildActionMap(kb, &af, NULL, 0);
        CHECK(hr == E_POINTER, "BuildActionMap(na rgoAction) hr=0x%08lx", (unsigned long)hr);
        IDirectInputDevice8_Release(kb);
    }

    /* IDirectInputJoyConfig8::GetTypeInfo with read-only output -> E_POINTER, no crash. */
    void *jc = NULL;
    static const GUID kIID_JoyConfig8 = { 0xeb0d7dfa, 0x1990, 0x4f27, { 0xb4, 0xd6, 0xed, 0xf2, 0xee, 0xc4, 0xa4, 0x4c } };
    hr = IDirectInput8_QueryInterface(di, &kIID_JoyConfig8, &jc);
    if (SUCCEEDED(hr) && jc) {
        typedef HRESULT (WINAPI *get_type_info_t)(void *, LPCWSTR, void *, DWORD);
        typedef ULONG (WINAPI *release_t)(void *);
        void **vt = *(void ***)jc;
        /* Slot 10: GetTypeInfo (IUnknown:0..2, Acquire:3, Unacquire:4, SetCooperativeLevel:5, SendNotify:6, EnumTypes:7, GetTypeInfo:8) */
        get_type_info_t pGetTypeInfo = (get_type_info_t)vt[8];
        release_t pRel = (release_t)vt[2];
        /* Pass read-only buffer whose first DWORD is sizeof(DIJOYTYPEINFO) won't match unless we put size in RO page;
         * unmapped page must return E_POINTER cleanly. */
        hr = pGetTypeInfo(jc, L"VID_0000&PID_0000", g_na_page, 0);
        CHECK(hr == E_POINTER, "JoyConfig::GetTypeInfo(na) hr=0x%08lx", (unsigned long)hr);
        pRel(jc);
    }

    IDirectInput8_Release(di);
    FreeLibrary(di_mod);
}

/* ---- 3. user32_display: EnumDisplaySettings, DisplayConfigGetDeviceInfo, phys_map, MonitorFromRect ---- */
typedef struct {
    volatile LONG stop;
    void *page;
} RaceCtx;

static DWORD WINAPI protect_toggler_thr(void *arg)
{
    RaceCtx *ctx = (RaceCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &oldp);
        Sleep(0);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
        Sleep(0);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_user32_display_fault_safe(void)
{
    /* MonitorFromRect with unmapped pointer */
    SetLastError(0);
    CHECK(MonitorFromRect((const RECT *)g_na_page, MONITOR_DEFAULTTOPRIMARY) == NULL &&
          GetLastError() == ERROR_NOACCESS, "MonitorFromRect(na) gle=%lu", (unsigned long)GetLastError());

    /* EnumDisplaySettingsW/ExW/A/ExA valid + RO/NA */
    DEVMODEW dmw;
    memset(&dmw, 0, sizeof dmw);
    dmw.dmSize = sizeof dmw;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dmw) != FALSE && dmw.dmPelsWidth > 0,
          "EnumDisplaySettingsW valid");
    DEVMODEW dmw2;
    memset(&dmw2, 0, sizeof dmw2);
    dmw2.dmSize = 64; /* clamped size */
    CHECK(EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, &dmw2, 0) != FALSE && dmw2.dmSize == 64,
          "EnumDisplaySettingsExW clamped dmSize=%u", (unsigned)dmw2.dmSize);

    DEVMODEA dma;
    memset(&dma, 0, sizeof dma);
    dma.dmSize = sizeof dma;
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dma) != FALSE && dma.dmPelsWidth > 0,
          "EnumDisplaySettingsA valid");
    DEVMODEA dma2;
    memset(&dma2, 0, sizeof dma2);
    dma2.dmSize = 48;
    CHECK(EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, &dma2, 0) != FALSE && dma2.dmSize == 48,
          "EnumDisplaySettingsExA clamped dmSize=%u", (unsigned)dma2.dmSize);

    SetLastError(0);
    CHECK(!EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEW *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "EnumDisplaySettingsW(ro) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEW *)g_ro_page, 0) && GetLastError() == ERROR_NOACCESS,
          "EnumDisplaySettingsExW(ro) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEA *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "EnumDisplaySettingsA(ro) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEA *)g_na_page, 0) && GetLastError() == ERROR_NOACCESS,
          "EnumDisplaySettingsExA(na) gle=%lu", (unsigned long)GetLastError());

    /* DisplayConfigGetDeviceInfo with NA / RO buffers */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef LONG (WINAPI *dc_get_t)(void *);
    dc_get_t pDcGet = u32 ? (dc_get_t)(void *)GetProcAddress(u32, "DisplayConfigGetDeviceInfo") : NULL;
    if (pDcGet) {
        CHECK(pDcGet(g_na_page) == 31 /* ERROR_GEN_FAILURE */, "DisplayConfigGetDeviceInfo(na)");
        CHECK(pDcGet(g_ro_page) != 0, "DisplayConfigGetDeviceInfo(ro)");
    }

    /* LogicalToPhysicalPoint / PhysicalToLogicalPoint on real window with RO/NA POINT */
    HWND hw = CreateWindowExA(0, "STATIC", "h83", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExA");
    if (hw) {
        typedef BOOL (WINAPI *pt_map_t)(HWND, POINT *);
        pt_map_t pL2P = u32 ? (pt_map_t)(void *)GetProcAddress(u32, "LogicalToPhysicalPoint") : NULL;
        pt_map_t pP2L = u32 ? (pt_map_t)(void *)GetProcAddress(u32, "PhysicalToLogicalPoint") : NULL;
        if (pL2P && pP2L) {
            POINT pt = { 10, 10 };
            (void)pL2P(hw, &pt);
            (void)pP2L(hw, &pt);
            SetLastError(0);
            CHECK(!pL2P(hw, (POINT *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
                  "LogicalToPhysicalPoint(ro) gle=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pP2L(hw, (POINT *)g_na_page) && GetLastError() == ERROR_NOACCESS,
                  "PhysicalToLogicalPoint(na) gle=%lu", (unsigned long)GetLastError());
        }
        DestroyWindow(hw);
    }

    /* Concurrent VirtualProtect TOCTOU stress on EnumDisplaySettingsExW */
    void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_pg != NULL, "VirtualAlloc race_pg");
    if (race_pg) {
        ((DEVMODEW *)race_pg)->dmSize = sizeof(DEVMODEW);
        RaceCtx rctx = { 0, race_pg };
        HANDLE th = CreateThread(NULL, 0, protect_toggler_thr, &rctx, 0, NULL);
        for (int i = 0; i < 400; i++) {
            EnumDisplaySettingsExW(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEW *)race_pg, 0);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }
}

/* ---- 4. user32_input: Get/SetKeyboardState, GetKeyNameTextW, GetKeyboardLayoutList, ToUnicodeEx, CursorInfo, MouseMovePointsEx, CIMSSM ---- */
static void test_user32_input_fault_safe(void)
{
    BYTE ks[256];
    memset(ks, 0, sizeof ks);
    CHECK(GetKeyboardState(ks) != FALSE, "GetKeyboardState valid");
    ks['A'] = 0x81;
    CHECK(SetKeyboardState(ks) != FALSE, "SetKeyboardState valid");
    BYTE ks2[256];
    memset(ks2, 0, sizeof ks2);
    CHECK(GetKeyboardState(ks2) != FALSE && ks2['A'] == 0x81, "GetKeyboardState round-trip");
    ks['A'] = 0;
    SetKeyboardState(ks);

    SetLastError(0);
    CHECK(!GetKeyboardState((BYTE *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "GetKeyboardState(ro) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetKeyboardState((BYTE *)g_na_page) && GetLastError() == ERROR_NOACCESS,
          "SetKeyboardState(na) gle=%lu", (unsigned long)GetLastError());

    WCHAR kname[32];
    int kn = GetKeyNameTextW(0x001E0000L /* scan 'A' */, kname, 32);
    CHECK(kn > 0, "GetKeyNameTextW valid kn=%d", kn);
    SetLastError(0);
    CHECK(GetKeyNameTextW(0x001E0000L, (LPWSTR)g_ro_page, 32) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetKeyNameTextW(ro) gle=%lu", (unsigned long)GetLastError());

    HKL hkls[4];
    int nhkl = GetKeyboardLayoutList(4, hkls);
    CHECK(nhkl > 0, "GetKeyboardLayoutList valid nhkl=%d", nhkl);
    SetLastError(0);
    CHECK(GetKeyboardLayoutList(4, (HKL *)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetKeyboardLayoutList(ro) gle=%lu", (unsigned long)GetLastError());

    WCHAR ubuf[4];
    memset(ks, 0, sizeof ks);
    int tu = ToUnicodeEx('A', 0x1E, ks, ubuf, 4, 0, hkls[0]);
    CHECK(tu == 1 && (ubuf[0] == L'a' || ubuf[0] == L'A'), "ToUnicodeEx valid tu=%d ch=0x%x", tu, (unsigned)ubuf[0]);
    SetLastError(0);
    CHECK(ToUnicodeEx('A', 0x1E, (const BYTE *)g_na_page, ubuf, 4, 0, hkls[0]) == 0 && GetLastError() == ERROR_NOACCESS,
          "ToUnicodeEx(na st) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(ToUnicodeEx('A', 0x1E, ks, (LPWSTR)g_ro_page, 4, 0, hkls[0]) == 0 && GetLastError() == ERROR_NOACCESS,
          "ToUnicodeEx(ro buf) gle=%lu", (unsigned long)GetLastError());

    CURSORINFO ci;
    memset(&ci, 0, sizeof ci);
    ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) != FALSE, "GetCursorInfo valid");
    SetLastError(0);
    CHECK(!GetCursorInfo((CURSORINFO *)g_na_page) && GetLastError() == ERROR_NOACCESS,
          "GetCursorInfo(na) gle=%lu", (unsigned long)GetLastError());

    MOUSEMOVEPOINT mmp;
    memset(&mmp, 0, sizeof mmp);
    SetLastError(0);
    CHECK(GetMouseMovePointsEx(sizeof mmp, (MOUSEMOVEPOINT *)g_na_page, &mmp, 1, GMMP_USE_DISPLAY_POINTS) == -1 &&
          GetLastError() == ERROR_NOACCESS, "GetMouseMovePointsEx(na) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetMouseMovePointsEx(sizeof mmp, &mmp, (MOUSEMOVEPOINT *)g_ro_page, 1, GMMP_USE_DISPLAY_POINTS) == -1 &&
          GetLastError() == ERROR_NOACCESS, "GetMouseMovePointsEx(ro out) gle=%lu", (unsigned long)GetLastError());

    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *gcims_t)(void *);
    gcims_t pGcims = u32 ? (gcims_t)(void *)GetProcAddress(u32, "GetCurrentInputMessageSource") : NULL;
    if (pGcims) {
        DWORD ims[2] = { 0, 0 };
        CHECK(pGcims(ims) != FALSE, "GetCurrentInputMessageSource valid");
        SetLastError(0);
        CHECK(!pGcims(g_ro_page) && GetLastError() == ERROR_NOACCESS,
              "GetCurrentInputMessageSource(ro) gle=%lu", (unsigned long)GetLastError());
    }

    /* Concurrent VirtualProtect TOCTOU stress on GetKeyboardState / SetKeyboardState */
    void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_pg != NULL, "VirtualAlloc kbd race_pg");
    if (race_pg) {
        RaceCtx rctx = { 0, race_pg };
        HANDLE th = CreateThread(NULL, 0, protect_toggler_thr, &rctx, 0, NULL);
        for (int i = 0; i < 600; i++) {
            GetKeyboardState((BYTE *)race_pg);
            SetKeyboardState((BYTE *)race_pg);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }
}

/* ---- 5. wintab32: WTInfo, WTOpen, WTGet, WTSet, WTSave, WTRestore, WTMgrCsr* ---- */
static void test_wintab32_fault_safe(void)
{
    HMODULE wt = LoadLibraryA("wintab32.dll");
    CHECK(wt != NULL, "LoadLibraryA(wintab32.dll)");
    if (!wt) return;
    typedef UINT (WINAPI *wt_info_t)(UINT, UINT, LPVOID);
    typedef HANDLE (WINAPI *wt_open_t)(HWND, void *, BOOL);
    typedef BOOL (WINAPI *wt_close_t)(HANDLE);
    typedef BOOL (WINAPI *wt_getset_t)(HANDLE, void *);
    typedef BOOL (WINAPI *wt_save_t)(HANDLE, LPVOID);
    typedef HANDLE (WINAPI *wt_restore_t)(HWND, LPVOID, BOOL);
    wt_info_t pInfoA = (wt_info_t)(void *)GetProcAddress(wt, "WTInfoA");
    wt_info_t pInfoW = (wt_info_t)(void *)GetProcAddress(wt, "WTInfoW");
    wt_open_t pOpenA = (wt_open_t)(void *)GetProcAddress(wt, "WTOpenA");
    wt_open_t pOpenW = (wt_open_t)(void *)GetProcAddress(wt, "WTOpenW");
    wt_close_t pClose = (wt_close_t)(void *)GetProcAddress(wt, "WTClose");
    wt_getset_t pGetA = (wt_getset_t)(void *)GetProcAddress(wt, "WTGetA");
    wt_getset_t pGetW = (wt_getset_t)(void *)GetProcAddress(wt, "WTGetW");
    wt_getset_t pSetA = (wt_getset_t)(void *)GetProcAddress(wt, "WTSetA");
    wt_getset_t pSetW = (wt_getset_t)(void *)GetProcAddress(wt, "WTSetW");
    wt_save_t pSave = (wt_save_t)(void *)GetProcAddress(wt, "WTSave");
    wt_restore_t pRestore = (wt_restore_t)(void *)GetProcAddress(wt, "WTRestore");
    CHECK(pInfoA && pInfoW && pOpenA && pOpenW && pClose && pGetA && pGetW && pSetA && pSetW && pSave && pRestore,
          "wintab32 exports");
    if (!pInfoA || !pInfoW || !pOpenA || !pOpenW || !pClose) { FreeLibrary(wt); return; }

    /* WTI_INTERFACE=1, IFC_WINTABID=1; WTI_DEFCONTEXT=3 */
    CHECK(pInfoA(1, 1, g_ro_page) == 0, "WTInfoA(ro) == 0");
    CHECK(pInfoW(1, 1, g_ro_page) == 0, "WTInfoW(ro) == 0");
    char name_a[128] = { 0 };
    WCHAR name_w[128] = { 0 };
    CHECK(pInfoA(1, 1, name_a) > 0 && name_a[0] != 0, "WTInfoA valid");
    CHECK(pInfoW(1, 1, name_w) > 0 && name_w[0] != 0, "WTInfoW valid");

    CHECK(pOpenA(NULL, g_na_page, TRUE) == NULL, "WTOpenA(na) == NULL");
    CHECK(pOpenW(NULL, g_na_page, TRUE) == NULL, "WTOpenW(na) == NULL");
    CHECK(pRestore(NULL, g_na_page, TRUE) == NULL, "WTRestore(na) == NULL");

    unsigned char ctx_a[512], ctx_w[512];
    memset(ctx_a, 0, sizeof ctx_a);
    memset(ctx_w, 0, sizeof ctx_w);
    UINT sz_a = pInfoA(3, 0, ctx_a);
    UINT sz_w = pInfoW(3, 0, ctx_w);
    CHECK(sz_a > 0 && sz_a <= sizeof ctx_a && sz_w > 0 && sz_w <= sizeof ctx_w, "WTInfo defcontext sz_a=%u sz_w=%u", sz_a, sz_w);
    HANDLE hc = pOpenA(NULL, ctx_a, TRUE);
    CHECK(hc != NULL, "WTOpenA valid");
    if (hc) {
        CHECK(!pGetA(hc, g_ro_page), "WTGetA(ro) FALSE");
        CHECK(!pGetW(hc, g_ro_page), "WTGetW(ro) FALSE");
        CHECK(!pSetA(hc, g_na_page), "WTSetA(na) FALSE");
        CHECK(!pSetW(hc, g_na_page), "WTSetW(na) FALSE");
        CHECK(!pSave(hc, g_ro_page), "WTSave(ro) FALSE");

        unsigned char out_a[512], out_w[512], blob[512];
        CHECK(pGetA(hc, out_a) && pGetW(hc, out_w), "WTGetA/W valid");
        CHECK(pSetA(hc, out_a) && pSetW(hc, out_w), "WTSetA/W valid");
        CHECK(pSave(hc, blob), "WTSave valid");
        HANDLE hc2 = pRestore(NULL, blob, TRUE);
        CHECK(hc2 != NULL, "WTRestore valid");
        if (hc2) pClose(hc2);
        CHECK(pClose(hc), "WTClose valid");
    }
    FreeLibrary(wt);
}

/* ---- 6. H83-WSI-07: user32_pointer, winmm_midi, winmm_wave, avicap32, amd_adl, amd_ags, amd_gpu ---- */
static void test_h83_wsi07_p2_wrappers(void)
{
    /* user32_pointer */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        typedef BOOL (WINAPI *gpd_t)(UINT32 *, void *);
        typedef BOOL (WINAPI *gpdr_t)(HANDLE, RECT *, RECT *);
        typedef BOOL (WINAPI *ggi_t)(HANDLE, void *);
        gpd_t pGpd = (gpd_t)(void *)GetProcAddress(u32, "GetPointerDevices");
        gpdr_t pGpdr = (gpdr_t)(void *)GetProcAddress(u32, "GetPointerDeviceRects");
        ggi_t pGgi = (ggi_t)(void *)GetProcAddress(u32, "GetGestureInfo");
        if (pGpd) {
            UINT32 cnt = 0;
            CHECK(pGpd(&cnt, NULL) != FALSE, "GetPointerDevices count query");
            SetLastError(0);
            CHECK(!pGpd((UINT32 *)g_ro_page, NULL) && GetLastError() == ERROR_NOACCESS,
                  "GetPointerDevices(ro) gle=%lu", (unsigned long)GetLastError());
        }
        if (pGpdr) {
            RECT r1, r2;
            CHECK(pGpdr((HANDLE)(intptr_t)-1, &r1, &r2) != FALSE, "GetPointerDeviceRects(-1) valid");
            CHECK(!pGpdr((HANDLE)(intptr_t)-1, (RECT *)g_ro_page, &r2), "GetPointerDeviceRects(ro)");
        }
        if (pGgi) {
            CHECK(!pGgi((HANDLE)1, g_ro_page), "GetGestureInfo(ro)");
        }
    }

    /* winmm_midi & winmm_wave */
    if (midiOutGetNumDevs() > 0) {
        MIDIOUTCAPSW mcw;
        MIDIOUTCAPSA mca;
        CHECK(midiOutGetDevCapsW(0, &mcw, sizeof mcw) == MMSYSERR_NOERROR, "midiOutGetDevCapsW valid");
        CHECK(midiOutGetDevCapsA(0, &mca, sizeof mca) == MMSYSERR_NOERROR, "midiOutGetDevCapsA valid");
        CHECK(midiOutGetDevCapsW(0, (MIDIOUTCAPSW *)g_ro_page, sizeof mcw) == MMSYSERR_INVALPARAM, "midiOutGetDevCapsW(ro)");
        CHECK(midiOutGetDevCapsA(0, (MIDIOUTCAPSA *)g_ro_page, sizeof mca) == MMSYSERR_INVALPARAM, "midiOutGetDevCapsA(ro)");
    }
    if (waveOutGetNumDevs() > 0) {
        WAVEOUTCAPSW wcw;
        WAVEOUTCAPSA wca;
        CHECK(waveOutGetDevCapsW(0, &wcw, sizeof wcw) == MMSYSERR_NOERROR, "waveOutGetDevCapsW valid");
        CHECK(waveOutGetDevCapsA(0, &wca, sizeof wca) == MMSYSERR_NOERROR, "waveOutGetDevCapsA valid");
        CHECK(waveOutGetDevCapsW(0, (WAVEOUTCAPSW *)g_ro_page, sizeof wcw) == MMSYSERR_INVALPARAM, "waveOutGetDevCapsW(ro)");
        CHECK(waveOutGetDevCapsA(0, (WAVEOUTCAPSA *)g_ro_page, sizeof wca) == MMSYSERR_INVALPARAM, "waveOutGetDevCapsA(ro)");
    }
    if (waveInGetNumDevs() > 0) {
        WAVEINCAPSW wiw;
        CHECK(waveInGetDevCapsW(0, &wiw, sizeof wiw) == MMSYSERR_NOERROR, "waveInGetDevCapsW valid");
        CHECK(waveInGetDevCapsW(0, (WAVEINCAPSW *)g_ro_page, sizeof wiw) == MMSYSERR_INVALPARAM, "waveInGetDevCapsW(ro)");
        CHECK(waveInGetDevCapsA(0, (WAVEINCAPSA *)g_ro_page, sizeof(WAVEINCAPSA)) == MMSYSERR_INVALPARAM, "waveInGetDevCapsA(ro)");
    }
    if (mixerGetNumDevs() > 0) {
        MIXERCAPSW mxw;
        MIXERCAPSA mxa;
        CHECK(mixerGetDevCapsW(0, &mxw, sizeof mxw) == MMSYSERR_NOERROR, "mixerGetDevCapsW valid");
        CHECK(mixerGetDevCapsA(0, &mxa, sizeof mxa) == MMSYSERR_NOERROR, "mixerGetDevCapsA valid");
        CHECK(mixerGetDevCapsW(0, (MIXERCAPSW *)g_ro_page, sizeof mxw) == MMSYSERR_INVALPARAM, "mixerGetDevCapsW(ro)");
        CHECK(mixerGetDevCapsA(0, (MIXERCAPSA *)g_ro_page, sizeof mxa) == MMSYSERR_INVALPARAM, "mixerGetDevCapsA(ro)");
    }

    /* avicap32 */
    HMODULE avic = LoadLibraryA("avicap32.dll");
    CHECK(avic != NULL, "LoadLibraryA(avicap32.dll)");
    if (avic) {
        typedef HWND (WINAPI *cap_create_w_t)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
        cap_create_w_t pCapW = (cap_create_w_t)(void *)GetProcAddress(avic, "capCreateCaptureWindowW");
        CHECK(pCapW != NULL, "capCreateCaptureWindowW");
        if (pCapW) {
            HWND cw = pCapW(L"cap", WS_POPUP, 0, 0, 64, 64, NULL, 0);
            CHECK(cw != NULL, "capCreateCaptureWindowW hwnd");
            if (cw) {
                /* WM_CAP_GET_STATUS=WM_USER+54, WM_CAP_SET_SCROLL=WM_USER+55, WM_CAP_SET_SEQUENCE_SETUP=WM_USER+64,
                 * WM_CAP_GET_SEQUENCE_SETUP=WM_USER+65, WM_CAP_FILE_GET_CAPTURE_FILEW=WM_USER+121 */
                CHECK(SendMessageW(cw, WM_USER + 54, 128, (LPARAM)g_ro_page) == FALSE, "WM_CAP_GET_STATUS(ro)");
                CHECK(SendMessageW(cw, WM_USER + 55, 0, (LPARAM)g_na_page) == FALSE, "WM_CAP_SET_SCROLL(na)");
                CHECK(SendMessageW(cw, WM_USER + 64, 128, (LPARAM)g_na_page) == FALSE, "WM_CAP_SET_SEQUENCE_SETUP(na)");
                CHECK(SendMessageW(cw, WM_USER + 65, 128, (LPARAM)g_ro_page) == FALSE, "WM_CAP_GET_SEQUENCE_SETUP(ro)");
                CHECK(SendMessageW(cw, WM_USER + 121, 32, (LPARAM)g_ro_page) == FALSE, "WM_CAP_FILE_GET_CAPTURE_FILEW(ro)");
                DestroyWindow(cw);
            }
        }
        FreeLibrary(avic);
    }

    /* amd_adl (if available on machine) */
    HMODULE adl = LoadLibraryA("atiadlxx.dll");
    if (adl) {
        typedef void *(__stdcall *adl_alloc_t)(int);
        typedef int (__cdecl *adl2_create_t)(adl_alloc_t, int, void **);
        typedef int (__cdecl *adl2_destroy_t)(void *);
        typedef int (__cdecl *adl2_num_t)(void *, int *);
        typedef int (__cdecl *adl2_ver_t)(void *, void *);
        adl2_create_t pCreate = (adl2_create_t)(void *)GetProcAddress(adl, "ADL2_Main_Control_Create");
        adl2_destroy_t pDestroy = (adl2_destroy_t)(void *)GetProcAddress(adl, "ADL2_Main_Control_Destroy");
        adl2_num_t pNum = (adl2_num_t)(void *)GetProcAddress(adl, "ADL2_Adapter_NumberOfAdapters_Get");
        adl2_ver_t pVer = (adl2_ver_t)(void *)GetProcAddress(adl, "ADL2_Graphics_Versions_Get");
        if (pCreate && pDestroy && pNum && pVer) {
            void *ctx = NULL;
            if (pCreate(NULL, 1, &ctx) == 0 && ctx) {
                int nad = -1;
                CHECK(pNum(ctx, &nad) == 0 && nad >= 0, "ADL2_Adapter_NumberOfAdapters_Get valid");
                CHECK(pNum(ctx, (int *)g_ro_page) != 0, "ADL2_Adapter_NumberOfAdapters_Get(ro)");
                CHECK(pVer(ctx, g_ro_page) != 0, "ADL2_Graphics_Versions_Get(ro)");
                pDestroy(ctx);
            }
        }
        FreeLibrary(adl);
    }

    /* amd_ags (if available) */
#ifdef _WIN64
    HMODULE ags = LoadLibraryA("amd_ags_x64.dll");
#else
    HMODULE ags = LoadLibraryA("amd_ags_x86.dll");
#endif
    if (ags) {
        typedef int (__cdecl *ags_chk_t)(const char *, unsigned);
        typedef int (__cdecl *ags_init6_t)(int, const void *, void **, void *);
        ags_chk_t pChk = (ags_chk_t)(void *)GetProcAddress(ags, "agsCheckDriverVersion");
        ags_init6_t pInit6 = (ags_init6_t)(void *)GetProcAddress(ags, "agsInitialize");
        if (pChk) {
            CHECK(pChk("24.1.1", (24u << 22) | (1u << 12) | 1u) == 0, "agsCheckDriverVersion valid");
            CHECK(pChk((const char *)g_na_page, (24u << 22)) == 2 /* UNDEFINED */, "agsCheckDriverVersion(na)");
        }
        if (pInit6) {
            int ver600 = (6 << 22);
            CHECK(pInit6(ver600, NULL, (void **)g_ro_page, NULL) != 0, "agsInitialize(ro ctx)");
        }
        FreeLibrary(ags);
    }

    /* amd_gpu (amdxc64.dll) */
    HMODULE amdxc = LoadLibraryA("amdxc64.dll");
    if (amdxc) {
        typedef HRESULT (__cdecl *amd_create_t)(void *, const GUID *, void **);
        amd_create_t pAmdCreate = (amd_create_t)(void *)GetProcAddress(amdxc, "AmdExtD3DCreateInterface");
        if (pAmdCreate) {
            static const GUID kIID_Factory = { 0x016b8203, 0x026b, 0x4553, { 0x97, 0x20, 0x16, 0x3b, 0x17, 0x5c, 0x3c, 0x7b } };
            void *out_p = (void *)1;
            CHECK(pAmdCreate(NULL, &kIID_Factory, (void **)g_ro_page) == E_POINTER, "AmdExtD3DCreateInterface(ro out)");
            CHECK(pAmdCreate(NULL, (const GUID *)g_na_page, &out_p) == E_POINTER && out_p == NULL,
                  "AmdExtD3DCreateInterface(na iid)");
        }
        FreeLibrary(amdxc);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;

    test_vulkan_nosuspend_rollback();
    test_dinput_fault_safe();
    test_user32_display_fault_safe();
    test_user32_input_fault_safe();
    test_wintab32_fault_safe();
    test_h83_wsi07_p2_wrappers();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H83_P0_WSI2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H83_P0_WSI2_1440 OK\n");
    return 0;
}
