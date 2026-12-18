/*
 * Wave 1180: Sweep98 Domain 3 (d3d10/d3d10_1/ddraw/d3dim/d3dim700) & Domain 5
 * (windows.storage, windows.media.mediacontrol, windows.ui, qmgr) Win11 26100 parity regression test.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK s98_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(stmt, label) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        stmt; \
        g_veh_armed = 0; \
        CHECK(0, "%s: expected STATUS_ACCESS_VIOLATION, did not fault", (label)); \
    } else { \
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "%s: expected AV, got 0x%08lx", (label), (unsigned long)g_veh_code); \
    } \
} while (0)

static const GUID kIID_ICoreInputSourceBase = { 0x9f488807, 0x4580, 0x4be8, { 0xbe,0x68, 0x92,0xa9,0x31,0x17,0x13,0xbb } };
static const GUID kIID_Bogus                = { 0x11111111, 0x2222, 0x3333, { 0x44,0x55, 0x66,0x77,0x88,0x99,0xaa,0xbb } };
static const GUID kIID_IShellItem           = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55, 0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };
static const GUID kIID_IShellItemArray      = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1,0x9c, 0x48,0x15,0x9e,0xfa,0x85,0x8b } };

static void test_d3d10(void)
{
    const char *dlls[2] = { "d3d10.dll", "d3d10_1.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE h = LoadLibraryA(dlls[i]);
        CHECK(h != NULL, "load %s", dlls[i]);
        if (!h) continue;
        DWORD (WINAPI *pVer)(void) = (void *)GetProcAddress(h, "D3D10GetVersion");
        HRESULT (WINAPI *pReg)(void) = (void *)GetProcAddress(h, "D3D10RegisterLayers");
        CHECK(pVer && pVer() != 0, "%s D3D10GetVersion non-zero", dlls[i]);
        CHECK(pReg && pReg() == E_NOTIMPL, "%s D3D10RegisterLayers == E_NOTIMPL", dlls[i]);
        FreeLibrary(h);
    }
}

static void test_ddraw_d3dim(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hd3d = LoadLibraryA("d3dim.dll");
    HMODULE hd3d7 = LoadLibraryA("d3dim700.dll");
    CHECK(hdd && hd3d && hd3d7, "load ddraw/d3dim/d3dim700");
    if (!hdd || !hd3d || !hd3d7) return;

    HRESULT (WINAPI *pIntLock)(void *, void **) = (void *)GetProcAddress(hdd, "DDInternalLock");
    HRESULT (WINAPI *pIntUnlock)(void *) = (void *)GetProcAddress(hdd, "DDInternalUnlock");
    HRESULT (WINAPI *pDSoundHelp)(HWND, void *, DWORD) = (void *)GetProcAddress(hdd, "DSoundHelp");
    void *bits = (void *)(uintptr_t)1u;
    EXPECT_AV((void)pIntLock(NULL, &bits), "DDInternalLock(NULL)");
    EXPECT_AV((void)pIntUnlock(NULL), "DDInternalUnlock(NULL)");
    CHECK(pDSoundHelp(NULL, NULL, 0) == (HRESULT)0x88760239u, "DSoundHelp(NULL) -> DDERR_NOHWND");
    HWND hw = CreateWindowExA(0, "STATIC", "s98", 0, 0, 0, 16, 16, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExA");
    if (hw) {
        CHECK(pDSoundHelp(hw, (void *)DefWindowProcA, GetCurrentProcessId()) == S_OK, "DSoundHelp valid");
        CHECK(pDSoundHelp(hw, NULL, 0) == E_INVALIDARG, "DSoundHelp NULL wndproc -> E_INVALIDARG");
        DestroyWindow(hw);
    }

    HRESULT (WINAPI *pMalloc)(void **, size_t) = (void *)GetProcAddress(hd3d, "D3DMalloc");
    HRESULT (WINAPI *p7Malloc)(void **, size_t) = (void *)GetProcAddress(hd3d7, "D3DMalloc");
    HRESULT (WINAPI *pCreate)(void *, void **, void *) = (void *)GetProcAddress(hd3d, "Direct3DCreate");
    HRESULT (WINAPI *p7Create)(void *, void **, void *) = (void *)GetProcAddress(hd3d7, "Direct3DCreate");
    HRESULT (WINAPI *pHal)(void *, DWORD) = (void *)GetProcAddress(hd3d, "Direct3D_HALCleanUp");
    HRESULT (WINAPI *pFlush)(void *) = (void *)GetProcAddress(hd3d, "FlushD3DDevices");
    HRESULT (WINAPI *pPal)(void *, DWORD, DWORD, void *) = (void *)GetProcAddress(hd3d, "PaletteAssociateNotify");
    HRESULT (WINAPI *p7CTex)(void *) = (void *)GetProcAddress(hd3d7, "CreateTexture");

    CHECK(pMalloc(NULL, 16) == E_OUTOFMEMORY, "d3dim!D3DMalloc(NULL) == E_OUTOFMEMORY");
    CHECK(p7Malloc(NULL, 16) == E_OUTOFMEMORY, "d3dim700!D3DMalloc(NULL) == E_OUTOFMEMORY");
    void *o = NULL;
    EXPECT_AV((void)pCreate(NULL, &o, NULL), "d3dim!Direct3DCreate(NULL)");
    CHECK(p7Create(NULL, &o, NULL) == E_INVALIDARG, "d3dim700!Direct3DCreate(NULL) == E_INVALIDARG");
    EXPECT_AV((void)pHal(NULL, 0), "Direct3D_HALCleanUp(NULL)");
    EXPECT_AV((void)pFlush(NULL), "FlushD3DDevices(NULL)");
    EXPECT_AV((void)pPal(NULL, 0, 0, NULL), "PaletteAssociateNotify(NULL)");
    EXPECT_AV((void)p7CTex(NULL), "d3dim700!CreateTexture(NULL)");

    FreeLibrary(hd3d7);
    FreeLibrary(hd3d);
    FreeLibrary(hdd);
}

static void test_audiostate(void)
{
    HMODULE h = LoadLibraryA("windows.media.mediacontrol.dll");
    CHECK(h != NULL, "load windows.media.mediacontrol.dll");
    if (!h) return;

    HRESULT (WINAPI *pRen)(void **) = (void *)GetProcAddress(h, "CreateRenderAudioStateMonitor");
    HRESULT (WINAPI *pRenCat)(int, void **) = (void *)GetProcAddress(h, "CreateRenderAudioStateMonitorForCategory");
    HRESULT (WINAPI *pRenRole)(int, int, void **) = (void *)GetProcAddress(h, "CreateRenderAudioStateMonitorForCategoryAndDeviceRole");
    HRESULT (WINAPI *pRenId)(int, const WCHAR *, void **) = (void *)GetProcAddress(h, "CreateRenderAudioStateMonitorForCategoryAndDeviceId");
    HRESULT (WINAPI *pCap)(void **) = (void *)GetProcAddress(h, "CreateCaptureAudioStateMonitor");
    HRESULT (WINAPI *pCapCat)(int, void **) = (void *)GetProcAddress(h, "CreateCaptureAudioStateMonitorForCategory");
    HRESULT (WINAPI *pCapId)(int, const WCHAR *, void **) = (void *)GetProcAddress(h, "CreateCaptureAudioStateMonitorForCategoryAndDeviceId");

    EXPECT_AV((void)pRen(NULL), "CreateRenderAudioStateMonitor(NULL)");
    EXPECT_AV((void)pCap(NULL), "CreateCaptureAudioStateMonitor(NULL)");

    void *m = NULL;
    CHECK(pRenCat(99, &m) == S_OK && m != NULL, "RenCat(99) == S_OK");
    if (m) { ((IUnknown *)m)->lpVtbl->Release((IUnknown *)m); m = NULL; }
    CHECK(pCapCat(99, &m) == S_OK && m != NULL, "CapCat(99) == S_OK");
    if (m) { ((IUnknown *)m)->lpVtbl->Release((IUnknown *)m); m = NULL; }
    CHECK(pRenRole(0, 99, &m) == S_OK && m != NULL, "RenRole(0, 99) == S_OK");
    if (m) { ((IUnknown *)m)->lpVtbl->Release((IUnknown *)m); m = NULL; }
    CHECK(pRenId(0, L"", &m) == E_OUTOFMEMORY && m == NULL, "RenId(L\"\") == E_OUTOFMEMORY");
    CHECK(pCapId(0, L"", &m) == E_OUTOFMEMORY && m == NULL, "CapId(L\"\") == E_OUTOFMEMORY");
    CHECK(pRenId(0, NULL, &m) == S_OK && m != NULL, "RenId(NULL) == S_OK");
    if (m) { ((IUnknown *)m)->lpVtbl->Release((IUnknown *)m); m = NULL; }

    FreeLibrary(h);
}

static void test_windows_ui_and_qmgr(void)
{
    HMODULE hui = LoadLibraryA("windows.ui.dll");
    CHECK(hui != NULL, "load windows.ui.dll");
    if (hui) {
        HRESULT (WINAPI *pCci)(const GUID *, void **) = (void *)GetProcAddress(hui, "CreateControlInput");
        HRESULT (WINAPI *pCciEx)(IUnknown *, const GUID *, void **) = (void *)GetProcAddress(hui, "CreateControlInputEx");
        void *pv = (void *)(uintptr_t)0x1234u;
        CHECK(pCci(&kIID_ICoreInputSourceBase, NULL) == E_POINTER, "CreateControlInput(NULL ppv) == E_POINTER");
        CHECK(pCci(NULL, &pv) == E_UNEXPECTED && pv == NULL, "CreateControlInput(NULL riid) == E_UNEXPECTED");
        pv = (void *)(uintptr_t)0x1234u;
        CHECK(pCci(&kIID_Bogus, &pv) == E_UNEXPECTED && pv == NULL, "CreateControlInput(bogus) == E_UNEXPECTED");
        pv = (void *)(uintptr_t)0x1234u;
        CHECK(pCci(&kIID_ICoreInputSourceBase, &pv) == E_UNEXPECTED && pv == NULL, "CreateControlInput(valid) == E_UNEXPECTED");
        pv = (void *)(uintptr_t)0x1234u;
        CHECK(pCciEx(NULL, &kIID_ICoreInputSourceBase, &pv) == E_POINTER && pv == (void *)(uintptr_t)0x1234u,
              "CreateControlInputEx(NULL cw) == E_POINTER without zeroing ppv");
        FreeLibrary(hui);
    }

    /* Win11 26100 (sweep101 fuzz.s101_shell_net_com.002): qmgr.dll is 64-bit System32 only, absent from SysWOW64. */
    HMODULE hqm = LoadLibraryA("qmgr.dll");
#ifndef _WIN64
    CHECK(hqm == NULL, "qmgr.dll absent on Win11 i386");
#else
    CHECK(hqm != NULL, "load qmgr.dll");
    if (hqm) {
        CHECK(GetProcAddress(hqm, "ServiceMain") != NULL, "qmgr!ServiceMain exported");
        CHECK(GetProcAddress(hqm, "DllCanUnloadNow") == NULL, "qmgr!DllCanUnloadNow absent");
        CHECK(GetProcAddress(hqm, "DllGetClassObject") == NULL, "qmgr!DllGetClassObject absent");
        CHECK(GetProcAddress(hqm, "DllRegisterServer") == NULL, "qmgr!DllRegisterServer absent");
        CHECK(GetProcAddress(hqm, "DllUnregisterServer") == NULL, "qmgr!DllUnregisterServer absent");
        FreeLibrary(hqm);
    }
#endif
}

static void test_windows_storage(void)
{
    HMODULE h = LoadLibraryA("windows.storage.dll");
    CHECK(h != NULL, "load windows.storage.dll");
    if (!h) return;

    HRESULT (WINAPI *pParse)(LPCWSTR, void *, const GUID *, void **) = (void *)GetProcAddress(h, "SHCreateItemFromParsingName");
    HRESULT (WINAPI *pArrFrom)(void *, const GUID *, void **) = (void *)GetProcAddress(h, "SHCreateShellItemArrayFromShellItem");
    DWORD   (WINAPI *pSelState)(void *) = (void *)GetProcAddress(h, "GetSelectionStateFromItemArray");
    HRESULT (WINAPI *pQueryAcc)(LPCWSTR, LPCWSTR, DWORD, BOOL *) = (void *)GetProcAddress(h, "QueryStorageAccess_FullTrustCaller_ForPackage");
    HRESULT (WINAPI *pGetAL)(LPCWSTR, const GUID *, void **) = (void *)GetProcAddress(h, "Storage_Internal_GetAccessListForPackage");

    IUnknown *si = NULL, *arr = NULL;
    CHECK(pParse && pParse(L"C:\\Windows", NULL, &kIID_IShellItem, (void **)&si) == S_OK && si != NULL, "SHCreateItemFromParsingName");
    if (si) {
        CHECK(pArrFrom && pArrFrom(si, &kIID_IShellItemArray, (void **)&arr) == S_OK && arr != NULL, "SHCreateShellItemArrayFromShellItem");
        if (arr) {
            CHECK(pSelState && pSelState(arr) == 4u, "GetSelectionStateFromItemArray(single folder) == 4");
            arr->lpVtbl->Release(arr);
        }
        si->lpVtbl->Release(si);
    }
    CHECK(pSelState && pSelState(NULL) == 0u, "GetSelectionStateFromItemArray(NULL) == 0");

    BOOL acc = FALSE;
    void *al = NULL;
    EXPECT_AV((void)pQueryAcc(NULL, NULL, 0, &acc), "QueryStorageAccess_FullTrustCaller_ForPackage(NULL)");
    EXPECT_AV((void)pGetAL(NULL, &kIID_Bogus, &al), "Storage_Internal_GetAccessListForPackage(NULL)");

    FreeLibrary(h);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, s98_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_d3d10();
    test_ddraw_d3dim();
    test_audiostate();
    test_windows_ui_and_qmgr();
    test_windows_storage();
    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    printf("wave_1180_s98_winrt_storage_d3d: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1180 OK\n");
    return g_fail ? 1 : 0;
}
