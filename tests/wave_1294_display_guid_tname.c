/*
 * Wave 1294 regression test:
 *   1. Display adapter Control\Video\{<guid>}\0000 GUID consistency across:
 *      - EnumDisplayDevicesW(NULL, 0, &dd, 0) -> dd.DeviceKey
 *      - HKLM\HARDWARE\DEVICEMAP\VIDEO\\Device\\Video0
 *      - HKLM\SYSTEM\CurrentControlSet\Control\Video\{<guid>}\0000 & ...\Video (ARC Raiders lookup)
 *      - D3DKMTQueryAdapterInfo(KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID = 60)
 *      - IDxDiagProvider -> DxDiag_DisplayDevices\0 -> szKeyDeviceKey
 *   2. SetThreadDescription() round-trip + trace_thread_name logging under TITANIA_DEBUG=1
 *      (and zero log output when TITANIA_DEBUG=0/unset, checked by tests/run_tests.sh).
 */
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

typedef struct {
    WCHAR DeviceName[32];
    UINT  hAdapter;
    LUID  AdapterLuid;
    UINT  VidPnSourceId;
} KMT_OPENADAPTERFROMGDIDISPLAYNAME;

typedef struct {
    UINT  hAdapter;
    UINT  Type;
    void *pPrivateDriverData;
    UINT  PrivateDriverDataSize;
} KMT_QUERYADAPTERINFO;

typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;

typedef LONG (WINAPI *pD3DKMTOpenAdapterFromGdiDisplayName_t)(KMT_OPENADAPTERFROMGDIDISPLAYNAME *);
typedef LONG (WINAPI *pD3DKMTQueryAdapterInfo_t)(const KMT_QUERYADAPTERINFO *);
typedef LONG (WINAPI *pD3DKMTCloseAdapter_t)(const KMT_CLOSEADAPTER *);

typedef HRESULT (WINAPI *pSetThreadDescription_t)(HANDLE, PCWSTR);
typedef HRESULT (WINAPI *pGetThreadDescription_t)(HANDLE, PWSTR *);
typedef HRESULT (WINAPI *pCoInitializeEx_t)(void *, DWORD);
typedef void    (WINAPI *pCoUninitialize_t)(void);
typedef HRESULT (WINAPI *pCoCreateInstance_t)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *pVariantClear_t)(VARIANT *);

typedef struct {
    DWORD dwSize;
    DWORD dwDxDiagHeaderVersion;
    BOOL  bAllowWHQLChecks;
    void *pReserved;
} DXDIAG_INIT_PARAMS_;

typedef struct IDxDiagContainer_ IDxDiagContainer_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDxDiagContainer_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDxDiagContainer_ *);
    ULONG   (WINAPI *Release)(IDxDiagContainer_ *);
    HRESULT (WINAPI *GetNumberOfChildContainers)(IDxDiagContainer_ *, DWORD *);
    HRESULT (WINAPI *EnumChildContainerNames)(IDxDiagContainer_ *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetChildContainer)(IDxDiagContainer_ *, const WCHAR *, IDxDiagContainer_ **);
    HRESULT (WINAPI *GetNumberOfProps)(IDxDiagContainer_ *, DWORD *);
    HRESULT (WINAPI *EnumPropNames)(IDxDiagContainer_ *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetProp)(IDxDiagContainer_ *, const WCHAR *, VARIANT *);
} IDxDiagContainer_Vtbl;
struct IDxDiagContainer_ { const IDxDiagContainer_Vtbl *lpVtbl; };

typedef struct IDxDiagProvider_ IDxDiagProvider_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDxDiagProvider_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDxDiagProvider_ *);
    ULONG   (WINAPI *Release)(IDxDiagProvider_ *);
    HRESULT (WINAPI *Initialize)(IDxDiagProvider_ *, DXDIAG_INIT_PARAMS_ *);
    HRESULT (WINAPI *GetRootContainer)(IDxDiagProvider_ *, IDxDiagContainer_ **);
} IDxDiagProvider_Vtbl;
struct IDxDiagProvider_ { const IDxDiagProvider_Vtbl *lpVtbl; };

static const GUID CLSID_DxDiagProvider_ = { 0xA65B8071, 0x3BFE, 0x4213, { 0x9A,0x5B,0x49,0x1D,0xA4,0x46,0x1C,0xA7 } };
static const GUID IID_IDxDiagProvider_  = { 0x9C6B4CB0, 0x23F8, 0x49CC, { 0xA3,0xED,0x45,0xA5,0x50,0x00,0xA6,0xD2 } };

static int query_sz(HKEY k, const WCHAR *name, WCHAR *out, DWORD cap)
{
    DWORD type = 0, cb = cap * sizeof(WCHAR);
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    if (r != ERROR_SUCCESS || type != REG_SZ) return 0;
    out[cap - 1] = 0;
    return 1;
}

static void test_display_video_guid_unity(void)
{
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof dd);
    dd.cb = sizeof dd;
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0));

    static const WCHAR pfx[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\";
    static const WCHAR sfx[] = L"\\0000";
    size_t pfx_len = wcslen(pfx), sfx_len = wcslen(sfx), dk_len = wcslen(dd.DeviceKey);
    CHECK(dk_len > pfx_len + sfx_len);
    CHECK(_wcsnicmp(dd.DeviceKey, pfx, pfx_len) == 0);
    CHECK(_wcsicmp(dd.DeviceKey + dk_len - sfx_len, sfx) == 0);
    if (dk_len <= pfx_len + sfx_len) return;

    WCHAR guid[64] = { 0 };
    size_t glen = dk_len - pfx_len - sfx_len;
    CHECK(glen == 38 && dd.DeviceKey[pfx_len] == L'{' && dd.DeviceKey[pfx_len + glen - 1] == L'}');
    if (glen < 63) {
        memcpy(guid, dd.DeviceKey + pfx_len, glen * sizeof(WCHAR));
        guid[glen] = 0;
    }

    /* 1. HKLM\HARDWARE\DEVICEMAP\VIDEO\Device\Video0 matches EnumDisplayDevicesW DeviceKey */
    HKEY hvid = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\VIDEO", 0, KEY_READ, &hvid) == ERROR_SUCCESS && hvid);
    if (hvid) {
        WCHAR v0[256] = { 0 };
        CHECK(query_sz(hvid, L"\\Device\\Video0", v0, 256));
        CHECK(_wcsicmp(v0, dd.DeviceKey) == 0);
        if (_wcsicmp(v0, dd.DeviceKey) != 0)
            printf("  MISMATCH Video0='%ls' vs DeviceKey='%ls'\n", v0, dd.DeviceKey);
        RegCloseKey(hvid);
    }

    /* 2. ARC Raiders lookup: strip \Registry\Machine\ from DeviceKey and open ...\0000 + ...\Video */
    const WCHAR *win_sub = dd.DeviceKey + wcslen(L"\\Registry\\Machine\\");
    HKEY h0000 = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, win_sub, 0, KEY_READ, &h0000) == ERROR_SUCCESS && h0000);
    if (h0000) {
        WCHAR desc[256] = { 0 }, drv[256] = { 0 };
        ULONGLONG vram = 0;
        DWORD type = 0, cb = sizeof vram;
        CHECK(query_sz(h0000, L"Device Description", desc, 256) && desc[0] != 0);
        CHECK(query_sz(h0000, L"DriverDesc", drv, 256) && drv[0] != 0);
        CHECK(RegQueryValueExW(h0000, L"HardwareInformation.qwMemorySize", NULL, &type, (BYTE *)&vram, &cb) == ERROR_SUCCESS
              && type == REG_QWORD && vram > 0);
        RegCloseKey(h0000);
    }

    WCHAR vid_sub[256];
    _snwprintf(vid_sub, 256, L"System\\CurrentControlSet\\Control\\Video\\%ls\\Video", guid);
    vid_sub[255] = 0;
    HKEY hvsub = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, vid_sub, 0, KEY_READ, &hvsub) == ERROR_SUCCESS && hvsub);
    if (hvsub) {
        WCHAR svc[128] = { 0 };
        CHECK(query_sz(hvsub, L"Service", svc, 128) && svc[0] != 0);
        RegCloseKey(hvsub);
    }

    /* 3. D3DKMTQueryAdapterInfo(KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID = 60) matches guid */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL);
    if (gdi) {
        pD3DKMTOpenAdapterFromGdiDisplayName_t pOpen =
            (pD3DKMTOpenAdapterFromGdiDisplayName_t)(void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromGdiDisplayName");
        pD3DKMTQueryAdapterInfo_t pQuery =
            (pD3DKMTQueryAdapterInfo_t)(void *)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
        pD3DKMTCloseAdapter_t pClose =
            (pD3DKMTCloseAdapter_t)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
        CHECK(pOpen && pQuery && pClose);
        if (pOpen && pQuery && pClose) {
            KMT_OPENADAPTERFROMGDIDISPLAYNAME oa;
            memset(&oa, 0, sizeof oa);
            wcsncpy(oa.DeviceName, dd.DeviceName, 31);
            LONG st = pOpen(&oa);
            CHECK(st == 0 && oa.hAdapter != 0);
            if (st == 0 && oa.hAdapter) {
                WCHAR uguid[40] = { 0 };
                KMT_QUERYADAPTERINFO qa = { oa.hAdapter, 60 /* KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID */, uguid, sizeof uguid };
                LONG qst = pQuery(&qa);
                CHECK(qst == 0);
                CHECK(_wcsicmp(uguid, guid) == 0);
                if (_wcsicmp(uguid, guid) != 0)
                    printf("  MISMATCH D3DKMT='%ls' vs DeviceKey GUID='%ls'\n", uguid, guid);
                KMT_CLOSEADAPTER ca = { oa.hAdapter };
                pClose(&ca);
            }
        }
    }

    /* 4. DxDiagProvider -> DxDiag_DisplayDevices\0 -> szKeyDeviceKey matches win_sub */
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE oleaut = LoadLibraryA("oleaut32.dll");
    CHECK(ole && oleaut);
    if (ole && oleaut) {
        pCoInitializeEx_t pCoInit = (pCoInitializeEx_t)(void *)GetProcAddress(ole, "CoInitializeEx");
        pCoUninitialize_t pCoUninit = (pCoUninitialize_t)(void *)GetProcAddress(ole, "CoUninitialize");
        pCoCreateInstance_t pCoCreate = (pCoCreateInstance_t)(void *)GetProcAddress(ole, "CoCreateInstance");
        pVariantClear_t pVarClear = (pVariantClear_t)(void *)GetProcAddress(oleaut, "VariantClear");
        CHECK(pCoInit && pCoUninit && pCoCreate && pVarClear);
        if (pCoInit && pCoUninit && pCoCreate && pVarClear) {
            HRESULT hr = pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);
            CHECK(SUCCEEDED(hr));
            IDxDiagProvider_ *prov = NULL;
            hr = pCoCreate(&CLSID_DxDiagProvider_, NULL, 1 /* CLSCTX_INPROC_SERVER */, &IID_IDxDiagProvider_, (void **)&prov);
            CHECK(SUCCEEDED(hr) && prov != NULL);
            if (SUCCEEDED(hr) && prov) {
                DXDIAG_INIT_PARAMS_ ip = { sizeof ip, 111 /* DXDIAG_DX9_SDK_VERSION */, FALSE, NULL };
                hr = prov->lpVtbl->Initialize(prov, &ip);
                CHECK(SUCCEEDED(hr));
                IDxDiagContainer_ *root = NULL, *disp = NULL, *gpu0 = NULL;
                if (SUCCEEDED(prov->lpVtbl->GetRootContainer(prov, &root)) && root) {
                    if (SUCCEEDED(root->lpVtbl->GetChildContainer(root, L"DxDiag_DisplayDevices", &disp)) && disp) {
                        if (SUCCEEDED(disp->lpVtbl->GetChildContainer(disp, L"0", &gpu0)) && gpu0) {
                            VARIANT v;
                            memset(&v, 0, sizeof v);
                            hr = gpu0->lpVtbl->GetProp(gpu0, L"szKeyDeviceKey", &v);
                            CHECK(SUCCEEDED(hr) && v.vt == VT_BSTR && v.bstrVal != NULL);
                            if (SUCCEEDED(hr) && v.vt == VT_BSTR && v.bstrVal) {
                                CHECK(_wcsicmp(v.bstrVal, win_sub) == 0);
                                if (_wcsicmp(v.bstrVal, win_sub) != 0)
                                    printf("  MISMATCH DxDiag='%ls' vs win_sub='%ls'\n", v.bstrVal, win_sub);
                            }
                            pVarClear(&v);
                            gpu0->lpVtbl->Release(gpu0);
                        } else {
                            CHECK(0);
                        }
                        disp->lpVtbl->Release(disp);
                    } else {
                        CHECK(0);
                    }
                    root->lpVtbl->Release(root);
                } else {
                    CHECK(0);
                }
                prov->lpVtbl->Release(prov);
            }
            pCoUninit();
        }
    }
}

static DWORD WINAPI worker_fn(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 5000);
    return 0;
}

static void test_set_thread_description_trace(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pSetThreadDescription_t pSet = (pSetThreadDescription_t)(void *)GetProcAddress(k32, "SetThreadDescription");
    pGetThreadDescription_t pGet = (pGetThreadDescription_t)(void *)GetProcAddress(k32, "GetThreadDescription");
    CHECK(pSet && pGet);
    if (!pSet || !pGet) return;

    DWORD main_tid = GetCurrentThreadId();
    HRESULT hr = pSet(GetCurrentThread(), L"Wave1294MainDesc");
    CHECK(SUCCEEDED(hr));
    PWSTR got = NULL;
    hr = pGet(GetCurrentThread(), &got);
    CHECK(SUCCEEDED(hr) && got && wcscmp(got, L"Wave1294MainDesc") == 0);
    if (got) LocalFree(got);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD worker_tid = 0;
    HANDLE th = CreateThread(NULL, 0, worker_fn, ev, 0, &worker_tid);
    CHECK(th != NULL && worker_tid != 0);
    if (th) {
        hr = pSet(th, L"Wave1294WorkerDesc");
        CHECK(SUCCEEDED(hr));
        got = NULL;
        hr = pGet(th, &got);
        CHECK(SUCCEEDED(hr) && got && wcscmp(got, L"Wave1294WorkerDesc") == 0);
        if (got) LocalFree(got);
        SetEvent(ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ev);
    printf("TIDS %lu %lu\n", (unsigned long)main_tid, (unsigned long)worker_tid);
}

int main(void)
{
    test_display_video_guid_unity();
    test_set_thread_description_trace();
    if (g_fail) {
        printf("WAVE_1294_DISPLAY_GUID_TNAME FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1294_DISPLAY_GUID_TNAME OK\n");
    return 0;
}
