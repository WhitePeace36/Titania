/*
 * Regression test for P3 __cxa_guard_acquire BB0 XMM6-15 spill removal (32 files).
 * Exercises lazy-initialized singletons, constexpr tables, and tt_cached_builtin
 * paths across the patched P3 DLLs under both single-threaded XMM6-15 preservation
 * checks (x64) and multi-threaded concurrent first-init contention.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

typedef BOOL   (WINAPI *fn_Tbsi_Is_Tpm_Present)(void);
typedef UINT32 (WINAPI *fn_Tbsi_GetDeviceInfo)(UINT32, void *);
typedef BOOL   (WINAPI *fn_DevicePowerOpen)(ULONG);
typedef BOOL   (WINAPI *fn_DevicePowerClose)(void);
typedef BOOL   (WINAPI *fn_ICInfo)(DWORD, DWORD, void *);
typedef HANDLE (WINAPI *fn_ICOpen)(DWORD, DWORD, UINT);
typedef LRESULT (WINAPI *fn_ICClose)(HANDLE);
typedef LONG   (WINAPI *fn_lineShutdown)(DWORD);
typedef LONG   (WINAPI *fn_phoneShutdown)(DWORD);
typedef WCHAR *(WINAPIV *fn_ldap_err2stringW)(ULONG);
typedef DWORD  (WINAPI *fn_PSetupGetPathToSearch)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, BOOL, LPWSTR, DWORD);
typedef BOOL   (WINAPI *fn_CryptUIWizQueryCertRequestNoDS)(void *, DWORD *);
typedef BOOL   (WINAPI *fn_CryptUIWizFreeCertRequestNoDS)(void *);
typedef BOOL   (WINAPI *fn_CryptUIWizFreeDigitalSignContext)(void *);
typedef HRESULT (WINAPI *fn_CoInitializeEx)(void *, DWORD);
typedef void   (WINAPI *fn_CoUninitialize)(void);
typedef HRESULT (WINAPI *fn_CoQueryReleaseObject)(void *);
typedef HRESULT (WINAPI *fn_CreateFileMoniker)(LPCWSTR, void **);
typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef DWORD  (WINAPI *fn_NetValidateName)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *fn_SetupDiCreateDeviceInfoList)(const GUID *, HWND);
typedef BOOL   (WINAPI *fn_SetupDiDestroyDeviceInfoList)(HANDLE);
typedef BOOL   (WINAPI *fn_SetupDiGetClassInstallParamsW)(HANDLE, void *, void *, DWORD, DWORD *);
typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_MFShutdown)(void);
typedef HRESULT (WINAPI *fn_MFCreateTempFile)(DWORD, DWORD, DWORD, void **);
typedef HRESULT (WINAPI *fn_MFCreateMediaType)(void **);
typedef HRESULT (WINAPI *fn_MFInitAMMediaTypeFromMFMediaType)(void *, GUID, void *);
typedef DWORD  (WINAPI *fn_RasSetEntryPropertiesW)(LPCWSTR, LPCWSTR, void *, DWORD, BYTE *, DWORD);
typedef DWORD  (WINAPI *fn_RasGetEntryPropertiesW)(LPCWSTR, LPCWSTR, void *, DWORD *, BYTE *, DWORD *);
typedef DWORD  (WINAPI *fn_RasDeleteEntryW)(LPCWSTR, LPCWSTR);
typedef HRESULT (WINAPI *fn_WebSocketCreateClientHandle)(const void *, ULONG, void **);
typedef void   (WINAPI *fn_WebSocketCompleteAction)(void *, void *, ULONG);
typedef void   (WINAPI *fn_WebSocketDeleteHandle)(void *);

typedef struct {
    void **lpVtbl;
} IUnkMin;

typedef ULONG (WINAPI *fn_Release)(void *);
typedef HRESULT (WINAPI *fn_SetGUID)(void *, const GUID *, const GUID *);

static fn_Tbsi_Is_Tpm_Present p_Tbsi_Is_Tpm_Present;
static fn_Tbsi_GetDeviceInfo p_Tbsi_GetDeviceInfo;
static fn_DevicePowerOpen p_DevicePowerOpen;
static fn_DevicePowerClose p_DevicePowerClose;
static fn_ICInfo p_ICInfo;
static fn_ICOpen p_ICOpen;
static fn_ICClose p_ICClose;
static fn_lineShutdown p_lineShutdown;
static fn_phoneShutdown p_phoneShutdown;
static fn_ldap_err2stringW p_ldap_err2stringW;
static fn_PSetupGetPathToSearch p_PSetupGetPathToSearch;
static fn_CryptUIWizQueryCertRequestNoDS p_CryptUIWizQueryCertRequestNoDS;
static fn_CryptUIWizFreeCertRequestNoDS p_CryptUIWizFreeCertRequestNoDS;
static fn_CryptUIWizFreeDigitalSignContext p_CryptUIWizFreeDigitalSignContext;
static fn_CoInitializeEx p_CoInitializeEx;
static fn_CoUninitialize p_CoUninitialize;
static fn_CoQueryReleaseObject p_CoQueryReleaseObject;
static fn_CreateFileMoniker p_CreateFileMoniker;
static fn_CoCreateInstance p_CoCreateInstance;
static fn_NetValidateName p_NetValidateName;
static fn_SetupDiCreateDeviceInfoList p_SetupDiCreateDeviceInfoList;
static fn_SetupDiDestroyDeviceInfoList p_SetupDiDestroyDeviceInfoList;
static fn_SetupDiGetClassInstallParamsW p_SetupDiGetClassInstallParamsW;
static fn_MFStartup p_MFStartup;
static fn_MFShutdown p_MFShutdown;
static fn_MFCreateTempFile p_MFCreateTempFile;
static fn_MFCreateMediaType p_MFCreateMediaType;
static fn_MFInitAMMediaTypeFromMFMediaType p_MFInitAMMediaTypeFromMFMediaType;
static fn_RasSetEntryPropertiesW p_RasSetEntryPropertiesW;
static fn_RasGetEntryPropertiesW p_RasGetEntryPropertiesW;
static fn_RasDeleteEntryW p_RasDeleteEntryW;
static fn_WebSocketCreateClientHandle p_WebSocketCreateClientHandle;
static fn_WebSocketCompleteAction p_WebSocketCompleteAction;
static fn_WebSocketDeleteHandle p_WebSocketDeleteHandle;

static volatile LONG g_go = 0;

static DWORD WINAPI race_worker(void *arg)
{
    int tid = (int)(intptr_t)arg;
    while (!InterlockedCompareExchange(&g_go, 0, 0))
        Sleep(0);

    for (int i = 0; i < 16; i++) {
        if (p_Tbsi_Is_Tpm_Present) (void)p_Tbsi_Is_Tpm_Present();
        if (p_DevicePowerOpen && p_DevicePowerClose) {
            p_DevicePowerOpen(0);
            p_DevicePowerClose();
        }
        if (p_lineShutdown) (void)p_lineShutdown(0);
        if (p_phoneShutdown) (void)p_phoneShutdown(0);
        if (p_ldap_err2stringW) {
            WCHAR *s = p_ldap_err2stringW(0);
            if (!s || wcscmp(s, L"Success") != 0) return 10 + tid;
        }
        if (p_PSetupGetPathToSearch) {
            WCHAR path[64] = {0};
            DWORD rc = p_PSetupGetPathToSearch(NULL, NULL, NULL, NULL, FALSE, path, 64);
            if (rc != 0 || wcscmp(path, L"C:\\Windows\\INF") != 0) return 20 + tid;
        }
        if (p_ICInfo) {
            BYTE icinfo[1024];
            memset(icinfo, 0, sizeof(icinfo));
            *(DWORD *)icinfo = 568; /* sizeof(ICINFO) */
            (void)p_ICInfo(0x63646976u /* ICTYPE_VIDEO */, 0, icinfo);
        }
        if (p_CoQueryReleaseObject) {
            if (p_CoQueryReleaseObject(NULL) != S_FALSE) return 30 + tid;
        }
        if (p_NetValidateName) {
            DWORD rc = p_NetValidateName(NULL, L"example.com", NULL, NULL, 4);
            if (rc != 0) return 40 + tid;
        }
    }
    return 0;
}

#ifdef __x86_64__
/* Verify a zero-arg or 1-arg WINAPI call preserves all XMM6-15 caller-saved regs. */
static int check_xmm6_15_preserved(void (*call_fn)(void))
{
    unsigned __int128 before[10], after[10];
    for (int i = 0; i < 10; i++) {
        uint64_t lo = 0x1122334455667700ULL + (uint64_t)i;
        uint64_t hi = 0xAABBCCDDEEFF0010ULL + (uint64_t)i;
        memcpy(&before[i], &lo, 8);
        memcpy((char *)&before[i] + 8, &hi, 8);
    }
    __asm__ __volatile__(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        "call *%2\n\t"
        "movdqu %%xmm6,  0x00(%1)\n\t"
        "movdqu %%xmm7,  0x10(%1)\n\t"
        "movdqu %%xmm8,  0x20(%1)\n\t"
        "movdqu %%xmm9,  0x30(%1)\n\t"
        "movdqu %%xmm10, 0x40(%1)\n\t"
        "movdqu %%xmm11, 0x50(%1)\n\t"
        "movdqu %%xmm12, 0x60(%1)\n\t"
        "movdqu %%xmm13, 0x70(%1)\n\t"
        "movdqu %%xmm14, 0x80(%1)\n\t"
        "movdqu %%xmm15, 0x90(%1)\n\t"
        :
        : "r"(before), "r"(after), "r"(call_fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory"
    );
    return memcmp(before, after, sizeof(before)) == 0;
}

static void xmm_call_bundle(void)
{
    if (p_Tbsi_Is_Tpm_Present) (void)p_Tbsi_Is_Tpm_Present();
    if (p_DevicePowerOpen) (void)p_DevicePowerOpen(0);
    if (p_DevicePowerClose) (void)p_DevicePowerClose();
    if (p_lineShutdown) (void)p_lineShutdown(0);
    if (p_ldap_err2stringW) (void)p_ldap_err2stringW(0);
    if (p_CoQueryReleaseObject) (void)p_CoQueryReleaseObject(NULL);
    if (p_CryptUIWizFreeDigitalSignContext) (void)p_CryptUIWizFreeDigitalSignContext(NULL);
    if (p_CryptUIWizFreeCertRequestNoDS) (void)p_CryptUIWizFreeCertRequestNoDS(NULL);
    WCHAR pbuf[64];
    if (p_PSetupGetPathToSearch) (void)p_PSetupGetPathToSearch(NULL, NULL, NULL, NULL, FALSE, pbuf, 64);
}
#endif

int main(void)
{
    HMODULE h_tbs      = LoadLibraryA("tbs.dll");
    HMODULE h_powr     = LoadLibraryA("powrprof.dll");
    HMODULE h_msvfw    = LoadLibraryA("msvfw32.dll");
    HMODULE h_tapi     = LoadLibraryA("tapi32.dll");
    HMODULE h_wldap    = LoadLibraryA("wldap32.dll");
    HMODULE h_ntprint  = LoadLibraryA("ntprint.dll");
    HMODULE h_cryptui  = LoadLibraryA("cryptui.dll");
    HMODULE h_ole32    = LoadLibraryA("ole32.dll");
    HMODULE h_netapi   = LoadLibraryA("netapi32.dll");
    HMODULE h_setupapi = LoadLibraryA("setupapi.dll");
    HMODULE h_mfplat   = LoadLibraryA("mfplat.dll");
    HMODULE h_rasapi   = LoadLibraryA("rasapi32.dll");
    HMODULE h_ws       = LoadLibraryA("websocket.dll");

    CHECK(h_tbs != NULL, "load tbs.dll");
    CHECK(h_powr != NULL, "load powrprof.dll");
    CHECK(h_msvfw != NULL, "load msvfw32.dll");
    CHECK(h_tapi != NULL, "load tapi32.dll");
    CHECK(h_wldap != NULL, "load wldap32.dll");
    CHECK(h_ntprint != NULL, "load ntprint.dll");
    CHECK(h_cryptui != NULL, "load cryptui.dll");
    CHECK(h_ole32 != NULL, "load ole32.dll");
    CHECK(h_netapi != NULL, "load netapi32.dll");
    CHECK(h_setupapi != NULL, "load setupapi.dll");
    CHECK(h_mfplat != NULL, "load mfplat.dll");
    CHECK(h_rasapi != NULL, "load rasapi32.dll");
    CHECK(h_ws != NULL, "load websocket.dll");

    if (h_tbs) {
        p_Tbsi_Is_Tpm_Present = (fn_Tbsi_Is_Tpm_Present)GetProcAddress(h_tbs, "Tbsi_Is_Tpm_Present");
        p_Tbsi_GetDeviceInfo = (fn_Tbsi_GetDeviceInfo)GetProcAddress(h_tbs, "Tbsi_GetDeviceInfo");
    }
    if (h_powr) {
        p_DevicePowerOpen = (fn_DevicePowerOpen)GetProcAddress(h_powr, "DevicePowerOpen");
        p_DevicePowerClose = (fn_DevicePowerClose)GetProcAddress(h_powr, "DevicePowerClose");
    }
    if (h_msvfw) {
        p_ICInfo = (fn_ICInfo)GetProcAddress(h_msvfw, "ICInfo");
        p_ICOpen = (fn_ICOpen)GetProcAddress(h_msvfw, "ICOpen");
        p_ICClose = (fn_ICClose)GetProcAddress(h_msvfw, "ICClose");
    }
    if (h_tapi) {
        p_lineShutdown = (fn_lineShutdown)GetProcAddress(h_tapi, "lineShutdown");
        p_phoneShutdown = (fn_phoneShutdown)GetProcAddress(h_tapi, "phoneShutdown");
    }
    if (h_wldap) {
        p_ldap_err2stringW = (fn_ldap_err2stringW)GetProcAddress(h_wldap, "ldap_err2stringW");
    }
    if (h_ntprint) {
        p_PSetupGetPathToSearch = (fn_PSetupGetPathToSearch)GetProcAddress(h_ntprint, "PSetupGetPathToSearch");
    }
    if (h_cryptui) {
        p_CryptUIWizQueryCertRequestNoDS = (fn_CryptUIWizQueryCertRequestNoDS)GetProcAddress(h_cryptui, "CryptUIWizQueryCertRequestNoDS");
        p_CryptUIWizFreeCertRequestNoDS = (fn_CryptUIWizFreeCertRequestNoDS)GetProcAddress(h_cryptui, "CryptUIWizFreeCertRequestNoDS");
        p_CryptUIWizFreeDigitalSignContext = (fn_CryptUIWizFreeDigitalSignContext)GetProcAddress(h_cryptui, "CryptUIWizFreeDigitalSignContext");
    }
    if (h_ole32) {
        p_CoInitializeEx = (fn_CoInitializeEx)GetProcAddress(h_ole32, "CoInitializeEx");
        p_CoUninitialize = (fn_CoUninitialize)GetProcAddress(h_ole32, "CoUninitialize");
        p_CoQueryReleaseObject = (fn_CoQueryReleaseObject)GetProcAddress(h_ole32, "CoQueryReleaseObject");
        p_CreateFileMoniker = (fn_CreateFileMoniker)GetProcAddress(h_ole32, "CreateFileMoniker");
        p_CoCreateInstance = (fn_CoCreateInstance)GetProcAddress(h_ole32, "CoCreateInstance");
    }
    if (h_netapi) {
        p_NetValidateName = (fn_NetValidateName)GetProcAddress(h_netapi, "NetValidateName");
    }
    if (h_setupapi) {
        p_SetupDiCreateDeviceInfoList = (fn_SetupDiCreateDeviceInfoList)GetProcAddress(h_setupapi, "SetupDiCreateDeviceInfoList");
        p_SetupDiDestroyDeviceInfoList = (fn_SetupDiDestroyDeviceInfoList)GetProcAddress(h_setupapi, "SetupDiDestroyDeviceInfoList");
        p_SetupDiGetClassInstallParamsW = (fn_SetupDiGetClassInstallParamsW)GetProcAddress(h_setupapi, "SetupDiGetClassInstallParamsW");
    }
    if (h_mfplat) {
        p_MFStartup = (fn_MFStartup)GetProcAddress(h_mfplat, "MFStartup");
        p_MFShutdown = (fn_MFShutdown)GetProcAddress(h_mfplat, "MFShutdown");
        p_MFCreateTempFile = (fn_MFCreateTempFile)GetProcAddress(h_mfplat, "MFCreateTempFile");
        p_MFCreateMediaType = (fn_MFCreateMediaType)GetProcAddress(h_mfplat, "MFCreateMediaType");
        p_MFInitAMMediaTypeFromMFMediaType = (fn_MFInitAMMediaTypeFromMFMediaType)GetProcAddress(h_mfplat, "MFInitAMMediaTypeFromMFMediaType");
    }
    if (h_rasapi) {
        p_RasSetEntryPropertiesW = (fn_RasSetEntryPropertiesW)GetProcAddress(h_rasapi, "RasSetEntryPropertiesW");
        p_RasGetEntryPropertiesW = (fn_RasGetEntryPropertiesW)GetProcAddress(h_rasapi, "RasGetEntryPropertiesW");
        p_RasDeleteEntryW = (fn_RasDeleteEntryW)GetProcAddress(h_rasapi, "RasDeleteEntryW");
    }
    if (h_ws) {
        p_WebSocketCreateClientHandle = (fn_WebSocketCreateClientHandle)GetProcAddress(h_ws, "WebSocketCreateClientHandle");
        p_WebSocketCompleteAction = (fn_WebSocketCompleteAction)GetProcAddress(h_ws, "WebSocketCompleteAction");
        p_WebSocketDeleteHandle = (fn_WebSocketDeleteHandle)GetProcAddress(h_ws, "WebSocketDeleteHandle");
    }

    /* 1. Multi-threaded first-init race across lazy singletons & cached builtins */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, race_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d", i);
    }
    InterlockedExchange(&g_go, 1);
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0, "join thread %d", i);
            DWORD ec = 999;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "thread %d exit code=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }

#ifdef __x86_64__
    /* 2. XMM6-15 preservation check across patched P3 exports */
    CHECK(check_xmm6_15_preserved(xmm_call_bundle), "XMM6-15 preserved across patched P3 exports");
#endif

    /* 3. Behavioral spot-checks for every patched pattern */
    if (p_Tbsi_Is_Tpm_Present && p_Tbsi_GetDeviceInfo) {
        BOOL p1 = p_Tbsi_Is_Tpm_Present();
        BOOL p2 = p_Tbsi_Is_Tpm_Present();
        CHECK(p1 == p2, "Tbsi_Is_Tpm_Present consistent (%d vs %d)", p1, p2);
        BYTE devinfo[16] = {0};
        UINT32 r = p_Tbsi_GetDeviceInfo(sizeof(devinfo), devinfo);
        CHECK(p1 ? (r == 0) : (r != 0), "Tbsi_GetDeviceInfo consistent with present=%d (r=0x%x)", p1, r);
    }

    if (p_DevicePowerOpen && p_DevicePowerClose) {
        CHECK(p_DevicePowerOpen(0) != FALSE, "DevicePowerOpen");
        CHECK(p_DevicePowerClose() != FALSE, "DevicePowerClose");
    }

    if (p_ICOpen && p_ICClose) {
        HANDLE hic = p_ICOpen(0x63646976u /* ICTYPE_VIDEO */, 0x20424944u /* 'DIB ' */, 2 /* ICMODE_DECOMPRESS */);
        CHECK(hic != NULL, "ICOpen DIB");
        if (hic) p_ICClose(hic);
    }

    if (p_PSetupGetPathToSearch) {
        WCHAR small[4] = {0};
        WCHAR full[64] = {0};
        CHECK(p_PSetupGetPathToSearch(NULL, NULL, NULL, NULL, FALSE, small, 4) == ERROR_INSUFFICIENT_BUFFER,
              "PSetupGetPathToSearch small buffer");
        CHECK(p_PSetupGetPathToSearch(NULL, NULL, NULL, NULL, FALSE, full, 64) == 0 &&
              wcscmp(full, L"C:\\Windows\\INF") == 0, "PSetupGetPathToSearch INF dir");
    }

    if (p_CryptUIWizQueryCertRequestNoDS && p_CryptUIWizFreeCertRequestNoDS && p_CryptUIWizFreeDigitalSignContext) {
        DWORD st = 123;
        CHECK(!p_CryptUIWizQueryCertRequestNoDS(NULL, &st), "CryptUIWizQueryCertRequestNoDS NULL fails");
        CHECK(!p_CryptUIWizFreeCertRequestNoDS(NULL), "CryptUIWizFreeCertRequestNoDS NULL fails");
        CHECK(!p_CryptUIWizFreeDigitalSignContext(NULL), "CryptUIWizFreeDigitalSignContext NULL fails");
    }

    if (p_CoInitializeEx && p_CoUninitialize && p_CoQueryReleaseObject && p_CreateFileMoniker) {
        HRESULT ci = p_CoInitializeEx(NULL, 0);
        CHECK(SUCCEEDED(ci), "CoInitializeEx");
        void *mk = NULL;
        HRESULT hr = p_CreateFileMoniker(L"C:\\test_cxa_p3.txt", &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "CreateFileMoniker");
        if (mk) {
            CHECK(p_CoQueryReleaseObject(mk) == S_OK, "CoQueryReleaseObject(FileMoniker) == S_OK");
            CHECK(p_CoQueryReleaseObject(mk) == S_OK, "CoQueryReleaseObject(FileMoniker) cached == S_OK");
            IUnkMin *u = (IUnkMin *)mk;
            ((fn_Release)u->lpVtbl[2])(mk);
        }
        /* hnetcfg fw_state() via CLSID_NetFwPolicy2 */
        if (p_CoCreateInstance) {
            static const GUID clsid_fw = { 0xE2B3C97F, 0x6AE1, 0x41AC, { 0x81,0x7A,0xF6,0xF9,0x21,0x66,0xD7,0xDD } };
            static const GUID iid_unk  = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
            void *fw = NULL;
            if (SUCCEEDED(p_CoCreateInstance(&clsid_fw, NULL, 1, &iid_unk, &fw)) && fw) {
                IUnkMin *u = (IUnkMin *)fw;
                ((fn_Release)u->lpVtbl[2])(fw);
            }
        }
        if (SUCCEEDED(ci)) p_CoUninitialize();
    }

    if (p_SetupDiCreateDeviceInfoList && p_SetupDiGetClassInstallParamsW && p_SetupDiDestroyDeviceInfoList) {
        HANDLE hdev = p_SetupDiCreateDeviceInfoList(NULL, NULL);
        CHECK(hdev != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
        if (hdev != INVALID_HANDLE_VALUE) {
            DWORD req = 0;
            SetLastError(0);
            BOOL ok = p_SetupDiGetClassInstallParamsW(hdev, NULL, NULL, 0, &req);
            CHECK(!ok && GetLastError() == 0xE0000215u /* ERROR_NO_CLASSINSTALL_PARAMS */,
                  "SetupDiGetClassInstallParamsW empty (ok=%d err=0x%lx)", ok, (unsigned long)GetLastError());
            p_SetupDiDestroyDeviceInfoList(hdev);
        }
    }

    if (p_MFStartup && p_MFShutdown && p_MFCreateTempFile) {
        HRESULT hr = p_MFStartup(0x00020070u, 0);
        CHECK(SUCCEEDED(hr), "MFStartup");
        if (SUCCEEDED(hr)) {
            void *bs = NULL;
            HRESULT thr = p_MFCreateTempFile(3 /* RW */, 1 /* MF_OPENMODE_FAIL_IF_EXIST */, 0, &bs);
            CHECK(SUCCEEDED(thr) && bs != NULL, "MFCreateTempFile hr=0x%lx", (unsigned long)thr);
            if (bs) {
                IUnkMin *u = (IUnkMin *)bs;
                ((fn_Release)u->lpVtbl[2])(bs);
            }
            p_MFShutdown();
        }
    }

    if (p_RasSetEntryPropertiesW && p_RasGetEntryPropertiesW && p_RasDeleteEntryW) {
        WCHAR tmpdir[MAX_PATH] = {0}, pbk[MAX_PATH] = {0};
        if (GetTempPathW(MAX_PATH, tmpdir) > 0) {
            swprintf(pbk, MAX_PATH, L"%sras_cxa_p3_%lu.pbk", tmpdir, (unsigned long)GetCurrentProcessId());
            /* Minimal RASENTRYW (first DWORD = dwSize = 6796 on Win11 / 1768 minimal; use 2096+ via query) */
            DWORD sz = 0;
            p_RasGetEntryPropertiesW(pbk, L"", NULL, &sz, NULL, NULL);
            if (sz >= 64 && sz <= 16384) {
                BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
                if (buf) {
                    *(DWORD *)buf = sz;
                    DWORD rc1 = p_RasSetEntryPropertiesW(pbk, L"CxaP3Entry", buf, sz, NULL, 0);
                    CHECK(rc1 == 0, "RasSetEntryPropertiesW rc=%lu", (unsigned long)rc1);
                    DWORD rsz = sz;
                    DWORD rc2 = p_RasGetEntryPropertiesW(pbk, L"CxaP3Entry", buf, &rsz, NULL, NULL);
                    CHECK(rc2 == 0, "RasGetEntryPropertiesW rc=%lu", (unsigned long)rc2);
                    p_RasDeleteEntryW(pbk, L"CxaP3Entry");
                    HeapFree(GetProcessHeap(), 0, buf);
                }
            }
            DeleteFileW(pbk);
        }
    }

    if (p_WebSocketCreateClientHandle && p_WebSocketCompleteAction && p_WebSocketDeleteHandle) {
        void *wsh = NULL;
        HRESULT hr = p_WebSocketCreateClientHandle(NULL, 0, &wsh);
        CHECK(SUCCEEDED(hr) && wsh != NULL, "WebSocketCreateClientHandle hr=0x%lx", (unsigned long)hr);
        if (wsh) {
            p_WebSocketCompleteAction(wsh, NULL, 0);
            p_WebSocketDeleteHandle(wsh);
        }
    }

    if (g_failures == 0) {
        printf("TEST_SIB_CXA_P3_ALL_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_SIB_CXA_P3_ALL_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}
