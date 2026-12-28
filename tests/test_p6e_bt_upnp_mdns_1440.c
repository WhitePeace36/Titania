/*
 * Phase 6 Wave 6E (w1440-p6e-bt-upnp-mdns) dual-arch regression test:
 *   1. BluetoothAPIs / bthprops.cpl + WinRT BluetoothAdapter / BluetoothLEDevice /
 *      BluetoothLEAdvertisementWatcher (headless 0-delay behavior, dwSize & bad-pointer probing)
 *   2. mDNS (dnsapi.dll + ws2_32.dll .local): DnsServiceRegister/Browse/Resolve/DeRegister,
 *      loopback UDP RFC 6762/6763 wire-packet round-trip, malformed DNS compression-pointer
 *      rejection, and .local resolution via DnsQuery_W + getaddrinfo
 *   3. UPnP & SSDP (upnp.dll IUPnPDeviceFinder + hnetcfg.dll IUPnPNAT / IStaticPortMappingCollection):
 *      offline 0-hang checks, CRLF header-injection rejection, bad-pointer probing, and
 *      loopback mock SSDP + HTTP/SOAP IGD round-trip (Add/GetSpecific/GetGeneric/Delete/ExternalIP)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <windns.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0x5A, 4096);
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
    return p;
}

/* =========================================================================
 * 1. Bluetooth (BluetoothAPIs + WinRT BluetoothAdapter/LEDevice/AdvWatcher)
 * ========================================================================= */

typedef struct { DWORD dwSize; } BT_FIND_RADIO_PARAMS_;
typedef struct { union { uint64_t ullLong; BYTE rgBytes[6]; }; } BT_ADDR_;
typedef struct {
    DWORD dwSize; DWORD pad0; BT_ADDR_ address; WCHAR szName[248];
    ULONG ulClassofDevice; USHORT lmpSubversion; USHORT manufacturer;
} BT_RADIO_INFO_;
typedef struct {
    DWORD dwSize; BOOL fAuth; BOOL fRem; BOOL fUnk; BOOL fConn; BOOL fInq; BYTE cTo; HANDLE hRadio;
} BT_DEV_SEARCH_PARAMS_;
typedef struct {
    DWORD dwSize; DWORD pad0; BT_ADDR_ Address; ULONG ulClassofDevice;
    BOOL fConnected; BOOL fRemembered; BOOL fAuthenticated;
    SYSTEMTIME stLastSeen; SYSTEMTIME stLastUsed; WCHAR szName[248];
} BT_DEV_INFO_;

typedef HANDLE (WINAPI *pfn_BtFFR)(const BT_FIND_RADIO_PARAMS_ *, HANDLE *);
typedef BOOL   (WINAPI *pfn_BtFNR)(HANDLE, HANDLE *);
typedef BOOL   (WINAPI *pfn_BtFRC)(HANDLE);
typedef DWORD  (WINAPI *pfn_BtGRI)(HANDLE, BT_RADIO_INFO_ *);
typedef HANDLE (WINAPI *pfn_BtFFD)(const BT_DEV_SEARCH_PARAMS_ *, BT_DEV_INFO_ *);
typedef BOOL   (WINAPI *pfn_BtFND)(HANDLE, BT_DEV_INFO_ *);
typedef BOOL   (WINAPI *pfn_BtFDC)(HANDLE);
typedef DWORD  (WINAPI *pfn_BtGDI)(HANDLE, BT_DEV_INFO_ *);
typedef HRESULT (WINAPI *pfn_GattSvc)(HANDLE, USHORT, void *, USHORT *, ULONG);
typedef HRESULT (WINAPI *pfn_GattChr)(HANDLE, void *, USHORT, void *, USHORT *, ULONG);
typedef HRESULT (WINAPI *pfn_GattVal)(HANDLE, void *, ULONG, void *, USHORT *, ULONG);

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pfn_RoInit)(int);
typedef void    (WINAPI *pfn_RoUninit)(void);
typedef HRESULT (WINAPI *pfn_RoGetActFactory)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_WinCreateStr)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WinDeleteStr)(HSTRING_);
typedef const WCHAR *(WINAPI *pfn_WinGetRaw)(HSTRING_, UINT32 *);

typedef struct IInspectable_ IInspectable_;
typedef struct IInspectableVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IInspectable_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IInspectable_ *);
    ULONG   (WINAPI *Release)(IInspectable_ *);
    HRESULT (WINAPI *GetIids)(IInspectable_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInspectable_ *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IInspectable_ *, int *);
} IInspectableVtbl_;
struct IInspectable_ { const IInspectableVtbl_ *lpVtbl; };

typedef struct IAsyncOpObj_ IAsyncOpObj_;
typedef struct IAsyncOpObjVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IAsyncOpObj_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IAsyncOpObj_ *);
    ULONG   (WINAPI *Release)(IAsyncOpObj_ *);
    HRESULT (WINAPI *GetIids)(IAsyncOpObj_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IAsyncOpObj_ *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IAsyncOpObj_ *, int *);
    HRESULT (WINAPI *put_Completed)(IAsyncOpObj_ *, void *);
    HRESULT (WINAPI *get_Completed)(IAsyncOpObj_ *, void **);
    HRESULT (WINAPI *GetResults)(IAsyncOpObj_ *, IInspectable_ **);
} IAsyncOpObjVtbl_;
struct IAsyncOpObj_ { const IAsyncOpObjVtbl_ *lpVtbl; };

typedef struct IBtAdapterStatics_ IBtAdapterStatics_;
typedef struct IBtAdapterStaticsVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IBtAdapterStatics_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IBtAdapterStatics_ *);
    ULONG   (WINAPI *Release)(IBtAdapterStatics_ *);
    HRESULT (WINAPI *GetIids)(IBtAdapterStatics_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IBtAdapterStatics_ *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IBtAdapterStatics_ *, int *);
    HRESULT (WINAPI *GetDeviceSelector)(IBtAdapterStatics_ *, HSTRING_ *);
    HRESULT (WINAPI *FromIdAsync)(IBtAdapterStatics_ *, HSTRING_, IAsyncOpObj_ **);
    HRESULT (WINAPI *GetDefaultAsync)(IBtAdapterStatics_ *, IAsyncOpObj_ **);
} IBtAdapterStaticsVtbl_;
struct IBtAdapterStatics_ { const IBtAdapterStaticsVtbl_ *lpVtbl; };

typedef struct IBtLEDevStatics_ IBtLEDevStatics_;
typedef struct IBtLEDevStaticsVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IBtLEDevStatics_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IBtLEDevStatics_ *);
    ULONG   (WINAPI *Release)(IBtLEDevStatics_ *);
    HRESULT (WINAPI *GetIids)(IBtLEDevStatics_ *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IBtLEDevStatics_ *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IBtLEDevStatics_ *, int *);
    HRESULT (WINAPI *FromIdAsync)(IBtLEDevStatics_ *, HSTRING_, IAsyncOpObj_ **);
    HRESULT (WINAPI *FromBluetoothAddressAsync)(IBtLEDevStatics_ *, uint64_t, IAsyncOpObj_ **);
    HRESULT (WINAPI *GetDeviceSelector)(IBtLEDevStatics_ *, HSTRING_ *);
} IBtLEDevStaticsVtbl_;
struct IBtLEDevStatics_ { const IBtLEDevStaticsVtbl_ *lpVtbl; };

static const GUID IID_IBtAdapterStatics_ = { 0x8b02fb6a, 0xac4c, 0x4741, { 0x86,0x61, 0x8e,0xab,0x7d,0x17,0xea,0x9f } };
static const GUID IID_IBtLEDevStatics_   = { 0xc8cf1a19, 0xf0b6, 0x4bf0, { 0x86,0x89, 0x41,0x30,0x3d,0xe2,0xd9,0xf4 } };

static void test_bluetooth(void *ro_page)
{
    HMODULE hBt = LoadLibraryA("bluetoothapis.dll");
    CHECK(hBt != NULL, "LoadLibrary(bluetoothapis.dll)");
    if (!hBt) return;

    pfn_BtFFR pFFR = (pfn_BtFFR)GetProcAddress(hBt, "BluetoothFindFirstRadio");
    pfn_BtFNR pFNR = (pfn_BtFNR)GetProcAddress(hBt, "BluetoothFindNextRadio");
    pfn_BtFRC pFRC = (pfn_BtFRC)GetProcAddress(hBt, "BluetoothFindRadioClose");
    pfn_BtGRI pGRI = (pfn_BtGRI)GetProcAddress(hBt, "BluetoothGetRadioInfo");
    pfn_BtFFD pFFD = (pfn_BtFFD)GetProcAddress(hBt, "BluetoothFindFirstDevice");
    pfn_BtFND pFND = (pfn_BtFND)GetProcAddress(hBt, "BluetoothFindNextDevice");
    pfn_BtFDC pFDC = (pfn_BtFDC)GetProcAddress(hBt, "BluetoothFindDeviceClose");
    pfn_BtGDI pGDI = (pfn_BtGDI)GetProcAddress(hBt, "BluetoothGetDeviceInfo");
    pfn_GattSvc pGS = (pfn_GattSvc)GetProcAddress(hBt, "BluetoothGATTGetServices");
    pfn_GattChr pGC = (pfn_GattChr)GetProcAddress(hBt, "BluetoothGATTGetCharacteristics");
    pfn_GattVal pGV = (pfn_GattVal)GetProcAddress(hBt, "BluetoothGATTGetCharacteristicValue");
    CHECK(pFFR && pFNR && pFRC && pGRI && pFFD && pFND && pFDC && pGDI && pGS && pGC && pGV, "bt exports present");

    /* Radio enumeration probing & headless 0-radio check */
    BT_FIND_RADIO_PARAMS_ frp = { sizeof(frp) };
    HANDLE hRad = (HANDLE)(uintptr_t)0x1234;
    DWORD t0 = GetTickCount();
    SetLastError(0);
    CHECK(pFFR(NULL, &hRad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "BtFFR NULL params");
    frp.dwSize = 0;
    CHECK(pFFR(&frp, &hRad) == NULL && GetLastError() == ERROR_REVISION_MISMATCH, "BtFFR bad dwSize");
    frp.dwSize = sizeof(frp);
    CHECK(pFFR(&frp, (HANDLE *)ro_page) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "BtFFR ro phRadio");
    SetLastError(0);
    CHECK(pFFR(&frp, &hRad) == NULL && GetLastError() == ERROR_NO_MORE_ITEMS && hRad == NULL, "BtFFR headless no-radio");
    CHECK(GetTickCount() - t0 < 500, "BtFFR headless 0-delay");

    SetLastError(0);
    CHECK(!pFNR((HANDLE)(uintptr_t)0xB7F9999, &hRad) && GetLastError() == ERROR_INVALID_HANDLE, "BtFNR bad handle");
    CHECK(!pFNR((HANDLE)(uintptr_t)0xB7F9999, (HANDLE *)ro_page) && GetLastError() == ERROR_INVALID_PARAMETER, "BtFNR ro out");
    CHECK(!pFRC((HANDLE)(uintptr_t)0xB7F9999) && GetLastError() == ERROR_INVALID_HANDLE, "BtFRC bad handle");

    /* BluetoothGetRadioInfo probing */
    BT_RADIO_INFO_ ri; memset(&ri, 0, sizeof(ri));
    CHECK(pGRI(NULL, NULL) == ERROR_INVALID_PARAMETER, "BtGRI NULL out");
    CHECK(pGRI(NULL, (BT_RADIO_INFO_ *)ro_page) == ERROR_INVALID_PARAMETER, "BtGRI ro out");
    CHECK(pGRI(NULL, &ri) == ERROR_INVALID_PARAMETER, "BtGRI NULL handle bad dwSize");
    CHECK(pGRI((HANDLE)(uintptr_t)0x1234, &ri) == ERROR_REVISION_MISMATCH, "BtGRI bad dwSize");
    ri.dwSize = sizeof(ri);
    CHECK(pGRI(NULL, &ri) == ERROR_INVALID_PARAMETER, "BtGRI NULL handle");
    CHECK(pGRI((HANDLE)(uintptr_t)0x1234, &ri) == ERROR_INVALID_HANDLE, "BtGRI bad handle");

    /* Radio handle type safety / ABA check: an unrelated kernel Event handle must be rejected */
    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(hEv != NULL, "CreateEventW for radio handle type check");
    if (hEv) {
        CHECK(pGRI(hEv, &ri) == ERROR_INVALID_HANDLE, "BtGRI rejects non-radio kernel handle");
        BT_DEV_SEARCH_PARAMS_ sp2; memset(&sp2, 0, sizeof(sp2));
        sp2.dwSize = sizeof(sp2); sp2.fConn = TRUE; sp2.hRadio = hEv;
        BT_DEV_INFO_ di2; memset(&di2, 0, sizeof(di2)); di2.dwSize = sizeof(di2);
        CHECK(pFFD(&sp2, &di2) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "BtFFD rejects non-radio hRadio");
        CHECK(pGDI(hEv, &di2) == ERROR_INVALID_HANDLE, "BtGDI rejects non-radio hRadio");
        CloseHandle(hEv);
    }
    /* phRadio == NULL must not leak or fail unexpectedly */
    SetLastError(0);
    CHECK(pFFR(&frp, NULL) == NULL && GetLastError() == ERROR_NO_MORE_ITEMS, "BtFFR NULL phRadio headless");

    /* BluetoothFindFirstDevice / NextDevice / GetDeviceInfo probing */
    BT_DEV_SEARCH_PARAMS_ sp; memset(&sp, 0, sizeof(sp));
    BT_DEV_INFO_ di; memset(&di, 0, sizeof(di));
    CHECK(pFFD(NULL, &di) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "BtFFD NULL sp");
    CHECK(pFFD(&sp, (BT_DEV_INFO_ *)ro_page) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "BtFFD ro di");
    CHECK(pFFD(&sp, &di) == NULL && GetLastError() == ERROR_REVISION_MISMATCH, "BtFFD bad dwSize");
    sp.dwSize = sizeof(sp); di.dwSize = sizeof(di);
    sp.fInq = TRUE; sp.cTo = 49;
    CHECK(pFFD(&sp, &di) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "BtFFD cTo > 48");
    sp.fInq = FALSE; sp.cTo = 1; sp.fConn = TRUE;
    CHECK(pFFD(&sp, &di) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "BtFFD headless");
    CHECK(!pFND((HANDLE)(uintptr_t)0xB7F9999, &di) && GetLastError() == ERROR_INVALID_HANDLE, "BtFND bad handle");
    CHECK(!pFDC((HANDLE)(uintptr_t)0xB7F9999) && GetLastError() == ERROR_INVALID_HANDLE, "BtFDC bad handle");
    CHECK(pGDI(NULL, (BT_DEV_INFO_ *)ro_page) == ERROR_INVALID_PARAMETER, "BtGDI ro di");
    CHECK(pGDI(NULL, &di) == ERROR_NOT_FOUND, "BtGDI not found");

    /* BluetoothGATT* probing */
    USHORT act = 99;
    CHECK(pGS(NULL, 0, NULL, NULL, 0) == E_POINTER, "GattSvc NULL actual");
    CHECK(pGS(NULL, 0, NULL, (USHORT *)ro_page, 0) == E_INVALIDARG, "GattSvc ro actual");
    CHECK(pGS(NULL, 0, NULL, &act, 0) == E_HANDLE && act == 0, "GattSvc NULL handle");
    act = 77;
    CHECK(pGC(NULL, NULL, 0, NULL, NULL, 0) == E_POINTER, "GattChr NULL actual");
    CHECK(pGC((HANDLE)(uintptr_t)0x42, NULL, 0, NULL, &act, 0) == E_HANDLE && act == 0, "GattChr bad handle");
    CHECK(pGV(NULL, NULL, 2, NULL, &act, 0) == E_INVALIDARG, "GattVal small DataSize");
    CHECK(pGV(NULL, NULL, 0, NULL, &act, 0) == E_HANDLE && act == 0, "GattVal NULL handle");

    /* WinRT BluetoothAdapter & BluetoothLEDevice */
    HMODULE hCom = LoadLibraryA("combase.dll");
    if (hCom) {
        pfn_RoInit pRoInit = (pfn_RoInit)GetProcAddress(hCom, "RoInitialize");
        pfn_RoUninit pRoUninit = (pfn_RoUninit)GetProcAddress(hCom, "RoUninitialize");
        pfn_RoGetActFactory pGetFac = (pfn_RoGetActFactory)GetProcAddress(hCom, "RoGetActivationFactory");
        pfn_WinCreateStr pCreateStr = (pfn_WinCreateStr)GetProcAddress(hCom, "WindowsCreateString");
        pfn_WinDeleteStr pDelStr = (pfn_WinDeleteStr)GetProcAddress(hCom, "WindowsDeleteString");
        pfn_WinGetRaw pGetRaw = (pfn_WinGetRaw)GetProcAddress(hCom, "WindowsGetStringRawBuffer");
        if (pRoInit && pGetFac && pCreateStr && pDelStr && pGetRaw) {
            HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
            BOOL ro_ok = SUCCEEDED(hr);
            HSTRING_ cls = NULL;
            const WCHAR *ad_name = L"Windows.Devices.Bluetooth.BluetoothAdapter";
            CHECK(SUCCEEDED(pCreateStr(ad_name, (UINT32)wcslen(ad_name), &cls)), "HSTRING BluetoothAdapter");
            IBtAdapterStatics_ *stat = NULL;
            CHECK(SUCCEEDED(pGetFac(cls, &IID_IBtAdapterStatics_, (void **)&stat)) && stat, "RoGetActivationFactory BluetoothAdapter");
            pDelStr(cls);
            if (stat) {
                HSTRING_ sel = NULL;
                CHECK(stat->lpVtbl->GetDeviceSelector(stat, NULL) == E_POINTER, "BtAdapter GetDeviceSelector NULL");
                CHECK(SUCCEEDED(stat->lpVtbl->GetDeviceSelector(stat, &sel)) && sel != NULL, "BtAdapter GetDeviceSelector");
                if (sel) {
                    UINT32 slen = 0;
                    const WCHAR *raw = pGetRaw(sel, &slen);
                    CHECK(raw && wcsstr(raw, L"92383B0E-F90E-4AC9-8D44-8C2D0D0EBDA2") != NULL, "BtAdapter selector GUID");
                    pDelStr(sel);
                }
                CHECK(stat->lpVtbl->GetDefaultAsync(stat, NULL) == E_POINTER, "BtAdapter GetDefaultAsync NULL");
                CHECK(stat->lpVtbl->GetDefaultAsync(stat, (IAsyncOpObj_ **)ro_page) == E_POINTER, "BtAdapter GetDefaultAsync ro");
                IAsyncOpObj_ *op = NULL;
                CHECK(SUCCEEDED(stat->lpVtbl->GetDefaultAsync(stat, &op)) && op != NULL, "BtAdapter GetDefaultAsync");
                if (op) {
                    IInspectable_ *res = (IInspectable_ *)(uintptr_t)0xdead;
                    CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &res)) && res == NULL, "BtAdapter headless NULL result");
                    op->lpVtbl->Release(op);
                }
                stat->lpVtbl->Release(stat);
            }

            const WCHAR *le_name = L"Windows.Devices.Bluetooth.BluetoothLEDevice";
            CHECK(SUCCEEDED(pCreateStr(le_name, (UINT32)wcslen(le_name), &cls)), "HSTRING BluetoothLEDevice");
            IBtLEDevStatics_ *lestat = NULL;
            CHECK(SUCCEEDED(pGetFac(cls, &IID_IBtLEDevStatics_, (void **)&lestat)) && lestat, "RoGetActivationFactory BluetoothLEDevice");
            pDelStr(cls);
            if (lestat) {
                CHECK(lestat->lpVtbl->FromBluetoothAddressAsync(lestat, 0x112233445566ULL, (IAsyncOpObj_ **)ro_page) == E_POINTER,
                      "BtLEDevice FromAddr ro");
                IAsyncOpObj_ *op = NULL;
                CHECK(SUCCEEDED(lestat->lpVtbl->FromBluetoothAddressAsync(lestat, 0x112233445566ULL, &op)) && op,
                      "BtLEDevice FromAddr");
                if (op) {
                    IInspectable_ *res = (IInspectable_ *)(uintptr_t)0xdead;
                    CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &res)) && res == NULL, "BtLEDevice headless NULL result");
                    op->lpVtbl->Release(op);
                }
                lestat->lpVtbl->Release(lestat);
            }
            if (ro_ok && pRoUninit) pRoUninit();
        }
        FreeLibrary(hCom);
    }
    FreeLibrary(hBt);
}

/* =========================================================================
 * 2. mDNS (DnsService* + loopback UDP wire packets + malformed pointers + .local)
 * ========================================================================= */

typedef struct {
    LPWSTR pszInstanceName;
    LPWSTR pszHostName;
    IP4_ADDRESS *ip4Address;
    IP6_ADDRESS *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    PWSTR *keys;
    PWSTR *values;
    DWORD dwInterfaceIndex;
} DNS_SVC_INST_;

typedef struct { PVOID reserved; } DNS_SVC_CANCEL_;
typedef VOID (WINAPI *pfn_BrowseCb)(DWORD Status, PVOID pQueryContext, PDNS_RECORD pDnsRecord);
typedef VOID (WINAPI *pfn_ResolveCb)(DWORD Status, PVOID pQueryContext, DNS_SVC_INST_ *pInstance);
typedef VOID (WINAPI *pfn_RegCb)(DWORD Status, PVOID pQueryContext, DNS_SVC_INST_ *pInstance);

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    PCWSTR QueryName;
    pfn_BrowseCb pBrowseCallback;
    PVOID pQueryContext;
} DNS_SVC_BROWSE_REQ_;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    PWSTR QueryName;
    pfn_ResolveCb pResolveCompletionCallback;
    PVOID pQueryContext;
} DNS_SVC_RESOLVE_REQ_;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    DNS_SVC_INST_ *pServiceInstance;
    pfn_RegCb pRegisterCompletionCallback;
    PVOID pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} DNS_SVC_REG_REQ_;

typedef DNS_SVC_INST_ *(WINAPI *pfn_Ctor)(PCWSTR, PCWSTR, PIP4_ADDRESS, PIP6_ADDRESS, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *);
typedef VOID  (WINAPI *pfn_FreeInst)(DNS_SVC_INST_ *);
typedef LONG  (WINAPI *pfn_Browse)(DNS_SVC_BROWSE_REQ_ *, DNS_SVC_CANCEL_ *);
typedef LONG  (WINAPI *pfn_BrowseCancel)(DNS_SVC_CANCEL_ *);
typedef LONG  (WINAPI *pfn_Resolve)(DNS_SVC_RESOLVE_REQ_ *, DNS_SVC_CANCEL_ *);
typedef LONG  (WINAPI *pfn_ResolveCancel)(DNS_SVC_CANCEL_ *);
typedef DWORD (WINAPI *pfn_Reg)(DNS_SVC_REG_REQ_ *, DNS_SVC_CANCEL_ *);
typedef DWORD (WINAPI *pfn_DeReg)(DNS_SVC_REG_REQ_ *, DNS_SVC_CANCEL_ *);
typedef DNS_STATUS (WINAPI *pfn_DnsQueryW)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORD *, PVOID *);
typedef VOID (WINAPI *pfn_DnsFree)(PVOID, DNS_FREE_TYPE);

static pfn_DnsFree g_dns_free = NULL;
static pfn_FreeInst g_svc_free = NULL;

typedef struct {
    HANDLE ev;
    int ptr_hits;
    int srv_hits;
    int cancel_seen;
    WORD srv_port;
    WCHAR ptr_target[128];
} mdns_browse_ctx;

static VOID WINAPI on_mdns_browse(DWORD status, PVOID ctx, PDNS_RECORD recs)
{
    mdns_browse_ctx *b = (mdns_browse_ctx *)ctx;
    if (status == ERROR_CANCELLED) {
        b->cancel_seen = 1;
        return;
    }
    for (PDNS_RECORD r = recs; r; r = r->pNext) {
        if (r->wType == DNS_TYPE_PTR && r->Data.PTR.pNameHost) {
            b->ptr_hits++;
            wcsncpy(b->ptr_target, (const WCHAR *)r->Data.PTR.pNameHost, 127);
            b->ptr_target[127] = 0;
        } else if (r->wType == DNS_TYPE_SRV) {
            b->srv_hits++;
            b->srv_port = r->Data.SRV.wPort;
        }
    }
    if (recs && g_dns_free) g_dns_free(recs, DnsFreeRecordList);
    if (b->ptr_hits > 0) SetEvent(b->ev);
}

typedef struct {
    HANDLE ev;
    DWORD status;
    WORD port;
    DWORD ip4;
    DWORD prop_cnt;
    WCHAR host[128];
} mdns_resolve_ctx;

static VOID WINAPI on_mdns_resolve(DWORD status, PVOID ctx, DNS_SVC_INST_ *inst)
{
    mdns_resolve_ctx *r = (mdns_resolve_ctx *)ctx;
    r->status = status;
    if (inst) {
        r->port = inst->wPort;
        r->ip4 = inst->ip4Address ? *inst->ip4Address : 0;
        r->prop_cnt = inst->dwPropertyCount;
        if (inst->pszHostName) {
            wcsncpy(r->host, inst->pszHostName, 127);
            r->host[127] = 0;
        }
        if (g_svc_free) g_svc_free(inst);
    }
    SetEvent(r->ev);
}

static size_t put_dns_label(BYTE *buf, size_t pos, const char *s)
{
    size_t len = strlen(s);
    buf[pos++] = (BYTE)len;
    memcpy(buf + pos, s, len);
    return pos + len;
}

static size_t build_remote_mdns_resp(BYTE *pkt, const char *inst_lbl, const char *svc_lbl,
                                     const char *proto_lbl, const char *host_lbl, WORD port, DWORD ip4_net)
{
    memset(pkt, 0, 12);
    pkt[2] = 0x84; /* QR=1, AA=1 */
    pkt[7] = 4;    /* ANCOUNT = 4 (PTR, SRV, TXT, A) */
    size_t p = 12;

    /* 1. PTR: _p6etest._udp.local -> RemoteCoop._p6etest._udp.local (using compression pointer!) */
    size_t off_svc = p;
    p = put_dns_label(pkt, p, svc_lbl);
    p = put_dns_label(pkt, p, proto_lbl);
    size_t off_local = p;
    p = put_dns_label(pkt, p, "local");
    pkt[p++] = 0;
    pkt[p++] = 0; pkt[p++] = 12; /* PTR */
    pkt[p++] = 0; pkt[p++] = 1;  /* IN */
    pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 120; /* TTL=120 */
    WORD ptr_rdlen = (WORD)(1 + strlen(inst_lbl) + 2);
    pkt[p++] = (BYTE)(ptr_rdlen >> 8); pkt[p++] = (BYTE)(ptr_rdlen & 0xFF);
    size_t off_inst = p;
    p = put_dns_label(pkt, p, inst_lbl);
    pkt[p++] = (BYTE)(0xC0 | ((off_svc >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_svc & 0xFF);

    /* 2. SRV: <ptr to inst> -> remotepeer.local:port */
    pkt[p++] = (BYTE)(0xC0 | ((off_inst >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_inst & 0xFF);
    pkt[p++] = 0; pkt[p++] = 33; /* SRV */
    pkt[p++] = 0x80; pkt[p++] = 1;
    pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 120;
    WORD srv_rdlen = (WORD)(6 + 1 + strlen(host_lbl) + 2);
    pkt[p++] = (BYTE)(srv_rdlen >> 8); pkt[p++] = (BYTE)(srv_rdlen & 0xFF);
    pkt[p++] = 0; pkt[p++] = 0; /* prio */
    pkt[p++] = 0; pkt[p++] = 0; /* weight */
    pkt[p++] = (BYTE)(port >> 8); pkt[p++] = (BYTE)(port & 0xFF);
    size_t off_host = p;
    p = put_dns_label(pkt, p, host_lbl);
    pkt[p++] = (BYTE)(0xC0 | ((off_local >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_local & 0xFF);

    /* 3. TXT: <ptr to inst> -> "ver=2", "map=arena" */
    pkt[p++] = (BYTE)(0xC0 | ((off_inst >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_inst & 0xFF);
    pkt[p++] = 0; pkt[p++] = 16; /* TXT */
    pkt[p++] = 0x80; pkt[p++] = 1;
    pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 120;
    const char *t1 = "ver=2", *t2 = "map=arena";
    WORD txt_rdlen = (WORD)(1 + strlen(t1) + 1 + strlen(t2));
    pkt[p++] = (BYTE)(txt_rdlen >> 8); pkt[p++] = (BYTE)(txt_rdlen & 0xFF);
    p = put_dns_label(pkt, p, t1);
    p = put_dns_label(pkt, p, t2);

    /* 4. A: <ptr to host> -> ip4_net */
    pkt[p++] = (BYTE)(0xC0 | ((off_host >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_host & 0xFF);
    pkt[p++] = 0; pkt[p++] = 1; /* A */
    pkt[p++] = 0x80; pkt[p++] = 1;
    pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 120;
    pkt[p++] = 0; pkt[p++] = 4;
    memcpy(pkt + p, &ip4_net, 4);
    p += 4;
    return p;
}

static void test_mdns(void *ro_page)
{
    HMODULE hDns = LoadLibraryA("dnsapi.dll");
    CHECK(hDns != NULL, "LoadLibrary(dnsapi.dll)");
    if (!hDns) return;

    pfn_Ctor pCtor = (pfn_Ctor)GetProcAddress(hDns, "DnsServiceConstructInstance");
    g_svc_free = (pfn_FreeInst)GetProcAddress(hDns, "DnsServiceFreeInstance");
    pfn_Browse pBrowse = (pfn_Browse)GetProcAddress(hDns, "DnsServiceBrowse");
    pfn_BrowseCancel pBrowseCan = (pfn_BrowseCancel)GetProcAddress(hDns, "DnsServiceBrowseCancel");
    pfn_Resolve pResolve = (pfn_Resolve)GetProcAddress(hDns, "DnsServiceResolve");
    pfn_ResolveCancel pResolveCan = (pfn_ResolveCancel)GetProcAddress(hDns, "DnsServiceResolveCancel");
    pfn_Reg pReg = (pfn_Reg)GetProcAddress(hDns, "DnsServiceRegister");
    pfn_DeReg pDeReg = (pfn_DeReg)GetProcAddress(hDns, "DnsServiceDeRegister");
    pfn_DnsQueryW pQueryW = (pfn_DnsQueryW)GetProcAddress(hDns, "DnsQuery_W");
    g_dns_free = (pfn_DnsFree)GetProcAddress(hDns, "DnsFree");
    CHECK(pCtor && g_svc_free && pBrowse && pBrowseCan && pResolve && pResolveCan && pReg && pDeReg && pQueryW && g_dns_free,
          "dnsapi mDNS exports");

    /* Pick a free loopback UDP port and activate loopback mDNS test hook */
    SOCKET probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in bind_sa; memset(&bind_sa, 0, sizeof(bind_sa));
    bind_sa.sin_family = AF_INET;
    bind_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_sa.sin_port = 0;
    CHECK(probe != INVALID_SOCKET && bind(probe, (struct sockaddr *)&bind_sa, sizeof(bind_sa)) == 0, "mDNS probe bind");
    int salen = (int)sizeof(bind_sa);
    getsockname(probe, (struct sockaddr *)&bind_sa, &salen);
    WORD mdns_port = ntohs(bind_sa.sin_port);
    closesocket(probe);

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)mdns_port);
    SetEnvironmentVariableA("TITANIA_TEST_MDNS_PORT", port_str);

    /* Parameter & bad-pointer probing */
    DNS_SVC_BROWSE_REQ_ breq; memset(&breq, 0, sizeof(breq));
    DNS_SVC_CANCEL_ bcan; memset(&bcan, 0, sizeof(bcan));
    CHECK(pBrowse(NULL, &bcan) == ERROR_INVALID_PARAMETER, "DnsServiceBrowse NULL req");
    CHECK(pBrowse(&breq, (DNS_SVC_CANCEL_ *)ro_page) == ERROR_INVALID_PARAMETER, "DnsServiceBrowse ro cancel");

    /* Start browse on _p6etest._udp.local */
    mdns_browse_ctx bctx; memset(&bctx, 0, sizeof(bctx));
    bctx.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    breq.Version = 1;
    breq.QueryName = L"_p6etest._udp.local";
    breq.pBrowseCallback = on_mdns_browse;
    breq.pQueryContext = &bctx;
    CHECK(pBrowse(&breq, &bcan) == DNS_REQUEST_PENDING, "DnsServiceBrowse pending");

    /* Inject malformed DNS packets (compression pointer self-loop, 2-node loop, OOB ptr) then valid wire response */
    SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(tx != INVALID_SOCKET, "mDNS tx sock");
    struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(mdns_port);

    BYTE bad_self_loop[16] = { 0,0, 0x84,0x00, 0,0, 0,1, 0,0, 0,0, 0xC0,0x0C, 0,1 };
    BYTE bad_mutual[16]    = { 0,0, 0x84,0x00, 0,0, 0,1, 0,0, 0,0, 0xC0,0x0E, 0xC0,0x0C };
    BYTE bad_oob[16]       = { 0,0, 0x84,0x00, 0,0, 0,1, 0,0, 0,0, 0xC0,0xFF, 0,1 };
    sendto(tx, (const char *)bad_self_loop, sizeof(bad_self_loop), 0, (struct sockaddr *)&dst, sizeof(dst));
    sendto(tx, (const char *)bad_mutual, sizeof(bad_mutual), 0, (struct sockaddr *)&dst, sizeof(dst));
    sendto(tx, (const char *)bad_oob, sizeof(bad_oob), 0, (struct sockaddr *)&dst, sizeof(dst));

    DWORD peer_ip = inet_addr("198.51.100.42");
    BYTE resp[512];
    size_t rlen = build_remote_mdns_resp(resp, "RemoteCoop", "_p6etest", "_udp", "remotepeer", 27015, peer_ip);
    CHECK(sendto(tx, (const char *)resp, (int)rlen, 0, (struct sockaddr *)&dst, sizeof(dst)) == (int)rlen, "mDNS send wire resp");
    CHECK(WaitForSingleObject(bctx.ev, 3000) == WAIT_OBJECT_0, "DnsServiceBrowse received wire resp");
    CHECK(bctx.ptr_hits >= 1 && bctx.srv_hits >= 1 && bctx.srv_port == 27015, "mDNS browse PTR+SRV port=%u", (unsigned)bctx.srv_port);
    CHECK(_wcsicmp(bctx.ptr_target, L"RemoteCoop._p6etest._udp.local") == 0, "mDNS browse PTR target");

    /* Resolve the peer learned from wire mDNS */
    mdns_resolve_ctx rctx; memset(&rctx, 0, sizeof(rctx));
    rctx.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DNS_SVC_RESOLVE_REQ_ rreq; memset(&rreq, 0, sizeof(rreq));
    DNS_SVC_CANCEL_ rcan; memset(&rcan, 0, sizeof(rcan));
    rreq.Version = 1;
    rreq.QueryName = L"RemoteCoop._p6etest._udp.local";
    rreq.pResolveCompletionCallback = on_mdns_resolve;
    rreq.pQueryContext = &rctx;
    CHECK(pResolve(&rreq, &rcan) == DNS_REQUEST_PENDING, "DnsServiceResolve pending");
    CHECK(WaitForSingleObject(rctx.ev, 3000) == WAIT_OBJECT_0, "DnsServiceResolve completed");
    CHECK(rctx.status == 0 && rctx.port == 27015 && rctx.ip4 == peer_ip && rctx.prop_cnt == 2,
          "mDNS resolve status=%lu port=%u ip=0x%08lx props=%lu",
          (unsigned long)rctx.status, (unsigned)rctx.port, (unsigned long)rctx.ip4, (unsigned long)rctx.prop_cnt);
    CHECK(_wcsicmp(rctx.host, L"remotepeer.local") == 0, "mDNS resolve host");

    /* .local resolution via DnsQuery_W AND ws2_32!getaddrinfo */
    PDNS_RECORD qrec = NULL;
    CHECK(pQueryW(L"remotepeer.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) == 0 && qrec != NULL, "DnsQuery_W remotepeer.local");
    if (qrec) {
        CHECK(qrec->wType == DNS_TYPE_A && qrec->Data.A.IpAddress == peer_ip, "DnsQuery_W .local IP match");
        g_dns_free(qrec, DnsFreeRecordList);
    }

    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    CHECK(getaddrinfo("remotepeer.local", "27015", &hints, &ai) == 0 && ai != NULL, "ws2_32 getaddrinfo remotepeer.local");
    if (ai) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ai->ai_addr;
        CHECK(s4->sin_addr.s_addr == peer_ip && ntohs(s4->sin_port) == 27015, "ws2_32 .local IP+port match");
        freeaddrinfo(ai);
        ai = NULL;
    }

    /* Review #5: invalid numeric/out-of-range service on .local getaddrinfo must fail, never return port 0/truncated */
    struct addrinfo nhints;
    memset(&nhints, 0, sizeof(nhints));
    nhints.ai_family = AF_INET;
    nhints.ai_socktype = SOCK_DGRAM;
    nhints.ai_flags = AI_NUMERICSERV;
    CHECK(getaddrinfo("remotepeer.local", "notaport", &nhints, &ai) != 0 && ai == NULL,
          "ws2_32 .local AI_NUMERICSERV non-numeric rejected");
    CHECK(getaddrinfo("remotepeer.local", "99999", &nhints, &ai) != 0 && ai == NULL,
          "ws2_32 .local AI_NUMERICSERV port > 65535 rejected");
    CHECK(getaddrinfo("remotepeer.local", "no_such_svc_p6e", &hints, &ai) != 0 && ai == NULL,
          "ws2_32 .local unknown service rejected");

    /* Non-existent .local lookup must return cleanly with bounded short timeout */
    DWORD qt0 = GetTickCount();
    qrec = NULL;
    CHECK(pQueryW(L"no-such-p6e-host.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) != 0 && qrec == NULL, "DnsQuery_W missing .local");
    CHECK(GetTickCount() - qt0 < 1500, "DnsQuery_W missing .local bounded timeout");

    CHECK(pBrowseCan(&bcan) == 0, "DnsServiceBrowseCancel");
    closesocket(tx);
    CloseHandle(bctx.ev);
    CloseHandle(rctx.ev);
    SetEnvironmentVariableA("TITANIA_TEST_MDNS_PORT", NULL);
    FreeLibrary(hDns);
}

/* =========================================================================
 * 3. UPnP & SSDP (upnp.dll IUPnPDeviceFinder + hnetcfg.dll IUPnPNAT)
 * ========================================================================= */

static const GUID CLSID_UPnPNAT_            = { 0xae1e00aa, 0x3fd5, 0x403c, { 0x8a,0x27, 0x2b,0xbd,0xc3,0x0c,0xd0,0xe1 } };
static const GUID IID_IUPnPNAT_             = { 0xb171c812, 0xcc76, 0x485a, { 0x94,0xd8, 0xb6,0xb3,0xa2,0x79,0x4e,0x99 } };
static const GUID CLSID_UPnPDeviceFinder_   = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7, 0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const GUID IID_IUPnPDeviceFinder_    = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9, 0x18,0x60,0x0a,0x53,0x9b,0x10 } };
static const GUID IID_IUPnPDeviceFinderCb_  = { 0x415a984a, 0x88b3, 0x49f3, { 0x92,0xaf, 0x05,0x08,0xbe,0xdf,0x0d,0x6c } };

typedef struct IStaticPortMapping_ IStaticPortMapping_;
typedef struct IStaticPortMappingVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IStaticPortMapping_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IStaticPortMapping_ *);
    ULONG   (WINAPI *Release)(IStaticPortMapping_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IStaticPortMapping_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IStaticPortMapping_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IStaticPortMapping_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IStaticPortMapping_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_ExternalIPAddress)(IStaticPortMapping_ *, BSTR *);
    HRESULT (WINAPI *get_ExternalPort)(IStaticPortMapping_ *, LONG *);
    HRESULT (WINAPI *get_InternalPort)(IStaticPortMapping_ *, LONG *);
    HRESULT (WINAPI *get_Protocol)(IStaticPortMapping_ *, BSTR *);
    HRESULT (WINAPI *get_InternalClient)(IStaticPortMapping_ *, BSTR *);
    HRESULT (WINAPI *get_Enabled)(IStaticPortMapping_ *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Description)(IStaticPortMapping_ *, BSTR *);
    HRESULT (WINAPI *EditInternalClient)(IStaticPortMapping_ *, BSTR);
    HRESULT (WINAPI *Enable)(IStaticPortMapping_ *, VARIANT_BOOL);
    HRESULT (WINAPI *EditDescription)(IStaticPortMapping_ *, BSTR);
    HRESULT (WINAPI *EditInternalPort)(IStaticPortMapping_ *, LONG);
} IStaticPortMappingVtbl_;
struct IStaticPortMapping_ { const IStaticPortMappingVtbl_ *lpVtbl; };

typedef struct IStaticPortMappingColl_ IStaticPortMappingColl_;
typedef struct IStaticPortMappingCollVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IStaticPortMappingColl_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IStaticPortMappingColl_ *);
    ULONG   (WINAPI *Release)(IStaticPortMappingColl_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IStaticPortMappingColl_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IStaticPortMappingColl_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IStaticPortMappingColl_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IStaticPortMappingColl_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IStaticPortMappingColl_ *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IStaticPortMappingColl_ *, LONG, BSTR, IStaticPortMapping_ **);
    HRESULT (WINAPI *get_Count)(IStaticPortMappingColl_ *, LONG *);
    HRESULT (WINAPI *Remove)(IStaticPortMappingColl_ *, LONG, BSTR);
    HRESULT (WINAPI *Add)(IStaticPortMappingColl_ *, LONG, BSTR, LONG, BSTR, VARIANT_BOOL, BSTR, IStaticPortMapping_ **);
} IStaticPortMappingCollVtbl_;
struct IStaticPortMappingColl_ { const IStaticPortMappingCollVtbl_ *lpVtbl; };

typedef struct IUPnPNAT_ IUPnPNAT_;
typedef struct IUPnPNATVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPNAT_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPNAT_ *);
    ULONG   (WINAPI *Release)(IUPnPNAT_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPNAT_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPNAT_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPNAT_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPNAT_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_StaticPortMappingCollection)(IUPnPNAT_ *, IStaticPortMappingColl_ **);
    HRESULT (WINAPI *get_DynamicPortMappingCollection)(IUPnPNAT_ *, void **);
    HRESULT (WINAPI *get_NATEventManager)(IUPnPNAT_ *, void **);
} IUPnPNATVtbl_;
struct IUPnPNAT_ { const IUPnPNATVtbl_ *lpVtbl; };

typedef struct IUPnPService_ IUPnPService_;
typedef struct IUPnPServiceVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPService_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPService_ *);
    ULONG   (WINAPI *Release)(IUPnPService_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPService_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPService_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPService_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPService_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *QueryStateVariable)(IUPnPService_ *, BSTR, VARIANT *);
    HRESULT (WINAPI *InvokeAction)(IUPnPService_ *, BSTR, VARIANT, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_ServiceTypeIdentifier)(IUPnPService_ *, BSTR *);
    HRESULT (WINAPI *AddCallback)(IUPnPService_ *, IUnknown *);
    HRESULT (WINAPI *get_Id)(IUPnPService_ *, BSTR *);
    HRESULT (WINAPI *get_LastTransportStatus)(IUPnPService_ *, LONG *);
} IUPnPServiceVtbl_;
struct IUPnPService_ { const IUPnPServiceVtbl_ *lpVtbl; };

typedef struct IUPnPServices_ IUPnPServices_;
typedef struct IUPnPServicesVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPServices_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPServices_ *);
    ULONG   (WINAPI *Release)(IUPnPServices_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPServices_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPServices_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPServices_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPServices_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(IUPnPServices_ *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IUPnPServices_ *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IUPnPServices_ *, BSTR, IUPnPService_ **);
} IUPnPServicesVtbl_;
struct IUPnPServices_ { const IUPnPServicesVtbl_ *lpVtbl; };

typedef struct IUPnPDevices_ IUPnPDevices_;
typedef struct IUPnPDevice_ IUPnPDevice_;
typedef struct IUPnPDeviceVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPDevice_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDevice_ *);
    ULONG   (WINAPI *Release)(IUPnPDevice_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDevice_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDevice_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDevice_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDevice_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_IsRootDevice)(IUPnPDevice_ *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_RootDevice)(IUPnPDevice_ *, IUPnPDevice_ **);
    HRESULT (WINAPI *get_ParentDevice)(IUPnPDevice_ *, IUPnPDevice_ **);
    HRESULT (WINAPI *get_HasChildren)(IUPnPDevice_ *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Children)(IUPnPDevice_ *, IUPnPDevices_ **);
    HRESULT (WINAPI *get_UniqueDeviceName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_FriendlyName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_Type)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_PresentationURL)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ManufacturerName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ManufacturerURL)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ModelName)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ModelNumber)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_Description)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_ModelURL)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_UPC)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *get_SerialNumber)(IUPnPDevice_ *, BSTR *);
    HRESULT (WINAPI *IconURL)(IUPnPDevice_ *, BSTR, LONG, LONG, LONG, BSTR *);
    HRESULT (WINAPI *get_Services)(IUPnPDevice_ *, IUPnPServices_ **);
} IUPnPDeviceVtbl_;
struct IUPnPDevice_ { const IUPnPDeviceVtbl_ *lpVtbl; };

typedef struct IUPnPDevicesVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPDevices_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDevices_ *);
    ULONG   (WINAPI *Release)(IUPnPDevices_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDevices_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDevices_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDevices_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDevices_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(IUPnPDevices_ *, LONG *);
    HRESULT (WINAPI *get__NewEnum)(IUPnPDevices_ *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IUPnPDevices_ *, BSTR, IUPnPDevice_ **);
} IUPnPDevicesVtbl_;
struct IUPnPDevices_ { const IUPnPDevicesVtbl_ *lpVtbl; };

typedef struct IUPnPDeviceFinder_ IUPnPDeviceFinder_;
typedef struct IUPnPDeviceFinderVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IUPnPDeviceFinder_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPDeviceFinder_ *);
    ULONG   (WINAPI *Release)(IUPnPDeviceFinder_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IUPnPDeviceFinder_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IUPnPDeviceFinder_ *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IUPnPDeviceFinder_ *, const GUID *, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IUPnPDeviceFinder_ *, DISPID, const GUID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *FindByType)(IUPnPDeviceFinder_ *, BSTR, DWORD, IUPnPDevices_ **);
    HRESULT (WINAPI *CreateAsyncFind)(IUPnPDeviceFinder_ *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(IUPnPDeviceFinder_ *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(IUPnPDeviceFinder_ *, LONG);
    HRESULT (WINAPI *FindByUDN)(IUPnPDeviceFinder_ *, BSTR, IUPnPDevice_ **);
} IUPnPDeviceFinderVtbl_;
struct IUPnPDeviceFinder_ { const IUPnPDeviceFinderVtbl_ *lpVtbl; };

/* Guest IUPnPDeviceFinderCallback implementation */
typedef struct MockFinderCb_ MockFinderCb_;
typedef struct MockFinderCbVtbl_ {
    HRESULT (WINAPI *QueryInterface)(MockFinderCb_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(MockFinderCb_ *);
    ULONG   (WINAPI *Release)(MockFinderCb_ *);
    HRESULT (WINAPI *DeviceAdded)(MockFinderCb_ *, LONG, IUPnPDevice_ *);
    HRESULT (WINAPI *DeviceRemoved)(MockFinderCb_ *, LONG, BSTR);
    HRESULT (WINAPI *SearchComplete)(MockFinderCb_ *, LONG);
} MockFinderCbVtbl_;
struct MockFinderCb_ {
    const MockFinderCbVtbl_ *lpVtbl;
    LONG refs;
    HANDLE ev_done;
    int added_count;
    int completed;
};

static HRESULT WINAPI mock_cb_qi(MockFinderCb_ *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IUPnPDeviceFinderCb_)) {
        InterlockedIncrement(&self->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_cb_addref(MockFinderCb_ *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mock_cb_release(MockFinderCb_ *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mock_cb_added(MockFinderCb_ *self, LONG id, IUPnPDevice_ *dev)
{
    (void)id;
    if (dev) self->added_count++;
    return S_OK;
}
static HRESULT WINAPI mock_cb_removed(MockFinderCb_ *self, LONG id, BSTR udn)
{
    (void)self; (void)id; (void)udn;
    return S_OK;
}
static HRESULT WINAPI mock_cb_complete(MockFinderCb_ *self, LONG id)
{
    (void)id;
    self->completed = 1;
    SetEvent(self->ev_done);
    return S_OK;
}
static const MockFinderCbVtbl_ g_mock_cb_vtbl = {
    mock_cb_qi, mock_cb_addref, mock_cb_release, mock_cb_added, mock_cb_removed, mock_cb_complete
};

typedef struct {
    IUPnPDeviceFinder_ *finder;
    LONG fid;
    HANDLE ev_go;
} AsyncRaceCtx_;

static DWORD WINAPI race_cancel_thread(void *arg)
{
    AsyncRaceCtx_ *c = (AsyncRaceCtx_ *)arg;
    WaitForSingleObject(c->ev_go, 2000);
    c->finder->lpVtbl->CancelAsyncFind(c->finder, c->fid);
    return 0;
}

/* Hostile IUnknown whose QueryInterface returns a non-readable vtable pointer for IUPnPDeviceFinderCallback */
typedef struct HostileCb_ HostileCb_;
typedef struct HostileCbVtbl_ {
    HRESULT (WINAPI *QueryInterface)(HostileCb_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(HostileCb_ *);
    ULONG   (WINAPI *Release)(HostileCb_ *);
} HostileCbVtbl_;
struct HostileCb_ { const HostileCbVtbl_ *lpVtbl; void *bad_obj; };
static HRESULT WINAPI hostile_qi(HostileCb_ *self, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = self->bad_obj;
    return S_OK;
}
static ULONG WINAPI hostile_ar(HostileCb_ *self) { (void)self; return 2; }
static ULONG WINAPI hostile_rel(HostileCb_ *self) { (void)self; return 1; }
static const HostileCbVtbl_ g_hostile_vtbl = { hostile_qi, hostile_ar, hostile_rel };

/* Loopback mock SSDP + HTTP/SOAP UPnP IGD server */
typedef struct {
    int used;
    int ext_port;
    int int_port;
    int enabled;
    char proto[8];
    char client[64];
    char desc[128];
} MockMapping;

typedef struct {
    SOCKET udp_sock;
    SOCKET tcp_sock;
    WORD udp_port;
    WORD tcp_port;
    volatile LONG stop;
    MockMapping maps[16];
} MockIgdState;

static int xml_extract(const char *xml, const char *tag, char *out, size_t cap)
{
    char open[64], close[64];
    snprintf(open, sizeof(open), "<%s>", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    const char *a = strstr(xml, open);
    if (!a) return 0;
    a += strlen(open);
    const char *b = strstr(a, close);
    if (!b) return 0;
    size_t n = (size_t)(b - a);
    if (n >= cap) n = cap - 1;
    memcpy(out, a, n);
    out[n] = '\0';
    return 1;
}

static DWORD WINAPI mock_ssdp_thread(void *arg)
{
    MockIgdState *st = (MockIgdState *)arg;
    char buf[2048];
    while (!InterlockedCompareExchange(&st->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(st->udp_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in from; int flen = (int)sizeof(from);
        int n = recvfrom(st->udp_sock, buf, (int)sizeof(buf) - 1, 0, (struct sockaddr *)&from, &flen);
        if (n <= 0) continue;
        buf[n] = '\0';
        if (strstr(buf, "M-SEARCH") == NULL) continue;
        char resp[1024];
        int rn = 0;
        if (strstr(buf, "ST: urn:titania:ssrf-test")) {
            /* Spoofed metadata IP & hostname LOCATIONs: must be rejected immediately with 0 DNS stall */
            rn = snprintf(resp, sizeof(resp),
                "HTTP/1.1 200 OK\r\n"
                "LOCATION: http://169.254.169.254/latest/meta-data\r\n"
                "ST: urn:titania:ssrf-test\r\n"
                "USN: uuid:ssrf-meta-1440::urn:titania:ssrf-test\r\n\r\n");
            sendto(st->udp_sock, resp, rn, 0, (struct sockaddr *)&from, flen);
            rn = snprintf(resp, sizeof(resp),
                "HTTP/1.1 200 OK\r\n"
                "LOCATION: http://nonexistent.invalid/igd.xml\r\n"
                "ST: urn:titania:ssrf-test\r\n"
                "USN: uuid:ssrf-host-1440::urn:titania:ssrf-test\r\n\r\n");
            sendto(st->udp_sock, resp, rn, 0, (struct sockaddr *)&from, flen);
            continue;
        }
        rn = snprintf(resp, sizeof(resp),
            "HTTP/1.1 200 OK\r\n"
            "CACHE-CONTROL: max-age=120\r\n"
            "LOCATION: http://127.0.0.1:%u/igd.xml#frag\r\n"
            "SERVER: TitaniaMockIGD/1.0 UPnP/1.1\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            "USN: uuid:titania-mock-igd-1440::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            (unsigned)st->tcp_port);
        sendto(st->udp_sock, resp, rn, 0, (struct sockaddr *)&from, flen);
    }
    return 0;
}

static DWORD WINAPI mock_http_thread(void *arg)
{
    MockIgdState *st = (MockIgdState *)arg;
    char req[8192];
    while (!InterlockedCompareExchange(&st->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(st->tcp_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(st->tcp_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        int total = 0;
        DWORD rcv_to = 500;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rcv_to, sizeof(rcv_to));
        while (total < (int)sizeof(req) - 1) {
            int r = recv(c, req + total, (int)sizeof(req) - 1 - total, 0);
            if (r <= 0) break;
            total += r;
            req[total] = '\0';
            char *hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) {
                const char *cl = strstr(req, "Content-Length:");
                int want_body = cl ? atoi(cl + 15) : 0;
                int have_body = total - (int)((hdr_end + 4) - req);
                if (have_body >= want_body) break;
            }
        }
        char body[4096];
        int code = 200;
        if (strncmp(req, "GET /igd.xml ", 13) == 0) {
            snprintf(body, sizeof(body),
                "<?xml version=\"1.0\"?>"
                "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">"
                "<device>"
                "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
                "<friendlyName>Titania Test Router</friendlyName>"
                "<manufacturer>Titania</manufacturer>"
                "<modelName>MockIGD-1440</modelName>"
                "<UDN>uuid:titania-mock-igd-1440</UDN>"
                "<serviceList><service>"
                "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                "<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>"
                "<controlURL>/ctl/IPConn#frag</controlURL>"
                "<eventSubURL>/evt/IPConn</eventSubURL>"
                "<SCPDURL>/scpd.xml</SCPDURL>"
                "</service></serviceList>"
                "</device></root>");
        } else if (strstr(req, "GetExternalIPAddress")) {
            snprintf(body, sizeof(body),
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>"
                "<u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
                "<NewExternalIPAddress>203.0.113.77</NewExternalIPAddress>"
                "</u:GetExternalIPAddressResponse></s:Body></s:Envelope>");
        } else if (strstr(req, "AddPortMapping")) {
            char ep[16] = "", ip[16] = "", pr[16] = "", cl[64] = "", en[8] = "1", ds[128] = "";
            xml_extract(req, "NewExternalPort", ep, sizeof(ep));
            xml_extract(req, "NewInternalPort", ip, sizeof(ip));
            xml_extract(req, "NewProtocol", pr, sizeof(pr));
            xml_extract(req, "NewInternalClient", cl, sizeof(cl));
            xml_extract(req, "NewEnabled", en, sizeof(en));
            xml_extract(req, "NewPortMappingDescription", ds, sizeof(ds));
            int slot = -1;
            for (int i = 0; i < 16; i++) {
                if (st->maps[i].used && st->maps[i].ext_port == atoi(ep) && _stricmp(st->maps[i].proto, pr) == 0) { slot = i; break; }
                if (!st->maps[i].used && slot < 0) slot = i;
            }
            if (slot >= 0) {
                st->maps[slot].used = 1;
                st->maps[slot].ext_port = atoi(ep);
                st->maps[slot].int_port = atoi(ip);
                st->maps[slot].enabled = atoi(en) != 0;
                snprintf(st->maps[slot].proto, sizeof(st->maps[slot].proto), "%s", pr);
                snprintf(st->maps[slot].client, sizeof(st->maps[slot].client), "%s", cl);
                snprintf(st->maps[slot].desc, sizeof(st->maps[slot].desc), "%s", ds);
            }
            snprintf(body, sizeof(body),
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>"
                "<u:AddPortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/>"
                "</s:Body></s:Envelope>");
        } else if (strstr(req, "GetSpecificPortMappingEntry")) {
            char ep[16] = "", pr[16] = "";
            xml_extract(req, "NewExternalPort", ep, sizeof(ep));
            xml_extract(req, "NewProtocol", pr, sizeof(pr));
            int found = -1;
            for (int i = 0; i < 16; i++) {
                if (st->maps[i].used && st->maps[i].ext_port == atoi(ep) && _stricmp(st->maps[i].proto, pr) == 0) { found = i; break; }
            }
            if (found >= 0) {
                snprintf(body, sizeof(body),
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>"
                    "<u:GetSpecificPortMappingEntryResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
                    "<NewInternalPort>%d</NewInternalPort>"
                    "<NewInternalClient>%s</NewInternalClient>"
                    "<NewEnabled>%d</NewEnabled>"
                    "<NewPortMappingDescription>%s</NewPortMappingDescription>"
                    "<NewLeaseDuration>0</NewLeaseDuration>"
                    "</u:GetSpecificPortMappingEntryResponse></s:Body></s:Envelope>",
                    st->maps[found].int_port, st->maps[found].client, st->maps[found].enabled, st->maps[found].desc);
            } else {
                code = 500;
                snprintf(body, sizeof(body), "<errorCode>714</errorCode>");
            }
        } else if (strstr(req, "GetGenericPortMappingEntry")) {
            char idxs[16] = "0";
            xml_extract(req, "NewPortMappingIndex", idxs, sizeof(idxs));
            int want = atoi(idxs), seen = 0, found = -1;
            for (int i = 0; i < 16; i++) {
                if (!st->maps[i].used) continue;
                if (seen == want) { found = i; break; }
                seen++;
            }
            if (found >= 0) {
                snprintf(body, sizeof(body),
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>"
                    "<u:GetGenericPortMappingEntryResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
                    "<NewExternalPort>%d</NewExternalPort>"
                    "<NewProtocol>%s</NewProtocol>"
                    "<NewInternalPort>%d</NewInternalPort>"
                    "<NewInternalClient>%s</NewInternalClient>"
                    "<NewEnabled>%d</NewEnabled>"
                    "<NewPortMappingDescription>%s</NewPortMappingDescription>"
                    "</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>",
                    st->maps[found].ext_port, st->maps[found].proto, st->maps[found].int_port,
                    st->maps[found].client, st->maps[found].enabled, st->maps[found].desc);
            } else {
                code = 500;
                snprintf(body, sizeof(body), "<errorCode>713</errorCode>");
            }
        } else if (strstr(req, "DeletePortMapping")) {
            char ep[16] = "", pr[16] = "";
            xml_extract(req, "NewExternalPort", ep, sizeof(ep));
            xml_extract(req, "NewProtocol", pr, sizeof(pr));
            int found = -1;
            for (int i = 0; i < 16; i++) {
                if (st->maps[i].used && st->maps[i].ext_port == atoi(ep) && _stricmp(st->maps[i].proto, pr) == 0) { found = i; break; }
            }
            if (found >= 0) {
                st->maps[found].used = 0;
                snprintf(body, sizeof(body),
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>"
                    "<u:DeletePortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/>"
                    "</s:Body></s:Envelope>");
            } else {
                code = 500;
                snprintf(body, sizeof(body), "<errorCode>714</errorCode>");
            }
        } else {
            code = 404;
            snprintf(body, sizeof(body), "Not Found");
        }
        char resp[4600];
        int rn = snprintf(resp, sizeof(resp),
            "HTTP/1.1 %d %s\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
            code, code == 200 ? "OK" : "Error", (unsigned)strlen(body), body);
        send(c, resp, rn, 0);
        closesocket(c);
    }
    return 0;
}

static void test_upnp_ssdp(void *ro_page)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    /* 1. Offline checks (zero hang in bwrap --unshare-net + CRLF injection & bad-pointer probing) */
    SetEnvironmentVariableA("TITANIA_TEST_SSDP_PORT", NULL);
    IUPnPNAT_ *nat0 = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_UPnPNAT_, NULL, CLSCTX_INPROC_SERVER, &IID_IUPnPNAT_, (void **)&nat0)) && nat0,
          "CoCreateInstance UPnPNAT");
    if (nat0) {
        CHECK(nat0->lpVtbl->get_StaticPortMappingCollection(nat0, NULL) == E_POINTER, "UPnPNAT NULL out");
        CHECK(nat0->lpVtbl->get_StaticPortMappingCollection(nat0, (IStaticPortMappingColl_ **)ro_page) == E_POINTER, "UPnPNAT ro out");
        IStaticPortMappingColl_ *c0 = (IStaticPortMappingColl_ *)(uintptr_t)0xdead;
        DWORD t0 = GetTickCount();
        CHECK(nat0->lpVtbl->get_StaticPortMappingCollection(nat0, &c0) == S_OK && c0 == NULL, "UPnPNAT offline NULL collection");
        CHECK(GetTickCount() - t0 < 1000, "UPnPNAT offline fast return");
        nat0->lpVtbl->Release(nat0);
    }

    IUPnPDeviceFinder_ *finder = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_UPnPDeviceFinder_, NULL, CLSCTX_INPROC_SERVER, &IID_IUPnPDeviceFinder_, (void **)&finder)) && finder,
          "CoCreateInstance UPnPDeviceFinder");
    if (!finder) { CoUninitialize(); return; }

    BSTR bBadCrlf = SysAllocString(L"upnp:rootdevice\r\nX-Inject: 1");
    BSTR bIgdType = SysAllocString(L"urn:schemas-upnp-org:device:InternetGatewayDevice:1");
    IUPnPDevices_ *devs0 = NULL;
    CHECK(finder->lpVtbl->FindByType(finder, bIgdType, 0, NULL) == E_POINTER, "Finder FindByType NULL out");
    CHECK(finder->lpVtbl->FindByType(finder, bIgdType, 0, (IUPnPDevices_ **)ro_page) == E_POINTER, "Finder FindByType ro out");
    CHECK(finder->lpVtbl->FindByType(finder, bBadCrlf, 0, &devs0) == E_INVALIDARG && devs0 == NULL, "Finder rejects CRLF injection");
    CHECK(finder->lpVtbl->FindByType(finder, bIgdType, 0, &devs0) == S_OK && devs0 != NULL, "Finder offline empty devices");
    if (devs0) {
        LONG cnt = -1;
        CHECK(devs0->lpVtbl->get_Count(devs0, &cnt) == S_OK && cnt == 0, "Finder offline count=0");
        devs0->lpVtbl->Release(devs0);
    }
    SysFreeString(bBadCrlf);

    /* 2. Start loopback mock SSDP + HTTP/SOAP IGD server */
    MockIgdState igd; memset(&igd, 0, sizeof(igd));
    igd.udp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    igd.tcp_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in usa, tsa;
    memset(&usa, 0, sizeof(usa)); usa.sin_family = AF_INET; usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    memset(&tsa, 0, sizeof(tsa)); tsa.sin_family = AF_INET; tsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(igd.udp_sock, (struct sockaddr *)&usa, sizeof(usa)) == 0, "mock SSDP bind");
    CHECK(bind(igd.tcp_sock, (struct sockaddr *)&tsa, sizeof(tsa)) == 0 && listen(igd.tcp_sock, 8) == 0, "mock HTTP bind");
    int ulen = (int)sizeof(usa), tlen = (int)sizeof(tsa);
    getsockname(igd.udp_sock, (struct sockaddr *)&usa, &ulen);
    getsockname(igd.tcp_sock, (struct sockaddr *)&tsa, &tlen);
    igd.udp_port = ntohs(usa.sin_port);
    igd.tcp_port = ntohs(tsa.sin_port);

    HANDLE hUdp = CreateThread(NULL, 0, mock_ssdp_thread, &igd, 0, NULL);
    HANDLE hTcp = CreateThread(NULL, 0, mock_http_thread, &igd, 0, NULL);

    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%u", (unsigned)igd.udp_port);
    SetEnvironmentVariableA("TITANIA_TEST_SSDP_PORT", pbuf);

    /* 2a. IUPnPDeviceFinder sync FindByType + device/service inspection */
    IUPnPDevices_ *devs = NULL;
    CHECK(finder->lpVtbl->FindByType(finder, bIgdType, 0, &devs) == S_OK && devs != NULL, "Finder FindByType mock IGD");
    if (devs) {
        LONG cnt = 0;
        CHECK(devs->lpVtbl->get_Count(devs, &cnt) == S_OK && cnt == 1, "Finder mock count=%ld", (long)cnt);
        BSTR bUdn = SysAllocString(L"uuid:titania-mock-igd-1440");
        IUPnPDevice_ *dev = NULL;
        CHECK(devs->lpVtbl->get_Item(devs, bUdn, &dev) == S_OK && dev != NULL, "Finder get_Item by UDN");
        if (dev) {
            BSTR fname = NULL, model = NULL;
            CHECK(dev->lpVtbl->get_FriendlyName(dev, &fname) == S_OK && fname && wcscmp(fname, L"Titania Test Router") == 0,
                  "UPnPDevice FriendlyName");
            CHECK(dev->lpVtbl->get_ModelName(dev, &model) == S_OK && model && wcscmp(model, L"MockIGD-1440") == 0,
                  "UPnPDevice ModelName");
            if (fname) SysFreeString(fname);
            if (model) SysFreeString(model);
            IUPnPServices_ *svcs = NULL;
            CHECK(dev->lpVtbl->get_Services(dev, &svcs) == S_OK && svcs != NULL, "UPnPDevice get_Services");
            if (svcs) {
                LONG scnt = 0;
                CHECK(svcs->lpVtbl->get_Count(svcs, &scnt) == S_OK && scnt == 1, "UPnPServices count=%ld", (long)scnt);
                /* Review #3a: SOAP XML/header injection via InvokeAction must be rejected with E_INVALIDARG */
                BSTR bSid = SysAllocString(L"urn:upnp-org:serviceId:WANIPConn1");
                IUPnPService_ *svc = NULL;
                CHECK(svcs->lpVtbl->get_Item(svcs, bSid, &svc) == S_OK && svc != NULL, "UPnPServices get_Item");
                if (svc) {
                    VARIANT in_v, out_v, ret_v;
                    VariantInit(&in_v); VariantInit(&out_v); VariantInit(&ret_v);
                    const WCHAR *bad_acts[] = {
                        L"AddPortMapping><Evil/>",
                        L"Foo\"Bar",
                        L"Act#Inject",
                        L"Act With Space",
                        L"123BadStart",
                    };
                    for (size_t i = 0; i < sizeof(bad_acts) / sizeof(bad_acts[0]); i++) {
                        BSTR ba = SysAllocString(bad_acts[i]);
                        CHECK(svc->lpVtbl->InvokeAction(svc, ba, in_v, &out_v, &ret_v) == E_INVALIDARG,
                              "UPnPService InvokeAction rejects injected action #%u", (unsigned)i);
                        SysFreeString(ba);
                    }
                    svc->lpVtbl->Release(svc);
                }
                SysFreeString(bSid);
                svcs->lpVtbl->Release(svcs);
            }
            dev->lpVtbl->Release(dev);
        }
        SysFreeString(bUdn);
        devs->lpVtbl->Release(devs);
    }

    /* Review #3b: spoofed metadata/hostname LOCATIONs rejected immediately (0 DNS stall, 0 devices) */
    {
        BSTR bSsrf = SysAllocString(L"urn:titania:ssrf-test");
        IUPnPDevices_ *sdevs = NULL;
        DWORD st0 = GetTickCount();
        CHECK(finder->lpVtbl->FindByType(finder, bSsrf, 0, &sdevs) == S_OK && sdevs != NULL, "Finder SSRF target");
        CHECK(GetTickCount() - st0 < 1000, "Finder SSRF no DNS hang");
        if (sdevs) {
            LONG sc = -1;
            CHECK(sdevs->lpVtbl->get_Count(sdevs, &sc) == S_OK && sc == 0, "Finder SSRF rejected count=%ld", (long)sc);
            sdevs->lpVtbl->Release(sdevs);
        }
        SysFreeString(bSsrf);
    }

    /* Review #2: hostile QI returning unprobed callback vtable + immediate StartAsyncFind/CancelAsyncFind drain */
    {
        HostileCb_ hcb = { &g_hostile_vtbl, (void *)(uintptr_t)0x1000 };
        LONG bad_id = 0;
        CHECK(finder->lpVtbl->CreateAsyncFind(finder, bIgdType, 0, (IUnknown *)&hcb, &bad_id) == E_INVALIDARG && bad_id == 0,
              "Finder CreateAsyncFind rejects hostile QI bad vtable");

        for (int iter = 0; iter < 5; iter++) {
            MockFinderCb_ fast_cb = { &g_mock_cb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
            LONG fid = 0;
            CHECK(finder->lpVtbl->CreateAsyncFind(finder, bIgdType, 0, (IUnknown *)&fast_cb, &fid) == S_OK && fid > 0,
                  "Finder fast-cancel CreateAsyncFind #%d", iter);
            CHECK(finder->lpVtbl->StartAsyncFind(finder, fid) == S_OK, "Finder fast-cancel StartAsyncFind #%d", iter);
            CHECK(finder->lpVtbl->CancelAsyncFind(finder, fid) == S_OK, "Finder fast-cancel CancelAsyncFind #%d", iter);
            /* CancelAsyncFind must have drained the worker before returning, so fast_cb.refs is back to 1 */
            CHECK(fast_cb.refs == 1, "Finder fast-cancel worker drained refs=%ld #%d", (long)fast_cb.refs, iter);
            CloseHandle(fast_cb.ev_done);
        }

        /* Concurrent StartAsyncFind + CancelAsyncFind race loop (pins !keep drain path without host UAF) */
        for (int iter = 0; iter < 8; iter++) {
            MockFinderCb_ race_cb = { &g_mock_cb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
            LONG fid = 0;
            CHECK(finder->lpVtbl->CreateAsyncFind(finder, bIgdType, 0, (IUnknown *)&race_cb, &fid) == S_OK && fid > 0,
                  "Finder race CreateAsyncFind #%d", iter);
            HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
            AsyncRaceCtx_ rctx = { finder, fid, ev_go };
            HANDLE ht = CreateThread(NULL, 0, race_cancel_thread, &rctx, 0, NULL);
            SetEvent(ev_go);
            finder->lpVtbl->StartAsyncFind(finder, fid);
            WaitForSingleObject(ht, 3000);
            CloseHandle(ht);
            CloseHandle(ev_go);
            CHECK(race_cb.refs == 1, "Finder race drained refs=%ld #%d", (long)race_cb.refs, iter);
            CloseHandle(race_cb.ev_done);
        }
    }

    /* 2b. IUPnPDeviceFinder CreateAsyncFind / StartAsyncFind / CancelAsyncFind */
    MockFinderCb_ cb = { &g_mock_cb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
    LONG find_id = 0;
    CHECK(finder->lpVtbl->CreateAsyncFind(finder, bIgdType, 0, (IUnknown *)&cb, &find_id) == S_OK && find_id > 0,
          "Finder CreateAsyncFind");
    CHECK(finder->lpVtbl->StartAsyncFind(finder, find_id) == S_OK, "Finder StartAsyncFind");
    CHECK(WaitForSingleObject(cb.ev_done, 3000) == WAIT_OBJECT_0 && cb.added_count == 1 && cb.completed == 1,
          "Finder async callbacks added=%d done=%d", cb.added_count, cb.completed);
    CHECK(finder->lpVtbl->CancelAsyncFind(finder, find_id) == S_OK, "Finder CancelAsyncFind");
    CloseHandle(cb.ev_done);

    /* 2c. IUPnPNAT / IStaticPortMappingCollection SOAP Add / GetSpecific / GetGeneric / Remove */
    IUPnPNAT_ *nat = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_UPnPNAT_, NULL, CLSCTX_INPROC_SERVER, &IID_IUPnPNAT_, (void **)&nat)) && nat,
          "CoCreateInstance UPnPNAT mock");
    if (nat) {
        IStaticPortMappingColl_ *coll = NULL;
        CHECK(nat->lpVtbl->get_StaticPortMappingCollection(nat, &coll) == S_OK && coll != NULL,
              "UPnPNAT discovers mock IGD");
        if (coll) {
            BSTR bProto = SysAllocString(L"UDP");
            BSTR bClient = SysAllocString(L"192.168.1.50");
            BSTR bDesc = SysAllocString(L"TitaniaCoop");
            IStaticPortMapping_ *pm = NULL;

            CHECK(coll->lpVtbl->Add(coll, 27015, bProto, 27015, bClient, VARIANT_TRUE, bDesc, (IStaticPortMapping_ **)ro_page) == E_POINTER,
                  "SPMColl Add ro out");

            /* Review #4: non-NUL-terminated BSTR 2 bytes before PAGE_NOACCESS must return E_INVALIDARG, not AV */
            {
                BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (guard) {
                    DWORD oldp = 0;
                    WCHAR *bad_bstr = (WCHAR *)(guard + 4096 - sizeof(WCHAR));
                    *bad_bstr = L'U'; /* 2 readable bytes followed immediately by PAGE_NOACCESS */
                    VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
                    IStaticPortMapping_ *bpm = NULL;
                    CHECK(coll->lpVtbl->Add(coll, 27016, (BSTR)bad_bstr, 27016, bClient, VARIANT_TRUE, bDesc, &bpm) == E_INVALIDARG,
                          "SPMColl Add non-NUL proto near PAGE_NOACCESS");
                    CHECK(coll->lpVtbl->Add(coll, 27016, bProto, 27016, (BSTR)bad_bstr, VARIANT_TRUE, bDesc, &bpm) == E_INVALIDARG,
                          "SPMColl Add non-NUL client near PAGE_NOACCESS");
                    CHECK(coll->lpVtbl->Add(coll, 27016, bProto, 27016, bClient, VARIANT_TRUE, (BSTR)bad_bstr, &bpm) == E_INVALIDARG,
                          "SPMColl Add non-NUL desc near PAGE_NOACCESS");
                    CHECK(coll->lpVtbl->get_Item(coll, 27015, (BSTR)bad_bstr, &bpm) == E_INVALIDARG,
                          "SPMColl get_Item non-NUL proto near PAGE_NOACCESS");
                    CHECK(coll->lpVtbl->Remove(coll, 27015, (BSTR)bad_bstr) == E_INVALIDARG,
                          "SPMColl Remove non-NUL proto near PAGE_NOACCESS");
                    VirtualFree(guard, 0, MEM_RELEASE);
                }
            }

            CHECK(coll->lpVtbl->Add(coll, 27015, bProto, 27015, bClient, VARIANT_TRUE, bDesc, &pm) == S_OK && pm != NULL,
                  "SPMColl Add SOAP round-trip");
            if (pm) {
                BSTR ext_ip = NULL, proto = NULL, cl = NULL, ds = NULL;
                LONG ep = 0, ip = 0;
                CHECK(pm->lpVtbl->get_ExternalIPAddress(pm, (BSTR *)ro_page) == E_POINTER, "SPM get_ExtIP ro");
                CHECK(pm->lpVtbl->get_ExternalIPAddress(pm, &ext_ip) == S_OK && ext_ip && wcscmp(ext_ip, L"203.0.113.77") == 0,
                      "SPM ExternalIPAddress");
                CHECK(pm->lpVtbl->get_ExternalPort(pm, &ep) == S_OK && ep == 27015, "SPM ExtPort");
                CHECK(pm->lpVtbl->get_InternalPort(pm, &ip) == S_OK && ip == 27015, "SPM IntPort");
                CHECK(pm->lpVtbl->get_Protocol(pm, &proto) == S_OK && proto && wcscmp(proto, L"UDP") == 0, "SPM Proto");
                CHECK(pm->lpVtbl->get_InternalClient(pm, &cl) == S_OK && cl && wcscmp(cl, L"192.168.1.50") == 0, "SPM Client");
                CHECK(pm->lpVtbl->get_Description(pm, &ds) == S_OK && ds && wcscmp(ds, L"TitaniaCoop") == 0, "SPM Desc");
                {
                    BYTE *g2 = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (g2) {
                        DWORD op2 = 0;
                        WCHAR *bb = (WCHAR *)(g2 + 4096 - sizeof(WCHAR));
                        *bb = L'X';
                        VirtualProtect(g2 + 4096, 4096, PAGE_NOACCESS, &op2);
                        CHECK(pm->lpVtbl->EditInternalClient(pm, (BSTR)bb) == E_INVALIDARG, "SPM EditInternalClient bad BSTR");
                        CHECK(pm->lpVtbl->EditDescription(pm, (BSTR)bb) == E_INVALIDARG, "SPM EditDescription bad BSTR");
                        VirtualFree(g2, 0, MEM_RELEASE);
                    }
                }
                if (ext_ip) SysFreeString(ext_ip);
                if (proto) SysFreeString(proto);
                if (cl) SysFreeString(cl);
                if (ds) SysFreeString(ds);
                pm->lpVtbl->Release(pm);
            }

            LONG cnt = -1;
            CHECK(coll->lpVtbl->get_Count(coll, &cnt) == S_OK && cnt == 1, "SPMColl get_Count=%ld via GetGeneric", (long)cnt);

            IStaticPortMapping_ *pm2 = NULL;
            CHECK(coll->lpVtbl->get_Item(coll, 27015, bProto, &pm2) == S_OK && pm2 != NULL, "SPMColl get_Item via GetSpecific");
            if (pm2) {
                BSTR cl2 = NULL;
                CHECK(pm2->lpVtbl->get_InternalClient(pm2, &cl2) == S_OK && cl2 && wcscmp(cl2, L"192.168.1.50") == 0,
                      "SPM2 InternalClient");
                if (cl2) SysFreeString(cl2);
                pm2->lpVtbl->Release(pm2);
            }

            CHECK(coll->lpVtbl->Remove(coll, 27015, bProto) == S_OK, "SPMColl Remove via DeletePortMapping");
            CHECK(coll->lpVtbl->get_Count(coll, &cnt) == S_OK && cnt == 0, "SPMColl get_Count after Remove=%ld", (long)cnt);
            IStaticPortMapping_ *pm3 = (IStaticPortMapping_ *)(uintptr_t)0xdead;
            CHECK(FAILED(coll->lpVtbl->get_Item(coll, 27015, bProto, &pm3)) && pm3 == NULL, "SPMColl get_Item after Remove");

            SysFreeString(bProto);
            SysFreeString(bClient);
            SysFreeString(bDesc);
            coll->lpVtbl->Release(coll);
        }
        nat->lpVtbl->Release(nat);
    }

    InterlockedExchange(&igd.stop, 1);
    WaitForSingleObject(hUdp, 2000);
    WaitForSingleObject(hTcp, 2000);
    CloseHandle(hUdp);
    CloseHandle(hTcp);
    closesocket(igd.udp_sock);
    closesocket(igd.tcp_sock);
    SetEnvironmentVariableA("TITANIA_TEST_SSDP_PORT", NULL);
    SysFreeString(bIgdType);
    finder->lpVtbl->Release(finder);
    CoUninitialize();
}

static void test_bt_synth_gatt_uuidv5(void)
{
    HMODULE hCom = LoadLibraryA("combase.dll");
    CHECK(hCom != NULL, "synth-bt combase");
    if (!hCom) return;
    pfn_RoInit pRoInit = (pfn_RoInit)GetProcAddress(hCom, "RoInitialize");
    pfn_RoUninit pRoUninit = (pfn_RoUninit)GetProcAddress(hCom, "RoUninitialize");
    pfn_RoGetActFactory pGetFac = (pfn_RoGetActFactory)GetProcAddress(hCom, "RoGetActivationFactory");
    pfn_WinCreateStr pCreateStr = (pfn_WinCreateStr)GetProcAddress(hCom, "WindowsCreateString");
    pfn_WinDeleteStr pDelStr = (pfn_WinDeleteStr)GetProcAddress(hCom, "WindowsDeleteString");
    if (pRoInit && pGetFac && pCreateStr && pDelStr) {
        HRESULT hr = pRoInit(1);
        BOOL ro_ok = SUCCEEDED(hr);
        HSTRING_ cls = NULL;
        const WCHAR *le_name = L"Windows.Devices.Bluetooth.BluetoothLEDevice";
        CHECK(SUCCEEDED(pCreateStr(le_name, (UINT32)wcslen(le_name), &cls)), "synth-bt HSTRING");
        IBtLEDevStatics_ *lestat = NULL;
        CHECK(SUCCEEDED(pGetFac(cls, &IID_IBtLEDevStatics_, (void **)&lestat)) && lestat, "synth-bt factory");
        pDelStr(cls);
        if (lestat) {
            IAsyncOpObj_ *op = NULL;
            CHECK(SUCCEEDED(lestat->lpVtbl->FromBluetoothAddressAsync(lestat, 0x112233445566ULL, &op)) && op, "synth-bt FromAddr");
            if (op) {
                IInspectable_ *dev0 = NULL;
                CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &dev0)) && dev0 != NULL, "synth-bt GetResults non-NULL");
                if (dev0) {
                    static const GUID IID_IBtLEDev = { 0xb5ee2f7b, 0x4ad8, 0x4642, { 0xac,0x48,0x80,0xa0,0xb5,0x00,0xe8,0x87 } };
                    static const GUID IID_VecGatt  = { 0x7c8e7fdd, 0xa1a1, 0x528a, { 0x81,0xd1,0x29,0x67,0x69,0x22,0x7a,0x08 } };
                    static const GUID IID_IterGatt = { 0x4b192e23, 0x4893, 0x56b2, { 0x8e,0xff,0x43,0x9c,0x3a,0xb7,0xfd,0x1f } };
                    static const GUID IID_ItorGatt = { 0x8beb3a26, 0x73ca, 0x50f3, { 0xa1,0xd3,0x41,0x8c,0x60,0xa9,0xf3,0xb2 } };
                    typedef struct {
                        HRESULT (WINAPI *QI)(void *, REFIID, void **);
                        ULONG   (WINAPI *AddRef)(void *);
                        ULONG   (WINAPI *Release)(void *);
                        void *ins[3];
                        HRESULT (WINAPI *get_DeviceId)(void *, HSTRING_ *);
                        HRESULT (WINAPI *get_Name)(void *, HSTRING_ *);
                        HRESULT (WINAPI *get_GattServices)(void *, IInspectable_ **);
                    } BtLeDevVtbl_;
                    typedef struct { BtLeDevVtbl_ *v; } BtLeDev_;
                    typedef struct {
                        HRESULT (WINAPI *QI)(void *, REFIID, void **);
                        ULONG   (WINAPI *AddRef)(void *);
                        ULONG   (WINAPI *Release)(void *);
                        void *ins[3];
                        HRESULT (WINAPI *GetAt)(void *, UINT32, void **);
                        HRESULT (WINAPI *get_Size)(void *, UINT32 *);
                    } GattVecVtbl_;
                    typedef struct { GattVecVtbl_ *v; } GattVec_;
                    typedef struct {
                        HRESULT (WINAPI *QI)(void *, REFIID, void **);
                        ULONG   (WINAPI *AddRef)(void *);
                        ULONG   (WINAPI *Release)(void *);
                        void *ins[3];
                        HRESULT (WINAPI *First)(void *, IInspectable_ **);
                    } GattIterVtbl_;
                    typedef struct { GattIterVtbl_ *v; } GattIter_;
                    BtLeDev_ *dev = NULL;
                    CHECK(SUCCEEDED(dev0->lpVtbl->QueryInterface(dev0, &IID_IBtLEDev, (void **)&dev)) && dev, "synth-bt QI IBluetoothLEDevice");
                    if (dev) {
                        IInspectable_ *svcs = NULL;
                        CHECK(SUCCEEDED(dev->v->get_GattServices(dev, &svcs)) && svcs, "synth-bt get_GattServices");
                        if (svcs) {
                            GattVec_ *vv = NULL;
                            CHECK(SUCCEEDED(svcs->lpVtbl->QueryInterface(svcs, &IID_VecGatt, (void **)&vv)) && vv, "synth-bt QI IVectorView<GattDeviceService>");
                            if (vv) {
                                UINT32 sz = 99;
                                CHECK(SUCCEEDED(vv->v->get_Size(vv, &sz)) && sz == 0, "synth-bt GattServices size==0");
                                vv->v->Release(vv);
                            }
                            GattIter_ *ib = NULL;
                            CHECK(SUCCEEDED(svcs->lpVtbl->QueryInterface(svcs, &IID_IterGatt, (void **)&ib)) && ib, "synth-bt QI IIterable<GattDeviceService>");
                            if (ib) {
                                IInspectable_ *it = NULL;
                                CHECK(SUCCEEDED(ib->v->First(ib, &it)) && it, "synth-bt GattServices First()");
                                if (it) {
                                    void *itq = NULL;
                                    CHECK(SUCCEEDED(it->lpVtbl->QueryInterface(it, &IID_ItorGatt, &itq)) && itq, "synth-bt QI IIterator<GattDeviceService>");
                                    if (itq) ((IInspectable_ *)itq)->lpVtbl->Release((IInspectable_ *)itq);
                                    it->lpVtbl->Release(it);
                                }
                                ib->v->Release(ib);
                            }
                            svcs->lpVtbl->Release(svcs);
                        }
                        dev->v->Release(dev);
                    }
                    dev0->lpVtbl->Release(dev0);
                }
                op->lpVtbl->Release(op);
            }
            lestat->lpVtbl->Release(lestat);
        }
        if (ro_ok && pRoUninit) pRoUninit();
    }
    FreeLibrary(hCom);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--synth-bt") == 0) {
        test_bt_synth_gatt_uuidv5();
        printf("test_p6e_bt_upnp_mdns_1440 synth-bt: %d passed, %d failed\n", g_pass, g_fail);
        if (g_fail == 0) printf("TEST_P6E_BT_SYNTH_OK\n");
        return g_fail ? 1 : 0;
    }
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        printf("FAIL: WSAStartup\n");
        return 1;
    }
    void *ro_page = alloc_ro_page();
    CHECK(ro_page != NULL, "alloc_ro_page");

    test_bluetooth(ro_page);
    test_mdns(ro_page);
    test_upnp_ssdp(ro_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    WSACleanup();

    printf("test_p6e_bt_upnp_mdns_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P6E_BT_UPNP_MDNS_1440 OK\n");
    return g_fail ? 1 : 0;
}
