/*
 * Wave 1152: Anti-Cheat Bug-Hunt Audit 2 — 13 verified fixes across WMI/SMBIOS, DNS cache,
 * IPv6 UDP table, HID, RawInput, KeyboardState, DirectInput8, Disk/HID IOCTL, and ACPI/CPU sysinfo.
 */
#define COBJMACROS
#define INITGUID
#define DIRECTINPUT_VERSION 0x0800
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <hidclass.h>
#include <dinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0xA5, 4096);
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &old)) { VirtualFree(p, 0, MEM_RELEASE); return NULL; }
    return p;
}

/* ---- Bug 1, 4, 10, 13: WMI SMBIOS header strip, AdapterDACType, CIM_DATETIME/FreeVirtualMemory, Enumerator mutex ---- */

typedef struct {
    IWbemObjectSink iface;
    LONG refs;
    LONG indicated;
    LONG completed;
    IEnumWbemClassObject *en_reenter;
} AsyncSink;

static HRESULT WINAPI as_qi(IWbemObjectSink *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemObjectSink)) {
        *out = iface; IWbemObjectSink_AddRef(iface); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI as_addref(IWbemObjectSink *iface) { return (ULONG)InterlockedIncrement(&((AsyncSink *)iface)->refs); }
static ULONG WINAPI as_release(IWbemObjectSink *iface)
{
    AsyncSink *s = (AsyncSink *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI as_indicate(IWbemObjectSink *iface, LONG count, IWbemClassObject **objs)
{
    AsyncSink *s = (AsyncSink *)iface;
    (void)objs;
    InterlockedAdd(&s->indicated, count);
    /* Verify Enumerator lock is NOT held across sink->Indicate by re-entrantly calling Clone */
    if (s->en_reenter) {
        IEnumWbemClassObject *cl = NULL;
        if (SUCCEEDED(IEnumWbemClassObject_Clone(s->en_reenter, &cl)) && cl)
            IEnumWbemClassObject_Release(cl);
    }
    return S_OK;
}
static HRESULT WINAPI as_status(IWbemObjectSink *iface, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj)
{
    AsyncSink *s = (AsyncSink *)iface;
    (void)hr; (void)param; (void)obj;
    if (flags == WBEM_STATUS_COMPLETE) InterlockedIncrement(&s->completed);
    return S_OK;
}
static IWbemObjectSinkVtbl as_vtbl = { as_qi, as_addref, as_release, as_indicate, as_status };
static AsyncSink *as_new(IEnumWbemClassObject *en)
{
    AsyncSink *s = (AsyncSink *)calloc(1, sizeof *s);
    s->iface.lpVtbl = &as_vtbl;
    s->refs = 1;
    s->en_reenter = en;
    return s;
}

typedef struct {
    IEnumWbemClassObject *en;
    int id;
    volatile LONG bad;
} EnumThreadArg;

static DWORD WINAPI enum_stress_thread(void *arg)
{
    EnumThreadArg *a = (EnumThreadArg *)arg;
    for (int i = 0; i < 60; i++) {
        switch ((i + a->id) % 5) {
        case 0: {
            IWbemClassObject *o = NULL; ULONG got = 0;
            HRESULT hr = IEnumWbemClassObject_Next(a->en, WBEM_INFINITE, 1, &o, &got);
            if (FAILED(hr) || (got && !o)) InterlockedIncrement(&a->bad);
            if (o) IWbemClassObject_Release(o);
            break;
        }
        case 1: {
            HRESULT hr = IEnumWbemClassObject_Skip(a->en, WBEM_INFINITE, 1);
            if (FAILED(hr)) InterlockedIncrement(&a->bad);
            break;
        }
        case 2: {
            if (FAILED(IEnumWbemClassObject_Reset(a->en))) InterlockedIncrement(&a->bad);
            break;
        }
        case 3: {
            IEnumWbemClassObject *cl = NULL;
            if (FAILED(IEnumWbemClassObject_Clone(a->en, &cl)) || !cl) InterlockedIncrement(&a->bad);
            if (cl) IEnumWbemClassObject_Release(cl);
            break;
        }
        case 4: {
            AsyncSink *sk = as_new(a->en);
            HRESULT hr = IEnumWbemClassObject_NextAsync(a->en, 1, &sk->iface);
            if (FAILED(hr) || sk->completed < 1) InterlockedIncrement(&a->bad);
            IWbemObjectSink_Release(&sk->iface);
            break;
        }
        }
    }
    return 0;
}

static void test_wmi_and_smbios(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWbemLocator *loc = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc);
    if (!loc) { CoUninitialize(); return; }

    BSTR wql = SysAllocString(L"WQL");

    /* Bug 1: MSSmBios_RawSMBiosTables.SMBiosData strips 8-byte RawSMBIOSData header */
    {
        UINT rsz = GetSystemFirmwareTable(0x52534D42u /* RSMB */, 0, NULL, 0);
        CHECK(rsz > 8);
        BYTE *rbuf = (BYTE *)malloc(rsz ? rsz : 1);
        CHECK(rbuf && GetSystemFirmwareTable(0x52534D42u, 0, rbuf, rsz) == rsz);

        BSTR ns = SysAllocString(L"ROOT\\WMI");
        IWbemServices *svc = NULL;
        CHECK(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc);
        SysFreeString(ns);
        if (svc && rbuf && rsz > 8) {
            BSTR q = SysAllocString(L"SELECT * FROM MSSmBios_RawSMBiosTables");
            IEnumWbemClassObject *en = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
            SysFreeString(q);
            if (en) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1 && o);
                if (o) {
                    VARIANT vsz, vdata;
                    VariantInit(&vsz); VariantInit(&vdata);
                    CHECK(IWbemClassObject_Get(o, L"Size", 0, &vsz, NULL, NULL) == S_OK && V_VT(&vsz) == VT_I4);
                    CHECK(IWbemClassObject_Get(o, L"SMBiosData", 0, &vdata, NULL, NULL) == S_OK &&
                          V_VT(&vdata) == (VT_ARRAY | VT_UI1) && V_ARRAY(&vdata) != NULL);
                    if (V_VT(&vdata) == (VT_ARRAY | VT_UI1) && V_ARRAY(&vdata)) {
                        LONG lb = 0, ub = -1;
                        SafeArrayGetLBound(V_ARRAY(&vdata), 1, &lb);
                        SafeArrayGetUBound(V_ARRAY(&vdata), 1, &ub);
                        ULONG n = (ULONG)(ub - lb + 1);
                        CHECK(n == rsz - 8);
                        CHECK((ULONG)V_I4(&vsz) == n);
                        void *raw = NULL;
                        if (SUCCEEDED(SafeArrayAccessData(V_ARRAY(&vdata), &raw))) {
                            CHECK(n == rsz - 8 && memcmp(raw, rbuf + 8, n) == 0);
                            SafeArrayUnaccessData(V_ARRAY(&vdata));
                        }
                    }
                    VariantClear(&vsz); VariantClear(&vdata);
                    IWbemClassObject_Release(o);
                }
                IEnumWbemClassObject_Release(en);
            }
            IWbemServices_Release(svc);
        }
        free(rbuf);
    }

    /* Bugs 4, 10, 13 on ROOT\CIMV2 */
    {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        IWbemServices *svc = NULL;
        CHECK(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc);
        SysFreeString(ns);
        if (svc) {
            /* Bug 4 & 10: Win32_VideoController.AdapterDACType (CIM_STRING/VT_BSTR) + DriverDate (CIM_DATETIME) */
            BSTR q = SysAllocString(L"SELECT * FROM Win32_VideoController");
            IEnumWbemClassObject *en = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
            SysFreeString(q);
            if (en) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1 && o) {
                    VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
                    CHECK(IWbemClassObject_Get(o, L"AdapterDACType", 0, &v, &ct, NULL) == S_OK &&
                          V_VT(&v) == VT_BSTR && ct == CIM_STRING && V_BSTR(&v) && wcslen(V_BSTR(&v)) > 0);
                    VariantClear(&v);
                    ct = 0;
                    CHECK(IWbemClassObject_Get(o, L"DriverDate", 0, &v, &ct, NULL) == S_OK &&
                          V_VT(&v) == VT_BSTR && ct == CIM_DATETIME);
                    VariantClear(&v);
                    IWbemClassObject_Release(o);
                } else CHECK(!"Win32_VideoController instance");
                IEnumWbemClassObject_Release(en);
            }

            /* Bug 10: Win32_BIOS.ReleaseDate (CIM_DATETIME) */
            q = SysAllocString(L"SELECT * FROM Win32_BIOS");
            en = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
            SysFreeString(q);
            if (en) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1 && o);
                if (o) {
                    VARIANT v; CIMTYPE ct = 0; VariantInit(&v);
                    CHECK(IWbemClassObject_Get(o, L"ReleaseDate", 0, &v, &ct, NULL) == S_OK &&
                          V_VT(&v) == VT_BSTR && ct == CIM_DATETIME);
                    VariantClear(&v);
                    IWbemClassObject_Release(o);
                }
                IEnumWbemClassObject_Release(en);
            }

            /* Bug 10: Win32_OperatingSystem InstallDate/LastBootUpTime (CIM_DATETIME) + FreeVirtualMemory <= TotalVirtualMemorySize */
            q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
            en = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
            SysFreeString(q);
            if (en) {
                IWbemClassObject *o = NULL; ULONG got = 0;
                CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1 && o);
                if (o) {
                    VARIANT v1, v2, vt, vf; CIMTYPE ct1 = 0, ct2 = 0;
                    VariantInit(&v1); VariantInit(&v2); VariantInit(&vt); VariantInit(&vf);
                    CHECK(IWbemClassObject_Get(o, L"InstallDate", 0, &v1, &ct1, NULL) == S_OK &&
                          V_VT(&v1) == VT_BSTR && ct1 == CIM_DATETIME);
                    CHECK(IWbemClassObject_Get(o, L"LastBootUpTime", 0, &v2, &ct2, NULL) == S_OK &&
                          V_VT(&v2) == VT_BSTR && ct2 == CIM_DATETIME);
                    CHECK(IWbemClassObject_Get(o, L"TotalVirtualMemorySize", 0, &vt, NULL, NULL) == S_OK && V_VT(&vt) == VT_BSTR);
                    CHECK(IWbemClassObject_Get(o, L"FreeVirtualMemory", 0, &vf, NULL, NULL) == S_OK && V_VT(&vf) == VT_BSTR);
                    if (V_VT(&vt) == VT_BSTR && V_VT(&vf) == VT_BSTR) {
                        unsigned long long tot = wcstoull(V_BSTR(&vt), NULL, 10);
                        unsigned long long fre = wcstoull(V_BSTR(&vf), NULL, 10);
                        CHECK(fre <= tot);
                    }
                    VariantClear(&v1); VariantClear(&v2); VariantClear(&vt); VariantClear(&vf);
                    IWbemClassObject_Release(o);
                }
                IEnumWbemClassObject_Release(en);
            }

            /* Bug 13: Concurrent Next/Skip/Reset/Clone/NextAsync + re-entrant sink on shared IEnumWbemClassObject */
            q = SysAllocString(L"SELECT * FROM Win32_Process");
            en = NULL;
            CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en);
            SysFreeString(q);
            if (en) {
                HANDLE th[4] = { NULL, NULL, NULL, NULL };
                EnumThreadArg args[4];
                for (int i = 0; i < 4; i++) {
                    args[i].en = en; args[i].id = i; args[i].bad = 0;
                    th[i] = CreateThread(NULL, 0, enum_stress_thread, &args[i], 0, NULL);
                    CHECK(th[i] != NULL);
                }
                WaitForMultipleObjects(4, th, TRUE, 15000);
                for (int i = 0; i < 4; i++) {
                    if (th[i]) CloseHandle(th[i]);
                    CHECK(args[i].bad == 0);
                }
                IEnumWbemClassObject_Release(en);
            }
            IWbemServices_Release(svc);
        }
    }

    SysFreeString(wql);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

/* ---- Bug 2: DnsGetCacheDataTable separate allocations + DnsFree(DnsFreeFlat / DnsFreeRecordList) ---- */

typedef struct CACHE_ENTRY_ {
    struct CACHE_ENTRY_ *pNext;
    PWSTR pszName;
    WORD wType, wDataLength;
    ULONG dwFlags;
} CACHE_ENTRY_;

static void test_dns_cache_free(void)
{
    HMODULE d = LoadLibraryA("dnsapi.dll");
    CHECK(d != NULL);
    if (!d) return;
    BOOL (WINAPI *pCache)(CACHE_ENTRY_ **) = (BOOL (WINAPI *)(CACHE_ENTRY_ **))(void *)GetProcAddress(d, "DnsGetCacheDataTable");
    void (WINAPI *pFree)(PVOID, int) = (void (WINAPI *)(PVOID, int))(void *)GetProcAddress(d, "DnsFree");
    CHECK(pCache && pFree);
    if (!pCache || !pFree) return;

    for (int round = 0; round < 15; round++) {
        /* Idiom A: documented per-node DnsFree(e->pszName, DnsFreeFlat); DnsFree(e, DnsFreeFlat); */
        CACHE_ENTRY_ *head = NULL;
        CHECK(pCache(&head));
        int cnt = 0;
        for (CACHE_ENTRY_ *e = head; e; ) {
            CACHE_ENTRY_ *next = e->pNext;
            WCHAR *nm = e->pszName;
            CHECK(nm != NULL && nm != (WCHAR *)(e + 1));   /* must NOT be interior pointer */
            pFree(nm, 0 /* DnsFreeFlat */);
            pFree(e, 0 /* DnsFreeFlat */);
            e = next;
            cnt++;
        }
        CHECK(cnt >= 1);

        /* Idiom B: whole-list DnsFree(head, DnsFreeRecordList) */
        head = NULL;
        CHECK(pCache(&head) && head != NULL);
        pFree(head, 1 /* DnsFreeRecordList */);
        /* Second DnsFreeRecordList on already-freed pointer must be a safe no-op */
        pFree(head, 1 /* DnsFreeRecordList */);
    }
}

/* ---- Bug 3: GetExtendedUdpTable(..., AF_INET6, UDP_TABLE_BASIC, 0) emits 24-byte MIB_UDP6ROW ---- */

static void test_ipv6_udp_basic(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { WSACleanup(); return; }
    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof sin6);
    sin6.sin6_family = AF_INET6;
    sin6.sin6_addr.s6_addr[15] = 1; /* ::1 */
    sin6.sin6_port = 0;
    CHECK(bind(s, (struct sockaddr *)&sin6, sizeof sin6) == 0);
    int slen = sizeof sin6;
    CHECK(getsockname(s, (struct sockaddr *)&sin6, &slen) == 0 && sin6.sin6_port != 0);

    DWORD sz = 0;
    DWORD rc = GetExtendedUdpTable(NULL, &sz, FALSE, AF_INET6, UDP_TABLE_BASIC, 0);
    /* Win11 SIZEOF_UDP6TABLE(N) = 4 + N * 24 + ALIGN_SIZE(8). */
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER && sz >= 4 + 24 + 8 && (sz - 4 - 8) % 24 == 0);

    /* Place exact-sized buffer right before a PAGE_NOACCESS guard page to catch any 28-byte overrun */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (pages && sz <= 4096) {
        DWORD old = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old));
        BYTE *exact = (BYTE *)(pages + 4096 - sz);
        DWORD sz2 = sz;
        rc = GetExtendedUdpTable(exact, &sz2, FALSE, AF_INET6, UDP_TABLE_BASIC, 0);
        CHECK(rc == NO_ERROR && sz2 == sz);
        if (rc == NO_ERROR) {
            DWORD n = *(DWORD *)exact;
            CHECK(n >= 1 && sz2 == 4 + n * 24 + 8);
            int found = 0;
            for (DWORD i = 0; i < n; i++) {
                const BYTE *row = exact + 4 + i * 24;
                DWORD port = 0;
                memcpy(&port, row + 20, 4);
                if ((USHORT)port == sin6.sin6_port) found = 1;
            }
            CHECK(found == 1);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    } else if (pages) {
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* Compare with UDP_TABLE_OWNER_PID (28-byte rows + ALIGN_SIZE(8)) */
    DWORD pid_sz = 0;
    rc = GetExtendedUdpTable(NULL, &pid_sz, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER && pid_sz >= 4 + 28 + 8 && (pid_sz - 4 - 8) % 28 == 0);

    closesocket(s);
    WSACleanup();
}

/* ---- Bug 5 & 8a: HID put_string (out_len < 2, probe, NUL-terminate) + hid_ioctl probe & *ret ---- */

static void test_hid_strings_and_ioctl(void *ro)
{
    static const GUID hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 50 && h == INVALID_HANDLE_VALUE; tries++) {
        HDEVINFO set = SetupDiGetClassDevsW(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set != INVALID_HANDLE_VALUE) {
            SP_DEVICE_INTERFACE_DATA ifd;
            BYTE buf[1024];
            for (DWORD i = 0; ifd.cbSize = sizeof ifd, SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, i, &ifd); i++) {
                SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
                det->cbSize = sizeof *det;
                if (SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL)) {
                    HANDLE cand = CreateFileW(det->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                    if (cand != INVALID_HANDLE_VALUE) {
                        WCHAR prod[64];
                        if (HidD_GetProductString(cand, prod, sizeof prod) && wcslen(prod) >= 5) { h = cand; break; }
                        CloseHandle(cand);
                    }
                }
            }
            SetupDiDestroyDeviceInfoList(set);
        }
        if (h == INVALID_HANDLE_VALUE) Sleep(40);
    }
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    WCHAR s[32];
    /* out_len == 0 and out_len == 1 must fail with ERROR_INVALID_USER_BUFFER */
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetProductString(h, s, 0) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetProductString(h, s, 1) && GetLastError() == ERROR_INVALID_USER_BUFFER);

    /* out_len == 2 must write NUL without overflowing */
    memset(s, 0x77, sizeof s);
    CHECK(HidD_GetProductString(h, s, 2) && s[0] == 0 && s[1] == 0x7777);

    /* Truncation (8 bytes = 4 WCHARs) and odd truncation (9 bytes) must always NUL-terminate */
    memset(s, 0x77, sizeof s);
    CHECK(HidD_GetProductString(h, s, 8) && s[3] == 0 && s[4] == 0x7777);
    memset(s, 0x77, sizeof s);
    CHECK(HidD_GetProductString(h, s, 9) && s[3] == 0 && s[4] == 0x7777);

    /* Bad/read-only out buffer -> ERROR_NOACCESS */
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetProductString(h, ro, 32) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetProductString(h, (void *)(ULONG_PTR)0x10, 32) && GetLastError() == ERROR_NOACCESS);

    /* hid_ioctl: bad lpBytesReturned -> ERROR_NOACCESS; hard errors must NOT clobber *ret */
    HID_COLLECTION_INFORMATION info;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, IOCTL_HID_GET_COLLECTION_INFORMATION, NULL, 0, &info, sizeof info, (DWORD *)ro, NULL) &&
          GetLastError() == ERROR_NOACCESS);

    DWORD ret = 0xCAFEBABEu;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x12345678u, NULL, 0, NULL, 0, &ret, NULL) &&
          GetLastError() == ERROR_INVALID_FUNCTION && ret == 0xCAFEBABEu);

    ret = 0x12345678u;
    DWORD small_buf = 0;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, IOCTL_GET_NUM_DEVICE_INPUT_BUFFERS, NULL, 0, &small_buf, 2, &ret, NULL) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && ret == 0x12345678u);

    CloseHandle(h);
}

/* ---- Bug 8a: Disk DeviceIoControl probe & *ret non-clobber ---- */

static void test_disk_ioctl_probe(void *ro)
{
    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        h = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    BYTE out[64];
    /* Bad lpBytesReturned -> ERROR_NOACCESS */
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x00070000u /* IOCTL_DISK_GET_DRIVE_GEOMETRY */, NULL, 0, out, sizeof out, (DWORD *)ro, NULL) &&
          GetLastError() == ERROR_NOACCESS);

    /* Bad output buffer -> ERROR_NOACCESS and *ret untouched */
    DWORD ret = 0xDEADBEEFu;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x00070000u, NULL, 0, ro, sizeof out, &ret, NULL) &&
          GetLastError() == ERROR_NOACCESS && ret == 0xDEADBEEFu);

    /* Hard error IOCTL -> *ret untouched */
    ret = 0xABCDEF01u;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x00070000u, NULL, 0, out, 4, &ret, NULL) &&
          (GetLastError() == ERROR_INSUFFICIENT_BUFFER || GetLastError() == ERROR_INVALID_FUNCTION) &&
          ret == 0xABCDEF01u);

    ret = 0x55AA55AAu;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x00070FF0u /* unknown FILE_ANY_ACCESS IOCTL */, NULL, 0, NULL, 0, &ret, NULL) &&
          GetLastError() == ERROR_INVALID_FUNCTION && ret == 0x55AA55AAu);

    ret = 0x66BB66BBu;
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x00DEADB0u /* FILE_WRITE_ACCESS on 0-access handle */, NULL, 0, NULL, 0, &ret, NULL) &&
          GetLastError() == ERROR_ACCESS_DENIED && ret == 0x66BB66BBu);

    CloseHandle(h);
}

/* ---- Bugs 6, 7, 8b, 8d, 11: RawInput injected hDevice/extra, destroy cleanup, probe, DInput8 fastpath, GetKeyboardState ---- */

static RAWINPUT g_raws[16];
static int g_nraw;

static LRESULT CALLBACK raw_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        UINT sz = sizeof(RAWINPUT);
        if (g_nraw < 16 && GetRawInputData((HRAWINPUT)lp, RID_INPUT, &g_raws[g_nraw], &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1)
            g_nraw++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    for (int i = 0; i < 3; i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(2);
    }
}

static void test_rawinput_dinput_kbd(void *ro)
{
    WNDCLASSW wc = { 0, raw_wndproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"W1152Raw" };
    RegisterClassW(&wc);
    HWND w1 = CreateWindowExW(0, L"W1152Raw", L"w1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"W1152Raw", L"w2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 220, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2);
    if (!w1 || !w2) return;
    SetForegroundWindow(w1); SetFocus(w1);
    pump_msgs();

    /* Bug 6: SendInput / mouse_event / keybd_event -> hDevice == NULL + extra propagated */
    RAWINPUTDEVICE devs[2] = { { 1, 2, RIDEV_INPUTSINK, w1 }, { 1, 6, RIDEV_INPUTSINK, w1 } };
    CHECK(RegisterRawInputDevices(devs, 2, sizeof devs[0]));
    g_nraw = 0;
    INPUT mi; memset(&mi, 0, sizeof mi);
    mi.type = INPUT_MOUSE; mi.mi.dx = 4; mi.mi.dy = -2; mi.mi.dwFlags = MOUSEEVENTF_MOVE; mi.mi.dwExtraInfo = 0x13572468u;
    CHECK(SendInput(1, &mi, sizeof mi) == 1);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0x24681357u);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0x24681357u);
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)WHEEL_DELTA, 0x55AA33CCu);
    keybd_event('Z', 0, 0, 0x99887766u);
    keybd_event('Z', 0, KEYEVENTF_KEYUP, 0x99887766u);
    pump_msgs();
    CHECK(g_nraw == 6);
    if (g_nraw == 6) {
        CHECK(g_raws[0].header.dwType == RIM_TYPEMOUSE && g_raws[0].header.hDevice == NULL && g_raws[0].data.mouse.ulExtraInformation == 0x13572468u);
        CHECK(g_raws[1].header.dwType == RIM_TYPEMOUSE && g_raws[1].header.hDevice == NULL && g_raws[1].data.mouse.ulExtraInformation == 0x24681357u);
        CHECK(g_raws[2].header.dwType == RIM_TYPEMOUSE && g_raws[2].header.hDevice == NULL && g_raws[2].data.mouse.ulExtraInformation == 0x24681357u);
        CHECK(g_raws[3].header.dwType == RIM_TYPEMOUSE && g_raws[3].header.hDevice == NULL && g_raws[3].data.mouse.ulExtraInformation == 0x55AA33CCu);
        CHECK(g_raws[4].header.dwType == RIM_TYPEKEYBOARD && g_raws[4].header.hDevice == NULL && g_raws[4].data.keyboard.ExtraInformation == 0x99887766u);
        CHECK(g_raws[5].header.dwType == RIM_TYPEKEYBOARD && g_raws[5].header.hDevice == NULL && g_raws[5].data.keyboard.ExtraInformation == 0x99887766u);
    }
    RAWINPUTDEVICE rm[2] = { { 1, 2, RIDEV_REMOVE, NULL }, { 1, 6, RIDEV_REMOVE, NULL } };
    CHECK(RegisterRawInputDevices(rm, 2, sizeof rm[0]));

    /* Bug 7: rawinput_window_destroyed erases from raw_regs + app_raw_regs and updates joy/pad routes */
    RAWINPUTDEVICE d2[3] = { { 1, 2, RIDEV_INPUTSINK, w2 }, { 1, 6, RIDEV_INPUTSINK, w2 }, { 1, 4, RIDEV_INPUTSINK, w2 } };
    CHECK(RegisterRawInputDevices(d2, 3, sizeof d2[0]));
    RAWINPUTDEVICE regd[8]; UINT nreg = 8;
    UINT got = GetRegisteredRawInputDevices(regd, &nreg, sizeof regd[0]);
    CHECK(got == 3);
    DestroyWindow(w2);
    w2 = NULL;
    nreg = 8;
    got = GetRegisteredRawInputDevices(regd, &nreg, sizeof regd[0]);
    CHECK(got == 0);
    g_nraw = 0;
    mouse_event(MOUSEEVENTF_MOVE, 3, 0, 0, 0);
    pump_msgs();
    CHECK(g_nraw == 0);

    /* Bug 8b: GetRawInputDeviceInfo probes size and data */
    RID_DEVICE_INFO rdi; memset(&rdi, 0, sizeof rdi); rdi.cbSize = sizeof rdi; UINT rsz = sizeof rdi;
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputDeviceInfoW((HANDLE)1, RIDI_DEVICEINFO, &rdi, (UINT *)ro) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputDeviceInfoW((HANDLE)1, RIDI_DEVICEINFO, ro, &rsz) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);

    /* Bug 8d: DirectInput8 DeviceT::GetDeviceState lock-free fast path probes data -> E_POINTER */
    {
        IDirectInput8W *di = NULL; IDirectInputDevice8W *kb = NULL;
        CHECK(SUCCEEDED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL)) && di);
        if (di) {
            CHECK(SUCCEEDED(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL)) && kb);
            if (kb) {
                CHECK(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard) == DI_OK);
                CHECK(IDirectInputDevice8_SetCooperativeLevel(kb, w1, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE) == DI_OK);
                CHECK(IDirectInputDevice8_Acquire(kb) == DI_OK);
                BYTE kbuf[256];
                CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof kbuf, kbuf) == DI_OK);
                /* Bad buffers on fast path must return E_POINTER without crashing */
                CHECK(IDirectInputDevice8_GetDeviceState(kb, 256, ro) == E_POINTER);
                CHECK(IDirectInputDevice8_GetDeviceState(kb, 256, (void *)(ULONG_PTR)0x10) == E_POINTER);
                CHECK(IDirectInputDevice8_GetDeviceState(kb, 128, ro) == DIERR_INVALIDPARAM);
                IDirectInputDevice8_Unacquire(kb);
                IDirectInputDevice8_Release(kb);
            }
            IDirectInput8_Release(di);
        }
    }

    DestroyWindow(w1);
    pump_msgs();

    /* Bug 11: without a window GetKeyboardState shows a key only after GetKeyState asked for it (Win11 26100, sweep131
     * kbstate.wave_1152.no_window and kbstate.GetKeyState_first.no_window) */
    {
        BYTE ks[256];
        memset(ks, 0, sizeof ks);
        CHECK(SetKeyboardState(ks));
        keybd_event('J', 0, 0, 0);
        CHECK(GetKeyboardState(ks) && ks['J'] == 0);
        keybd_event('J', 0, KEYEVENTF_KEYUP, 0);
        CHECK(GetKeyboardState(ks) && (ks['J'] & 0x80) == 0);
        keybd_event('J', 0, 0, 0);
        CHECK(GetKeyState('J') < 0);
        CHECK(GetKeyboardState(ks) && ks['J'] == 0x80);
        keybd_event('J', 0, KEYEVENTF_KEYUP, 0);
        CHECK(GetKeyboardState(ks) && ks['J'] == 0x80);
        CHECK(GetKeyState('J') >= 0);
    }
}

/* ---- Bugs 8c, 9, 12: EnumSystemFirmwareTables probe, SystemFirmwareTableInformation status map, CPU sets ---- */

static void test_firmware_and_sysinfo(void *ro)
{
    /* Bug 8c: EnumSystemFirmwareTables probes buf -> ERROR_NOACCESS */
    SetLastError(0xdeadbeef);
    CHECK(EnumSystemFirmwareTables(0x52534D42u /* RSMB */, ro, 64) == 0 && GetLastError() == ERROR_NOACCESS);
    DWORD ids[4] = { 0xFFFFFFFFu };
    CHECK(EnumSystemFirmwareTables(0x52534D42u, ids, sizeof ids) == 4 && ids[0] == 0);

    typedef LONG (WINAPI *ntqsi_t)(ULONG, void *, ULONG, ULONG *);
    ntqsi_t pNtQSI = (ntqsi_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    CHECK(pNtQSI != NULL);
    if (!pNtQSI) return;

    /* Bug 9: SystemFirmwareTableInformation (76) maps ERROR_NOT_FOUND -> STATUS_NOT_FOUND, empty enum -> STATUS_SUCCESS */
    struct { ULONG provider, action, id, len; BYTE data[64]; } req;
    memset(&req, 0, sizeof req);
    req.provider = 0x41435049u; /* ACPI */
    req.action = 1; /* Get */
    req.id = 0x45504F4Eu; /* 'NOPE' */
    ULONG ret = 0xDEADBEEFu;
    LONG st = pNtQSI(76 /* SystemFirmwareTableInformation */, &req, sizeof req, &ret);
    CHECK(st == (LONG)0xC0000225 /* STATUS_NOT_FOUND */);

    /* ACPI Enum: must NOT return STATUS_NOT_IMPLEMENTED */
    memset(&req, 0, sizeof req);
    req.provider = 0x41435049u; /* ACPI */
    req.action = 0; /* Enum */
    ret = 0;
    st = pNtQSI(76, &req, sizeof req, &ret);
    CHECK(st == 0 || st == (LONG)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */);
    if (st == 0 && req.len == 0) CHECK(ret == 16);

    /* Unknown / unsupported FIRM -> STATUS_NOT_IMPLEMENTED */
    memset(&req, 0, sizeof req);
    req.provider = 0x4649524Du; /* FIRM */
    req.action = 0;
    st = pNtQSI(76, &req, sizeof req, &ret);
    CHECK(st == (LONG)0xC0000002 /* STATUS_NOT_IMPLEMENTED */);

    /* Bug 12: SystemCpuSetInformation (175) via NtQuerySystemInformationEx exercises cpu_records() cleanly */
    typedef LONG (WINAPI *ntqsiex_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
    ntqsiex_t pNtQSIEx = (ntqsiex_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformationEx");
    CHECK(pNtQSIEx != NULL);
    if (pNtQSIEx) {
        HANDLE proc = NULL;
        ULONG csz = 0;
        st = pNtQSIEx(175 /* SystemCpuSetInformation */, &proc, sizeof proc, NULL, 0, &csz);
        CHECK(st == (LONG)0xC0000023 && csz >= 32 && (csz % 32) == 0);
        if (csz >= 32) {
            BYTE *cbuf = (BYTE *)malloc(csz);
            ULONG cgot = 0;
            CHECK(cbuf && pNtQSIEx(175, &proc, sizeof proc, cbuf, csz, &cgot) == 0 && cgot == csz);
            free(cbuf);
        }
    }
}

int main(void)
{
    void *ro = alloc_ro_page();
    CHECK(ro != NULL);
    if (!ro) return 1;

    test_wmi_and_smbios();
    test_dns_cache_free();
    test_ipv6_udp_basic();
    test_hid_strings_and_ioctl(ro);
    test_disk_ioctl_probe(ro);
    test_rawinput_dinput_kbd(ro);
    test_firmware_and_sysinfo(ro);

    VirtualFree(ro, 0, MEM_RELEASE);
    if (fails) { printf("wave_1152_anticheat_wmi_net_input: %d failures\n", fails); return 1; }
    printf("WAVE_1152 OK\n");
    return 0;
}
