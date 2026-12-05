/*
 * DXCore (dxcore.dll) and D3DKMT (gdi32.dll / win32u.dll) test suite:
 *   dxcore.exe        single-adapter test against tests/fake_drm.py (PCI 1234:1111, rev 02, BDF 0:2.0)
 *   dxcore.exe multi  two-adapter test (iGPU 8086:9a49 @ 0:2.0 + dGPU 1002:744c @ 3:0.0, 8 GiB VRAM)
 */
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#define ST_SUCCESS              ((LONG)0x00000000)
#define ST_NOT_IMPLEMENTED      ((LONG)0xC0000002)
#define ST_ACCESS_VIOLATION     ((LONG)0xC0000005)
#define ST_INVALID_HANDLE       ((LONG)0xC0000008)
#define ST_INVALID_PARAMETER    ((LONG)0xC000000D)
#define ST_ACCESS_DENIED        ((LONG)0xC0000022)
#define ST_BUFFER_TOO_SMALL     ((LONG)0xC0000023)
#define ST_NOT_FOUND            ((LONG)0xC0000225)
#define ST_OCCLUDED             ((LONG)0xC01E0006)

#define HR_DXGI_INVALID_CALL    ((HRESULT)0x887A0001)
#define HR_DXGI_UNSUPPORTED     ((HRESULT)0x887A0004)

/* ---- DXCore COM C interfaces ---- */
DEFINE_GUID(IID_IDXCoreAdapterFactory, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
DEFINE_GUID(IID_IDXCoreAdapterList,    0x526c7776, 0x40e9, 0x459b, 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28);
DEFINE_GUID(IID_IDXCoreAdapter,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);

DEFINE_GUID(ATTR_D3D11_GRAPHICS,     0x8c47866b, 0x7583, 0x450d, 0xf0, 0xf0, 0x6b, 0xad, 0xa8, 0x95, 0xaf, 0x4b);
DEFINE_GUID(ATTR_D3D12_GRAPHICS,     0x0c9ece4d, 0x2f6e, 0x4f01, 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1);
DEFINE_GUID(ATTR_D3D12_CORE_COMPUTE, 0x248e2800, 0xa793, 0x4724, 0xab, 0xaa, 0x23, 0xa6, 0xde, 0x1b, 0xe0, 0x90);
DEFINE_GUID(ATTR_D3D12_GENERIC_ML,   0xb71b0d41, 0x1088, 0x422f, 0xa2, 0x7c, 0x02, 0x50, 0xb7, 0xd3, 0xa9, 0x88);
DEFINE_GUID(ATTR_UNKNOWN_BOGUS,      0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01);

typedef struct { uint32_t vendorID, deviceID, subSysID, revision; } DXCoreHardwareID;
typedef struct { uint32_t vendorID, deviceID, subSystemID, subVendorID, revisionID; } DXCoreHardwareIDParts;
typedef struct { uint32_t nodeIndex, segmentGroup; } DXCoreMemGroup;
typedef struct { uint64_t budget, currentUsage, availableForReservation, currentReservation; } DXCoreMemBudget;

typedef void (WINAPI *DXCoreNotifCb)(uint32_t type, void *obj, void *ctx);

typedef struct IDXCoreAdapter IDXCoreAdapter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXCoreAdapter *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreAdapter *);
    ULONG   (WINAPI *Release)(IDXCoreAdapter *);
    BOOL    (WINAPI *IsValid)(IDXCoreAdapter *);
    BOOL    (WINAPI *IsAttributeSupported)(IDXCoreAdapter *, const GUID *);
    BOOL    (WINAPI *IsPropertySupported)(IDXCoreAdapter *, uint32_t);
    HRESULT (WINAPI *GetProperty)(IDXCoreAdapter *, uint32_t, size_t, void *);
    HRESULT (WINAPI *GetPropertySize)(IDXCoreAdapter *, uint32_t, size_t *);
    BOOL    (WINAPI *IsQueryStateSupported)(IDXCoreAdapter *, uint32_t);
    HRESULT (WINAPI *QueryState)(IDXCoreAdapter *, uint32_t, size_t, const void *, size_t, void *);
    BOOL    (WINAPI *IsSetStateSupported)(IDXCoreAdapter *, uint32_t);
    HRESULT (WINAPI *SetState)(IDXCoreAdapter *, uint32_t, size_t, const void *, size_t, const void *);
    HRESULT (WINAPI *GetFactory)(IDXCoreAdapter *, const GUID *, void **);
} IDXCoreAdapterVtbl;
struct IDXCoreAdapter { const IDXCoreAdapterVtbl *lpVtbl; };

typedef struct IDXCoreAdapterList IDXCoreAdapterList;
typedef struct {
    HRESULT  (WINAPI *QueryInterface)(IDXCoreAdapterList *, const GUID *, void **);
    ULONG    (WINAPI *AddRef)(IDXCoreAdapterList *);
    ULONG    (WINAPI *Release)(IDXCoreAdapterList *);
    HRESULT  (WINAPI *GetAdapter)(IDXCoreAdapterList *, uint32_t, const GUID *, void **);
    uint32_t (WINAPI *GetAdapterCount)(IDXCoreAdapterList *);
    BOOL     (WINAPI *IsStale)(IDXCoreAdapterList *);
    HRESULT  (WINAPI *GetFactory)(IDXCoreAdapterList *, const GUID *, void **);
    HRESULT  (WINAPI *Sort)(IDXCoreAdapterList *, uint32_t, const uint32_t *);
    BOOL     (WINAPI *IsAdapterPreferenceSupported)(IDXCoreAdapterList *, uint32_t);
} IDXCoreAdapterListVtbl;
struct IDXCoreAdapterList { const IDXCoreAdapterListVtbl *lpVtbl; };

typedef struct IDXCoreAdapterFactory IDXCoreAdapterFactory;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXCoreAdapterFactory *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreAdapterFactory *);
    ULONG   (WINAPI *Release)(IDXCoreAdapterFactory *);
    HRESULT (WINAPI *CreateAdapterList)(IDXCoreAdapterFactory *, uint32_t, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *GetAdapterByLuid)(IDXCoreAdapterFactory *, const LUID *, const GUID *, void **);
    BOOL    (WINAPI *IsNotificationTypeSupported)(IDXCoreAdapterFactory *, uint32_t);
    HRESULT (WINAPI *RegisterEventNotification)(IDXCoreAdapterFactory *, void *, uint32_t, DXCoreNotifCb, void *, uint32_t *);
    HRESULT (WINAPI *UnregisterEventNotification)(IDXCoreAdapterFactory *, uint32_t);
} IDXCoreAdapterFactoryVtbl;
struct IDXCoreAdapterFactory { const IDXCoreAdapterFactoryVtbl *lpVtbl; };

/* ---- D3DKMT structs ---- */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecisePresentRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO *pAdapters; } KMT_ENUMADAPTERS2;
typedef struct { LUID AdapterLuid; UINT hAdapter; } KMT_OPENADAPTERFROMLUID;
typedef struct { const WCHAR *pDeviceName; UINT hAdapter; LUID AdapterLuid; } KMT_OPENADAPTERFROMDEVICENAME;
typedef struct { WCHAR DeviceName[32]; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPENADAPTERFROMGDIDISPLAYNAME;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QUERYADAPTERINFO;
typedef struct { UINT Version; WCHAR UmdFileName[MAX_PATH]; } KMT_UMDFILENAMEINFO;
typedef struct { WCHAR UMOpenglICDFileName[MAX_PATH]; UINT Version; UINT Flags; } KMT_OPENGLINFO;
typedef struct { UINT hAdapter; UINT VidPnSourceId; } KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP;
typedef struct { ULONGLONG DedicatedVideoMemorySize, DedicatedSystemMemorySize, SharedSystemMemorySize; } KMT_SEGMENTSIZEINFO;
typedef struct { UINT BusNumber, DeviceNumber, FunctionNumber; } KMT_ADAPTERADDRESS;
typedef struct { WCHAR AdapterString[MAX_PATH], BiosString[MAX_PATH], DacType[MAX_PATH], ChipType[MAX_PATH]; } KMT_ADAPTERREGISTRYINFO;
typedef struct { UINT PhysicalAdapterIndex, VendorID, DeviceID, SubVendorID, SubSystemID, RevisionID, BusType; } KMT_QUERY_DEVICE_IDS;
typedef struct {
    HANDLE hProcess;
    UINT hAdapter;
    UINT MemorySegmentGroup;
    ULONGLONG Budget, CurrentUsage, CurrentReservation, AvailableForReservation;
    UINT PhysicalAdapterIndex;
} KMT_QUERYVIDEOMEMORYINFO;
typedef struct { HWND hWnd; } KMT_CHECKOCCLUSION;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags, hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; const UINT *pType; const UINT *pVidPnSourceId; UINT VidPnSourceCount; } KMT_SETVIDPNSOURCEOWNER;
typedef struct { UINT hDevice; UINT Type; UINT QueuedPresentLimit; UINT Unused; } KMT_SETQUEUEDLIMIT;

typedef struct { ULONGLONG TotalBytesEvicted; ULONG AllocsCommitted, AllocsResident; } KMT_QS_MEMORY;
typedef struct {
    ULONG NbSegments, NodeCount, VidPnSourceCount, VSyncEnabled, TdrDetectedCount;
    LONGLONG ZeroLengthDmaBuffers;
    ULONGLONG RestartedPeriod;
    BYTE Rest[776 - 40];
} KMT_QS_ADAPTER_INFO;
typedef struct {
    ULONGLONG CommitLimit, BytesCommitted, BytesResident;
    KMT_QS_MEMORY Memory;
    ULONG Aperture;
    ULONGLONG TotalBytesEvictedByPriority[5];
    ULONG64 SystemMemoryEndAddress, PowerFlags, Reserved[6];
} KMT_QS_SEGMENT_INFO;
typedef struct {
    ULONG NodeCount, VidPnSourceCount;
    BYTE Rest[144 - 8];
} KMT_QS_PROCESS_INFO;
typedef struct {
    ULONG NbSegments, NodeCount, VidPnSourceCount, VirtualMemoryUsage;
    BYTE Rest[256 - 16];
} KMT_QS_PROCESS_ADAPTER_INFO;
typedef struct {
    ULONGLONG BytesCommitted, MaximumWorkingSet, MinimumWorkingSet;
    ULONG NbReferencedAllocationEvictedInPeriod;
    BYTE Rest[216 - 28];
} KMT_QS_PROCESS_SEGMENT_INFO;
typedef union {
    KMT_QS_ADAPTER_INFO AdapterInformation;
    KMT_QS_SEGMENT_INFO SegmentInformation;
    KMT_QS_PROCESS_INFO ProcessInformation;
    KMT_QS_PROCESS_ADAPTER_INFO ProcessAdapterInformation;
    KMT_QS_PROCESS_SEGMENT_INFO ProcessSegmentInformation;
    ULONG64 Raw[97];
} KMT_QS_RESULT;
typedef struct {
    UINT Type;
    LUID AdapterLuid;
    HANDLE hProcess;
    KMT_QS_RESULT QueryResult;
    union {
        struct { ULONG SegmentId; } QuerySegment;
        struct { ULONG SegmentId; } QueryProcessSegment;
        struct { ULONG NodeId; } QueryNode;
        struct { ULONG NodeId; } QueryProcessNode;
        struct { ULONG VidPnSourceId; } QueryVidPnSource;
        struct { ULONG VidPnSourceId; } QueryProcessVidPnSource;
    };
} KMT_QUERYSTATISTICS;

typedef HRESULT (WINAPI *dxcore_create_fn)(const GUID *, void **);
typedef LONG (WINAPI *kmt_fn)(void *);

static void WINAPI dummy_notif_cb(uint32_t type, void *obj, void *ctx)
{
    (void)type; (void)obj; (void)ctx;
}

/* Fake non-DXCore COM object that falsely claims to implement any interface (M5 regression test) */
typedef struct FakeComObj FakeComObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeComObj *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(FakeComObj *);
    ULONG   (WINAPI *Release)(FakeComObj *);
} FakeComVtbl;
struct FakeComObj { const FakeComVtbl *lpVtbl; };
static HRESULT WINAPI fake_qi(FakeComObj *self, const GUID *iid, void **out) { (void)iid; if (out) *out = self; return S_OK; }
static ULONG WINAPI fake_addref(FakeComObj *self) { (void)self; return 2; }
static ULONG WINAPI fake_release(FakeComObj *self) { (void)self; return 1; }
static const FakeComVtbl fake_com_vtbl = { fake_qi, fake_addref, fake_release };

static void test_d3dkmt(int multi, LUID *out_luid0, ULONGLONG *out_vram0, ULONGLONG *out_shared0, ULONGLONG *out_drvver0)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    HMODULE w32u = LoadLibraryA("win32u.dll");
    CHECK(g != NULL && w32u != NULL);
    if (!g || !w32u) return;

    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pEnum2 = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters2");
    kmt_fn pOpenLuid = (kmt_fn)GetProcAddress(g, "D3DKMTOpenAdapterFromLuid");
    kmt_fn pOpenDev = (kmt_fn)GetProcAddress(g, "D3DKMTOpenAdapterFromDeviceName");
    kmt_fn pOpenGdi = (kmt_fn)GetProcAddress(g, "D3DKMTOpenAdapterFromGdiDisplayName");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pQAI = (kmt_fn)GetProcAddress(g, "D3DKMTQueryAdapterInfo");
    kmt_fn pQVMI = (kmt_fn)GetProcAddress(g, "D3DKMTQueryVideoMemoryInfo");
    kmt_fn pOccl = (kmt_fn)GetProcAddress(g, "D3DKMTCheckOcclusion");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pSetLimit = (kmt_fn)GetProcAddress(g, "D3DKMTSetQueuedLimit");
    kmt_fn pStats = (kmt_fn)GetProcAddress(g, "D3DKMTQueryStatistics");
    kmt_fn pSetOwner = (kmt_fn)GetProcAddress(g, "D3DKMTSetVidPnSourceOwner");
    kmt_fn pCheckOwn = (kmt_fn)GetProcAddress(g, "D3DKMTCheckVidPnExclusiveOwnership");
    CHECK(pEnum && pEnum2 && pOpenLuid && pOpenDev && pOpenGdi && pClose && pQAI && pQVMI && pOccl && pCreateDev && pDestroyDev && pSetLimit && pStats && pSetOwner && pCheckOwn);
    if (!pEnum || !pEnum2 || !pOpenLuid || !pOpenDev || !pOpenGdi || !pClose || !pQAI || !pQVMI || !pOccl || !pCreateDev || !pDestroyDev || !pSetLimit || !pStats || !pSetOwner || !pCheckOwn) return;

    /* win32u NtGdiDdDDI* forwarders must resolve and work */
    kmt_fn pNtEnum = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDIEnumAdapters");
    kmt_fn pNtEnum2 = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDIEnumAdapters2");
    kmt_fn pNtOccl = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDICheckOcclusion");
    kmt_fn pNtLimit = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDISetQueuedLimit");
    kmt_fn pNtStats = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDIQueryStatistics");
    kmt_fn pNtQAI = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDIQueryAdapterInfo");
    kmt_fn pNtOpenDev = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDIOpenAdapterFromDeviceName");
    CHECK(pNtEnum && pNtEnum2 && pNtOccl && pNtLimit && pNtStats && pNtQAI && pNtOpenDev);

    /* D3DKMTEnumAdapters */
    CHECK(pEnum(NULL) == ST_INVALID_PARAMETER);
    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pEnum(&ea) == ST_SUCCESS);
    CHECK(ea.NumAdapters == (multi ? 2u : 1u));
    CHECK(ea.Adapters[0].hAdapter != 0 && ea.Adapters[0].AdapterLuid.LowPart == 0x54540001u && ea.Adapters[0].AdapterLuid.HighPart == 0);
    CHECK(ea.Adapters[0].NumOfSources >= 1);
    if (multi) {
        CHECK(ea.Adapters[1].hAdapter != 0 && ea.Adapters[1].hAdapter != ea.Adapters[0].hAdapter);
        CHECK(ea.Adapters[1].AdapterLuid.LowPart == 0x54540002u && ea.Adapters[1].AdapterLuid.HighPart == 0);
    }

    /* D3DKMTEnumAdapters2: 2-pass count query, too-small buffer, full fill */
    CHECK(pEnum2(NULL) == ST_INVALID_PARAMETER);
    KMT_ENUMADAPTERS2 ea2 = { 0, NULL };
    CHECK(pEnum2(&ea2) == ST_SUCCESS && ea2.NumAdapters == ea.NumAdapters);
    KMT_ADAPTERINFO infos[4];
    memset(infos, 0, sizeof infos);
    ea2.pAdapters = infos;
    ea2.NumAdapters = 0;
    CHECK(pEnum2(&ea2) == ST_BUFFER_TOO_SMALL && ea2.NumAdapters == ea.NumAdapters);
    CHECK(pEnum2(&ea2) == ST_SUCCESS && ea2.NumAdapters == ea.NumAdapters);
    CHECK(infos[0].hAdapter != 0 && infos[0].hAdapter != ea.Adapters[0].hAdapter);
    CHECK(infos[0].AdapterLuid.LowPart == ea.Adapters[0].AdapterLuid.LowPart && infos[0].AdapterLuid.HighPart == 0);
    if (pNtEnum2) {
        KMT_ENUMADAPTERS2 ntea2 = { 0, NULL };
        CHECK(pNtEnum2(&ntea2) == ST_SUCCESS && ntea2.NumAdapters == ea.NumAdapters);
    }
    *out_luid0 = infos[0].AdapterLuid;

    /* D3DKMTOpenAdapterFromLuid (M1: each open allocates a distinct handle) */
    CHECK(pOpenLuid(NULL) == ST_INVALID_PARAMETER);
    KMT_OPENADAPTERFROMLUID ol = { { 0xdeadbeef, 0x1234 }, 0 };
    CHECK(pOpenLuid(&ol) == ST_NOT_FOUND);
    ol.AdapterLuid = infos[0].AdapterLuid;
    CHECK(pOpenLuid(&ol) == ST_SUCCESS && ol.hAdapter != 0 && ol.hAdapter != infos[0].hAdapter);
    UINT hAd = ol.hAdapter;

    /* L5: case-insensitive D3DKMTOpenAdapterFromGdiDisplayName */
    {
        KMT_OPENADAPTERFROMGDIDISPLAYNAME og;
        memset(&og, 0, sizeof og);
        wcscpy(og.DeviceName, L"\\\\.\\display1");
        CHECK(pOpenGdi(&og) == ST_SUCCESS && og.hAdapter != 0 && og.AdapterLuid.LowPart == 0x54540001u);
        CHECK(pClose(&og.hAdapter) == ST_SUCCESS);
    }

    /* D3DKMTOpenAdapterFromDeviceName (M3 delimiter check + M1 handle cleanup) */
    CHECK(pOpenDev(NULL) == ST_INVALID_PARAMETER);
    KMT_OPENADAPTERFROMDEVICENAME od = { NULL, 0, { 0, 0 } };
    CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);
    od.pDeviceName = L"";
    CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);
    od.pDeviceName = L"invalid_device";
    CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);
    od.pDeviceName = L"\\\\.\\DISPLAY99";
    CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);
    od.pDeviceName = L"\\\\?\\PCI#VEN_FFFF&DEV_FFFF#3&0&0&10#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}";
    CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);

    od.pDeviceName = L"\\\\.\\DISPLAY1";
    CHECK(pOpenDev(&od) == ST_SUCCESS && od.hAdapter != 0 && od.AdapterLuid.LowPart == 0x54540001u);
    CHECK(pClose(&od.hAdapter) == ST_SUCCESS);
    od.pDeviceName = L"\\??\\DISPLAY#TTA1234#5&1234&0&UID1#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}";
    CHECK(pOpenDev(&od) == ST_SUCCESS && od.hAdapter != 0 && od.AdapterLuid.LowPart == 0x54540001u);
    CHECK(pClose(&od.hAdapter) == ST_SUCCESS);
    if (!multi) {
        od.pDeviceName = L"\\\\?\\PCI#VEN_1234&DEV_1111BOGUS#3&0&0&10#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}";
        CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);
        od.pDeviceName = L"\\\\?\\PCI#VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02#3&0&0&10#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}";
        CHECK(pOpenDev(&od) == ST_SUCCESS && od.hAdapter != 0 && od.AdapterLuid.LowPart == 0x54540001u);
        CHECK(pClose(&od.hAdapter) == ST_SUCCESS);
        /* Match real DisplayConfigGetDeviceInfo adapter path */
        DISPLAYCONFIG_ADAPTER_NAME an = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME, sizeof an, { 0x54540001, 0 }, ~0u } };
        if (DisplayConfigGetDeviceInfo(&an.header) == ERROR_SUCCESS && an.adapterDevicePath[0]) {
            od.pDeviceName = an.adapterDevicePath;
            CHECK(pOpenDev(&od) == ST_SUCCESS && od.hAdapter != 0 && od.AdapterLuid.LowPart == 0x54540001u);
            CHECK(pClose(&od.hAdapter) == ST_SUCCESS);
        }
    } else {
        od.pDeviceName = L"\\\\?\\PCI#VEN_1002&DEV_744CBOGUS";
        CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);
        od.pDeviceName = L"\\\\?\\PCI#VEN_1002&DEV_744C#3&0&0&10#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}";
        CHECK(pOpenDev(&od) == ST_SUCCESS && od.hAdapter != 0 && od.AdapterLuid.LowPart == 0x54540002u);
        CHECK(pClose(&od.hAdapter) == ST_SUCCESS);
    }

    /* D3DKMTQueryAdapterInfo */
    CHECK(pQAI(NULL) == ST_INVALID_PARAMETER);
    UINT uval = 0;
    KMT_QUERYADAPTERINFO qai = { 0, 13, &uval, sizeof uval };
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER); /* bad handle */
    qai.hAdapter = hAd; qai.pPrivateDriverData = NULL;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER); /* NULL buf */
    qai.pPrivateDriverData = &uval; qai.PrivateDriverDataSize = 2;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER); /* too small */
    qai.PrivateDriverDataSize = sizeof uval;
    CHECK(pQAI(&qai) == ST_SUCCESS && uval == 3100u); /* KMT_DRIVERVERSION_WDDM_3_1 */

    qai.Type = 11; /* CHECKDRIVERUPDATESTATUS */
    BOOL updating = TRUE;
    qai.pPrivateDriverData = &updating; qai.PrivateDriverDataSize = sizeof updating;
    CHECK(pQAI(&qai) == ST_SUCCESS && updating == FALSE);

    qai.Type = 3; /* GETSEGMENTSIZE */
    KMT_SEGMENTSIZEINFO seg = { 0 };
    qai.pPrivateDriverData = &seg; qai.PrivateDriverDataSize = sizeof seg - 1;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER);
    qai.PrivateDriverDataSize = sizeof seg;
    CHECK(pQAI(&qai) == ST_SUCCESS && seg.DedicatedVideoMemorySize > 0 && seg.SharedSystemMemorySize > 0 && seg.DedicatedSystemMemorySize == 0);
    *out_vram0 = seg.DedicatedVideoMemorySize;
    *out_shared0 = seg.SharedSystemMemorySize;

    qai.Type = 15; /* ADAPTERTYPE */
    UINT atype = 0;
    qai.pPrivateDriverData = &atype; qai.PrivateDriverDataSize = sizeof atype;
    CHECK(pQAI(&qai) == ST_SUCCESS && (atype & 1u) && (atype & 2u) && !(atype & 4u) && (atype & (1u << 8)));
    CHECK((atype & (1u << 4)) == 0); /* L3: single dGPU or iGPU is never HybridDiscrete */
    if (multi) {
        CHECK((atype & (1u << 5)) != 0); /* adapter 0 is Intel iGPU */
        UINT atype1 = 0;
        KMT_QUERYADAPTERINFO qai1 = { infos[1].hAdapter, 15, &atype1, sizeof atype1 };
        CHECK(pQAI(&qai1) == ST_SUCCESS && (atype1 & (1u << 4)) != 0); /* L3: AMD dGPU paired with Intel iGPU is HybridDiscrete */
    }

    qai.Type = 30; /* PHYSICALADAPTERCOUNT */
    UINT pcount = 0;
    qai.pPrivateDriverData = &pcount; qai.PrivateDriverDataSize = sizeof pcount;
    CHECK(pQAI(&qai) == ST_SUCCESS && pcount == 1u);

    qai.Type = 31; /* PHYSICALADAPTERDEVICEIDS */
    KMT_QUERY_DEVICE_IDS dids = { 0 };
    qai.pPrivateDriverData = &dids; qai.PrivateDriverDataSize = sizeof dids;
    CHECK(pQAI(&qai) == ST_SUCCESS);
    if (!multi) {
        CHECK(dids.VendorID == 0x1234 && dids.DeviceID == 0x1111 && dids.SubVendorID == 0x1af4 && dids.SubSystemID == 0x1100 && dids.RevisionID == 0x02);
    } else {
        CHECK(dids.VendorID == 0x8086 && dids.DeviceID == 0x9a49);
    }
    dids.PhysicalAdapterIndex = 1;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER);

    qai.Type = 6; /* ADAPTERADDRESS */
    KMT_ADAPTERADDRESS addr = { 99, 99, 99 };
    qai.pPrivateDriverData = &addr; qai.PrivateDriverDataSize = sizeof addr;
    CHECK(pQAI(&qai) == ST_SUCCESS && addr.BusNumber == 0 && addr.DeviceNumber == 2 && addr.FunctionNumber == 0);

    qai.Type = 4; /* ADAPTERGUID */
    GUID ag = { 0 };
    qai.pPrivateDriverData = &ag; qai.PrivateDriverDataSize = sizeof ag;
    CHECK(pQAI(&qai) == ST_SUCCESS && (ag.Data1 || ag.Data2 || ag.Data3));

    qai.Type = 24; /* WDDM_2_0_CAPS */
    UINT w20 = 0;
    qai.pPrivateDriverData = &w20; qai.PrivateDriverDataSize = sizeof w20;
    CHECK(pQAI(&qai) == ST_SUCCESS && (w20 & 3u) == 3u);

    qai.Type = 18; /* UMD_DRIVER_VERSION */
    ULONGLONG drvver = 0;
    qai.pPrivateDriverData = &drvver; qai.PrivateDriverDataSize = sizeof drvver;
    CHECK(pQAI(&qai) == ST_SUCCESS && drvver != 0);
    *out_drvver0 = drvver;

    qai.Type = 1; /* UMDRIVERNAME */
    KMT_UMDFILENAMEINFO umd = { 3 /* DX12 */, { 0 } };
    qai.pPrivateDriverData = &umd; qai.PrivateDriverDataSize = sizeof umd;
    CHECK(pQAI(&qai) == ST_SUCCESS && umd.UmdFileName[0] != 0);
    umd.Version = 99;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER);

    qai.Type = 2; /* UMOPENGLINFO (H2: 528 bytes including trailing ULONG Flags) */
    KMT_OPENGLINFO ogl;
    memset(&ogl, 0xCC, sizeof ogl);
    CHECK(sizeof ogl == 528);
    qai.pPrivateDriverData = &ogl; qai.PrivateDriverDataSize = 524;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER);
    qai.PrivateDriverDataSize = sizeof ogl;
    CHECK(pQAI(&qai) == ST_SUCCESS && !wcscmp(ogl.UMOpenglICDFileName, L"opengl32.dll") && ogl.Version == 5 && ogl.Flags == 0);

    qai.Type = 8; /* ADAPTERREGISTRYINFO */
    KMT_ADAPTERREGISTRYINFO *reg = (KMT_ADAPTERREGISTRYINFO *)calloc(1, sizeof *reg);
    CHECK(reg != NULL);
    if (reg) {
        qai.pPrivateDriverData = reg; qai.PrivateDriverDataSize = sizeof *reg;
        CHECK(pQAI(&qai) == ST_SUCCESS && reg->AdapterString[0] && reg->ChipType[0]);
        free(reg);
    }

    qai.Type = 9999; /* unknown */
    qai.pPrivateDriverData = &uval; qai.PrivateDriverDataSize = sizeof uval;
    CHECK(pQAI(&qai) == ST_NOT_IMPLEMENTED);

    /* D3DKMTQueryVideoMemoryInfo */
    CHECK(pQVMI(NULL) == ST_INVALID_PARAMETER);
    KMT_QUERYVIDEOMEMORYINFO vmi = { 0 };
    vmi.hAdapter = hAd;
    vmi.MemorySegmentGroup = 0;
    CHECK(pQVMI(&vmi) == ST_SUCCESS && vmi.Budget == seg.DedicatedVideoMemorySize &&
          vmi.CurrentUsage <= vmi.Budget && vmi.AvailableForReservation == vmi.Budget / 2 && vmi.CurrentReservation == 0);
    vmi.MemorySegmentGroup = 1;
    CHECK(pQVMI(&vmi) == ST_SUCCESS && vmi.Budget == seg.SharedSystemMemorySize &&
          vmi.AvailableForReservation == vmi.Budget / 2);
    vmi.MemorySegmentGroup = 2;
    CHECK(pQVMI(&vmi) == ST_INVALID_PARAMETER);
    vmi.MemorySegmentGroup = 0; vmi.PhysicalAdapterIndex = 1;
    CHECK(pQVMI(&vmi) == ST_INVALID_PARAMETER);
    vmi.PhysicalAdapterIndex = 0; vmi.hProcess = (HANDLE)(ULONG_PTR)0xdeadbeef;
    CHECK(pQVMI(&vmi) == ST_INVALID_HANDLE);
    /* M7: PROCESS_QUERY_LIMITED_INFORMATION allowed; SYNCHRONIZE-only denied */
    {
        HANDLE hLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        HANDLE hSyn = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
        CHECK(hLim != NULL && hSyn != NULL);
        if (hLim) {
            vmi.hProcess = hLim;
            CHECK(pQVMI(&vmi) == ST_SUCCESS && vmi.Budget == seg.DedicatedVideoMemorySize);
            CloseHandle(hLim);
        }
        if (hSyn) {
            vmi.hProcess = hSyn;
            CHECK(pQVMI(&vmi) == ST_ACCESS_DENIED);
            CloseHandle(hSyn);
        }
        vmi.hProcess = NULL;
    }

    /* D3DKMTCreateDevice + D3DKMTSetQueuedLimit + D3DKMTCheckOcclusion + D3DKMTDestroyDevice */
    KMT_CREATEDEVICE cdev = { { 0 } };
    cdev.hAdapter = hAd;
    CHECK(pCreateDev(&cdev) == ST_SUCCESS && cdev.hDevice != 0);

    CHECK(pSetLimit(NULL) == ST_INVALID_PARAMETER);
    KMT_SETQUEUEDLIMIT ql = { 0, 2, 0, 0 };
    CHECK(pSetLimit(&ql) == ST_INVALID_PARAMETER);
    ql.hDevice = cdev.hDevice; ql.Type = 2 /* GET */; ql.QueuedPresentLimit = 99;
    CHECK(pSetLimit(&ql) == ST_SUCCESS && ql.QueuedPresentLimit == 3u);
    ql.Type = 1 /* SET */; ql.QueuedPresentLimit = 5;
    CHECK(pSetLimit(&ql) == ST_SUCCESS);
    ql.Type = 2 /* GET */; ql.QueuedPresentLimit = 0;
    CHECK(pSetLimit(&ql) == ST_SUCCESS && ql.QueuedPresentLimit == 5u);
    ql.Type = 1; ql.QueuedPresentLimit = 0; /* reset to default 3 */
    CHECK(pSetLimit(&ql) == ST_SUCCESS);
    ql.Type = 2; ql.QueuedPresentLimit = 0;
    CHECK(pSetLimit(&ql) == ST_SUCCESS && ql.QueuedPresentLimit == 3u);
    ql.Type = 1; ql.QueuedPresentLimit = 17; /* above max 16 */
    CHECK(pSetLimit(&ql) == ST_INVALID_PARAMETER);
    ql.Type = 99;
    CHECK(pSetLimit(&ql) == ST_INVALID_PARAMETER);
    if (pNtLimit) {
        ql.Type = 2; ql.QueuedPresentLimit = 0;
        CHECK(pNtLimit(&ql) == ST_SUCCESS && ql.QueuedPresentLimit == 3u);
    }

    /* D3DKMTCheckOcclusion */
    CHECK(pOccl(NULL) == ST_INVALID_PARAMETER);
    KMT_CHECKOCCLUSION occ = { NULL };
    CHECK(pOccl(&occ) == ST_INVALID_PARAMETER);
    occ.hWnd = (HWND)(ULONG_PTR)0xdeadbeef;
    CHECK(pOccl(&occ) == ST_INVALID_PARAMETER);
    HWND hwnd = CreateWindowA("static", "kmt_occl", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL);
    if (hwnd) {
        occ.hWnd = hwnd;
        CHECK(pOccl(&occ) == ST_SUCCESS);
        if (pNtOccl) CHECK(pNtOccl(&occ) == ST_SUCCESS);
        ShowWindow(hwnd, SW_MINIMIZE);
        CHECK(pOccl(&occ) == ST_OCCLUDED);
        ShowWindow(hwnd, SW_SHOWNORMAL);
        CHECK(pOccl(&occ) == ST_SUCCESS);
        ShowWindow(hwnd, SW_HIDE);
        CHECK(pOccl(&occ) == ST_OCCLUDED);
        ShowWindow(hwnd, SW_SHOW);
        CHECK(pOccl(&occ) == ST_SUCCESS);
        /* Exclusive VidPn ownership occludes the window */
        UINT ty = 2 /* EXCLUSIVE */, src = 0;
        UINT dup_ty[2] = { 1, 2 }, dup_src[2] = { 0, 0 };
        KMT_SETVIDPNSOURCEOWNER bad_zero = { cdev.hDevice, &ty, &src, 0 };
        KMT_SETVIDPNSOURCEOWNER bad_dup = { cdev.hDevice, dup_ty, dup_src, 2 };
        CHECK(pSetOwner(&bad_zero) == ST_INVALID_PARAMETER); /* M2: count == 0 with non-NULL pointers */
        CHECK(pSetOwner(&bad_dup) == ST_INVALID_PARAMETER);  /* M2: duplicate VidPnSourceId */
        KMT_SETVIDPNSOURCEOWNER own = { cdev.hDevice, &ty, &src, 1 };
        CHECK(pSetOwner(&own) == ST_SUCCESS);
        CHECK(pOccl(&occ) == ST_OCCLUDED);
        /* M2: secondary adapter isolation in multi-GPU mode */
        if (multi) {
            KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP chk0 = { hAd, 0 }, chk1 = { infos[1].hAdapter, 0 };
            CHECK(pCheckOwn(&chk0) == ST_OCCLUDED);
            CHECK(pCheckOwn(&chk1) == ST_SUCCESS);
            KMT_CREATEDEVICE cdev1 = { { 0 } };
            cdev1.hAdapter = infos[1].hAdapter;
            CHECK(pCreateDev(&cdev1) == ST_SUCCESS && cdev1.hDevice != 0);
            KMT_SETVIDPNSOURCEOWNER bad_src1 = { cdev1.hDevice, &ty, &src, 1 };
            CHECK(pSetOwner(&bad_src1) == ST_INVALID_PARAMETER); /* adapter 1 has NumOfSources == 0 */
            CHECK(pDestroyDev(&cdev1.hDevice) == ST_SUCCESS);
        }
        KMT_SETVIDPNSOURCEOWNER rel = { cdev.hDevice, NULL, NULL, 0 };
        CHECK(pSetOwner(&rel) == ST_SUCCESS);
        CHECK(pOccl(&occ) == ST_SUCCESS);
        DestroyWindow(hwnd);
        CHECK(pOccl(&occ) == ST_INVALID_PARAMETER);
    }

    /* H1: fault safety on unmapped and read-only caller pointers (must not crash or deadlock kmt_lock) */
    {
        char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *badp = (void *)(ULONG_PTR)0x1000;
        CHECK(ro != NULL);
        if (ro) {
            KMT_SETQUEUEDLIMIT ro_ql = { cdev.hDevice, 2 /* GET */, 0, 0 };
            KMT_QUERYSTATISTICS ro_qs;
            memset(&ro_qs, 0, sizeof ro_qs);
            ro_qs.Type = 0;
            ro_qs.AdapterLuid = infos[0].AdapterLuid;
            memcpy(ro, &ro_ql, sizeof ro_ql);
            memcpy(ro + 256, &ro_qs, sizeof ro_qs);
            DWORD oldp = 0;
            CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));

            CHECK(pEnum(ro) == ST_ACCESS_VIOLATION);
            CHECK(pEnum(badp) == ST_ACCESS_VIOLATION);
            KMT_ENUMADAPTERS2 ea2_bad = { 4, (KMT_ADAPTERINFO *)ro };
            CHECK(pEnum2(&ea2_bad) == ST_ACCESS_VIOLATION);
            ea2_bad.NumAdapters = 4; ea2_bad.pAdapters = (KMT_ADAPTERINFO *)badp;
            CHECK(pEnum2(&ea2_bad) == ST_ACCESS_VIOLATION);
            KMT_QUERYADAPTERINFO qai_bad = { hAd, 13, ro, sizeof(UINT) };
            CHECK(pQAI(&qai_bad) == ST_ACCESS_VIOLATION);
            KMT_OPENADAPTERFROMDEVICENAME od_bad = { (const WCHAR *)badp, 0, { 0, 0 } };
            CHECK(pOpenDev(&od_bad) == ST_ACCESS_VIOLATION);
            CHECK(pCreateDev(ro) == ST_ACCESS_VIOLATION);
            CHECK(pSetLimit(ro) == ST_ACCESS_VIOLATION);
            CHECK(pSetLimit(badp) == ST_ACCESS_VIOLATION);
            UINT src0 = 0;
            KMT_SETVIDPNSOURCEOWNER own_bad = { cdev.hDevice, (const UINT *)badp, &src0, 1 };
            CHECK(pSetOwner(&own_bad) == ST_ACCESS_VIOLATION);
            KMT_SETVIDPNSOURCEOWNER own_big = { cdev.hDevice, &src0, &src0, 0x40000001u };
            CHECK(pSetOwner(&own_big) == ST_INVALID_PARAMETER);
            CHECK(pStats(ro + 256) == ST_ACCESS_VIOLATION);
            CHECK(pStats(badp) == ST_ACCESS_VIOLATION);
            /* Verify kmt_lock is still healthy after fault probes */
            ql.Type = 2; ql.QueuedPresentLimit = 0;
            CHECK(pSetLimit(&ql) == ST_SUCCESS && ql.QueuedPresentLimit == 3u);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    CHECK(pDestroyDev(&cdev.hDevice) == ST_SUCCESS);
    CHECK(pDestroyDev(&cdev.hDevice) == ST_INVALID_PARAMETER); /* double destroy */
    ql.Type = 2;
    CHECK(pSetLimit(&ql) == ST_INVALID_PARAMETER); /* destroyed device */

    /* D3DKMTQueryStatistics */
    CHECK(pStats(NULL) == ST_INVALID_PARAMETER);
    KMT_QUERYSTATISTICS qs;
    memset(&qs, 0, sizeof qs);
    qs.Type = 0; /* ADAPTER */
    qs.AdapterLuid.LowPart = 0xdeadbeef;
    CHECK(pStats(&qs) == ST_INVALID_PARAMETER);

    memset(&qs, 0, sizeof qs);
    qs.Type = 0; /* ADAPTER */
    qs.AdapterLuid = infos[0].AdapterLuid;
    CHECK(pStats(&qs) == ST_SUCCESS);
    CHECK(qs.QueryResult.AdapterInformation.NbSegments == 2 &&
          qs.QueryResult.AdapterInformation.NodeCount == 1 &&
          qs.QueryResult.AdapterInformation.VidPnSourceCount >= 1 &&
          qs.QueryResult.AdapterInformation.VSyncEnabled == 1);

    memset(&qs, 0, sizeof qs);
    qs.Type = 3; /* SEGMENT */
    qs.AdapterLuid = infos[0].AdapterLuid;
    qs.QuerySegment.SegmentId = 0;
    CHECK(pStats(&qs) == ST_SUCCESS && qs.QuerySegment.SegmentId == 0 &&
          qs.QueryResult.SegmentInformation.CommitLimit == seg.DedicatedVideoMemorySize &&
          qs.QueryResult.SegmentInformation.Aperture == 0);
    qs.QuerySegment.SegmentId = 1;
    CHECK(pStats(&qs) == ST_SUCCESS && qs.QuerySegment.SegmentId == 1 &&
          qs.QueryResult.SegmentInformation.CommitLimit == seg.SharedSystemMemorySize &&
          qs.QueryResult.SegmentInformation.Aperture == 1);
    qs.QuerySegment.SegmentId = 2;
    CHECK(pStats(&qs) == ST_INVALID_PARAMETER);

    memset(&qs, 0, sizeof qs);
    qs.Type = 1; /* PROCESS */
    qs.AdapterLuid = infos[0].AdapterLuid;
    CHECK(pStats(&qs) == ST_SUCCESS && qs.QueryResult.ProcessInformation.NodeCount == 1);
    qs.hProcess = (HANDLE)(ULONG_PTR)0xdeadbeef;
    CHECK(pStats(&qs) == ST_INVALID_HANDLE);
    /* M7: D3DKMTQueryStatistics enforces PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */
    {
        HANDLE hLim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        HANDLE hSyn = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
        if (hLim) {
            qs.hProcess = hLim;
            CHECK(pStats(&qs) == ST_SUCCESS && qs.QueryResult.ProcessInformation.NodeCount == 1);
            CloseHandle(hLim);
        }
        if (hSyn) {
            qs.hProcess = hSyn;
            CHECK(pStats(&qs) == ST_ACCESS_DENIED);
            CloseHandle(hSyn);
        }
        qs.hProcess = NULL;
    }

    memset(&qs, 0, sizeof qs);
    qs.Type = 4; /* PROCESS_SEGMENT */
    qs.AdapterLuid = infos[0].AdapterLuid;
    qs.QueryProcessSegment.SegmentId = 0;
    CHECK(pStats(&qs) == ST_SUCCESS && qs.QueryResult.ProcessSegmentInformation.MaximumWorkingSet == seg.DedicatedVideoMemorySize);
    if (pNtStats) {
        qs.QueryProcessSegment.SegmentId = 1;
        CHECK(pNtStats(&qs) == ST_SUCCESS && qs.QueryResult.ProcessSegmentInformation.MaximumWorkingSet == seg.SharedSystemMemorySize);
    }

    qs.Type = 99;
    CHECK(pStats(&qs) == ST_INVALID_PARAMETER);

    /* D3DKMTCloseAdapter (M1: real handle table — double-close & closed/never-opened handles rejected) */
    CHECK(pClose(NULL) == ST_INVALID_PARAMETER);
    UINT bad = 0, never_opened = 0x40000001u;
    CHECK(pClose(&bad) == ST_INVALID_PARAMETER);
    CHECK(pClose(&never_opened) == ST_INVALID_PARAMETER);
    qai.hAdapter = never_opened; qai.Type = 13; qai.pPrivateDriverData = &uval; qai.PrivateDriverDataSize = sizeof uval;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER);

    CHECK(pClose(&hAd) == ST_SUCCESS);
    CHECK(pClose(&hAd) == ST_INVALID_PARAMETER); /* double close */
    qai.hAdapter = hAd;
    CHECK(pQAI(&qai) == ST_INVALID_PARAMETER); /* closed handle rejected */
    memset(&cdev, 0, sizeof cdev);
    cdev.hAdapter = hAd;
    CHECK(pCreateDev(&cdev) == ST_INVALID_PARAMETER); /* closed handle rejected */

    for (ULONG i = 0; i < ea.NumAdapters; i++) {
        CHECK(pClose(&ea.Adapters[i].hAdapter) == ST_SUCCESS);
        CHECK(pClose(&infos[i].hAdapter) == ST_SUCCESS);
    }

#ifdef __i386__
    {
        unsigned a1 = 0, eax = 0;
        CHECK(abi32_esp_drift((const void *)pEnum, &a1, 1, 0, &eax) == 0 && (LONG)eax == ST_INVALID_PARAMETER);
        CHECK(abi32_esp_drift((const void *)pOccl, &a1, 1, 0, &eax) == 0 && (LONG)eax == ST_INVALID_PARAMETER);
        CHECK(abi32_esp_drift((const void *)pSetLimit, &a1, 1, 0, &eax) == 0 && (LONG)eax == ST_INVALID_PARAMETER);
        CHECK(abi32_esp_drift((const void *)pStats, &a1, 1, 0, &eax) == 0 && (LONG)eax == ST_INVALID_PARAMETER);
    }
#endif
}

static void test_dxcore(int multi, LUID kmt_luid0, ULONGLONG kmt_vram0, ULONGLONG kmt_shared0, ULONGLONG kmt_drvver0)
{
    HMODULE mod = LoadLibraryA("dxcore.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    dxcore_create_fn create = (dxcore_create_fn)GetProcAddress(mod, "DXCoreCreateAdapterFactory");
    CHECK(create != NULL);
    if (!create) return;

    IDXCoreAdapterFactory *fac = (IDXCoreAdapterFactory *)(ULONG_PTR)0xdeadbeef;
    IDXCoreAdapterFactory *fac2 = NULL;

    /* Error cases on DXCoreCreateAdapterFactory */
    CHECK(create(&IID_IDXCoreAdapterFactory, NULL) == E_POINTER);
    CHECK(create(NULL, (void **)&fac) == E_POINTER && fac == NULL);
    fac = (IDXCoreAdapterFactory *)(ULONG_PTR)0xdeadbeef;
    CHECK(create(&ATTR_D3D11_GRAPHICS, (void **)&fac) == E_NOINTERFACE && fac == NULL);

#ifdef __i386__
    {
        void *out = NULL;
        unsigned args[2] = { (unsigned)(uintptr_t)&IID_IDXCoreAdapterFactory, (unsigned)(uintptr_t)&out }, eax = 0;
        CHECK(abi32_esp_drift((const void *)create, args, 2, 0, &eax) == 0 && (HRESULT)eax == S_OK && out != NULL);
        if (out) ((IDXCoreAdapterFactory *)out)->lpVtbl->Release((IDXCoreAdapterFactory *)out);
    }
#endif

    /* Singleton factory & refcounting */
    CHECK(create(&IID_IDXCoreAdapterFactory, (void **)&fac) == S_OK && fac != NULL);
    CHECK(create(&IID_IDXCoreAdapterFactory, (void **)&fac2) == S_OK && fac2 == fac);
    CHECK(fac2->lpVtbl->Release(fac2) == 1);

    void *qi_out = (void *)(ULONG_PTR)0xdeadbeef;
    CHECK(fac->lpVtbl->QueryInterface(fac, &IID_IUnknown, &qi_out) == S_OK && qi_out == fac);
    ((IDXCoreAdapterFactory *)qi_out)->lpVtbl->Release((IDXCoreAdapterFactory *)qi_out);
    CHECK(fac->lpVtbl->QueryInterface(fac, &IID_IDXCoreAdapter, &qi_out) == E_NOINTERFACE && qi_out == NULL);

    /* CreateAdapterList error cases */
    IDXCoreAdapterList *list = (IDXCoreAdapterList *)(ULONG_PTR)0xdeadbeef, *list2 = NULL;
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS, &IID_IDXCoreAdapterList, NULL) == E_POINTER);
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 0, NULL, &IID_IDXCoreAdapterList, (void **)&list) == E_INVALIDARG && list == NULL);
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 0, &ATTR_D3D12_GRAPHICS, &IID_IDXCoreAdapterList, (void **)&list) == E_INVALIDARG);
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, NULL, &IID_IDXCoreAdapterList, (void **)&list) == E_INVALIDARG);
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS, &IID_IDXCoreAdapterFactory, (void **)&list) == E_NOINTERFACE);
    /* M6: overflowing/unreadable attribute arrays rejected cleanly */
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 0x10000001u, &ATTR_D3D12_GRAPHICS, &IID_IDXCoreAdapterList, (void **)&list) == E_INVALIDARG && list == NULL);
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, (const GUID *)(ULONG_PTR)0x1000, &IID_IDXCoreAdapterList, (void **)&list) == E_INVALIDARG && list == NULL);

    /* Unknown filter attribute produces an empty list */
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_UNKNOWN_BOGUS, &IID_IDXCoreAdapterList, (void **)&list) == S_OK && list != NULL);
    CHECK(list->lpVtbl->GetAdapterCount(list) == 0);
    CHECK(list->lpVtbl->Release(list) == 0);

    /* Valid filter attributes */
    const GUID multi_attrs[2] = { ATTR_D3D11_GRAPHICS, ATTR_D3D12_GRAPHICS };
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 2, multi_attrs, &IID_IDXCoreAdapterList, (void **)&list) == S_OK && list != NULL);
    CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GENERIC_ML, &IID_IDXCoreAdapterList, (void **)&list2) == S_OK && list2 != NULL);
    CHECK(list != list2);
    CHECK(list2->lpVtbl->GetAdapterCount(list2) == (multi ? 2u : 1u));
    CHECK(list2->lpVtbl->Release(list2) == 0);

    uint32_t count = list->lpVtbl->GetAdapterCount(list);
    CHECK(count == (multi ? 2u : 1u));
    CHECK(list->lpVtbl->IsStale(list) == FALSE);

    /* List GetFactory & preferences */
    IDXCoreAdapterFactory *lfac = NULL;
    CHECK(list->lpVtbl->GetFactory(list, &IID_IDXCoreAdapterFactory, NULL) == E_POINTER);
    CHECK(list->lpVtbl->GetFactory(list, &IID_IDXCoreAdapter, (void **)&lfac) == E_NOINTERFACE && lfac == NULL);
    CHECK(list->lpVtbl->GetFactory(list, &IID_IDXCoreAdapterFactory, (void **)&lfac) == S_OK && lfac == fac);
    lfac->lpVtbl->Release(lfac);

    CHECK(list->lpVtbl->IsAdapterPreferenceSupported(list, 0) == TRUE);
    CHECK(list->lpVtbl->IsAdapterPreferenceSupported(list, 1) == TRUE);
    CHECK(list->lpVtbl->IsAdapterPreferenceSupported(list, 2) == TRUE);
    CHECK(list->lpVtbl->IsAdapterPreferenceSupported(list, 99) == FALSE);

    uint32_t bad_pref = 99, pref_hp = 2, pref_mp = 1, pref_hw = 0;
    CHECK(list->lpVtbl->Sort(list, 0, NULL) == E_INVALIDARG);
    CHECK(list->lpVtbl->Sort(list, 1, NULL) == E_INVALIDARG);
    CHECK(list->lpVtbl->Sort(list, 1, &bad_pref) == E_INVALIDARG);
    /* M6: overflowing/unreadable preferences array rejected cleanly */
    CHECK(list->lpVtbl->Sort(list, 0x40000001u, &pref_hp) == E_INVALIDARG);
    CHECK(list->lpVtbl->Sort(list, 1, (const uint32_t *)(ULONG_PTR)0x1000) == E_INVALIDARG);
    CHECK(list->lpVtbl->Sort(list, 1, &pref_hw) == S_OK);

    /* GetAdapter error & identity */
    IDXCoreAdapter *ad = (IDXCoreAdapter *)(ULONG_PTR)0xdeadbeef, *ad2 = NULL;
    CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter, NULL) == E_POINTER);
    CHECK(list->lpVtbl->GetAdapter(list, count, &IID_IDXCoreAdapter, (void **)&ad) == E_INVALIDARG && ad == NULL);
    CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapterList, (void **)&ad) == E_NOINTERFACE && ad == NULL);
    CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter, (void **)&ad) == S_OK && ad != NULL);
    CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter, (void **)&ad2) == S_OK && ad2 == ad);
    ad2->lpVtbl->Release(ad2);

    /* Adapter attributes & properties */
    CHECK(ad->lpVtbl->IsValid(ad) == TRUE);
    CHECK(ad->lpVtbl->IsAttributeSupported(ad, &ATTR_D3D11_GRAPHICS) == TRUE);
    CHECK(ad->lpVtbl->IsAttributeSupported(ad, &ATTR_D3D12_GRAPHICS) == TRUE);
    CHECK(ad->lpVtbl->IsAttributeSupported(ad, &ATTR_D3D12_CORE_COMPUTE) == TRUE);
    CHECK(ad->lpVtbl->IsAttributeSupported(ad, &ATTR_D3D12_GENERIC_ML) == TRUE);
    CHECK(ad->lpVtbl->IsAttributeSupported(ad, &ATTR_UNKNOWN_BOGUS) == FALSE);
    CHECK(ad->lpVtbl->IsAttributeSupported(ad, NULL) == FALSE);

    for (uint32_t p = 0; p <= 14; p++) CHECK(ad->lpVtbl->IsPropertySupported(ad, p) == TRUE);
    CHECK(ad->lpVtbl->IsPropertySupported(ad, 99) == FALSE);

    size_t sz = 0;
    CHECK(ad->lpVtbl->GetPropertySize(ad, 0, NULL) == E_POINTER);
    CHECK(ad->lpVtbl->GetPropertySize(ad, 0xdeadbeef, &sz) == HR_DXGI_INVALID_CALL);
    CHECK(ad->lpVtbl->GetProperty(ad, 0xdeadbeef, 0, &sz) == HR_DXGI_INVALID_CALL);
    CHECK(ad->lpVtbl->GetProperty(ad, 0, 8, NULL) == E_POINTER);

    /* InstanceLuid */
    LUID luid = { 0, 0 };
    CHECK(ad->lpVtbl->GetPropertySize(ad, 0, &sz) == S_OK && sz == sizeof(LUID));
    CHECK(ad->lpVtbl->GetProperty(ad, 0, sizeof(LUID) - 1, &luid) == E_INVALIDARG);
    CHECK(ad->lpVtbl->GetProperty(ad, 0, sizeof(LUID), &luid) == S_OK);
    CHECK(luid.LowPart == kmt_luid0.LowPart && luid.HighPart == kmt_luid0.HighPart);

    /* DriverVersion */
    ULONGLONG dver = 0;
    CHECK(ad->lpVtbl->GetPropertySize(ad, 1, &sz) == S_OK && sz == sizeof(ULONGLONG));
    CHECK(ad->lpVtbl->GetProperty(ad, 1, sizeof dver, &dver) == S_OK && dver == kmt_drvver0);

    /* DriverDescription (including Windows byte-0 clear on short non-empty buffer) */
    CHECK(ad->lpVtbl->GetPropertySize(ad, 2, &sz) == S_OK && sz >= 2);
    char *desc = (char *)malloc(sz + 4);
    CHECK(desc != NULL);
    if (desc) {
        desc[0] = 0x55;
        CHECK(ad->lpVtbl->GetProperty(ad, 2, 0, desc) == E_INVALIDARG && desc[0] == 0x55);
        desc[0] = 0x55;
        CHECK(ad->lpVtbl->GetProperty(ad, 2, sz - 1, desc) == E_INVALIDARG && desc[0] == 0);
        CHECK(ad->lpVtbl->GetProperty(ad, 2, sz, desc) == S_OK && desc[0] != 0 && desc[sz - 1] == 0);
        free(desc);
    }

    /* HardwareID & HardwareIDParts */
    DXCoreHardwareID hwid = { 0 };
    DXCoreHardwareIDParts parts = { 0 };
    CHECK(ad->lpVtbl->GetPropertySize(ad, 3, &sz) == S_OK && sz == sizeof hwid);
    CHECK(ad->lpVtbl->GetProperty(ad, 3, sizeof hwid, &hwid) == S_OK);
    CHECK(ad->lpVtbl->GetPropertySize(ad, 14, &sz) == S_OK && sz == sizeof parts);
    CHECK(ad->lpVtbl->GetProperty(ad, 14, sizeof parts, &parts) == S_OK);
    if (!multi) {
        CHECK(hwid.vendorID == 0x1234 && hwid.deviceID == 0x1111 && hwid.subSysID == 0x11001af4u && hwid.revision == 0x02);
        CHECK(parts.vendorID == 0x1234 && parts.deviceID == 0x1111 && parts.subSystemID == 0x1100 && parts.subVendorID == 0x1af4 && parts.revisionID == 0x02);
    } else {
        CHECK(hwid.vendorID == 0x8086 && hwid.deviceID == 0x9a49);
    }

    /* KmdModelVersion, preemption, memory, flags */
    uint32_t kmdv = 0; uint16_t pre_c = 0, pre_g = 0;
    ULONGLONG ded_ad = 0, ded_sys = 1, sh_sys = 0;
    uint32_t bool_pad = 0x12345600u;
    CHECK(ad->lpVtbl->GetProperty(ad, 4, sizeof kmdv, &kmdv) == S_OK && kmdv == 3100u);
    CHECK(ad->lpVtbl->GetProperty(ad, 5, sizeof pre_c, &pre_c) == S_OK && pre_c == 100u);
    CHECK(ad->lpVtbl->GetProperty(ad, 6, sizeof pre_g, &pre_g) == S_OK && pre_g == 100u);
    CHECK(ad->lpVtbl->GetProperty(ad, 7, sizeof ded_ad, &ded_ad) == S_OK && ded_ad == kmt_vram0);
    CHECK(ad->lpVtbl->GetProperty(ad, 8, sizeof ded_sys, &ded_sys) == S_OK && ded_sys == 0);
    CHECK(ad->lpVtbl->GetProperty(ad, 9, sizeof sh_sys, &sh_sys) == S_OK && sh_sys == kmt_shared0);
    CHECK(ad->lpVtbl->GetProperty(ad, 11, sizeof bool_pad, &bool_pad) == S_OK && bool_pad == 0x12345601u); /* only byte 0 written */
    uint8_t acg = 0, is_int = 9, is_det = 9;
    CHECK(ad->lpVtbl->GetProperty(ad, 10, 1, &acg) == S_OK && acg == 1);
    CHECK(ad->lpVtbl->GetProperty(ad, 12, 1, &is_int) == S_OK && is_int == (multi ? 1 : 0));
    CHECK(ad->lpVtbl->GetProperty(ad, 13, 1, &is_det) == S_OK && is_det == 0);

    /* QueryState & SetState */
    CHECK(ad->lpVtbl->IsQueryStateSupported(ad, 0) == TRUE);
    CHECK(ad->lpVtbl->IsQueryStateSupported(ad, 1) == TRUE);
    CHECK(ad->lpVtbl->IsQueryStateSupported(ad, 99) == FALSE);
    CHECK(ad->lpVtbl->IsSetStateSupported(ad, 1) == TRUE);
    CHECK(ad->lpVtbl->IsSetStateSupported(ad, 0) == FALSE);

    uint8_t upd = 1;
    CHECK(ad->lpVtbl->QueryState(ad, 0, 0, NULL, 1, &upd) == S_OK && upd == 0);
    CHECK(ad->lpVtbl->QueryState(ad, 0, 1, &upd, 1, &upd) == E_INVALIDARG);
    CHECK(ad->lpVtbl->SetState(ad, 0, 0, NULL, 1, &upd) == HR_DXGI_UNSUPPORTED);

    DXCoreMemGroup grp = { 0, 0 };
    DXCoreMemBudget bud = { 0 };
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud, NULL) == E_POINTER);
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, NULL, sizeof bud, &bud) == E_POINTER);
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp - 1, &grp, sizeof bud, &bud) == E_INVALIDARG);
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud - 1, &bud) == E_INVALIDARG);
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud, &bud) == S_OK);
    CHECK(bud.budget == kmt_vram0 && bud.availableForReservation == kmt_vram0 / 2 && bud.currentReservation == 0);

    ULONGLONG want_res = 64ULL << 20;
    CHECK(ad->lpVtbl->SetState(ad, 1, sizeof grp, &grp, sizeof want_res, &want_res) == S_OK);
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud, &bud) == S_OK && bud.currentReservation == want_res);
    ULONGLONG too_big = bud.availableForReservation + 1;
    CHECK(ad->lpVtbl->SetState(ad, 1, sizeof grp, &grp, sizeof too_big, &too_big) == E_INVALIDARG);

    grp.segmentGroup = 1;
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud, &bud) == S_OK && bud.budget == kmt_shared0);
    grp.segmentGroup = 2;
    CHECK(ad->lpVtbl->QueryState(ad, 1, sizeof grp, &grp, sizeof bud, &bud) == E_INVALIDARG);

    /* Adapter GetFactory */
    IDXCoreAdapterFactory *afac = NULL;
    CHECK(ad->lpVtbl->GetFactory(ad, &IID_IDXCoreAdapterFactory, (void **)&afac) == S_OK && afac == fac);
    afac->lpVtbl->Release(afac);

    /* GetAdapterByLuid + M4 COM pointer identity & shared reservation */
    IDXCoreAdapter *by_luid = (IDXCoreAdapter *)(ULONG_PTR)0xdeadbeef;
    LUID bad_luid = { 0xdead, 0xbeef };
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter, NULL) == E_POINTER);
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &bad_luid, &IID_IDXCoreAdapter, (void **)&by_luid) == E_INVALIDARG && by_luid == NULL);
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapterList, (void **)&by_luid) == E_NOINTERFACE && by_luid == NULL);
    CHECK(fac->lpVtbl->GetAdapterByLuid(fac, &luid, &IID_IDXCoreAdapter, (void **)&by_luid) == S_OK && by_luid == ad);
    LUID luid2 = { 0, 0 };
    CHECK(by_luid->lpVtbl->GetProperty(by_luid, 0, sizeof luid2, &luid2) == S_OK &&
          luid2.LowPart == luid.LowPart && luid2.HighPart == luid.HighPart);
    grp.segmentGroup = 0;
    CHECK(by_luid->lpVtbl->QueryState(by_luid, 1, sizeof grp, &grp, sizeof bud, &bud) == S_OK && bud.currentReservation == want_res);
    by_luid->lpVtbl->Release(by_luid);
    /* Second adapter list also yields the identical COM adapter instance */
    {
        IDXCoreAdapterList *list3 = NULL;
        IDXCoreAdapter *ad3 = NULL;
        CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS, &IID_IDXCoreAdapterList, (void **)&list3) == S_OK && list3 != NULL);
        if (list3) {
            CHECK(list3->lpVtbl->GetAdapter(list3, 0, &IID_IDXCoreAdapter, (void **)&ad3) == S_OK && ad3 == ad);
            if (ad3) ad3->lpVtbl->Release(ad3);
            CHECK(list3->lpVtbl->Release(list3) == 0);
        }
    }

    /* Event notifications (M5: strict DXCore ownership, Windows error codes, auto-detach on release) */
    for (uint32_t t = 0; t <= 3; t++) CHECK(fac->lpVtbl->IsNotificationTypeSupported(fac, t) == TRUE);
    CHECK(fac->lpVtbl->IsNotificationTypeSupported(fac, 4) == FALSE);

    uint32_t c1 = 0, c2 = 0;
    FakeComObj fake_obj = { &fake_com_vtbl };
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 0, dummy_notif_cb, NULL, NULL) == E_POINTER);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, NULL, 0, dummy_notif_cb, NULL, &c1) == E_INVALIDARG);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 0, NULL, NULL, &c1) == E_POINTER);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 99, dummy_notif_cb, NULL, &c1) == HR_DXGI_INVALID_CALL);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, &fake_obj, 0, dummy_notif_cb, NULL, &c1) == E_INVALIDARG);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, &fake_obj, 2, dummy_notif_cb, NULL, &c1) == E_INVALIDARG);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, ad, 0 /* ListStale on Adapter */, dummy_notif_cb, NULL, &c1) == E_INVALIDARG);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 2 /* Budget on List */, dummy_notif_cb, NULL, &c1) == E_INVALIDARG);

    CHECK(fac->lpVtbl->RegisterEventNotification(fac, list, 0, dummy_notif_cb, NULL, &c1) == S_OK && c1 != 0);
    CHECK(fac->lpVtbl->RegisterEventNotification(fac, ad, 2, dummy_notif_cb, NULL, &c2) == S_OK && c2 != 0 && c2 != c1);
    CHECK(fac->lpVtbl->UnregisterEventNotification(fac, 0) == E_INVALIDARG);
    CHECK(fac->lpVtbl->UnregisterEventNotification(fac, c1) == S_OK);
    CHECK(fac->lpVtbl->UnregisterEventNotification(fac, c1) == E_INVALIDARG); /* double unregister */
    CHECK(fac->lpVtbl->UnregisterEventNotification(fac, c2) == S_OK);

    /* Releasing a registered list detaches its notification cookie cleanly (no dangling entry) */
    {
        IDXCoreAdapterList *tmp_list = NULL;
        uint32_t c_tmp = 0;
        CHECK(fac->lpVtbl->CreateAdapterList(fac, 1, &ATTR_D3D12_GRAPHICS, &IID_IDXCoreAdapterList, (void **)&tmp_list) == S_OK && tmp_list != NULL);
        if (tmp_list) {
            CHECK(fac->lpVtbl->RegisterEventNotification(fac, tmp_list, 0, dummy_notif_cb, NULL, &c_tmp) == S_OK && c_tmp != 0);
            CHECK(tmp_list->lpVtbl->Release(tmp_list) == 0);
            CHECK(fac->lpVtbl->UnregisterEventNotification(fac, c_tmp) == E_INVALIDARG);
        }
    }

    /* Multi-adapter Sort: HighPerformance puts discrete AMD 8GiB first; MinimumPower puts Intel iGPU first */
    if (multi) {
        CHECK(list->lpVtbl->Sort(list, 1, &pref_hp) == S_OK);
        IDXCoreAdapter *s0 = NULL, *s1 = NULL;
        DXCoreHardwareID id0 = { 0 }, id1 = { 0 };
        CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter, (void **)&s0) == S_OK);
        CHECK(list->lpVtbl->GetAdapter(list, 1, &IID_IDXCoreAdapter, (void **)&s1) == S_OK);
        CHECK(s0->lpVtbl->GetProperty(s0, 3, sizeof id0, &id0) == S_OK && id0.vendorID == 0x1002);
        CHECK(s1->lpVtbl->GetProperty(s1, 3, sizeof id1, &id1) == S_OK && id1.vendorID == 0x8086);
        ULONGLONG vram_dgpu = 0;
        CHECK(s0->lpVtbl->GetProperty(s0, 7, sizeof vram_dgpu, &vram_dgpu) == S_OK && vram_dgpu == (8ULL << 30));
        /* L4: QueryState(AdapterMemoryBudget) refreshes live mem_info_vram_used from sysfs */
        {
            DXCoreMemGroup g0 = { 0, 0 };
            DXCoreMemBudget b0 = { 0 };
            CHECK(s0->lpVtbl->QueryState(s0, 1, sizeof g0, &g0, sizeof b0, &b0) == S_OK && b0.currentUsage == 67108864ULL);
            char drm_root[512] = "";
            if (GetEnvironmentVariableA("TITANIA_DRM_ROOT", drm_root, sizeof drm_root) > 0) {
                char path[768];
                snprintf(path, sizeof path, "Z:%s/devices/pci0000:00/0000:03:00.0/mem_info_vram_used", drm_root);
                for (char *p = path; *p; p++) if (*p == '/') *p = '\\';
                HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(f != INVALID_HANDLE_VALUE);
                if (f != INVALID_HANDLE_VALUE) {
                    const char *val = "134217728\n";
                    DWORD wr = 0;
                    WriteFile(f, val, (DWORD)strlen(val), &wr, NULL);
                    CloseHandle(f);
                    CHECK(s0->lpVtbl->QueryState(s0, 1, sizeof g0, &g0, sizeof b0, &b0) == S_OK && b0.currentUsage == 134217728ULL);
                }
            }
        }
        s0->lpVtbl->Release(s0); s1->lpVtbl->Release(s1);

        CHECK(list->lpVtbl->Sort(list, 1, &pref_mp) == S_OK);
        CHECK(list->lpVtbl->GetAdapter(list, 0, &IID_IDXCoreAdapter, (void **)&s0) == S_OK);
        CHECK(list->lpVtbl->GetAdapter(list, 1, &IID_IDXCoreAdapter, (void **)&s1) == S_OK);
        CHECK(s0->lpVtbl->GetProperty(s0, 3, sizeof id0, &id0) == S_OK && id0.vendorID == 0x8086);
        CHECK(s1->lpVtbl->GetProperty(s1, 3, sizeof id1, &id1) == S_OK && id1.vendorID == 0x1002);
        s0->lpVtbl->Release(s0); s1->lpVtbl->Release(s1);
    }

    ad->lpVtbl->Release(ad);
    CHECK(list->lpVtbl->Release(list) == 0);
    CHECK(fac->lpVtbl->Release(fac) == 0);
}

int main(int argc, char **argv)
{
    int multi = argc > 1 && !strcmp(argv[1], "multi");
    LUID luid0 = { 0, 0 };
    ULONGLONG vram0 = 0, shared0 = 0, drvver0 = 0;
    test_d3dkmt(multi, &luid0, &vram0, &shared0, &drvver0);
    test_dxcore(multi, luid0, vram0, shared0, drvver0);
    if (fails) { printf("DXCORE FAIL (%d)\n", fails); return 1; }
    printf(multi ? "DXCORE MULTI OK\n" : "DXCORE OK\n");
    return 0;
}
