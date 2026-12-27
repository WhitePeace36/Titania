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
#define ST_ABANDONED_WAIT_0     ((LONG)0x00000080)
#define ST_TIMEOUT              ((LONG)0x00000102)
#define ST_NOT_IMPLEMENTED      ((LONG)0xC0000002)
#define ST_ACCESS_VIOLATION     ((LONG)0xC0000005)
#define ST_INVALID_HANDLE       ((LONG)0xC0000008)
#define ST_INVALID_PARAMETER    ((LONG)0xC000000D)
#define ST_ACCESS_DENIED        ((LONG)0xC0000022)
#define ST_BUFFER_TOO_SMALL     ((LONG)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH ((LONG)0xC0000024)
#define ST_OBJECT_NAME_NOT_FOUND ((LONG)0xC0000034)
#define ST_OBJECT_NAME_COLLISION ((LONG)0xC0000035)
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

    /* D3DKMTEnumAdapters2: Win11 returns 34 on NULL pAdapters, too-small buffer returns actual count, full fill */
    CHECK(pEnum2(NULL) == ST_INVALID_PARAMETER);
    KMT_ENUMADAPTERS2 ea2 = { 0, NULL };
    CHECK(pEnum2(&ea2) == ST_SUCCESS && ea2.NumAdapters == 34u);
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
        CHECK(pNtEnum2(&ntea2) == ST_SUCCESS && ntea2.NumAdapters == 34u);
    }
    *out_luid0 = infos[0].AdapterLuid;

    /* D3DKMTOpenAdapterFromLuid (M1: each open allocates a distinct handle; Win11 26100 returns INVALID_PARAMETER on unknown LUID) */
    CHECK(pOpenLuid(NULL) == ST_INVALID_PARAMETER);
    KMT_OPENADAPTERFROMLUID ol = { { 0xdeadbeef, 0x1234 }, 0 };
    CHECK(pOpenLuid(&ol) == ST_INVALID_PARAMETER);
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
        /* Match DisplayConfigGetDeviceInfo adapter path (Win11 rejects {5b45201d-...}, accepts {1ca05180-...}) */
        DISPLAYCONFIG_ADAPTER_NAME an = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME, sizeof an, { 0x54540001, 0 }, ~0u } };
        if (DisplayConfigGetDeviceInfo(&an.header) == ERROR_SUCCESS && an.adapterDevicePath[0]) {
            WCHAR *gpos = wcsstr(an.adapterDevicePath, L"{5b45201d-f2f2-4f3b-85bb-30ff1f953599}");
            if (!gpos) gpos = wcsstr(an.adapterDevicePath, L"{5B45201D-F2F2-4F3B-85BB-30FF1F953599}");
            if (gpos) {
                od.pDeviceName = an.adapterDevicePath;
                CHECK(pOpenDev(&od) == ST_INVALID_PARAMETER);
                memcpy(gpos, L"{1ca05180-a699-450a-9a0c-de4fbe3ddd89}", 38 * sizeof(WCHAR));
            }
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
        CHECK(pOccl(&occ) == ST_SUCCESS); /* Win11: minimized/hidden windows are not VidPn-occluded */
        ShowWindow(hwnd, SW_SHOWNORMAL);
        CHECK(pOccl(&occ) == ST_SUCCESS);
        ShowWindow(hwnd, SW_HIDE);
        CHECK(pOccl(&occ) == ST_SUCCESS);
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

            /* Win11 D3DKMT kernel thunks map guest-pointer probe failures to STATUS_INVALID_PARAMETER */
            CHECK(pEnum(ro) == ST_INVALID_PARAMETER);
            CHECK(pEnum(badp) == ST_INVALID_PARAMETER);
            KMT_ENUMADAPTERS2 ea2_bad = { 4, (KMT_ADAPTERINFO *)ro };
            CHECK(pEnum2(&ea2_bad) == ST_INVALID_PARAMETER);
            ea2_bad.NumAdapters = 4; ea2_bad.pAdapters = (KMT_ADAPTERINFO *)badp;
            CHECK(pEnum2(&ea2_bad) == ST_INVALID_PARAMETER);
            KMT_QUERYADAPTERINFO qai_bad = { hAd, 13, ro, sizeof(UINT) };
            CHECK(pQAI(&qai_bad) == ST_INVALID_PARAMETER);
            KMT_OPENADAPTERFROMDEVICENAME od_bad = { (const WCHAR *)badp, 0, { 0, 0 } };
            CHECK(pOpenDev(&od_bad) == ST_INVALID_PARAMETER);
            CHECK(pCreateDev(ro) == ST_INVALID_PARAMETER);
            CHECK(pSetLimit(ro) == ST_INVALID_PARAMETER);
            CHECK(pSetLimit(badp) == ST_INVALID_PARAMETER);
            UINT src0 = 0;
            KMT_SETVIDPNSOURCEOWNER own_bad = { cdev.hDevice, (const UINT *)badp, &src0, 1 };
            CHECK(pSetOwner(&own_bad) == ST_INVALID_PARAMETER);
            KMT_SETVIDPNSOURCEOWNER own_big = { cdev.hDevice, &src0, &src0, 0x40000001u };
            CHECK(pSetOwner(&own_big) == ST_INVALID_PARAMETER);
            CHECK(pStats(ro + 256) == ST_INVALID_PARAMETER);
            CHECK(pStats(badp) == ST_INVALID_PARAMETER);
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

/* ---- D3DKMT sync objects, keyed mutexes, allocations/resources, D3DKMTShareObjects ---- */

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } KMT_US;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    KMT_US *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} KMT_OA;

typedef struct {
    UINT Type;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount, InitialCount; } Semaphore;
        struct { UINT Reserved[16]; } Reserved;
    };
} KMT_SYNCINFO1;

typedef struct {
    UINT hDevice;
    KMT_SYNCINFO1 Info;
    UINT hSyncObject;
} KMT_CREATESYNC1;

typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount, InitialCount; } Semaphore;
        struct { UINT64 FenceValue; } Fence;
        struct { HANDLE Event; } CPUNotification;
        struct {
            UINT64 InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        struct { UINT64 Reserved[8]; } Reserved;
    };
    UINT SharedHandle;
} KMT_SYNCINFO2;

typedef struct {
    UINT hDevice;
    KMT_SYNCINFO2 Info;
    UINT hSyncObject;
} KMT_CREATESYNC2;

typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;
typedef struct { UINT hSharedHandle, hSyncObject; UINT64 Reserved[8]; } KMT_OPENSYNC;
typedef struct { HANDLE hNtHandle; UINT hSyncObject; } KMT_OPENSYNC_NT;
typedef struct {
    HANDLE hNtHandle;
    UINT hDevice;
    UINT Flags;
    UINT hSyncObject;
    union {
        struct {
            void *FenceValueCPUVirtualAddress;
            UINT64 FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        UINT64 Reserved[8];
    };
} KMT_OPENSYNC_NT2;
typedef struct { DWORD dwDesiredAccess; KMT_OA *pObjAttrib; HANDLE hNtHandle; } KMT_OPENNT_NAME;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNAL_CPU;
typedef struct {
    UINT hDevice;
    UINT ObjectCount;
    const UINT *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU;

typedef struct { UINT64 InitialValue; UINT hSharedHandle, hKeyedMutex; } KMT_CREATEKM;
typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle, hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} KMT_CREATEKM2;
typedef struct { UINT hKeyedMutex; } KMT_DESTROYKM;
typedef struct { UINT hSharedHandle, hKeyedMutex; } KMT_OPENKM;
typedef struct { UINT hSharedHandle, hKeyedMutex; void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize; } KMT_OPENKM2;
typedef struct { HANDLE hNtHandle; UINT hKeyedMutex; void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize; } KMT_OPENKM_NT;
typedef struct { UINT hKeyedMutex; UINT64 Key; const LARGE_INTEGER *pTimeout; UINT64 FenceValue; } KMT_ACQKM;
typedef struct { UINT hKeyedMutex; UINT64 Key; UINT64 FenceValue; } KMT_RELKM;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    const LARGE_INTEGER *pTimeout;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_ACQKM2;
typedef struct {
    UINT hKeyedMutex;
    UINT64 Key;
    UINT64 FenceValue;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} KMT_RELKM2;

typedef struct { UINT Type; SIZE_T Size; UINT Flags; } KMT_STDALLOC;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
} KMT_ALLOCINFO1;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
    UINT64 GpuVirtualAddress;
    ULONG_PTR Priority;
    ULONG_PTR Reserved[5];
} KMT_ALLOCINFO2;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    union { KMT_STDALLOC *pStandardAllocation; const void *pPrivateDriverData; };
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    union { KMT_ALLOCINFO1 *pAllocationInfo; KMT_ALLOCINFO2 *pAllocationInfo2; };
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; } KMT_DESTROYALLOC;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOC2;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_OPENALLOC1;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT64 GpuVirtualAddress; ULONG_PTR Reserved[6]; } KMT_OPENALLOC2;
typedef struct {
    UINT hDevice, hGlobalShare, NumAllocations;
    union { KMT_OPENALLOC1 *pOpenAllocationInfo; KMT_OPENALLOC2 *pOpenAllocationInfo2; };
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    void *pResourcePrivateDriverData; UINT ResourcePrivateDriverDataSize;
    void *pTotalPrivateDriverDataBuffer; UINT TotalPrivateDriverDataBufferSize;
    UINT hResource;
} KMT_OPENRES;
typedef struct {
    UINT hDevice; HANDLE hNtHandle; UINT NumAllocations;
    KMT_OPENALLOC2 *pOpenAllocationInfo2;
    UINT PrivateRuntimeDataSize; void *pPrivateRuntimeData;
    UINT ResourcePrivateDriverDataSize; void *pResourcePrivateDriverData;
    UINT TotalPrivateDriverDataBufferSize; void *pTotalPrivateDriverDataBuffer;
    UINT hResource, hKeyedMutex;
    void *pKeyedMutexPrivateRuntimeData; UINT KeyedMutexPrivateRuntimeDataSize;
    UINT hSyncObject;
} KMT_OPENRES_NT;
typedef struct {
    UINT hDevice, hGlobalShare;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize, ResourcePrivateDriverDataSize, NumAllocations;
} KMT_QRESINFO;
typedef struct {
    UINT hDevice; HANDLE hNtHandle;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize, ResourcePrivateDriverDataSize, NumAllocations;
} KMT_QRESINFO_NT;

typedef LONG (WINAPI *kmt_share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);

typedef struct {
    kmt_fn pSignal;
    UINT hDevice;
    UINT hSync[2];
    UINT64 val[2];
    int count;
    DWORD delay_ms;
} SyncSignalArg;

static DWORD WINAPI sync_signal_thread(LPVOID arg)
{
    SyncSignalArg *a = (SyncSignalArg *)arg;
    for (int i = 0; i < a->count; i++) {
        Sleep(a->delay_ms);
        KMT_SIGNAL_CPU sig = { a->hDevice, 1, &a->hSync[i], &a->val[i], 0 };
        a->pSignal(&sig);
    }
    return 0;
}

typedef struct {
    kmt_fn pAcq2;
    kmt_fn pRel2;
    UINT hKm;
    UINT64 acq_key;
    UINT64 rel_key;
    UINT64 rel_fence;
    LONG status;
    UINT64 got_fence;
    char got_data[32];
    UINT got_size;
    HANDLE ready_ev;
} KmThreadArg;

static DWORD WINAPI km_acquire_thread(LPVOID arg)
{
    KmThreadArg *a = (KmThreadArg *)arg;
    LARGE_INTEGER to;
    to.QuadPart = -50000000LL; /* 5s relative */
    KMT_ACQKM2 acq = { 0 };
    acq.hKeyedMutex = a->hKm;
    acq.Key = a->acq_key;
    acq.pTimeout = &to;
    acq.pPrivateRuntimeData = a->got_data;
    acq.PrivateRuntimeDataSize = sizeof a->got_data;
    if (a->ready_ev) SetEvent(a->ready_ev);
    a->status = a->pAcq2(&acq);
    a->got_fence = acq.FenceValue;
    a->got_size = acq.PrivateRuntimeDataSize;
    if (a->status == ST_SUCCESS && a->pRel2) {
        KMT_RELKM2 rel = { 0 };
        rel.hKeyedMutex = a->hKm;
        rel.Key = a->rel_key;
        rel.FenceValue = a->rel_fence;
        a->pRel2(&rel);
    }
    return 0;
}

static void init_kmt_oa(KMT_OA *oa, KMT_US *us, WCHAR *name)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    if (name) {
        USHORT len = (USHORT)(wcslen(name) * sizeof(WCHAR));
        us->Length = len;
        us->MaximumLength = (USHORT)(len + sizeof(WCHAR));
        us->Buffer = name;
        oa->ObjectName = us;
    }
}

static void test_d3dkmt_objects(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL);
    if (!g) return;

    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");

    kmt_fn pCreateSync1 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateSynchronizationObject");
    kmt_fn pCreateSync2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    kmt_fn pOpenSync = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSynchronizationObject");
    kmt_fn pOpenSyncNt = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSyncObjectFromNtHandle");
    kmt_fn pOpenSyncNt2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSyncObjectFromNtHandle2");
    kmt_fn pOpenSyncName = (kmt_fn)GetProcAddress(g, "D3DKMTOpenSyncObjectNtHandleFromName");
    kmt_fn pSignalCpu = (kmt_fn)GetProcAddress(g, "D3DKMTSignalSynchronizationObjectFromCpu");
    kmt_fn pWaitCpu = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForSynchronizationObjectFromCpu");

    kmt_fn pCreateKm1 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateKeyedMutex");
    kmt_fn pCreateKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateKeyedMutex2");
    kmt_fn pDestroyKm = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyKeyedMutex");
    kmt_fn pOpenKm1 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutex");
    kmt_fn pOpenKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutex2");
    kmt_fn pOpenKmNt = (kmt_fn)GetProcAddress(g, "D3DKMTOpenKeyedMutexFromNtHandle");
    kmt_fn pAcqKm1 = (kmt_fn)GetProcAddress(g, "D3DKMTAcquireKeyedMutex");
    kmt_fn pAcqKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTAcquireKeyedMutex2");
    kmt_fn pRelKm1 = (kmt_fn)GetProcAddress(g, "D3DKMTReleaseKeyedMutex");
    kmt_fn pRelKm2 = (kmt_fn)GetProcAddress(g, "D3DKMTReleaseKeyedMutex2");

    kmt_fn pCreateAlloc1 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation");
    kmt_fn pCreateAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation2");
    kmt_fn pDestroyAlloc1 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation");
    kmt_fn pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    kmt_fn pOpenRes1 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResource");
    kmt_fn pOpenRes2 = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResource2");
    kmt_fn pOpenResNt = (kmt_fn)GetProcAddress(g, "D3DKMTOpenResourceFromNtHandle");
    kmt_fn pOpenNtName = (kmt_fn)GetProcAddress(g, "D3DKMTOpenNtHandleFromName");
    kmt_fn pQueryRes = (kmt_fn)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    kmt_fn pQueryResNt = (kmt_fn)GetProcAddress(g, "D3DKMTQueryResourceInfoFromNtHandle");
    kmt_share_fn pShare = (kmt_share_fn)(void *)GetProcAddress(g, "D3DKMTShareObjects");

    CHECK(pEnum && pClose && pCreateDev && pDestroyDev);
    CHECK(pCreateSync1 && pCreateSync2 && pDestroySync && pOpenSync && pOpenSyncNt && pOpenSyncNt2 && pOpenSyncName && pSignalCpu && pWaitCpu);
    CHECK(pCreateKm1 && pCreateKm2 && pDestroyKm && pOpenKm1 && pOpenKm2 && pOpenKmNt && pAcqKm1 && pAcqKm2 && pRelKm1 && pRelKm2);
    CHECK(pCreateAlloc1 && pCreateAlloc2 && pDestroyAlloc1 && pDestroyAlloc2 && pOpenRes1 && pOpenRes2 && pOpenResNt && pOpenNtName && pQueryRes && pQueryResNt && pShare);
    if (!pCreateSync2 || !pCreateKm2 || !pCreateAlloc2 || !pShare) return;

    KMT_ENUMADAPTERS ea = { 0 };
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1);
    UINT hAdapter = ea.Adapters[0].hAdapter;

    KMT_CREATEDEVICE cd1 = { 0 }, cd2 = { 0 };
    cd1.hAdapter = hAdapter;
    cd2.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd1) == ST_SUCCESS && cd1.hDevice != 0);
    CHECK(pCreateDev(&cd2) == ST_SUCCESS && cd2.hDevice != 0 && cd2.hDevice != cd1.hDevice);

    /* ---- 1. Monitored fence & synchronization objects ---- */
    CHECK(pCreateSync1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pCreateSync2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pDestroySync(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenSync(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenSyncNt(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenSyncNt2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenSyncName(NULL) == ST_INVALID_PARAMETER);
    CHECK(pSignalCpu(NULL) == ST_INVALID_PARAMETER);
    CHECK(pWaitCpu(NULL) == ST_INVALID_PARAMETER);

    /* v1 CreateSynchronizationObject (semaphore + bad type) */
    {
        KMT_CREATESYNC1 cs1 = { 0 };
        cs1.hDevice = cd1.hDevice;
        cs1.Info.Type = 5; /* monitored fence not allowed in v1 */
        CHECK(pCreateSync1(&cs1) == ST_INVALID_PARAMETER);
        cs1.Info.Type = 2; /* semaphore: Win11 allows (0,0) but rejects InitialCount > MaxCount */
        cs1.Info.Semaphore.MaxCount = 0;
        cs1.Info.Semaphore.InitialCount = 1;
        CHECK(pCreateSync1(&cs1) == ST_INVALID_PARAMETER);
        cs1.Info.Semaphore.MaxCount = 4;
        cs1.Info.Semaphore.InitialCount = 2;
        CHECK(pCreateSync1(&cs1) == ST_SUCCESS && cs1.hSyncObject != 0);
        KMT_DESTROYSYNC ds = { cs1.hSyncObject };
        CHECK(pDestroySync(&ds) == ST_SUCCESS);
        CHECK(pDestroySync(&ds) == ST_INVALID_PARAMETER);
    }

    /* v2 Monitored fence: CPU VA live reads, monotonic signal, rewind, async event + sync WAIT_ALL/WAIT_ANY */
    {
        KMT_CREATESYNC2 cs = { 0 };
        cs.hDevice = cd1.hDevice;
        cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
        cs.Info.Flags = 2; /* NtSecuritySharing without Shared -> invalid */
        CHECK(pCreateSync2(&cs) == ST_INVALID_PARAMETER);

        cs.Info.Flags = 1; /* Shared (legacy global handle) */
        cs.Info.MonitoredFence.InitialFenceValue = 10;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0 && cs.Info.SharedHandle != 0);
        volatile UINT64 *cpu_va1 = (volatile UINT64 *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
        CHECK(cpu_va1 != NULL && *cpu_va1 == 10 && cs.Info.MonitoredFence.FenceValueGPUVirtualAddress != 0);

        /* Legacy global open */
        KMT_OPENSYNC os = { 0 };
        os.hSharedHandle = cs.Info.SharedHandle;
        CHECK(pOpenSync(&os) == ST_SUCCESS && os.hSyncObject != 0 && os.hSyncObject != cs.hSyncObject);

        /* Signal via opened handle -> updates creator's CPU VA */
        UINT64 v20 = 20, v15 = 15;
        KMT_SIGNAL_CPU sig = { cd1.hDevice, 1, &os.hSyncObject, &v20, 0 };
        CHECK(pSignalCpu(&sig) == ST_SUCCESS && *cpu_va1 == 20);
        /* Without AllowFenceRewind, lower value is rejected with STATUS_INVALID_PARAMETER on Win11 */
        sig.FenceValueArray = &v15;
        CHECK(pSignalCpu(&sig) == ST_INVALID_PARAMETER && *cpu_va1 == 20);
        /* With AllowFenceRewind (bit 2), value rewinds */
        sig.Flags = 4;
        CHECK(pSignalCpu(&sig) == ST_SUCCESS && *cpu_va1 == 15);

        /* Async event wait: already satisfied signals immediately */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL);
        KMT_WAIT_CPU w = { cd1.hDevice, 1, &cs.hSyncObject, &v15, ev, 0 };
        CHECK(pWaitCpu(&w) == ST_SUCCESS);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);

        /* Async event wait: unsatisfied -> timeout until signaled */
        ResetEvent(ev);
        UINT64 v30 = 30;
        w.FenceValueArray = &v30;
        CHECK(pWaitCpu(&w) == ST_SUCCESS);
        CHECK(WaitForSingleObject(ev, 20) == WAIT_TIMEOUT);
        sig.ObjectHandleArray = &cs.hSyncObject;
        sig.FenceValueArray = &v30;
        sig.Flags = 0;
        CHECK(pSignalCpu(&sig) == ST_SUCCESS && *cpu_va1 == 30);
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);

        /* Bad async event handle */
        w.hAsyncEvent = (HANDLE)(ULONG_PTR)0xdead0004;
        CHECK(pWaitCpu(&w) == ST_INVALID_HANDLE);
        HANDLE mx = CreateMutexA(NULL, FALSE, NULL);
        w.hAsyncEvent = mx;
        CHECK(pWaitCpu(&w) == ST_OBJECT_TYPE_MISMATCH);
        CloseHandle(mx);
        CloseHandle(ev);

        /* Second fence for multi-object WAIT_ALL and WAIT_ANY */
        KMT_CREATESYNC2 cs2 = { 0 };
        cs2.hDevice = cd1.hDevice;
        cs2.Info.Type = 5;
        cs2.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&cs2) == ST_SUCCESS && cs2.hSyncObject != 0);

        /* Synchronous WAIT_ALL across two fences */
        UINT pair[2] = { cs.hSyncObject, cs2.hSyncObject };
        UINT64 targets_all[2] = { 40, 5 };
        SyncSignalArg sa = { pSignalCpu, cd1.hDevice, { cs.hSyncObject, cs2.hSyncObject }, { 40, 5 }, 2, 15 };
        HANDLE th = CreateThread(NULL, 0, sync_signal_thread, &sa, 0, NULL);
        CHECK(th != NULL);
        KMT_WAIT_CPU wall = { cd1.hDevice, 2, pair, targets_all, NULL, 0 };
        CHECK(pWaitCpu(&wall) == ST_SUCCESS);
        CHECK(*cpu_va1 >= 40 && *(volatile UINT64 *)cs2.Info.MonitoredFence.FenceValueCPUVirtualAddress >= 5);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);

        /* Synchronous WAIT_ANY across two fences (only fence 2 reaches target) */
        UINT64 targets_any[2] = { 999, 12 };
        SyncSignalArg sa2 = { pSignalCpu, cd1.hDevice, { cs2.hSyncObject, 0 }, { 12, 0 }, 1, 15 };
        th = CreateThread(NULL, 0, sync_signal_thread, &sa2, 0, NULL);
        CHECK(th != NULL);
        KMT_WAIT_CPU wany = { cd1.hDevice, 2, pair, targets_any, NULL, 1 /* WaitAny */ };
        CHECK(pWaitCpu(&wany) == ST_SUCCESS);
        CHECK(*(volatile UINT64 *)cs2.Info.MonitoredFence.FenceValueCPUVirtualAddress >= 12);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);

        /* Non-NtSecuritySharing sync rejected by D3DKMTShareObjects */
        HANDLE bad_nt = (HANDLE)(ULONG_PTR)1;
        CHECK(pShare(1, &cs.hSyncObject, NULL, GENERIC_ALL, &bad_nt) == ST_INVALID_PARAMETER && bad_nt == NULL);

        KMT_DESTROYSYNC d1 = { cs.hSyncObject }, d2 = { os.hSyncObject }, d3 = { cs2.hSyncObject };
        CHECK(pDestroySync(&d1) == ST_SUCCESS);
        CHECK(pDestroySync(&d2) == ST_SUCCESS);
        CHECK(pDestroySync(&d3) == ST_SUCCESS);
        /* Global handle expired after all local handles destroyed (Win11: STATUS_INVALID_PARAMETER) */
        CHECK(pOpenSync(&os) == ST_INVALID_PARAMETER);
    }

    /* NT-handle monitored fence sharing, named open, DuplicateHandle, OpenSyncObjectFromNtHandle(2) */
    {
        KMT_CREATESYNC2 cs = { 0 };
        cs.hDevice = cd1.hDevice;
        cs.Info.Type = 5;
        cs.Info.Flags = 3; /* Shared | NtSecuritySharing */
        cs.Info.MonitoredFence.InitialFenceValue = 100;
        CHECK(pCreateSync2(&cs) == ST_SUCCESS && cs.hSyncObject != 0 && cs.Info.SharedHandle == 0);

        WCHAR sync_name[] = L"Global\\TitaniaTestSyncFence380";
        KMT_US us;
        KMT_OA oa;
        init_kmt_oa(&oa, &us, sync_name);
        HANDLE hNt = NULL, hDup = NULL, hByName = NULL;
        CHECK(pShare(1, &cs.hSyncObject, &oa, GENERIC_ALL, &hNt) == ST_SUCCESS && hNt != NULL);
        /* Duplicate name fails with STATUS_OBJECT_NAME_COLLISION */
        CHECK(pShare(1, &cs.hSyncObject, &oa, GENERIC_ALL, &hByName) == ST_OBJECT_NAME_COLLISION && hByName == NULL);

        /* Wrong type open (resource-from-name on sync-only object) -> OBJECT_TYPE_MISMATCH */
        KMT_OPENNT_NAME on = { GENERIC_ALL, &oa, NULL };
        CHECK(pOpenNtName(&on) == ST_OBJECT_TYPE_MISMATCH && on.hNtHandle == NULL);

        /* Correct name open */
        CHECK(pOpenSyncName(&on) == ST_SUCCESS && on.hNtHandle != NULL);
        hByName = on.hNtHandle;

        /* DuplicateHandle + destroy original local & first NT handle -> object stays alive */
        CHECK(DuplicateHandle(GetCurrentProcess(), hNt, GetCurrentProcess(), &hDup, 0, FALSE, DUPLICATE_SAME_ACCESS));
        KMT_DESTROYSYNC ds0 = { cs.hSyncObject };
        CHECK(pDestroySync(&ds0) == ST_SUCCESS);
        CHECK(CloseHandle(hNt));

        /* OpenSyncObjectFromNtHandle (v1) and OpenSyncObjectFromNtHandle2 (v2) */
        KMT_OPENSYNC_NT os1 = { hDup, 0 };
        CHECK(pOpenSyncNt(&os1) == ST_SUCCESS && os1.hSyncObject != 0);
        KMT_OPENSYNC_NT2 os2 = { 0 };
        os2.hNtHandle = hByName;
        os2.hDevice = cd2.hDevice;
        CHECK(pOpenSyncNt2(&os2) == ST_SUCCESS && os2.hSyncObject != 0);
        volatile UINT64 *va2 = (volatile UINT64 *)os2.MonitoredFence.FenceValueCPUVirtualAddress;
        CHECK(va2 != NULL && *va2 == 100);

        /* Signal via os1 -> visible in os2's CPU VA */
        UINT64 v250 = 250;
        KMT_SIGNAL_CPU sig = { cd2.hDevice, 1, &os1.hSyncObject, &v250, 0 };
        CHECK(pSignalCpu(&sig) == ST_SUCCESS && *va2 == 250);

        KMT_DESTROYSYNC d_os1 = { os1.hSyncObject }, d_os2 = { os2.hSyncObject };
        CHECK(pDestroySync(&d_os1) == ST_SUCCESS);
        CHECK(pDestroySync(&d_os2) == ST_SUCCESS);
        CHECK(CloseHandle(hDup));
        CHECK(CloseHandle(hByName));

        /* After last NT handle closed, name is unregistered */
        on.hNtHandle = NULL;
        CHECK(pOpenSyncName(&on) == ST_OBJECT_NAME_NOT_FOUND);
    }

    /* ---- 2. Keyed mutexes ---- */
    CHECK(pCreateKm1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pCreateKm2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pDestroyKm(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenKm1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenKm2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenKmNt(NULL) == ST_INVALID_PARAMETER);
    CHECK(pAcqKm1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pAcqKm2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pRelKm1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pRelKm2(NULL) == ST_INVALID_PARAMETER);

    /* v1 create/open/acquire/release/destroy */
    {
        KMT_CREATEKM ck = { 7, 0, 0 };
        CHECK(pCreateKm1(&ck) == ST_SUCCESS && ck.hKeyedMutex != 0 && ck.hSharedHandle != 0);
        KMT_OPENKM ok = { ck.hSharedHandle, 0 };
        CHECK(pOpenKm1(&ok) == ST_SUCCESS && ok.hKeyedMutex != 0 && ok.hKeyedMutex != ck.hKeyedMutex);

        LARGE_INTEGER zero_to; zero_to.QuadPart = 0;
        KMT_ACQKM aq = { ck.hKeyedMutex, 99, &zero_to, 0 };
        CHECK(pAcqKm1(&aq) == ST_TIMEOUT);
        aq.Key = 7;
        CHECK(pAcqKm1(&aq) == ST_SUCCESS);
        /* Releasing from non-owning handle fails */
        KMT_RELKM rl = { ok.hKeyedMutex, 8, 55 };
        CHECK(pRelKm1(&rl) == ST_INVALID_PARAMETER);
        rl.hKeyedMutex = ck.hKeyedMutex;
        CHECK(pRelKm1(&rl) == ST_SUCCESS);
        /* Open handle can now acquire key 8 and sees FenceValue == 55 */
        aq.hKeyedMutex = ok.hKeyedMutex;
        aq.Key = 8;
        CHECK(pAcqKm1(&aq) == ST_SUCCESS && aq.FenceValue == 55);
        rl.hKeyedMutex = ok.hKeyedMutex;
        rl.Key = 9;
        CHECK(pRelKm1(&rl) == ST_SUCCESS);

        KMT_DESTROYKM dk1 = { ck.hKeyedMutex }, dk2 = { ok.hKeyedMutex };
        CHECK(pDestroyKm(&dk1) == ST_SUCCESS && pDestroyKm(&dk2) == ST_SUCCESS);
        CHECK(pOpenKm1(&ok) == ST_INVALID_PARAMETER);
    }

    /* v2 private data, relative timeout, contention, abandonment, and NT handle sharing */
    {
        char init_data[16] = "INIT_KM_DATA_12";
        char next_data[16] = "NEXT_KM_DATA_34";
        KMT_CREATEKM2 ck2 = { 0 };
        ck2.InitialValue = 0;
        ck2.pPrivateRuntimeData = init_data;
        ck2.PrivateRuntimeDataSize = sizeof init_data;
        ck2.Flags = 0; /* legacy global share */
        CHECK(pCreateKm2(&ck2) == ST_SUCCESS && ck2.hKeyedMutex != 0 && ck2.hSharedHandle != 0);

        char open_buf[16];
        memset(open_buf, 0xCD, sizeof open_buf);
        KMT_OPENKM2 ok2 = { ck2.hSharedHandle, 0, open_buf, sizeof open_buf };
        CHECK(pOpenKm2(&ok2) == ST_SUCCESS && ok2.hKeyedMutex != 0);
        CHECK((unsigned char)open_buf[0] == 0xCD); /* Win11: OpenKeyedMutex2 does not populate buffer (AcquireKeyedMutex2 does) */

        /* Relative timeout ~20ms on wrong key: must NOT clobber caller buffer or size (H1) */
        char sentinel_buf[16];
        memset(sentinel_buf, 0x5A, sizeof sentinel_buf);
        LARGE_INTEGER rel20; rel20.QuadPart = -200000LL;
        KMT_ACQKM2 aq2 = { ck2.hKeyedMutex, 42, &rel20, 0, sentinel_buf, sizeof sentinel_buf };
        CHECK(pAcqKm2(&aq2) == ST_TIMEOUT);
        CHECK(aq2.PrivateRuntimeDataSize == sizeof sentinel_buf && (unsigned char)sentinel_buf[0] == 0x5A && (unsigned char)sentinel_buf[15] == 0x5A);

        /* H1: pPrivateRuntimeData == NULL with non-zero size -> STATUS_INVALID_PARAMETER */
        {
            KMT_ACQKM2 bad_aq = { ck2.hKeyedMutex, 0, &rel20, 0, NULL, 16 };
            CHECK(pAcqKm2(&bad_aq) == ST_INVALID_PARAMETER);
            /* H1: invalid handle validated BEFORE probing bad timeout pointer */
            bad_aq.hKeyedMutex = 0x4000FFFFu;
            bad_aq.pTimeout = (const LARGE_INTEGER *)(ULONG_PTR)0x1000;
            bad_aq.PrivateRuntimeDataSize = 0;
            CHECK(pAcqKm2(&bad_aq) == ST_INVALID_PARAMETER);
            /* H1: too-small non-NULL buffer returns ST_BUFFER_TOO_SMALL without acquiring mutex */
            char tiny[4] = { 0 };
            KMT_ACQKM2 small_aq = { ck2.hKeyedMutex, 0, NULL, 0, tiny, sizeof tiny };
            CHECK(pAcqKm2(&small_aq) == ST_BUFFER_TOO_SMALL && small_aq.PrivateRuntimeDataSize == sizeof init_data);
            /* Win11: OpenKeyedMutex2 with undersized non-NULL buffer returns ST_INVALID_PARAMETER */
            KMT_OPENKM2 ok_zero = { ck2.hSharedHandle, 0, tiny, 0 };
            CHECK(pOpenKm2(&ok_zero) == ST_INVALID_PARAMETER && ok_zero.hKeyedMutex == 0);
        }

        /* Acquire key 0 (proves previous ST_BUFFER_TOO_SMALL did NOT acquire), check private data, release key 1 */
        memset(open_buf, 0, sizeof open_buf);
        aq2.Key = 0;
        aq2.pTimeout = NULL;
        aq2.pPrivateRuntimeData = open_buf;
        aq2.PrivateRuntimeDataSize = sizeof open_buf;
        CHECK(pAcqKm2(&aq2) == ST_SUCCESS && aq2.PrivateRuntimeDataSize == sizeof init_data);
        CHECK(memcmp(open_buf, init_data, sizeof init_data) == 0);

        /* Wrong private data size on release rejected */
        KMT_RELKM2 rl2 = { ck2.hKeyedMutex, 1, 0x123456789ABCDEF0ULL, next_data, 4 };
        CHECK(pRelKm2(&rl2) == ST_INVALID_PARAMETER);
        rl2.PrivateRuntimeDataSize = sizeof next_data;
        CHECK(pRelKm2(&rl2) == ST_SUCCESS);

        /* Contention: worker waits on key 2; main acquires key 1, sees fence & updated data, releases key 2 */
        KmThreadArg ta = { 0 };
        ta.pAcq2 = pAcqKm2;
        ta.pRel2 = pRelKm2;
        ta.hKm = ok2.hKeyedMutex;
        ta.acq_key = 2;
        ta.rel_key = 3;
        ta.rel_fence = 777;
        ta.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, km_acquire_thread, &ta, 0, NULL);
        CHECK(th != NULL);
        WaitForSingleObject(ta.ready_ev, 1000);
        Sleep(15);

        memset(open_buf, 0, sizeof open_buf);
        aq2.Key = 1;
        aq2.PrivateRuntimeDataSize = sizeof open_buf;
        CHECK(pAcqKm2(&aq2) == ST_SUCCESS && aq2.FenceValue == 0x123456789ABCDEF0ULL);
        CHECK(memcmp(open_buf, next_data, sizeof next_data) == 0);
        rl2.Key = 2;
        rl2.FenceValue = 99;
        rl2.pPrivateRuntimeData = NULL;
        rl2.PrivateRuntimeDataSize = 0;
        CHECK(pRelKm2(&rl2) == ST_SUCCESS);

        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CloseHandle(th);
        CloseHandle(ta.ready_ev);
        CHECK(ta.status == ST_SUCCESS && ta.got_fence == 99 && ta.got_size == sizeof next_data);
        CHECK(memcmp(ta.got_data, next_data, sizeof next_data) == 0);

        /* H2: Destroying a keyed-mutex handle while a thread is blocked in Acquire wakes waiter without deadlock */
        {
            KMT_OPENKM2 ok3 = { ck2.hSharedHandle, 0, NULL, 0 };
            CHECK(pOpenKm2(&ok3) == ST_SUCCESS && ok3.hKeyedMutex != 0);
            KmThreadArg h2_arg = { 0 };
            h2_arg.pAcq2 = pAcqKm2;
            h2_arg.hKm = ok3.hKeyedMutex;
            h2_arg.acq_key = 999; /* will block */
            h2_arg.ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE h2_th = CreateThread(NULL, 0, km_acquire_thread, &h2_arg, 0, NULL);
            CHECK(h2_th != NULL);
            CHECK(WaitForSingleObject(h2_arg.ready_ev, 5000) == WAIT_OBJECT_0);
            Sleep(20);
            KMT_DESTROYKM dk3 = { ok3.hKeyedMutex };
            CHECK(pDestroyKm(&dk3) == ST_SUCCESS);
            CHECK(WaitForSingleObject(h2_th, 10000) == WAIT_OBJECT_0);
            CloseHandle(h2_th);
            CloseHandle(h2_arg.ready_ev);
            CHECK(h2_arg.status == ST_INVALID_HANDLE);
            /* Sibling handles remain completely usable (not abandoned or deadlocked) */
            KMT_ACQKM2 chk = { ok2.hKeyedMutex, 3, NULL, 0, NULL, 0 };
            CHECK(pAcqKm2(&chk) == ST_SUCCESS);
            KMT_RELKM2 chk_r = { ok2.hKeyedMutex, 3, 777, NULL, 0 };
            CHECK(pRelKm2(&chk_r) == ST_SUCCESS);
        }

        /* Abandonment: acquire key 3 on ck2, then destroy ck2 without releasing -> ok2 sees ST_ABANDONED_WAIT_0 */
        aq2.Key = 3;
        CHECK(pAcqKm2(&aq2) == ST_SUCCESS);
        KMT_DESTROYKM dk1 = { ck2.hKeyedMutex };
        CHECK(pDestroyKm(&dk1) == ST_SUCCESS);
        aq2.hKeyedMutex = ok2.hKeyedMutex;
        aq2.Key = 3;
        CHECK(pAcqKm2(&aq2) == ST_ABANDONED_WAIT_0);
        KMT_DESTROYKM dk2 = { ok2.hKeyedMutex };
        CHECK(pDestroyKm(&dk2) == ST_SUCCESS);
    }

    /* ---- 3. Allocations, resources, and bundled D3DKMTShareObjects ---- */
    CHECK(pCreateAlloc1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pCreateAlloc2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pDestroyAlloc1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pDestroyAlloc2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenRes1(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenRes2(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenResNt(NULL) == ST_INVALID_PARAMETER);
    CHECK(pOpenNtName(NULL) == ST_INVALID_PARAMETER);
    CHECK(pQueryRes(NULL) == ST_INVALID_PARAMETER);
    CHECK(pQueryResNt(NULL) == ST_INVALID_PARAMETER);

    /* Legacy global shared resource with 2 allocations + runtime/resource/alloc driver metadata */
    {
        char rt_meta[12] = "RUNTIME_M01";
        char res_drv[8] = "RES_DRV";
        char a0_drv[10] = "ALLOC0_DR";
        char a1_drv[14] = "ALLOC1_DRIVER";
        KMT_ALLOCINFO1 ainfo[2] = { { 0 }, { 0 } };
        ainfo[0].pPrivateDriverData = a0_drv;
        ainfo[0].PrivateDriverDataSize = sizeof a0_drv;
        ainfo[1].pPrivateDriverData = a1_drv;
        ainfo[1].PrivateDriverDataSize = sizeof a1_drv;

        KMT_CREATEALLOC ca = { 0 };
        ca.hDevice = cd1.hDevice;
        ca.pPrivateRuntimeData = rt_meta;
        ca.PrivateRuntimeDataSize = sizeof rt_meta;
        ca.pPrivateDriverData = res_drv;
        ca.PrivateDriverDataSize = sizeof res_drv;
        ca.NumAllocations = 2;
        ca.pAllocationInfo = ainfo;
        ca.Flags = 3; /* CreateResource | CreateShared */
        CHECK(pCreateAlloc1(&ca) == ST_SUCCESS && ca.hResource != 0 && ca.hGlobalShare != 0);
        CHECK(ainfo[0].hAllocation != 0 && ainfo[1].hAllocation != 0 && ainfo[0].hAllocation != ainfo[1].hAllocation);

        /* 2-pass D3DKMTQueryResourceInfo + too-small check */
        KMT_QRESINFO qr = { 0 };
        qr.hDevice = cd2.hDevice;
        qr.hGlobalShare = ca.hGlobalShare;
        CHECK(pQueryRes(&qr) == ST_SUCCESS);
        CHECK(qr.PrivateRuntimeDataSize == sizeof rt_meta);
        CHECK(qr.ResourcePrivateDriverDataSize == sizeof res_drv);
        CHECK(qr.TotalPrivateDriverDataSize == sizeof a0_drv + sizeof a1_drv);
        CHECK(qr.NumAllocations == 2);

        char small_rt[4];
        memset(small_rt, 0xCD, sizeof small_rt);
        qr.pPrivateRuntimeData = small_rt;
        qr.PrivateRuntimeDataSize = sizeof small_rt;
        CHECK(pQueryRes(&qr) == ST_SUCCESS && qr.PrivateRuntimeDataSize == sizeof rt_meta);
        CHECK((unsigned char)small_rt[0] == 0xCD);

        char got_rt[12], got_res_drv[8] = { 0 }, got_tot[24] = { 0 };
        memset(got_rt, 0xCD, sizeof got_rt);
        qr.pPrivateRuntimeData = got_rt;
        qr.PrivateRuntimeDataSize = sizeof got_rt;
        CHECK(pQueryRes(&qr) == ST_SUCCESS && qr.PrivateRuntimeDataSize == sizeof rt_meta && (unsigned char)got_rt[0] == 0xCD);

        /* D3DKMTOpenResource (v1) & D3DKMTOpenResource2 (v2) */
        KMT_OPENALLOC1 oa1[2] = { { 0 }, { 0 } };
        KMT_OPENRES oreq = { 0 };
        oreq.hDevice = cd2.hDevice;
        oreq.hGlobalShare = ca.hGlobalShare;
        oreq.NumAllocations = 2;
        oreq.pOpenAllocationInfo = oa1;
        oreq.pPrivateRuntimeData = got_rt;
        oreq.PrivateRuntimeDataSize = sizeof got_rt;
        oreq.pResourcePrivateDriverData = got_res_drv;
        oreq.ResourcePrivateDriverDataSize = sizeof got_res_drv;
        oreq.pTotalPrivateDriverDataBuffer = got_tot;
        oreq.TotalPrivateDriverDataBufferSize = sizeof got_tot;
        memset(got_rt, 0, sizeof got_rt);
        CHECK(pOpenRes1(&oreq) == ST_SUCCESS && oreq.hResource != 0 && oreq.hResource != ca.hResource);
        CHECK(memcmp(got_rt, rt_meta, sizeof rt_meta) == 0);
        CHECK(memcmp(got_res_drv, res_drv, sizeof res_drv) == 0);
        CHECK(oa1[0].hAllocation != 0 && oa1[0].PrivateDriverDataSize == sizeof a0_drv && memcmp(oa1[0].pPrivateDriverData, a0_drv, sizeof a0_drv) == 0);
        CHECK(oa1[1].hAllocation != 0 && oa1[1].PrivateDriverDataSize == sizeof a1_drv && memcmp(oa1[1].pPrivateDriverData, a1_drv, sizeof a1_drv) == 0);

        KMT_OPENALLOC2 oa2[2] = { { 0 }, { 0 } };
        KMT_OPENRES oreq2 = { 0 };
        oreq2.hDevice = cd2.hDevice;
        oreq2.hGlobalShare = ca.hGlobalShare;
        oreq2.NumAllocations = 2;
        oreq2.pOpenAllocationInfo2 = oa2;
        oreq2.pPrivateRuntimeData = got_rt;
        oreq2.PrivateRuntimeDataSize = sizeof got_rt;
        oreq2.pResourcePrivateDriverData = got_res_drv;
        oreq2.ResourcePrivateDriverDataSize = sizeof got_res_drv;
        oreq2.pTotalPrivateDriverDataBuffer = got_tot;
        oreq2.TotalPrivateDriverDataBufferSize = sizeof got_tot;
        CHECK(pOpenRes2(&oreq2) == ST_SUCCESS && oreq2.hResource != 0 && oa2[0].hAllocation != 0 && oa2[1].hAllocation != 0);

        /* Win11: OpenResource requires exact runtime/resource/driver buffer sizes when non-zero */
        {
            KMT_OPENALLOC1 oa_null[2] = { { 0 }, { 0 } };
            KMT_OPENRES oreq_null = { 0 };
            oreq_null.hDevice = cd2.hDevice;
            oreq_null.hGlobalShare = ca.hGlobalShare;
            oreq_null.NumAllocations = 2;
            oreq_null.pOpenAllocationInfo = oa_null;
            CHECK(pOpenRes1(&oreq_null) == ST_INVALID_PARAMETER && oreq_null.hResource == 0);
        }

        KMT_DESTROYALLOC da1 = { cd1.hDevice, ca.hResource, NULL, 0 };
        KMT_DESTROYALLOC2 da2 = { cd2.hDevice, oreq.hResource, NULL, 0, 0 };
        KMT_DESTROYALLOC2 da3 = { cd2.hDevice, oreq2.hResource, NULL, 0, 0 };
        CHECK(pDestroyAlloc1(&da1) == ST_SUCCESS);
        CHECK(pDestroyAlloc1(&da1) == ST_INVALID_PARAMETER);
        CHECK(pDestroyAlloc2(&da2) == ST_SUCCESS);
        CHECK(pDestroyAlloc2(&da3) == ST_SUCCESS);
        CHECK(pQueryRes(&qr) == ST_INVALID_HANDLE);
    }

    /* StandardAllocation2 + NtSecuritySharing bundle (Resource + KeyedMutex + MonitoredFence) */
    {
        void *sysmem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(sysmem != NULL);
        KMT_STDALLOC std_a = { 1 /* EXISTINGHEAP */, 4096, 0 };
        KMT_ALLOCINFO2 ai2 = { 0 };
        ai2.pSystemMem = sysmem;

        char res_rt[16] = "NT_BUNDLE_RES01";
        KMT_CREATEALLOC ca = { 0 };
        ca.hDevice = cd1.hDevice;
        ca.pPrivateRuntimeData = res_rt;
        ca.PrivateRuntimeDataSize = sizeof res_rt;
        ca.pStandardAllocation = &std_a;
        ca.NumAllocations = 1;
        ca.pAllocationInfo2 = &ai2;
        ca.Flags = (1u << 0) | (1u << 1) | (1u << 5) | (1u << 6) | (1u << 16);
        CHECK(pCreateAlloc2(&ca) == ST_SUCCESS && ca.hResource != 0 && ca.hGlobalShare == 0 && ai2.hAllocation != 0);

        char km_rt[12] = "BUNDLE_KM01";
        KMT_CREATEKM2 ckm = { 0 };
        ckm.InitialValue = 5;
        ckm.pPrivateRuntimeData = km_rt;
        ckm.PrivateRuntimeDataSize = sizeof km_rt;
        ckm.Flags = 1; /* NtSecuritySharing */
        CHECK(pCreateKm2(&ckm) == ST_SUCCESS && ckm.hKeyedMutex != 0 && ckm.hSharedHandle == 0);

        KMT_CREATESYNC2 csy = { 0 };
        csy.hDevice = cd1.hDevice;
        csy.Info.Type = 5;
        csy.Info.Flags = 3; /* Shared | NtSecuritySharing */
        csy.Info.MonitoredFence.InitialFenceValue = 50;
        CHECK(pCreateSync2(&csy) == ST_SUCCESS && csy.hSyncObject != 0 && csy.Info.SharedHandle == 0);

        UINT objs[3] = { ca.hResource, ckm.hKeyedMutex, csy.hSyncObject };
        WCHAR bundle_name[] = L"TitaniaTestBundle380";
        KMT_US us; KMT_OA oa;
        init_kmt_oa(&oa, &us, bundle_name);
        HANDLE hBundle = NULL;
        CHECK(pShare(3, objs, &oa, GENERIC_ALL, &hBundle) == ST_SUCCESS && hBundle != NULL);

        /* Open NT handle by name */
        KMT_OPENNT_NAME on = { GENERIC_ALL, &oa, NULL };
        CHECK(pOpenNtName(&on) == ST_SUCCESS && on.hNtHandle != NULL);

        /* QueryResourceInfoFromNtHandle (Win11: returns size without writing buffer) */
        char qrt[16];
        memset(qrt, 0xCD, sizeof qrt);
        KMT_QRESINFO_NT qn = { cd2.hDevice, on.hNtHandle, qrt, sizeof qrt, 0, 0, 0 };
        CHECK(pQueryResNt(&qn) == ST_SUCCESS && qn.NumAllocations == 1 && qn.PrivateRuntimeDataSize == sizeof res_rt);
        CHECK((unsigned char)qrt[0] == 0xCD);

        /* Win11: OpenKeyedMutexFromNtHandle rejects a resource bundle with STATUS_OBJECT_TYPE_MISMATCH */
        {
            char km_out[12] = { 0 };
            KMT_OPENKM_NT okm_nt = { on.hNtHandle, 0, km_out, sizeof km_out };
            CHECK(pOpenKmNt(&okm_nt) == ST_OBJECT_TYPE_MISMATCH && okm_nt.hKeyedMutex == 0);
        }

        /* OpenResourceFromNtHandle opens resource + allocation + keyed mutex + sync object together */
        KMT_OPENALLOC2 oai2 = { 0 };
        char got_rt[16] = { 0 }, got_km[12] = { 0 };
        KMT_OPENRES_NT orn = { 0 };
        orn.hDevice = cd2.hDevice;
        orn.hNtHandle = on.hNtHandle;
        orn.NumAllocations = 1;
        orn.pOpenAllocationInfo2 = &oai2;
        orn.PrivateRuntimeDataSize = sizeof got_rt;
        orn.pPrivateRuntimeData = got_rt;
        orn.pKeyedMutexPrivateRuntimeData = got_km;
        orn.KeyedMutexPrivateRuntimeDataSize = sizeof got_km;
        CHECK(pOpenResNt(&orn) == ST_SUCCESS);
        CHECK(orn.hResource != 0 && oai2.hAllocation != 0 && orn.hKeyedMutex != 0 && orn.hSyncObject != 0);
        CHECK(memcmp(got_rt, res_rt, sizeof res_rt) == 0);
        CHECK(memcmp(got_km, km_rt, sizeof km_rt) == 0);

        /* Cross-handle interaction on bundled keyed mutex & monitored fence */
        KMT_ACQKM2 aq = { ckm.hKeyedMutex, 5, NULL, 0, NULL, 0 };
        CHECK(pAcqKm2(&aq) == ST_SUCCESS && aq.PrivateRuntimeDataSize == sizeof km_rt);
        KMT_RELKM2 rl = { ckm.hKeyedMutex, 6, 321, NULL, 0 };
        CHECK(pRelKm2(&rl) == ST_SUCCESS);
        aq.hKeyedMutex = orn.hKeyedMutex;
        aq.Key = 6;
        aq.PrivateRuntimeDataSize = 0;
        CHECK(pAcqKm2(&aq) == ST_SUCCESS && aq.FenceValue == 321);
        rl.hKeyedMutex = orn.hKeyedMutex;
        rl.Key = 7;
        CHECK(pRelKm2(&rl) == ST_SUCCESS);

        UINT64 v88 = 88;
        KMT_SIGNAL_CPU sig = { cd2.hDevice, 1, &orn.hSyncObject, &v88, 0 };
        CHECK(pSignalCpu(&sig) == ST_SUCCESS);
        CHECK(*(volatile UINT64 *)csy.Info.MonitoredFence.FenceValueCPUVirtualAddress == 88);

        /* Clean up */
        KMT_DESTROYALLOC2 da1 = { cd1.hDevice, ca.hResource, NULL, 0, 0 };
        KMT_DESTROYALLOC2 da2 = { cd2.hDevice, orn.hResource, NULL, 0, 0 };
        KMT_DESTROYKM dk1 = { ckm.hKeyedMutex }, dk3 = { orn.hKeyedMutex };
        KMT_DESTROYSYNC ds1 = { csy.hSyncObject }, ds2 = { orn.hSyncObject };
        CHECK(pDestroyAlloc2(&da1) == ST_SUCCESS && pDestroyAlloc2(&da2) == ST_SUCCESS);
        CHECK(pDestroyKm(&dk1) == ST_SUCCESS && pDestroyKm(&dk3) == ST_SUCCESS);
        CHECK(pDestroySync(&ds1) == ST_SUCCESS && pDestroySync(&ds2) == ST_SUCCESS);
        CHECK(CloseHandle(on.hNtHandle));
        CHECK(CloseHandle(hBundle));
        if (sysmem) VirtualFree(sysmem, 0, MEM_RELEASE);
    }

    /* M1: Destroying a monitored fence with pending hAsyncEvent waits (single & WAIT_ALL) prunes cleanly */
    {
        KMT_CREATESYNC2 f1 = { 0 }, f2 = { 0 };
        f1.hDevice = cd1.hDevice; f1.Info.Type = 5; f1.Info.MonitoredFence.InitialFenceValue = 0;
        f2.hDevice = cd1.hDevice; f2.Info.Type = 5; f2.Info.MonitoredFence.InitialFenceValue = 0;
        CHECK(pCreateSync2(&f1) == ST_SUCCESS && pCreateSync2(&f2) == ST_SUCCESS);
        HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        UINT64 t1 = 100;
        UINT pair[2] = { f1.hSyncObject, f2.hSyncObject };
        UINT64 tp[2] = { 100, 100 };
        KMT_WAIT_CPU w1 = { cd1.hDevice, 1, &f1.hSyncObject, &t1, ev1, 0 };
        KMT_WAIT_CPU w2 = { cd1.hDevice, 2, pair, tp, ev2, 0 /* WAIT_ALL: f1 unreached, f2 dies */ };
        CHECK(pWaitCpu(&w1) == ST_SUCCESS && pWaitCpu(&w2) == ST_SUCCESS);
        KMT_DESTROYSYNC df2 = { f2.hSyncObject }, df1 = { f1.hSyncObject };
        CHECK(pDestroySync(&df2) == ST_SUCCESS);
        CHECK(pDestroySync(&df1) == ST_SUCCESS);
        CHECK(WaitForSingleObject(ev1, 0) == WAIT_TIMEOUT && WaitForSingleObject(ev2, 0) == WAIT_TIMEOUT);
        CloseHandle(ev1);
        CloseHandle(ev2);
    }

    /* M2: win32u!NtGdiDdDDI* forwarder parity smoke check for newly added functions */
    {
        HMODULE w32u = LoadLibraryA("win32u.dll");
        CHECK(w32u != NULL);
        if (w32u) {
            kmt_fn pNtCS2 = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDICreateSynchronizationObject2");
            kmt_fn pNtAKM2 = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDIAcquireKeyedMutex2");
            kmt_fn pNtCA1 = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDICreateAllocation");
            kmt_fn pNtCA2 = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDICreateAllocation2");
            kmt_fn pNtSig = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDISignalSynchronizationObjectFromCpu");
            kmt_fn pNtWait = (kmt_fn)GetProcAddress(w32u, "NtGdiDdDDIWaitForSynchronizationObjectFromCpu");
            CHECK(pNtCS2 && pNtAKM2 && pNtCA1 && pNtCA2 && pNtSig && pNtWait);
            if (pNtCS2 && pNtAKM2 && pNtCA1 && pNtCA2 && pNtSig && pNtWait) {
                CHECK(pNtCA1(NULL) == ST_INVALID_PARAMETER);
                CHECK(pNtCA2(NULL) == ST_INVALID_PARAMETER);
                CHECK(pNtAKM2(NULL) == ST_INVALID_PARAMETER);
                KMT_CREATESYNC2 cs = { 0 };
                cs.hDevice = cd1.hDevice;
                cs.Info.Type = 5;
                cs.Info.MonitoredFence.InitialFenceValue = 42;
                CHECK(pNtCS2(&cs) == ST_SUCCESS && cs.hSyncObject != 0);
                UINT64 v99 = 99;
                KMT_SIGNAL_CPU sig = { cd1.hDevice, 1, &cs.hSyncObject, &v99, 0 };
                CHECK(pNtSig(&sig) == ST_SUCCESS);
                KMT_WAIT_CPU w = { cd1.hDevice, 1, &cs.hSyncObject, &v99, NULL, 0 };
                CHECK(pNtWait(&w) == ST_SUCCESS);
                KMT_DESTROYSYNC ds = { cs.hSyncObject };
                CHECK(pDestroySync(&ds) == ST_SUCCESS);
            }
        }
    }

    CHECK(pDestroyDev(&cd1.hDevice) == ST_SUCCESS);
    CHECK(pDestroyDev(&cd2.hDevice) == ST_SUCCESS);
    CHECK(pClose(&hAdapter) == ST_SUCCESS);
}

int main(int argc, char **argv)
{
    int multi = argc > 1 && !strcmp(argv[1], "multi");
    LUID luid0 = { 0, 0 };
    ULONGLONG vram0 = 0, shared0 = 0, drvver0 = 0;
    test_d3dkmt(multi, &luid0, &vram0, &shared0, &drvver0);
    test_dxcore(multi, luid0, vram0, shared0, drvver0);
    if (!multi) test_d3dkmt_objects();
    if (fails) { printf("DXCORE FAIL (%d)\n", fails); return 1; }
    printf(multi ? "DXCORE MULTI OK\n" : "DXCORE OK\n");
    return 0;
}
