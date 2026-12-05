/*
 * Builtin dxcore.dll: DXCoreCreateAdapterFactory, IDXCoreAdapterFactory,
 * IDXCoreAdapterList, and IDXCoreAdapter backed by src/display.cpp (/sys/class/drm)
 * so LUIDs, PCI IDs, descriptions, and memory budgets match D3DKMT and DISPLAYCONFIG.
 */
#include "com.h"
#include "display.h"
#include <algorithm>
#include <new>
#include <vector>

#define DXGI_ERROR_INVALID_CALL ((HRESULT)0x887A0001)
#define DXGI_ERROR_UNSUPPORTED  ((HRESULT)0x887A0004)

TT_GUID(IID_IDXCoreAdapterFactory, 0x78ee5945, 0xc36e, 0x4b13, 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06);
TT_GUID(IID_IDXCoreAdapterList,    0x526c7776, 0x40e9, 0x459b, 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28);
TT_GUID(IID_IDXCoreAdapter,        0xf0db4c7f, 0xfe5a, 0x42a2, 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e);

TT_GUID(DXCORE_ADAPTER_ATTRIBUTE_D3D11_GRAPHICS,     0x8c47866b, 0x7583, 0x450d, 0xf0, 0xf0, 0x6b, 0xad, 0xa8, 0x95, 0xaf, 0x4b);
TT_GUID(DXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS,     0x0c9ece4d, 0x2f6e, 0x4f01, 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1);
TT_GUID(DXCORE_ADAPTER_ATTRIBUTE_D3D12_CORE_COMPUTE, 0x248e2800, 0xa793, 0x4724, 0xab, 0xaa, 0x23, 0xa6, 0xde, 0x1b, 0xe0, 0x90);
TT_GUID(DXCORE_ADAPTER_ATTRIBUTE_D3D12_GENERIC_ML,   0xb71b0d41, 0x1088, 0x422f, 0xa2, 0x7c, 0x02, 0x50, 0xb7, 0xd3, 0xa9, 0x88);

/* DXCore ABI structures (pinned for x64 and i386) */
struct DXCoreLuid { DWORD LowPart; LONG HighPart; };
static_assert(sizeof(DXCoreLuid) == 8);

struct DXCoreHardwareID {
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t subSysID;
    uint32_t revision;
};
static_assert(sizeof(DXCoreHardwareID) == 16);

struct DXCoreHardwareIDParts {
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t subSystemID;
    uint32_t subVendorID;
    uint32_t revisionID;
};
static_assert(sizeof(DXCoreHardwareIDParts) == 20);

struct DXCoreAdapterMemoryBudgetNodeSegmentGroup {
    uint32_t nodeIndex;
    uint32_t segmentGroup; /* 0 = Local, 1 = NonLocal */
};
static_assert(sizeof(DXCoreAdapterMemoryBudgetNodeSegmentGroup) == 8);

struct DXCoreAdapterMemoryBudget {
    ULONGLONG budget;
    ULONGLONG currentUsage;
    ULONGLONG availableForReservation;
    ULONGLONG currentReservation;
};
static_assert(sizeof(DXCoreAdapterMemoryBudget) == 32 && alignof(DXCoreAdapterMemoryBudget) == 8);

enum DXCoreAdapterPropertyVal : uint32_t {
    DXCoreProp_InstanceLuid                  = 0,
    DXCoreProp_DriverVersion                 = 1,
    DXCoreProp_DriverDescription             = 2,
    DXCoreProp_HardwareID                    = 3,
    DXCoreProp_KmdModelVersion               = 4,
    DXCoreProp_ComputePreemptionGranularity  = 5,
    DXCoreProp_GraphicsPreemptionGranularity = 6,
    DXCoreProp_DedicatedAdapterMemory        = 7,
    DXCoreProp_DedicatedSystemMemory         = 8,
    DXCoreProp_SharedSystemMemory            = 9,
    DXCoreProp_AcgCompatible                 = 10,
    DXCoreProp_IsHardware                    = 11,
    DXCoreProp_IsIntegrated                  = 12,
    DXCoreProp_IsDetachable                  = 13,
    DXCoreProp_HardwareIDParts               = 14,
};

enum DXCoreAdapterStateVal : uint32_t {
    DXCoreState_IsDriverUpdateInProgress = 0,
    DXCoreState_AdapterMemoryBudget      = 1,
};

enum DXCoreNotificationTypeVal : uint32_t {
    DXCoreNotif_AdapterListStale                       = 0,
    DXCoreNotif_AdapterNoLongerValid                   = 1,
    DXCoreNotif_AdapterBudgetChange                    = 2,
    DXCoreNotif_AdapterHardwareContentProtectionTeardown = 3,
};

enum DXCoreAdapterPreferenceVal : uint32_t {
    DXCorePref_Hardware        = 0,
    DXCorePref_MinimumPower    = 1,
    DXCorePref_HighPerformance = 2,
};

/* COM interfaces must have external linkage (CLAUDE.md). Boolean queries return BOOL (0 or 1),
 * setting all 32 bits of EAX/RAX so both Windows SDK bool callers (AL) and C/Wine BOOL callers
 * (EAX) observe the exact truth value with no uninitialized upper bits. */
namespace dxcore_ifaces {

struct IDXCoreAdapter : tt::IUnknown {
    virtual BOOL WINAPI IsValid() = 0;
    virtual BOOL WINAPI IsAttributeSupported(const GUID *attribute) = 0;
    virtual BOOL WINAPI IsPropertySupported(uint32_t property) = 0;
    virtual HRESULT WINAPI GetProperty(uint32_t property, size_t bufferSize, void *propertyData) = 0;
    virtual HRESULT WINAPI GetPropertySize(uint32_t property, size_t *bufferSize) = 0;
    virtual BOOL WINAPI IsQueryStateSupported(uint32_t state) = 0;
    virtual HRESULT WINAPI QueryState(uint32_t state, size_t inputStateDetailsSize, const void *inputStateDetails,
                                      size_t outputBufferSize, void *outputBuffer) = 0;
    virtual BOOL WINAPI IsSetStateSupported(uint32_t state) = 0;
    virtual HRESULT WINAPI SetState(uint32_t state, size_t inputStateDetailsSize, const void *inputStateDetails,
                                    size_t inputDataSize, const void *inputData) = 0;
    virtual HRESULT WINAPI GetFactory(const GUID *riid, void **ppvFactory) = 0;
};

struct IDXCoreAdapterList : tt::IUnknown {
    virtual HRESULT WINAPI GetAdapter(uint32_t index, const GUID *riid, void **ppvAdapter) = 0;
    virtual uint32_t WINAPI GetAdapterCount() = 0;
    virtual BOOL WINAPI IsStale() = 0;
    virtual HRESULT WINAPI GetFactory(const GUID *riid, void **ppvFactory) = 0;
    virtual HRESULT WINAPI Sort(uint32_t numPreferences, const uint32_t *preferences) = 0;
    virtual BOOL WINAPI IsAdapterPreferenceSupported(uint32_t preference) = 0;
};

struct IDXCoreAdapterFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateAdapterList(uint32_t numAttributes, const GUID *filterAttributes,
                                             const GUID *riid, void **ppvAdapterList) = 0;
    virtual HRESULT WINAPI GetAdapterByLuid(const DXCoreLuid *adapterLUID, const GUID *riid, void **ppvAdapter) = 0;
    virtual BOOL WINAPI IsNotificationTypeSupported(uint32_t notificationType) = 0;
    virtual HRESULT WINAPI RegisterEventNotification(tt::IUnknown *dxCoreObject, uint32_t notificationType,
                                                     void *callbackFunction, void *callbackContext,
                                                     uint32_t *eventCookie) = 0;
    virtual HRESULT WINAPI UnregisterEventNotification(uint32_t eventCookie) = 0;
};

} // namespace dxcore_ifaces

static bool dxcore_supports_attribute(const GUID &attr)
{
    return attr == DXCORE_ADAPTER_ATTRIBUTE_D3D11_GRAPHICS ||
           attr == DXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS ||
           attr == DXCORE_ADAPTER_ATTRIBUTE_D3D12_CORE_COMPUTE ||
           attr == DXCORE_ADAPTER_ATTRIBUTE_D3D12_GENERIC_ML;
}

static HRESULT dxcore_factory_qi(const GUID &iid, void **out);

/* ---- IDXCoreAdapter ---- */

class DXCoreAdapterImpl final : public tt::Com<DXCoreAdapterImpl, dxcore_ifaces::IDXCoreAdapter> {
    tt_display_adapter ad_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ULONGLONG reservation_[2] = { 0, 0 };

    HRESULT prop_size(uint32_t property, size_t *size) const
    {
        switch (property) {
        case DXCoreProp_InstanceLuid:                  *size = sizeof(DXCoreLuid); return S_OK;
        case DXCoreProp_DriverVersion:                 *size = sizeof(ULONGLONG); return S_OK;
        case DXCoreProp_DriverDescription:             *size = strlen(ad_.name) + 1; return S_OK;
        case DXCoreProp_HardwareID:                    *size = sizeof(DXCoreHardwareID); return S_OK;
        case DXCoreProp_KmdModelVersion:               *size = sizeof(uint32_t); return S_OK;
        case DXCoreProp_ComputePreemptionGranularity:  *size = sizeof(uint16_t); return S_OK;
        case DXCoreProp_GraphicsPreemptionGranularity: *size = sizeof(uint16_t); return S_OK;
        case DXCoreProp_DedicatedAdapterMemory:        *size = sizeof(ULONGLONG); return S_OK;
        case DXCoreProp_DedicatedSystemMemory:         *size = sizeof(ULONGLONG); return S_OK;
        case DXCoreProp_SharedSystemMemory:            *size = sizeof(ULONGLONG); return S_OK;
        case DXCoreProp_AcgCompatible:                 *size = sizeof(uint8_t); return S_OK;
        case DXCoreProp_IsHardware:                    *size = sizeof(uint8_t); return S_OK;
        case DXCoreProp_IsIntegrated:                  *size = sizeof(uint8_t); return S_OK;
        case DXCoreProp_IsDetachable:                  *size = sizeof(uint8_t); return S_OK;
        case DXCoreProp_HardwareIDParts:               *size = sizeof(DXCoreHardwareIDParts); return S_OK;
        default:                                       return DXGI_ERROR_INVALID_CALL;
        }
    }

public:
    explicit DXCoreAdapterImpl(const tt_display_adapter &ad) : ad_(ad) {}
    ~DXCoreAdapterImpl() { pthread_mutex_destroy(&lock_); }
    const tt_display_adapter &info() const { return ad_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDXCoreAdapter });
    }
    BOOL WINAPI IsValid() override { return TRUE; }
    BOOL WINAPI IsAttributeSupported(const GUID *attribute) override
    {
        if (!attribute) return FALSE;
        GUID g;
        memcpy(&g, attribute, sizeof g);
        return dxcore_supports_attribute(g) ? TRUE : FALSE;
    }
    BOOL WINAPI IsPropertySupported(uint32_t property) override
    {
        return property <= DXCoreProp_HardwareIDParts ? TRUE : FALSE;
    }
    HRESULT WINAPI GetPropertySize(uint32_t property, size_t *bufferSize) override
    {
        if (!bufferSize) return E_POINTER;
        size_t sz = 0;
        HRESULT hr = prop_size(property, &sz);
        if (hr == S_OK) memcpy(bufferSize, &sz, sizeof sz);
        return hr;
    }
    HRESULT WINAPI GetProperty(uint32_t property, size_t bufferSize, void *propertyData) override
    {
        if (!propertyData) return E_POINTER;
        size_t sz = 0;
        HRESULT hr = prop_size(property, &sz);
        if (hr != S_OK) return hr;
        /* Windows clears byte 0 of DriverDescription when a non-empty buffer is too small */
        if (property == DXCoreProp_DriverDescription && bufferSize > 0 && bufferSize < sz)
            *(char *)propertyData = 0;
        if (bufferSize < sz) return E_INVALIDARG;

        switch (property) {
        case DXCoreProp_InstanceLuid: {
            DXCoreLuid luid = { ad_.luid_low, ad_.luid_high };
            memcpy(propertyData, &luid, sizeof luid);
            break;
        }
        case DXCoreProp_DriverVersion: {
            ULONGLONG ver = TT_DISPLAY_DRIVER_VERSION;
            memcpy(propertyData, &ver, sizeof ver);
            break;
        }
        case DXCoreProp_DriverDescription:
            memcpy(propertyData, ad_.name, sz);
            break;
        case DXCoreProp_HardwareID: {
            DXCoreHardwareID id = { ad_.ven, ad_.dev, ((uint32_t)ad_.sdev << 16) | ad_.sven, ad_.rev };
            memcpy(propertyData, &id, sizeof id);
            break;
        }
        case DXCoreProp_KmdModelVersion: {
            uint32_t ver = 3100; /* KMT_DRIVERVERSION_WDDM_3_1 */
            memcpy(propertyData, &ver, sizeof ver);
            break;
        }
        case DXCoreProp_ComputePreemptionGranularity:
        case DXCoreProp_GraphicsPreemptionGranularity: {
            uint16_t gran = 100; /* DMA_BUFFER_BOUNDARY */
            memcpy(propertyData, &gran, sizeof gran);
            break;
        }
        case DXCoreProp_DedicatedAdapterMemory: {
            ULONGLONG v = ad_.vram_total;
            memcpy(propertyData, &v, sizeof v);
            break;
        }
        case DXCoreProp_DedicatedSystemMemory: {
            ULONGLONG v = 0;
            memcpy(propertyData, &v, sizeof v);
            break;
        }
        case DXCoreProp_SharedSystemMemory: {
            ULONGLONG v = ad_.shared_mem;
            memcpy(propertyData, &v, sizeof v);
            break;
        }
        case DXCoreProp_AcgCompatible:
        case DXCoreProp_IsHardware: {
            uint8_t b = 1;
            memcpy(propertyData, &b, 1);
            break;
        }
        case DXCoreProp_IsIntegrated: {
            uint8_t b = ad_.integrated ? 1 : 0;
            memcpy(propertyData, &b, 1);
            break;
        }
        case DXCoreProp_IsDetachable: {
            uint8_t b = 0;
            memcpy(propertyData, &b, 1);
            break;
        }
        case DXCoreProp_HardwareIDParts: {
            DXCoreHardwareIDParts parts = { ad_.ven, ad_.dev, ad_.sdev, ad_.sven, ad_.rev };
            memcpy(propertyData, &parts, sizeof parts);
            break;
        }
        default:
            return DXGI_ERROR_INVALID_CALL;
        }
        return S_OK;
    }
    BOOL WINAPI IsQueryStateSupported(uint32_t state) override
    {
        return (state == DXCoreState_IsDriverUpdateInProgress || state == DXCoreState_AdapterMemoryBudget) ? TRUE : FALSE;
    }
    HRESULT WINAPI QueryState(uint32_t state, size_t inputStateDetailsSize, const void *inputStateDetails,
                              size_t outputBufferSize, void *outputBuffer) override
    {
        if (!outputBuffer) return E_POINTER;
        if (state == DXCoreState_IsDriverUpdateInProgress) {
            if (inputStateDetailsSize != 0 || inputStateDetails != nullptr) return E_INVALIDARG;
            if (outputBufferSize < sizeof(uint8_t)) return E_INVALIDARG;
            uint8_t v = 0;
            memcpy(outputBuffer, &v, 1);
            return S_OK;
        }
        if (state == DXCoreState_AdapterMemoryBudget) {
            if (!inputStateDetails) return E_POINTER;
            if (inputStateDetailsSize < sizeof(DXCoreAdapterMemoryBudgetNodeSegmentGroup)) return E_INVALIDARG;
            if (outputBufferSize < sizeof(DXCoreAdapterMemoryBudget)) return E_INVALIDARG;
            DXCoreAdapterMemoryBudgetNodeSegmentGroup req;
            memcpy(&req, inputStateDetails, sizeof req);
            if (req.nodeIndex != 0 || req.segmentGroup > 1) return E_INVALIDARG;

            DXCoreAdapterMemoryBudget out = {};
            if (req.segmentGroup == 0) {
                out.budget = ad_.vram_total;
                out.currentUsage = std::min<uint64_t>(ad_.vram_used, out.budget);
            } else {
                out.budget = ad_.shared_mem;
                out.currentUsage = 0;
            }
            out.availableForReservation = out.budget / 2;
            {
                tt::ScopedLock l(lock_);
                out.currentReservation = reservation_[req.segmentGroup];
            }
            memcpy(outputBuffer, &out, sizeof out);
            return S_OK;
        }
        return DXGI_ERROR_INVALID_CALL;
    }
    BOOL WINAPI IsSetStateSupported(uint32_t state) override
    {
        return state == DXCoreState_AdapterMemoryBudget ? TRUE : FALSE;
    }
    HRESULT WINAPI SetState(uint32_t state, size_t inputStateDetailsSize, const void *inputStateDetails,
                            size_t inputDataSize, const void *inputData) override
    {
        if (state == DXCoreState_AdapterMemoryBudget) {
            if (!inputStateDetails || !inputData) return E_POINTER;
            if (inputStateDetailsSize < sizeof(DXCoreAdapterMemoryBudgetNodeSegmentGroup) ||
                inputDataSize < sizeof(ULONGLONG))
                return E_INVALIDARG;
            DXCoreAdapterMemoryBudgetNodeSegmentGroup req;
            ULONGLONG val = 0;
            memcpy(&req, inputStateDetails, sizeof req);
            memcpy(&val, inputData, sizeof val);
            if (req.nodeIndex != 0 || req.segmentGroup > 1) return E_INVALIDARG;
            ULONGLONG budget = req.segmentGroup == 0 ? ad_.vram_total : ad_.shared_mem;
            if (val > budget / 2) return E_INVALIDARG;
            tt::ScopedLock l(lock_);
            reservation_[req.segmentGroup] = val;
            return S_OK;
        }
        if (state == DXCoreState_IsDriverUpdateInProgress) return DXGI_ERROR_UNSUPPORTED;
        return DXGI_ERROR_INVALID_CALL;
    }
    HRESULT WINAPI GetFactory(const GUID *riid, void **ppvFactory) override
    {
        if (!ppvFactory) return E_POINTER;
        *ppvFactory = nullptr;
        if (!riid) return E_POINTER;
        GUID g;
        memcpy(&g, riid, sizeof g);
        return dxcore_factory_qi(g, ppvFactory);
    }
};

/* ---- IDXCoreAdapterList ---- */

class DXCoreAdapterListImpl final : public tt::Com<DXCoreAdapterListImpl, dxcore_ifaces::IDXCoreAdapterList> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<DXCoreAdapterImpl *> adapters_;

public:
    explicit DXCoreAdapterListImpl(std::vector<DXCoreAdapterImpl *> &&adapters)
        : adapters_(std::move(adapters)) {}
    ~DXCoreAdapterListImpl()
    {
        for (DXCoreAdapterImpl *a : adapters_) a->Release();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDXCoreAdapterList });
    }
    HRESULT WINAPI GetAdapter(uint32_t index, const GUID *riid, void **ppvAdapter) override
    {
        if (!ppvAdapter) return E_POINTER;
        *ppvAdapter = nullptr;
        if (!riid) return E_POINTER;
        GUID g;
        memcpy(&g, riid, sizeof g);
        DXCoreAdapterImpl *ad = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (index >= adapters_.size()) return E_INVALIDARG;
            ad = adapters_[index];
            ad->AddRef();
        }
        HRESULT hr = ad->QueryInterface(g, ppvAdapter);
        ad->Release();
        return hr;
    }
    uint32_t WINAPI GetAdapterCount() override
    {
        tt::ScopedLock l(lock_);
        return (uint32_t)adapters_.size();
    }
    BOOL WINAPI IsStale() override { return FALSE; }
    HRESULT WINAPI GetFactory(const GUID *riid, void **ppvFactory) override
    {
        if (!ppvFactory) return E_POINTER;
        *ppvFactory = nullptr;
        if (!riid) return E_POINTER;
        GUID g;
        memcpy(&g, riid, sizeof g);
        return dxcore_factory_qi(g, ppvFactory);
    }
    HRESULT WINAPI Sort(uint32_t numPreferences, const uint32_t *preferences) override
    {
        if (!numPreferences || !preferences) return E_INVALIDARG;
        /* Only 3 preference values exist; validate every entry and deduplicate onto the stack
         * (repeats cannot break a tie after the first occurrence) so bad counts never OOM. */
        uint32_t unique[3];
        size_t nunique = 0;
        for (uint32_t i = 0; i < numPreferences; i++) {
            uint32_t pref = 0;
            memcpy(&pref, preferences + i, sizeof pref);
            if (pref > DXCorePref_HighPerformance) return E_INVALIDARG;
            bool seen = false;
            for (size_t j = 0; j < nunique; j++) if (unique[j] == pref) { seen = true; break; }
            if (!seen && nunique < 3) unique[nunique++] = pref;
        }

        tt::ScopedLock l(lock_);
        std::stable_sort(adapters_.begin(), adapters_.end(), [&unique, nunique](const DXCoreAdapterImpl *a, const DXCoreAdapterImpl *b) {
            const tt_display_adapter &ai = a->info(), &bi = b->info();
            for (size_t i = 0; i < nunique; i++) {
                switch (unique[i]) {
                case DXCorePref_Hardware:
                    /* All enumerated adapters are hardware adapters; preserve order */
                    break;
                case DXCorePref_MinimumPower:
                    if (ai.integrated != bi.integrated) return ai.integrated && !bi.integrated;
                    if (ai.vram_total != bi.vram_total) return ai.vram_total < bi.vram_total;
                    break;
                case DXCorePref_HighPerformance:
                    if (ai.integrated != bi.integrated) return !ai.integrated && bi.integrated;
                    if (ai.vram_total != bi.vram_total) return ai.vram_total > bi.vram_total;
                    break;
                }
            }
            return false;
        });
        return S_OK;
    }
    BOOL WINAPI IsAdapterPreferenceSupported(uint32_t preference) override
    {
        return preference <= DXCorePref_HighPerformance ? TRUE : FALSE;
    }
};

/* ---- IDXCoreAdapterFactory (process singleton, matching Windows refcount behaviour) ---- */

class DXCoreAdapterFactoryImpl final : public dxcore_ifaces::IDXCoreAdapterFactory {
    struct NotifEntry {
        uint32_t cookie;
        tt::IUnknown *object;
        uint32_t type;
        void *callback;
        void *context;
    };
    LONG refs_ = 0;
    pthread_mutex_t notif_lock_ = PTHREAD_MUTEX_INITIALIZER;
    uint32_t next_cookie_ = 1;
    std::vector<NotifEntry> notifs_;

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IDXCoreAdapterFactory) {
            AddRef();
            *out = static_cast<dxcore_ifaces::IDXCoreAdapterFactory *>(this);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return 0;
    }
    HRESULT WINAPI CreateAdapterList(uint32_t numAttributes, const GUID *filterAttributes,
                                     const GUID *riid, void **ppvAdapterList) override
    {
        if (!ppvAdapterList) return E_POINTER;
        *ppvAdapterList = nullptr;
        if (!riid) return E_POINTER;
        if (!numAttributes || !filterAttributes) return E_INVALIDARG;
        GUID g;
        memcpy(&g, riid, sizeof g);
        if (!(g == IID_IUnknown) && !(g == IID_IDXCoreAdapterList)) return E_NOINTERFACE;

        bool match_all = true;
        for (uint32_t i = 0; i < numAttributes; i++) {
            GUID attr;
            memcpy(&attr, filterAttributes + i, sizeof attr);
            if (!dxcore_supports_attribute(attr)) { match_all = false; break; }
        }

        std::vector<DXCoreAdapterImpl *> list_adapters;
        if (match_all) {
            std::vector<tt_display_adapter> sys_adapters;
            tt_display_adapters(sys_adapters);
            list_adapters.reserve(sys_adapters.size());
            for (const auto &ad : sys_adapters) {
                DXCoreAdapterImpl *obj = new (std::nothrow) DXCoreAdapterImpl(ad);
                if (!obj) {
                    for (DXCoreAdapterImpl *a : list_adapters) a->Release();
                    return E_OUTOFMEMORY;
                }
                list_adapters.push_back(obj);
            }
        }
        DXCoreAdapterListImpl *list = new (std::nothrow) DXCoreAdapterListImpl(std::move(list_adapters));
        if (!list) {
            for (DXCoreAdapterImpl *a : list_adapters) a->Release();
            return E_OUTOFMEMORY;
        }
        HRESULT hr = list->QueryInterface(g, ppvAdapterList);
        list->Release();
        return hr;
    }
    HRESULT WINAPI GetAdapterByLuid(const DXCoreLuid *adapterLUID, const GUID *riid, void **ppvAdapter) override
    {
        if (!ppvAdapter) return E_POINTER;
        *ppvAdapter = nullptr;
        if (!riid) return E_POINTER;
        if (!adapterLUID) return E_INVALIDARG;
        DXCoreLuid luid;
        GUID g;
        memcpy(&luid, adapterLUID, sizeof luid);
        memcpy(&g, riid, sizeof g);

        std::vector<tt_display_adapter> sys_adapters;
        tt_display_adapters(sys_adapters);
        for (const auto &ad : sys_adapters) {
            if (ad.luid_low == luid.LowPart && ad.luid_high == luid.HighPart) {
                if (!(g == IID_IUnknown) && !(g == IID_IDXCoreAdapter)) return E_NOINTERFACE;
                DXCoreAdapterImpl *obj = new (std::nothrow) DXCoreAdapterImpl(ad);
                if (!obj) return E_OUTOFMEMORY;
                HRESULT hr = obj->QueryInterface(g, ppvAdapter);
                obj->Release();
                return hr;
            }
        }
        return E_INVALIDARG;
    }
    BOOL WINAPI IsNotificationTypeSupported(uint32_t notificationType) override
    {
        return notificationType <= DXCoreNotif_AdapterHardwareContentProtectionTeardown ? TRUE : FALSE;
    }
    HRESULT WINAPI RegisterEventNotification(tt::IUnknown *dxCoreObject, uint32_t notificationType,
                                             void *callbackFunction, void *callbackContext,
                                             uint32_t *eventCookie) override
    {
        if (!eventCookie) return E_POINTER;
        uint32_t zero = 0;
        memcpy(eventCookie, &zero, sizeof zero);
        if (!dxCoreObject || !callbackFunction) return E_INVALIDARG;
        if (notificationType > DXCoreNotif_AdapterHardwareContentProtectionTeardown)
            return DXGI_ERROR_UNSUPPORTED;

        /* AdapterListStale applies to IDXCoreAdapterList; all other notifications apply to IDXCoreAdapter. */
        const GUID &need = (notificationType == DXCoreNotif_AdapterListStale) ? IID_IDXCoreAdapterList : IID_IDXCoreAdapter;
        void *tmp = nullptr;
        if (dxCoreObject->QueryInterface(need, &tmp) != S_OK || !tmp) return E_INVALIDARG;
        static_cast<tt::IUnknown *>(tmp)->Release();

        uint32_t cookie = 0;
        {
            tt::ScopedLock l(notif_lock_);
            for (size_t tries = 0; tries <= notifs_.size() + 1; tries++) {
                uint32_t c = next_cookie_++;
                if (!c) c = next_cookie_++;
                bool used = false;
                for (const auto &e : notifs_) if (e.cookie == c) { used = true; break; }
                if (!used) { cookie = c; break; }
            }
            if (!cookie) return E_OUTOFMEMORY;
            notifs_.push_back({ cookie, dxCoreObject, notificationType, callbackFunction, callbackContext });
        }
        memcpy(eventCookie, &cookie, sizeof cookie);
        return S_OK;
    }
    HRESULT WINAPI UnregisterEventNotification(uint32_t eventCookie) override
    {
        if (!eventCookie) return E_INVALIDARG;
        tt::ScopedLock l(notif_lock_);
        auto it = std::find_if(notifs_.begin(), notifs_.end(),
                               [eventCookie](const NotifEntry &e) { return e.cookie == eventCookie; });
        if (it == notifs_.end()) return E_INVALIDARG;
        notifs_.erase(it);
        return S_OK;
    }
};

static DXCoreAdapterFactoryImpl g_dxcore_factory;

static HRESULT dxcore_factory_qi(const GUID &iid, void **out)
{
    return g_dxcore_factory.QueryInterface(iid, out);
}

static WINAPI HRESULT tt_DXCoreCreateAdapterFactory(const GUID *riid, void **ppvFactory)
{
    if (!ppvFactory) return E_POINTER;
    *ppvFactory = nullptr;
    if (!riid) return E_POINTER;
    GUID g;
    memcpy(&g, riid, sizeof g);
    return g_dxcore_factory.QueryInterface(g, ppvFactory);
}

TT_EXPORTS("dxcore", dxcore, TT_X(DXCoreCreateAdapterFactory))
