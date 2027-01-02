/*
 * Builtin dxcore.dll: DXCoreCreateAdapterFactory, IDXCoreAdapterFactory,
 * IDXCoreAdapterList, and IDXCoreAdapter backed by src/display.cpp (/sys/class/drm)
 * so LUIDs, PCI IDs, descriptions, and memory budgets match D3DKMT and DISPLAYCONFIG.
 */
#include "com.h"
#include "display.h"
#include "util/display_guid.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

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

static inline bool dxcore_is_hardware(const tt_display_adapter &a)
{
    return a.pci || a.ven != TT_DISPLAY_FALLBACK_VEN;
}

static bool dxcore_supports_attribute(const GUID &attr)
{
    return attr == DXCORE_ADAPTER_ATTRIBUTE_D3D11_GRAPHICS ||
           attr == DXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS ||
           attr == DXCORE_ADAPTER_ATTRIBUTE_D3D12_CORE_COMPUTE ||
           attr == DXCORE_ADAPTER_ATTRIBUTE_D3D12_GENERIC_ML;
}

class DXCoreAdapterImpl;
class DXCoreAdapterListImpl;
class DXCoreAdapterFactoryImpl;

[[gnu::noinline]] static WINAPI HRESULT dxcore_factory_qi(const GUID *piid, void **out);
static WINAPI __attribute__((noinline, cold)) ULONG dxcore_release_adapter(DXCoreAdapterImpl *a);
static WINAPI __attribute__((noinline, cold)) ULONG dxcore_release_list(DXCoreAdapterListImpl *l);

/* ---- IDXCoreAdapter ---- */

class DXCoreAdapterImpl final : public dxcore_ifaces::IDXCoreAdapter {
    friend class DXCoreAdapterFactoryImpl;
    LONG refs_ = 1;
    tt_display_adapter ad_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ULONGLONG reservation_[2] = { 0, 0 };

    HRESULT prop_size(uint32_t property, size_t *size) const
    {
        switch (property) {
        case DXCoreProp_InstanceLuid:                  *size = sizeof(DXCoreLuid); return S_OK;
        case DXCoreProp_DriverVersion:                 *size = sizeof(ULONGLONG); return S_OK;
        case DXCoreProp_DriverDescription: {
            size_t n = 0;
            while (n < sizeof(ad_.name) && ad_.name[n]) n++;
            *size = n + 1;
            return S_OK;
        }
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
    void add_ref() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IUnknown || g == IID_IDXCoreAdapter) {
            AddRef();
            *out = static_cast<dxcore_ifaces::IDXCoreAdapter *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        /* Fast path while refcount > 2; slow path serializes <= 2 with factory cache. */
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 2) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return dxcore_release_adapter(this);
    }
    BOOL WINAPI IsValid() override { return TRUE; }
    BOOL WINAPI TT_NOSP IsAttributeSupported(const GUID *attribute) override
    {
        if (!attribute || !tt_mem_readable(attribute, sizeof(GUID))) return FALSE;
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
        if (!bufferSize || !tt_mem_writable(bufferSize, sizeof(size_t))) return E_POINTER;
        size_t sz = 0;
        HRESULT hr = prop_size(property, &sz);
        if (hr == S_OK) memcpy(bufferSize, &sz, sizeof sz);
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetProperty(uint32_t property, size_t bufferSize, void *propertyData) override
    {
        if (!propertyData) return E_POINTER;
        size_t sz = 0;
        HRESULT hr = prop_size(property, &sz);
        if (hr != S_OK) return hr;
        /* Windows clears byte 0 of DriverDescription when a non-empty buffer is too small */
        if (property == DXCoreProp_DriverDescription && bufferSize > 0 && bufferSize < sz) {
            uint8_t zero = 0;
            if (!tt_probe_poke_copy(propertyData, &zero, 1)) return E_POINTER;
        }
        if (bufferSize < sz) return E_INVALIDARG;
        if (!tt_mem_writable(propertyData, sz)) return E_POINTER;

        switch (property) {
        case DXCoreProp_InstanceLuid: {
            DXCoreLuid luid = { ad_.luid_low, ad_.luid_high };
            return tt_poke_copy(propertyData, &luid, sizeof luid) ? S_OK : E_POINTER;
        }
        case DXCoreProp_DriverVersion: {
            ULONGLONG ver = TT_DISPLAY_DRIVER_VERSION;
            return tt_poke_copy(propertyData, &ver, sizeof ver) ? S_OK : E_POINTER;
        }
        case DXCoreProp_DriverDescription:
            return tt_poke_copy(propertyData, ad_.name, sz) ? S_OK : E_POINTER;
        case DXCoreProp_HardwareID: {
            DXCoreHardwareID id = { ad_.ven, ad_.dev, ((uint32_t)ad_.sdev << 16) | ad_.sven, ad_.rev };
            return tt_poke_copy(propertyData, &id, sizeof id) ? S_OK : E_POINTER;
        }
        case DXCoreProp_KmdModelVersion: {
            uint32_t ver = 3100; /* KMT_DRIVERVERSION_WDDM_3_1 */
            return tt_poke_copy(propertyData, &ver, sizeof ver) ? S_OK : E_POINTER;
        }
        case DXCoreProp_ComputePreemptionGranularity:
        case DXCoreProp_GraphicsPreemptionGranularity: {
            uint16_t gran = 100; /* DMA_BUFFER_BOUNDARY */
            return tt_poke_copy(propertyData, &gran, sizeof gran) ? S_OK : E_POINTER;
        }
        case DXCoreProp_DedicatedAdapterMemory: {
            ULONGLONG v = ad_.vram_total;
            return tt_poke_copy(propertyData, &v, sizeof v) ? S_OK : E_POINTER;
        }
        case DXCoreProp_DedicatedSystemMemory: {
            ULONGLONG v = 0;
            return tt_poke_copy(propertyData, &v, sizeof v) ? S_OK : E_POINTER;
        }
        case DXCoreProp_SharedSystemMemory: {
            ULONGLONG v = ad_.shared_mem;
            return tt_poke_copy(propertyData, &v, sizeof v) ? S_OK : E_POINTER;
        }
        case DXCoreProp_AcgCompatible: {
            uint8_t b = 1;
            return tt_poke_copy(propertyData, &b, 1) ? S_OK : E_POINTER;
        }
        case DXCoreProp_IsHardware: {
            uint8_t b = dxcore_is_hardware(ad_) ? 1 : 0;
            return tt_poke_copy(propertyData, &b, 1) ? S_OK : E_POINTER;
        }
        case DXCoreProp_IsIntegrated: {
            uint8_t b = ad_.integrated ? 1 : 0;
            return tt_poke_copy(propertyData, &b, 1) ? S_OK : E_POINTER;
        }
        case DXCoreProp_IsDetachable: {
            uint8_t b = 0;
            return tt_poke_copy(propertyData, &b, 1) ? S_OK : E_POINTER;
        }
        case DXCoreProp_HardwareIDParts: {
            DXCoreHardwareIDParts parts = { ad_.ven, ad_.dev, ad_.sdev, ad_.sven, ad_.rev };
            return tt_poke_copy(propertyData, &parts, sizeof parts) ? S_OK : E_POINTER;
        }
        default:
            return DXGI_ERROR_INVALID_CALL;
        }
    }
    BOOL WINAPI IsQueryStateSupported(uint32_t state) override
    {
        return (state == DXCoreState_IsDriverUpdateInProgress || state == DXCoreState_AdapterMemoryBudget) ? TRUE : FALSE;
    }
    [[gnu::noinline]] static WINAPI uint64_t vram_used_ms(const tt_display_adapter *ad)
    {
        return tt_display_adapter_vram_used(*ad);
    }
    HRESULT WINAPI TT_NOSP QueryState(uint32_t state, size_t inputStateDetailsSize, const void *inputStateDetails,
                                      size_t outputBufferSize, void *outputBuffer) override
    {
        if (!outputBuffer) return E_POINTER;
        if (state == DXCoreState_IsDriverUpdateInProgress) {
            if (inputStateDetailsSize != 0 || inputStateDetails != nullptr) return E_INVALIDARG;
            if (outputBufferSize < sizeof(uint8_t)) return E_INVALIDARG;
            uint8_t v = 0;
            if (!tt_probe_poke_copy(outputBuffer, &v, 1)) return E_POINTER;
            return S_OK;
        }
        if (state == DXCoreState_AdapterMemoryBudget) {
            if (!inputStateDetails) return E_POINTER;
            if (inputStateDetailsSize < sizeof(DXCoreAdapterMemoryBudgetNodeSegmentGroup)) return E_INVALIDARG;
            if (outputBufferSize < sizeof(DXCoreAdapterMemoryBudget)) return E_INVALIDARG;
            DXCoreAdapterMemoryBudgetNodeSegmentGroup req;
            if (!tt_probe_peek_copy(&req, inputStateDetails, sizeof req)) return E_POINTER;
            if (req.nodeIndex != 0 || req.segmentGroup > 1) return E_INVALIDARG;

            DXCoreAdapterMemoryBudget out = {};
            if (req.segmentGroup == 0) {
                out.budget = ad_.vram_total;
                uint64_t used = vram_used_ms(&ad_);
                out.currentUsage = used < out.budget ? used : out.budget;
            } else {
                out.budget = ad_.shared_mem;
                out.currentUsage = 0;
            }
            out.availableForReservation = out.budget / 2;
            {
                tt::ScopedLock l(lock_);
                out.currentReservation = reservation_[req.segmentGroup];
            }
            if (!tt_probe_poke_copy(outputBuffer, &out, sizeof out)) return E_POINTER;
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
            if (!tt_mem_readable(inputStateDetails, sizeof(DXCoreAdapterMemoryBudgetNodeSegmentGroup)) ||
                !tt_mem_readable(inputData, sizeof(ULONGLONG)))
                return E_POINTER;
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
    HRESULT WINAPI TT_NOSP GetFactory(const GUID *riid, void **ppvFactory) override
    {
        GUID g{};
        if (!tt_com_qi_begin(riid, ppvFactory, &g)) return E_POINTER;
        return dxcore_factory_qi(&g, ppvFactory);
    }
};

/* ---- IDXCoreAdapterList ---- */

class DXCoreAdapterListImpl final : public dxcore_ifaces::IDXCoreAdapterList {
    friend class DXCoreAdapterFactoryImpl;
    LONG refs_ = 1;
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

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        GUID g; memcpy(&g, p, sizeof g);
        if (g == IID_IUnknown || g == IID_IDXCoreAdapterList) {
            AddRef();
            *out = static_cast<dxcore_ifaces::IDXCoreAdapterList *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 1) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return (ULONG)(cur - 1);
        }
        return dxcore_release_list(this);
    }
    HRESULT WINAPI TT_NOSP GetAdapter(uint32_t index, const GUID *riid, void **ppvAdapter) override
    {
        if (!ppvAdapter || !tt_mem_writable(ppvAdapter, sizeof(void *))) return E_POINTER;
        *ppvAdapter = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_POINTER;
        GUID g;
        memcpy(&g, riid, sizeof g);
        DXCoreAdapterImpl *ad = nullptr;
        {
            tt::ScopedLock l(lock_);
            if (index >= adapters_.size()) return E_INVALIDARG;
            ad = adapters_[index];
            ad->add_ref();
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
    HRESULT WINAPI TT_NOSP GetFactory(const GUID *riid, void **ppvFactory) override
    {
        GUID g{};
        if (!tt_com_qi_begin(riid, ppvFactory, &g)) return E_POINTER;
        return dxcore_factory_qi(&g, ppvFactory);
    }
    HRESULT WINAPI Sort(uint32_t numPreferences, const uint32_t *preferences) override
    {
        if (!numPreferences || !preferences) return E_INVALIDARG;
        if ((size_t)numPreferences > SIZE_MAX / sizeof(uint32_t) ||
            !tt_mem_readable(preferences, (size_t)numPreferences * sizeof(uint32_t)))
            return E_INVALIDARG;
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

        tt::SysvScopedLock l(lock_);
        std::stable_sort(adapters_.begin(), adapters_.end(), [&unique, nunique](const DXCoreAdapterImpl *a, const DXCoreAdapterImpl *b) {
            const tt_display_adapter &ai = a->info(), &bi = b->info();
            bool ahw = dxcore_is_hardware(ai), bhw = dxcore_is_hardware(bi);
            for (size_t i = 0; i < nunique; i++) {
                switch (unique[i]) {
                case DXCorePref_Hardware:
                    if (ahw != bhw) return ahw && !bhw;
                    break;
                case DXCorePref_MinimumPower:
                    if (ahw != bhw) return ahw && !bhw;
                    if (ai.integrated != bi.integrated) return ai.integrated && !bi.integrated;
                    if (ai.vram_total != bi.vram_total) return ai.vram_total < bi.vram_total;
                    break;
                case DXCorePref_HighPerformance:
                    if (ahw != bhw) return ahw && !bhw;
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

static inline uint64_t dxcore_luid_key(DWORD lo, LONG hi) noexcept
{
    return (static_cast<uint64_t>(static_cast<uint32_t>(hi)) << 32) | static_cast<uint64_t>(lo);
}

/* ---- IDXCoreAdapterFactory (immortal process singleton, matching Windows refcount & COM identity) ---- */

class DXCoreAdapterFactoryImpl final : public dxcore_ifaces::IDXCoreAdapterFactory {
    struct NotifEntry {
        tt::IUnknown *object;
        uint32_t type;
        void *callback;
        void *context;
        size_t obj_idx;
    };
    LONG refs_ = 0;
    /* Lock order: cache_lock_ -> notif_lock_. Never reverse; never delete objects while holding locks. */
    pthread_mutex_t cache_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t notif_lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<uint64_t, DXCoreAdapterImpl *> live_adapters_by_luid_;
    std::unordered_set<tt::IUnknown *> live_adapter_objs_;
    std::unordered_set<tt::IUnknown *> live_lists_;
    uint32_t next_cookie_ = 1;
    std::unordered_map<uint32_t, NotifEntry> notifs_by_cookie_;
    std::unordered_map<tt::IUnknown *, std::vector<uint32_t>> notifs_by_obj_;

    void detach_notifs_locked(tt::IUnknown *obj)
    {
        tt::SysvScopedLock nl(notif_lock_);
        auto oit = notifs_by_obj_.find(obj);
        if (oit == notifs_by_obj_.end()) return;
        for (uint32_t c : oit->second) notifs_by_cookie_.erase(c);
        notifs_by_obj_.erase(oit);
    }

    DXCoreAdapterImpl *get_or_create_adapter_locked(const tt_display_adapter &ad)
    {
        uint64_t lkey = dxcore_luid_key(ad.luid_low, ad.luid_high);
        auto it = live_adapters_by_luid_.find(lkey);
        if (it != live_adapters_by_luid_.end()) {
            it->second->AddRef();
            return it->second;
        }
        DXCoreAdapterImpl *obj = new (std::nothrow) DXCoreAdapterImpl(ad);
        if (!obj) return nullptr;
        size_t b1 = 0, b2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(live_adapters_by_luid_, &b1) ||
            !tt::hash_insert_probe_bytes(live_adapter_objs_, &b2) ||
            !tt::checked_add(b1, b2, &total) ||
            !tt::try_alloc_probe(total)) {
            delete obj;
            return nullptr;
        }
        /* Hold 1 ref for the factory's live_adapters cache + 1 ref for the caller (Windows dxcore parity). */
        obj->refs_ = 2;
        live_adapters_by_luid_.emplace(lkey, obj);
        live_adapter_objs_.insert(static_cast<tt::IUnknown *>(obj));
        return obj;
    }

public:
    ULONG release_adapter(DXCoreAdapterImpl *a)
    {
        bool destroy = false;
        ULONG rem = 0;
        {
            tt::SysvScopedLock cl(cache_lock_);
            LONG cur = __atomic_load_n(&a->refs_, __ATOMIC_ACQUIRE);
            while (cur > 0) {
                /* If factory has no external refs and this drops the last non-cache ref (2 -> 1), drop cache ref too. */
                LONG next = (cur == 2 && __atomic_load_n(&refs_, __ATOMIC_ACQUIRE) == 0) ? 0 : (cur - 1);
                if (__atomic_compare_exchange_n(&a->refs_, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    if (next == 0) {
                        const tt_display_adapter &info = a->info();
                        auto lit = live_adapters_by_luid_.find(dxcore_luid_key(info.luid_low, info.luid_high));
                        if (lit != live_adapters_by_luid_.end() && lit->second == a)
                            live_adapters_by_luid_.erase(lit);
                        live_adapter_objs_.erase(static_cast<tt::IUnknown *>(a));
                        detach_notifs_locked(static_cast<tt::IUnknown *>(a));
                        destroy = true;
                    } else {
                        rem = (ULONG)next;
                    }
                    break;
                }
            }
        }
        if (destroy) delete a;
        return rem;
    }

    ULONG release_list(DXCoreAdapterListImpl *list)
    {
        bool destroy = false;
        ULONG rem = 0;
        {
            tt::SysvScopedLock cl(cache_lock_);
            LONG cur = __atomic_load_n(&list->refs_, __ATOMIC_ACQUIRE);
            while (cur > 0) {
                if (__atomic_compare_exchange_n(&list->refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    if (cur == 1) {
                        live_lists_.erase(static_cast<tt::IUnknown *>(list));
                        detach_notifs_locked(static_cast<tt::IUnknown *>(list));
                        destroy = true;
                    } else {
                        rem = (ULONG)(cur - 1);
                    }
                    break;
                }
            }
        }
        if (destroy) delete list;
        return rem;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IDXCoreAdapterFactory) {
            AddRef();
            void *res = static_cast<dxcore_ifaces::IDXCoreAdapterFactory *>(this);
            if (!tt_probe_poke_copy(out, &res, sizeof(res))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI release_last_cold(DXCoreAdapterFactoryImpl *self)
    {
        std::vector<DXCoreAdapterImpl *> doomed;
        {
            tt::SysvScopedLock cl(self->cache_lock_);
            if (__atomic_load_n(&self->refs_, __ATOMIC_ACQUIRE) == 0) {
                for (auto it = self->live_adapters_by_luid_.begin(); it != self->live_adapters_by_luid_.end(); ) {
                    DXCoreAdapterImpl *a = it->second;
                    LONG ac = 1;
                    if (tt::try_vec_grow(doomed, doomed.size() + 1) &&
                        __atomic_compare_exchange_n(&a->refs_, &ac, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                        self->live_adapter_objs_.erase(static_cast<tt::IUnknown *>(a));
                        self->detach_notifs_locked(static_cast<tt::IUnknown *>(a));
                        doomed.push_back(a);
                        it = self->live_adapters_by_luid_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }
        for (DXCoreAdapterImpl *a : doomed) delete a;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                ULONG rem = (ULONG)(cur - 1);
                if (__builtin_expect(rem == 0, 0)) release_last_cold(this);
                return rem;
            }
        }
        return 0;
    }
    HRESULT WINAPI CreateAdapterList(uint32_t numAttributes, const GUID *filterAttributes,
                                     const GUID *riid, void **ppvAdapterList) override
    {
        if (!ppvAdapterList || !tt_mem_writable(ppvAdapterList, sizeof(void *))) return E_POINTER;
        *ppvAdapterList = nullptr;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_POINTER;
        if (!numAttributes || !filterAttributes) return E_INVALIDARG;
        if ((size_t)numAttributes > SIZE_MAX / sizeof(GUID) ||
            !tt_mem_readable(filterAttributes, (size_t)numAttributes * sizeof(GUID)))
            return E_INVALIDARG;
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
            if (!tt::try_vec_grow(list_adapters, sys_adapters.size())) return E_OUTOFMEMORY;
            bool oom = false;
            {
                tt::SysvScopedLock cl(cache_lock_);
                for (const auto &ad : sys_adapters) {
                    DXCoreAdapterImpl *obj = get_or_create_adapter_locked(ad);
                    if (!obj) { oom = true; break; }
                    list_adapters.push_back(obj);
                }
            }
            if (oom) {
                for (DXCoreAdapterImpl *a : list_adapters) a->Release();
                return E_OUTOFMEMORY;
            }
        }
        DXCoreAdapterListImpl *list = new (std::nothrow) DXCoreAdapterListImpl(std::move(list_adapters));
        if (!list) {
            for (DXCoreAdapterImpl *a : list_adapters) a->Release();
            return E_OUTOFMEMORY;
        }
        bool list_inserted = false;
        {
            tt::SysvScopedLock cl(cache_lock_);
            if (tt::try_hash_insert_probe(live_lists_)) {
                live_lists_.insert(static_cast<tt::IUnknown *>(list));
                list_inserted = true;
            }
        }
        if (!list_inserted) {
            delete list;
            return E_OUTOFMEMORY;
        }
        void *out_list = static_cast<dxcore_ifaces::IDXCoreAdapterList *>(list);
        if (!tt_probe_poke_copy(ppvAdapterList, &out_list, sizeof out_list)) {
            list->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT get_adapter_by_luid_slow(DXCoreAdapterFactoryImpl *self, DXCoreLuid luid, bool iid_ok, DXCoreAdapterImpl **out)
    {
        *out = nullptr;
        std::vector<tt_display_adapter> sys_adapters;
        tt_display_adapters(sys_adapters);
        for (const auto &ad : sys_adapters) {
            if (ad.luid_low == luid.LowPart && ad.luid_high == luid.HighPart) {
                if (!iid_ok) return E_NOINTERFACE;
                DXCoreAdapterImpl *found = nullptr;
                {
                    tt::SysvScopedLock cl(self->cache_lock_);
                    found = self->get_or_create_adapter_locked(ad);
                }
                if (!found) return E_OUTOFMEMORY;
                *out = found;
                return S_OK;
            }
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetAdapterByLuid(const DXCoreLuid *adapterLUID, const GUID *riid, void **ppvAdapter) override
    {
        if (!ppvAdapter || !tt_mem_writable(ppvAdapter, sizeof(void *)) || !tt_poke_zero(ppvAdapter, sizeof(*ppvAdapter))) return E_POINTER;
        GUID g;
        if (!riid || !tt_probe_peek_copy(&g, riid, sizeof g)) return E_POINTER;
        DXCoreLuid luid;
        if (!adapterLUID || !tt_probe_peek_copy(&luid, adapterLUID, sizeof luid)) return E_INVALIDARG;
        bool iid_ok = (g == IID_IUnknown) || (g == IID_IDXCoreAdapter);

        DXCoreAdapterImpl *found = nullptr;
        /* Fast path: preserve COM identity if an instance for this LUID is already live */
        {
            tt::ScopedLock cl(cache_lock_);
            auto it = live_adapters_by_luid_.find(dxcore_luid_key(luid.LowPart, luid.HighPart));
            if (it != live_adapters_by_luid_.end()) {
                if (!iid_ok) return E_NOINTERFACE;
                it->second->add_ref();
                found = it->second;
            }
        }

        if (__builtin_expect(!found, 0)) {
            HRESULT hr = get_adapter_by_luid_slow(this, luid, iid_ok, &found);
            if (hr != S_OK) return hr;
        }
        void *iface = static_cast<dxcore_ifaces::IDXCoreAdapter *>(found);
        if (!tt_probe_poke_copy(ppvAdapter, &iface, sizeof iface)) {
            found->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    BOOL WINAPI IsNotificationTypeSupported(uint32_t notificationType) override
    {
        return notificationType <= DXCoreNotif_AdapterHardwareContentProtectionTeardown ? TRUE : FALSE;
    }
    HRESULT WINAPI RegisterEventNotification(tt::IUnknown *dxCoreObject, uint32_t notificationType,
                                             void *callbackFunction, void *callbackContext,
                                             uint32_t *eventCookie) override
    {
        if (!eventCookie || !tt_mem_writable(eventCookie, sizeof(uint32_t))) return E_POINTER;
        uint32_t zero = 0;
        memcpy(eventCookie, &zero, sizeof zero);
        if (!callbackFunction) return E_POINTER;
        if (!dxCoreObject) return E_INVALIDARG;
        if (notificationType > DXCoreNotif_AdapterHardwareContentProtectionTeardown)
            return DXGI_ERROR_INVALID_CALL;

        uint32_t cookie = 0;
        {
            tt::SysvScopedLock cl(cache_lock_);
            /* AdapterListStale applies to IDXCoreAdapterList; other notifications apply to IDXCoreAdapter. */
            bool owned = (notificationType == DXCoreNotif_AdapterListStale)
                ? (live_lists_.find(dxCoreObject) != live_lists_.end())
                : (live_adapter_objs_.find(dxCoreObject) != live_adapter_objs_.end());
            if (!owned) return E_INVALIDARG;

            tt::SysvScopedLock nl(notif_lock_);
            for (size_t tries = 0; tries <= notifs_by_cookie_.size() + 1; tries++) {
                uint32_t c = next_cookie_++;
                if (!c) c = next_cookie_++;
                if (notifs_by_cookie_.find(c) == notifs_by_cookie_.end()) { cookie = c; break; }
            }
            if (!cookie) return E_OUTOFMEMORY;
            auto oit = notifs_by_obj_.find(dxCoreObject);
            size_t oidx = 0;
            if (oit == notifs_by_obj_.end()) {
                std::vector<uint32_t> nv;
                if (!tt::try_vec_grow(nv, 1)) return E_OUTOFMEMORY;
                nv.push_back(cookie);
                size_t b1 = 0, b2 = 0, total = 0;
                if (!tt::hash_insert_probe_bytes(notifs_by_cookie_, &b1) ||
                    !tt::hash_insert_probe_bytes(notifs_by_obj_, &b2) ||
                    !tt::checked_add(b1, b2, &total) ||
                    !tt::try_alloc_probe(total))
                    return E_OUTOFMEMORY;
                notifs_by_obj_.emplace(dxCoreObject, std::move(nv));
            } else {
                size_t next_v = 0;
                if (!tt::checked_add(oit->second.size(), (size_t)1u, &next_v) ||
                    !tt::try_vec_grow(oit->second, next_v) ||
                    !tt::try_hash_insert_probe(notifs_by_cookie_))
                    return E_OUTOFMEMORY;
                oidx = oit->second.size();
                oit->second.push_back(cookie);
            }
            notifs_by_cookie_.emplace(cookie, NotifEntry{ dxCoreObject, notificationType, callbackFunction, callbackContext, oidx });
        }
        memcpy(eventCookie, &cookie, sizeof cookie);
        return S_OK;
    }
    HRESULT WINAPI UnregisterEventNotification(uint32_t eventCookie) override
    {
        if (!eventCookie) return E_INVALIDARG;
        tt::SysvScopedLock l(notif_lock_);
        auto it = notifs_by_cookie_.find(eventCookie);
        if (it == notifs_by_cookie_.end()) return E_INVALIDARG;
        tt::IUnknown *obj = it->second.object;
        size_t oidx = it->second.obj_idx;
        notifs_by_cookie_.erase(it);
        auto oit = notifs_by_obj_.find(obj);
        if (oit != notifs_by_obj_.end()) {
            auto &v = oit->second;
            size_t last = v.size() - 1;
            if (oidx != last) {
                uint32_t moved = v[last];
                v[oidx] = moved;
                auto mit = notifs_by_cookie_.find(moved);
                if (mit != notifs_by_cookie_.end()) mit->second.obj_idx = oidx;
            }
            v.pop_back();
            if (v.empty()) notifs_by_obj_.erase(oit);
        }
        return S_OK;
    }
};

static pthread_once_t g_dxcore_once = PTHREAD_ONCE_INIT;
static DXCoreAdapterFactoryImpl *g_dxcore_factory = nullptr;
static void dxcore_init_factory()
{
    __atomic_store_n(&g_dxcore_factory, new (std::nothrow) DXCoreAdapterFactoryImpl(), __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static WINAPI DXCoreAdapterFactoryImpl *dxcore_factory_slow()
{
    pthread_once(&g_dxcore_once, dxcore_init_factory);
    return __atomic_load_n(&g_dxcore_factory, __ATOMIC_ACQUIRE);
}
static inline DXCoreAdapterFactoryImpl *dxcore_factory()
{
    DXCoreAdapterFactoryImpl *f = __atomic_load_n(&g_dxcore_factory, __ATOMIC_ACQUIRE);
    return __builtin_expect(f != nullptr, 1) ? f : dxcore_factory_slow();
}

[[gnu::noinline]] static WINAPI HRESULT dxcore_factory_qi(const GUID *piid, void **out)
{
    auto *f = dxcore_factory();
    return f ? f->QueryInterface(*piid, out) : E_OUTOFMEMORY;
}

static WINAPI __attribute__((noinline, cold)) ULONG dxcore_release_adapter(DXCoreAdapterImpl *a)
{
    auto *f = dxcore_factory();
    return f ? f->release_adapter(a) : 0;
}

static WINAPI __attribute__((noinline, cold)) ULONG dxcore_release_list(DXCoreAdapterListImpl *l)
{
    auto *f = dxcore_factory();
    return f ? f->release_list(l) : 0;
}

static WINAPI TT_NOSP HRESULT tt_DXCoreCreateAdapterFactory(const GUID *riid, void **ppvFactory)
{
    if (!ppvFactory || !tt_mem_writable(ppvFactory, sizeof(void *))) return E_POINTER;
    *ppvFactory = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_POINTER;
    GUID g;
    memcpy(&g, riid, sizeof g);
    auto *f = dxcore_factory();
    return f ? f->QueryInterface(g, ppvFactory) : E_OUTOFMEMORY;
}

TT_EXPORTS("dxcore", dxcore, TT_X(DXCoreCreateAdapterFactory))
