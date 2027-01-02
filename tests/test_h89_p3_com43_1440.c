/* Regression test for Bug Hunt 89 P3 COM43 (H84-AV-12 Wave 43 + H87-PRF-06):
 * Fault-safe COM out-parameter clears & publishes, guest input reads, multi-out
 * non-clobber, off-lock rollback (pending buffers, spatial dynamic slots, refcounts),
 * zero uninitialized PROPVARIANT padding leaks, happy-path round-trips, and
 * x64 XMM6-15 preservation across src/audio.cpp (MMDevAPI / WASAPI / Spatial Audio /
 * Device Topology).
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <mmreg.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <spatialaudioclient.h>
#include <functiondiscoverykeys_devpkey.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks;
static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __attribute__((noinline)) void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    void (*volatile call_fn)(void) = fn;
    load_xmm_canary(saved);
    call_fn();
    CHECK(check_xmm_canary(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_with_xmm_guard(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

#define NULL_REF_HR ((HRESULT)0x800706F4)

/* Local COM definitions for interfaces forward-declared or missing in mingw-w64 */
DEFINE_GUID(kIID_IAudioMeterInformation, 0xc02216f6, 0x8c67, 0x4b5b, 0x9d, 0x00, 0xd0, 0x08, 0xe7, 0x3e, 0x00, 0x64);
typedef struct MeterIface MeterIface;
struct MeterIface {
    const struct {
        HRESULT (WINAPI *QueryInterface)(MeterIface *, REFIID, void **);
        ULONG (WINAPI *AddRef)(MeterIface *);
        ULONG (WINAPI *Release)(MeterIface *);
        HRESULT (WINAPI *GetPeakValue)(MeterIface *, float *);
        HRESULT (WINAPI *GetMeteringChannelCount)(MeterIface *, UINT *);
        HRESULT (WINAPI *GetChannelsPeakValues)(MeterIface *, UINT32, float *);
        HRESULT (WINAPI *QueryHardwareSupport)(MeterIface *, DWORD *);
    } *lpVtbl;
};

DEFINE_GUID(kIID_IDeviceTopology, 0x2A07407E, 0x6497, 0x4A18, 0x97, 0x87, 0x32, 0xF7, 0x9B, 0xD0, 0xD9, 0x8F);
DEFINE_GUID(kIID_IConnector,      0x9C2C4058, 0x23F5, 0x41DE, 0x87, 0x7A, 0xDF, 0x3A, 0xF2, 0x36, 0xA0, 0x9E);
DEFINE_GUID(kIID_IPart,           0xAE2DE0E4, 0x5BCA, 0x4F2D, 0xAA, 0x46, 0x5D, 0x13, 0xF8, 0xFD, 0xB3, 0xA9);
DEFINE_GUID(kIID_IMMDeviceActivator, 0x3B0D0EA4, 0xD0A9, 0x4B0E, 0x93, 0x5B, 0x09, 0x51, 0x67, 0x46, 0xFA, 0xC0);

typedef struct ConnectorIface ConnectorIface;
typedef struct PartIface PartIface;
typedef struct TopologyIface TopologyIface;

struct ConnectorIface {
    const struct {
        HRESULT (WINAPI *QueryInterface)(ConnectorIface *, REFIID, void **);
        ULONG (WINAPI *AddRef)(ConnectorIface *);
        ULONG (WINAPI *Release)(ConnectorIface *);
        HRESULT (WINAPI *GetType)(ConnectorIface *, int *);
        HRESULT (WINAPI *GetDataFlow)(ConnectorIface *, int *);
        HRESULT (WINAPI *ConnectTo)(ConnectorIface *, ConnectorIface *);
        HRESULT (WINAPI *Disconnect)(ConnectorIface *);
        HRESULT (WINAPI *IsConnected)(ConnectorIface *, BOOL *);
        HRESULT (WINAPI *GetConnectedTo)(ConnectorIface *, ConnectorIface **);
        HRESULT (WINAPI *GetConnectorIdConnectedTo)(ConnectorIface *, LPWSTR *);
        HRESULT (WINAPI *GetDeviceIdConnectedTo)(ConnectorIface *, LPWSTR *);
    } *lpVtbl;
};

struct PartIface {
    const struct {
        HRESULT (WINAPI *QueryInterface)(PartIface *, REFIID, void **);
        ULONG (WINAPI *AddRef)(PartIface *);
        ULONG (WINAPI *Release)(PartIface *);
        HRESULT (WINAPI *GetName)(PartIface *, LPWSTR *);
        HRESULT (WINAPI *GetLocalId)(PartIface *, UINT *);
        HRESULT (WINAPI *GetGlobalId)(PartIface *, LPWSTR *);
        HRESULT (WINAPI *GetPartType)(PartIface *, int *);
        HRESULT (WINAPI *GetSubType)(PartIface *, GUID *);
        HRESULT (WINAPI *GetControlInterfaceCount)(PartIface *, UINT *);
        HRESULT (WINAPI *GetControlInterface)(PartIface *, UINT, IUnknown **);
        HRESULT (WINAPI *EnumPartsIncoming)(PartIface *, IUnknown **);
        HRESULT (WINAPI *EnumPartsOutgoing)(PartIface *, IUnknown **);
        HRESULT (WINAPI *GetTopologyObject)(PartIface *, TopologyIface **);
        HRESULT (WINAPI *Activate)(PartIface *, DWORD, REFIID, void **);
        HRESULT (WINAPI *RegisterControlChangeCallback)(PartIface *, REFIID, IUnknown *);
        HRESULT (WINAPI *UnregisterControlChangeCallback)(PartIface *, IUnknown *);
    } *lpVtbl;
};

struct TopologyIface {
    const struct {
        HRESULT (WINAPI *QueryInterface)(TopologyIface *, REFIID, void **);
        ULONG (WINAPI *AddRef)(TopologyIface *);
        ULONG (WINAPI *Release)(TopologyIface *);
        HRESULT (WINAPI *GetConnectorCount)(TopologyIface *, UINT *);
        HRESULT (WINAPI *GetConnector)(TopologyIface *, UINT, ConnectorIface **);
        HRESULT (WINAPI *GetSubunitCount)(TopologyIface *, UINT *);
        HRESULT (WINAPI *GetSubunit)(TopologyIface *, UINT, IUnknown **);
        HRESULT (WINAPI *GetPartById)(TopologyIface *, UINT, PartIface **);
        HRESULT (WINAPI *GetDeviceId)(TopologyIface *, LPWSTR *);
        HRESULT (WINAPI *GetSignalPath)(TopologyIface *, PartIface *, PartIface *, BOOL, IUnknown **);
    } *lpVtbl;
};

typedef struct ActivatorIface ActivatorIface;
struct ActivatorIface {
    const struct {
        HRESULT (WINAPI *QueryInterface)(ActivatorIface *, REFIID, void **);
        ULONG (WINAPI *AddRef)(ActivatorIface *);
        ULONG (WINAPI *Release)(ActivatorIface *);
        HRESULT (WINAPI *Activate)(ActivatorIface *, REFIID, IMMDevice *, PROPVARIANT *, void **);
    } *lpVtbl;
};

/* ================================================================== 1. Enumerator, Device, Collection, PropertyStore */

static void test_enum_device_propstore(void)
{
    IMMDeviceEnumerator *en = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en,
          "CoCreateInstance(MMDeviceEnumerator)");
    if (!en) return;

    /* QI fault safety (NULL/RO/NA out, NULL/NA iid, FTM path) */
    void *dummy = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IMMDeviceEnumerator_QueryInterface(en, &IID_IMMDeviceEnumerator, NULL) == E_POINTER, "Enum QI NULL out");
    CHECK(IMMDeviceEnumerator_QueryInterface(en, &IID_IMMDeviceEnumerator, (void **)g_ro_page) == E_POINTER, "Enum QI RO out");
    CHECK(IMMDeviceEnumerator_QueryInterface(en, &IID_IMMDeviceEnumerator, (void **)g_na_page) == E_POINTER, "Enum QI NA out");
    CHECK(IMMDeviceEnumerator_QueryInterface(en, (REFIID)NULL, &dummy) == E_POINTER && dummy == NULL, "Enum QI NULL iid");
    dummy = (void *)(uintptr_t)0xdeadbeef;
    CHECK(IMMDeviceEnumerator_QueryInterface(en, (REFIID)g_na_page, &dummy) == E_POINTER && dummy == NULL, "Enum QI NA iid");

    /* EnumAudioEndpoints / GetDefaultAudioEndpoint / GetDevice bad pointers */
    CHECK(IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, NULL) == E_POINTER, "Enum NULL");
    CHECK(IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, (IMMDeviceCollection **)g_ro_page) == E_POINTER, "Enum RO");
    CHECK(IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, (IMMDeviceCollection **)g_na_page) == E_POINTER, "Enum NA");
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, NULL) == E_POINTER, "GetDef NULL");
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, (IMMDevice **)g_ro_page) == E_POINTER, "GetDef RO");
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, (IMMDevice **)g_na_page) == E_POINTER, "GetDef NA");
    IMMDevice *dev = (IMMDevice *)(uintptr_t)0xdeadbeef;
    CHECK(IMMDeviceEnumerator_GetDevice(en, NULL, &dev) == E_POINTER, "GetDevice NULL id");
    CHECK(IMMDeviceEnumerator_GetDevice(en, (LPCWSTR)g_na_page, &dev) == E_POINTER && dev == NULL, "GetDevice NA id");
    CHECK(IMMDeviceEnumerator_GetDevice(en, L"bad", (IMMDevice **)g_ro_page) == E_POINTER, "GetDevice RO out");

    IMMDeviceCollection *col = NULL;
    CHECK(IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &col) == S_OK && col, "EnumAudioEndpoints OK");
    if (col) {
        UINT cnt = 0;
        CHECK(IMMDeviceCollection_GetCount(col, NULL) == E_POINTER, "Col GetCount NULL");
        CHECK(IMMDeviceCollection_GetCount(col, (UINT *)g_ro_page) == E_POINTER, "Col GetCount RO");
        CHECK(IMMDeviceCollection_GetCount(col, (UINT *)g_na_page) == E_POINTER, "Col GetCount NA");
        CHECK(IMMDeviceCollection_GetCount(col, &cnt) == S_OK && cnt >= 1, "Col GetCount OK (%u)", cnt);
        CHECK(IMMDeviceCollection_Item(col, 0, NULL) == E_POINTER, "Col Item NULL");
        CHECK(IMMDeviceCollection_Item(col, 0, (IMMDevice **)g_ro_page) == E_POINTER, "Col Item RO");
        CHECK(IMMDeviceCollection_Item(col, 0, (IMMDevice **)g_na_page) == E_POINTER, "Col Item NA");
        IMMDevice *d0 = (IMMDevice *)(uintptr_t)0xdeadbeef;
        CHECK(IMMDeviceCollection_Item(col, 999, &d0) == E_INVALIDARG && d0 == NULL, "Col Item OOB clears *out");
        CHECK(IMMDeviceCollection_Item(col, 0, &d0) == S_OK && d0, "Col Item(0) OK");
        if (d0) IMMDevice_Release(d0);
        IMMDeviceCollection_Release(col);
    }

    dev = NULL;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev, "GetDefaultAudioEndpoint OK");
    if (dev) {
        ULONG r0 = com_refcount((IUnknown *)dev);
        CHECK(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)g_ro_page) == E_POINTER, "Dev QI RO");
        CHECK(IMMDevice_QueryInterface(dev, (REFIID)g_na_page, &dummy) == E_POINTER, "Dev QI NA iid");
        CHECK(com_refcount((IUnknown *)dev) == r0, "Dev refcount preserved after QI fault");

        IMMEndpoint *ep = NULL;
        CHECK(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)&ep) == S_OK && ep, "QI IMMEndpoint");
        if (ep) {
            EDataFlow df = (EDataFlow)-1;
            CHECK(IMMEndpoint_GetDataFlow(ep, NULL) == E_POINTER, "Endpoint GetDataFlow NULL");
            CHECK(IMMEndpoint_GetDataFlow(ep, (EDataFlow *)g_ro_page) == E_POINTER, "Endpoint GetDataFlow RO");
            CHECK(IMMEndpoint_GetDataFlow(ep, (EDataFlow *)g_na_page) == E_POINTER, "Endpoint GetDataFlow NA");
            CHECK(IMMEndpoint_GetDataFlow(ep, &df) == S_OK && df == eRender, "Endpoint GetDataFlow OK");
            IMMEndpoint_Release(ep);
        }

        ActivatorIface *act = NULL;
        CHECK(IMMDevice_QueryInterface(dev, &kIID_IMMDeviceActivator, (void **)&act) == S_OK && act, "QI IMMDeviceActivator");
        if (act) {
            void *out = (void *)(uintptr_t)0xdeadbeef;
            CHECK(act->lpVtbl->Activate(act, &IID_IAudioClient, dev, NULL, (void **)g_ro_page) == E_POINTER, "Activator RO out");
            CHECK(act->lpVtbl->Activate(act, (REFIID)g_na_page, dev, NULL, &out) == E_POINTER && out == NULL, "Activator NA iid");
            out = (void *)(uintptr_t)0xdeadbeef;
            CHECK(act->lpVtbl->Activate(act, &IID_IAudioClient, NULL, NULL, &out) == E_POINTER && out == NULL, "Activator NULL dev");
            CHECK(act->lpVtbl->Activate(act, &IID_IAudioClient, (IMMDevice *)g_na_page, NULL, &out) == E_POINTER, "Activator NA dev");
            CHECK(act->lpVtbl->Activate(act, &IID_IAudioClient, dev, NULL, &out) == S_OK && out, "Activator OK");
            if (out) IUnknown_Release((IUnknown *)out);
            act->lpVtbl->Release(act);
        }

        CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)g_ro_page) == E_POINTER, "Dev Activate RO");
        CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)g_na_page) == E_POINTER, "Dev Activate NA");
        CHECK(IMMDevice_GetId(dev, NULL) == E_POINTER, "Dev GetId NULL");
        CHECK(IMMDevice_GetId(dev, (LPWSTR *)g_ro_page) == E_POINTER, "Dev GetId RO");
        CHECK(IMMDevice_GetState(dev, NULL) == E_POINTER, "Dev GetState NULL");
        CHECK(IMMDevice_GetState(dev, (DWORD *)g_ro_page) == E_POINTER, "Dev GetState RO");
        CHECK(IMMDevice_GetState(dev, (DWORD *)g_na_page) == E_POINTER, "Dev GetState NA");
        DWORD st = 0;
        CHECK(IMMDevice_GetState(dev, &st) == S_OK && st == DEVICE_STATE_ACTIVE, "Dev GetState OK");

        /* OpenPropertyStore: invalid access leaves *out untouched, bad out returns E_POINTER */
        IPropertyStore *ps = (IPropertyStore *)(uintptr_t)0x12345678;
        CHECK(IMMDevice_OpenPropertyStore(dev, 99, &ps) == E_INVALIDARG && ps == (IPropertyStore *)(uintptr_t)0x12345678,
              "OpenPropertyStore bad access preserves *out");
        CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, NULL) == E_POINTER, "OpenPropertyStore NULL");
        CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, (IPropertyStore **)g_ro_page) == E_POINTER, "OpenPropertyStore RO");
        ps = NULL;
        CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps) == S_OK && ps, "OpenPropertyStore OK");
        if (ps) {
            DWORD pc = 0;
            PROPERTYKEY pk;
            CHECK(IPropertyStore_GetCount(ps, NULL) == E_POINTER, "PS GetCount NULL");
            CHECK(IPropertyStore_GetCount(ps, (DWORD *)g_ro_page) == E_POINTER, "PS GetCount RO");
            CHECK(IPropertyStore_GetCount(ps, (DWORD *)g_na_page) == E_POINTER, "PS GetCount NA");
            CHECK(IPropertyStore_GetCount(ps, &pc) == S_OK && pc > 0, "PS GetCount OK (%lu)", (unsigned long)pc);
            CHECK(IPropertyStore_GetAt(ps, 0, NULL) == E_POINTER, "PS GetAt NULL");
            CHECK(IPropertyStore_GetAt(ps, 0, (PROPERTYKEY *)g_ro_page) == E_POINTER, "PS GetAt RO");
            CHECK(IPropertyStore_GetAt(ps, 0, (PROPERTYKEY *)g_na_page) == E_POINTER, "PS GetAt NA");
            CHECK(IPropertyStore_GetAt(ps, 0, &pk) == S_OK, "PS GetAt(0) OK");
            CHECK(IPropertyStore_GetValue(ps, (const PROPERTYKEY *)g_na_page, (PROPVARIANT *)g_ro_page) == E_POINTER, "PS GetValue bad");
            CHECK(IPropertyStore_GetValue(ps, &pk, (PROPVARIANT *)g_ro_page) == E_POINTER, "PS GetValue RO out");

            /* Verify zero uninitialized padding bytes in PROPVARIANT for VT_UI4 & VT_BLOB */
            PROPVARIANT pv;
            memset(&pv, 0xCC, sizeof pv);
            CHECK(IPropertyStore_GetValue(ps, &PKEY_AudioEndpoint_FormFactor, &pv) == S_OK && pv.vt == VT_UI4, "PS FormFactor");
            CHECK(pv.wReserved1 == 0 && pv.wReserved2 == 0 && pv.wReserved3 == 0, "PS FormFactor reserved zeroed");
            if (sizeof(PROPVARIANT) == 24) {
                const uint8_t *b = (const uint8_t *)&pv;
                int nz = 0;
                for (size_t i = 12; i < 24; i++) if (b[i] != 0) nz++;
                CHECK(nz == 0, "PS FormFactor upper padding zeroed (%d non-zero)", nz);
            }
            memset(&pv, 0xCC, sizeof pv);
            CHECK(IPropertyStore_GetValue(ps, &PKEY_AudioEngine_DeviceFormat, &pv) == S_OK && pv.vt == VT_BLOB, "PS DeviceFormat");
            if (sizeof(PROPVARIANT) == 24) {
                const uint8_t *b = (const uint8_t *)&pv;
                CHECK(b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0, "PS VT_BLOB internal padding zeroed");
            }
            CoTaskMemFree(pv.blob.pBlobData);
            IPropertyStore_Release(ps);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
    check_ro_untouched("test_enum_device_propstore");
}

/* ================================================================== 2. WASAPI Client / Render / Capture / Clock / Volumes / Meter */

static void test_wasapi_and_volumes(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en, "enum");
    if (!en) return;
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) == S_OK && dev, "def render");
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    IAudioClient *ac = NULL;
    IAudioClient2 *ac2 = NULL;
    IAudioClient3 *ac3 = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac, "Activate IAudioClient");
    CHECK(IAudioClient_QueryInterface(ac, &IID_IAudioClient2, (void **)&ac2) == S_OK && ac2, "QI IAudioClient2");
    CHECK(IAudioClient_QueryInterface(ac, &IID_IAudioClient3, (void **)&ac3) == S_OK && ac3, "QI IAudioClient3");
    if (!ac || !ac2 || !ac3) goto done_dev;

    /* Bad pointers on GetMixFormat, IsFormatSupported, GetDevicePeriod, GetBufferSizeLimits, GetCurrentSharedModeEnginePeriod */
    CHECK(IAudioClient_GetMixFormat(ac, NULL) == E_POINTER, "GetMixFormat NULL");
    CHECK(IAudioClient_GetMixFormat(ac, (WAVEFORMATEX **)g_ro_page) == E_POINTER, "GetMixFormat RO");
    CHECK(IAudioClient_GetMixFormat(ac, (WAVEFORMATEX **)g_na_page) == E_POINTER, "GetMixFormat NA");

    WAVEFORMATEX *mix = NULL;
    CHECK(IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix, "GetMixFormat OK");
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, mix, (WAVEFORMATEX **)g_ro_page) == E_POINTER, "IsFormatSupported RO closest");
    CHECK(IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, (const WAVEFORMATEX *)g_na_page, &mix) == E_POINTER && mix == NULL,
          "IsFormatSupported NA wf clears closest");
    CHECK(IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix, "GetMixFormat OK 2");

    /* GetDevicePeriod multi-out non-clobber */
    REFERENCE_TIME t1 = 0x1122334455667788LL, t2 = 0x2233445566778899LL;
    CHECK(IAudioClient_GetDevicePeriod(ac, &t1, (REFERENCE_TIME *)g_ro_page) == E_POINTER && t1 == 0x1122334455667788LL,
          "GetDevicePeriod non-clobber t1");
    CHECK(IAudioClient_GetDevicePeriod(ac, (REFERENCE_TIME *)g_na_page, &t2) == E_POINTER && t2 == 0x2233445566778899LL,
          "GetDevicePeriod non-clobber t2");

    /* GetBufferSizeLimits: bad wf + multi-out non-clobber */
    CHECK(IAudioClient2_GetBufferSizeLimits(ac2, NULL, FALSE, &t1, &t2) == E_POINTER && t1 == 0x1122334455667788LL,
          "GetBufferSizeLimits NULL wf");
    CHECK(IAudioClient2_GetBufferSizeLimits(ac2, (const WAVEFORMATEX *)g_na_page, FALSE, &t1, &t2) == E_POINTER,
          "GetBufferSizeLimits NA wf");
    CHECK(IAudioClient2_GetBufferSizeLimits(ac2, mix, FALSE, &t1, (REFERENCE_TIME *)g_ro_page) == E_POINTER && t1 == 0x1122334455667788LL,
          "GetBufferSizeLimits non-clobber min");
    CHECK(IAudioClient2_GetBufferSizeLimits(ac2, mix, FALSE, &t1, &t2) == S_OK && t1 > 0 && t2 >= t1, "GetBufferSizeLimits OK");

    /* GetCurrentSharedModeEnginePeriod multi-out non-clobber */
    WAVEFORMATEX *cur_wf = (WAVEFORMATEX *)(uintptr_t)0xdeadbeef;
    UINT32 cur_p = 0xCAFEBABE;
    CHECK(IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, &cur_wf, (UINT32 *)g_ro_page) == E_POINTER && cur_wf == (WAVEFORMATEX *)(uintptr_t)0xdeadbeef,
          "GetCurrentSharedModeEnginePeriod non-clobber wf");
    CHECK(IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, (WAVEFORMATEX **)g_na_page, &cur_p) == E_POINTER && cur_p == 0xCAFEBABE,
          "GetCurrentSharedModeEnginePeriod non-clobber period");
    CHECK(IAudioClient3_GetCurrentSharedModeEnginePeriod(ac3, &cur_wf, &cur_p) == S_OK && cur_wf && cur_p > 0, "GetCurrentSharedModeEnginePeriod OK");
    if (cur_wf) CoTaskMemFree(cur_wf);

    CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_RATEADJUST, 2000000, 0, mix, NULL) == S_OK, "Initialize render");
    CHECK(IAudioClient_GetBufferSize(ac, (UINT32 *)g_ro_page) == E_POINTER, "GetBufferSize RO");
    CHECK(IAudioClient_GetCurrentPadding(ac, (UINT32 *)g_ro_page) == E_POINTER, "GetCurrentPadding RO");
    CHECK(IAudioClient_GetStreamLatency(ac, (REFERENCE_TIME *)g_ro_page) == E_POINTER, "GetStreamLatency RO");

    /* GetService bad out / bad iid + refcount preservation */
    ULONG acr = com_refcount((IUnknown *)ac);
    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)g_ro_page) == E_POINTER, "GetService RenderClient RO");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioClockAdjustment, (void **)g_ro_page) == E_POINTER, "GetService ClockAdj RO");
    CHECK(IAudioClient_GetService(ac, &IID_IAudioSessionControl, (void **)g_ro_page) == E_POINTER, "GetService SessionCtl RO");
    CHECK(IAudioClient_GetService(ac, (REFIID)g_na_page, (void **)&cur_wf) == E_POINTER, "GetService NA iid");
    CHECK(com_refcount((IUnknown *)ac) == acr, "AudioClient refcount unchanged after GetService faults (%lu vs %lu)",
          (unsigned long)com_refcount((IUnknown *)ac), (unsigned long)acr);

    /* RenderClient: NULL GetBuffer returns E_POINTER; valid GetBuffer + ReleaseBuffer succeeds */
    IAudioRenderClient *rc = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc, "GetService RenderClient");
    if (rc) {
        CHECK(IAudioRenderClient_GetBuffer(rc, 16, NULL) == E_POINTER, "Render GetBuffer NULL");
        BYTE *buf = NULL;
        CHECK(IAudioRenderClient_GetBuffer(rc, 16, &buf) == S_OK && buf, "Render GetBuffer succeeds");
        CHECK(IAudioRenderClient_ReleaseBuffer(rc, 16, AUDCLNT_BUFFERFLAGS_SILENT) == S_OK, "Render ReleaseBuffer OK");
        IAudioRenderClient_Release(rc);
    }

    /* Clock & Clock2: multi-out non-clobber & bad pointers */
    IAudioClock *ck = NULL;
    IAudioClock2 *ck2 = NULL;
    CHECK(IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&ck) == S_OK && ck, "GetService Clock");
    if (ck) {
        CHECK(IAudioClock_GetFrequency(ck, (UINT64 *)g_ro_page) == E_POINTER, "Clock GetFrequency RO");
        CHECK(IAudioClock_GetCharacteristics(ck, (DWORD *)g_ro_page) == E_POINTER, "Clock GetCharacteristics RO");
        UINT64 pos = 0x55AA55AA55AA55AAULL, qpc = 0x77BB77BB77BB77BBULL;
        CHECK(IAudioClock_GetPosition(ck, &pos, (UINT64 *)g_ro_page) == E_POINTER && pos == 0x55AA55AA55AA55AAULL,
              "Clock GetPosition non-clobber pos when qpc RO");
        CHECK(IAudioClock_GetPosition(ck, (UINT64 *)g_na_page, &qpc) == E_POINTER && qpc == 0x77BB77BB77BB77BBULL,
              "Clock GetPosition non-clobber qpc when pos NA");
        CHECK(IAudioClock_GetPosition(ck, &pos, &qpc) == S_OK && qpc > 0, "Clock GetPosition OK");
        if (IAudioClock_QueryInterface(ck, &IID_IAudioClock2, (void **)&ck2) == S_OK && ck2) {
            pos = 0x1234123412341234ULL;
            CHECK(IAudioClock2_GetDevicePosition(ck2, &pos, (UINT64 *)g_ro_page) == E_POINTER && pos == 0x1234123412341234ULL,
                  "Clock2 GetDevicePosition non-clobber pos when qpc RO");
            CHECK(IAudioClock2_GetDevicePosition(ck2, &pos, &qpc) == S_OK, "Clock2 GetDevicePosition OK");
            IAudioClock2_Release(ck2);
        }
        IAudioClock_Release(ck);
    }

    /* SimpleVolume / ChannelVolume / StreamVolume */
    ISimpleAudioVolume *sv = NULL;
    if (IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv) == S_OK && sv) {
        CHECK(ISimpleAudioVolume_GetMasterVolume(sv, NULL) == NULL_REF_HR, "SimpleVol GetMaster NULL");
        CHECK(ISimpleAudioVolume_GetMasterVolume(sv, (float *)g_ro_page) == E_POINTER, "SimpleVol GetMaster RO");
        CHECK(ISimpleAudioVolume_GetMasterVolume(sv, (float *)g_na_page) == E_POINTER, "SimpleVol GetMaster NA");
        CHECK(ISimpleAudioVolume_GetMute(sv, NULL) == NULL_REF_HR, "SimpleVol GetMute NULL");
        CHECK(ISimpleAudioVolume_GetMute(sv, (BOOL *)g_ro_page) == E_POINTER, "SimpleVol GetMute RO");
        CHECK(ISimpleAudioVolume_GetMute(sv, (BOOL *)g_na_page) == E_POINTER, "SimpleVol GetMute NA");
        CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, (const GUID *)g_na_page) == E_POINTER, "SimpleVol SetMaster NA ctx");
        CHECK(ISimpleAudioVolume_SetMute(sv, TRUE, (const GUID *)g_na_page) == E_POINTER, "SimpleVol SetMute NA ctx");
        float fv = 0.0f; BOOL mv = FALSE;
        CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.75f, NULL) == S_OK &&
              ISimpleAudioVolume_GetMasterVolume(sv, &fv) == S_OK && fv == 0.75f, "SimpleVol round-trip");
        CHECK(ISimpleAudioVolume_SetMute(sv, TRUE, NULL) == S_OK &&
              ISimpleAudioVolume_GetMute(sv, &mv) == S_OK && mv == TRUE, "SimpleVol mute round-trip");
        ISimpleAudioVolume_SetMute(sv, FALSE, NULL);
        ISimpleAudioVolume_Release(sv);
    }

    IChannelAudioVolume *cv = NULL;
    if (IAudioClient_GetService(ac, &IID_IChannelAudioVolume, (void **)&cv) == S_OK && cv) {
        UINT32 nch = 0;
        CHECK(IChannelAudioVolume_GetChannelCount(cv, (UINT32 *)g_ro_page) == E_POINTER, "ChVol GetCount RO");
        CHECK(IChannelAudioVolume_GetChannelCount(cv, &nch) == S_OK && nch >= 1, "ChVol GetCount OK");
        CHECK(IChannelAudioVolume_GetChannelVolume(cv, 0, (float *)g_ro_page) == E_POINTER, "ChVol GetCh RO");
        CHECK(IChannelAudioVolume_GetAllVolumes(cv, nch, (float *)g_ro_page) == E_POINTER, "ChVol GetAll RO");
        CHECK(IChannelAudioVolume_SetAllVolumes(cv, nch, (const float *)g_na_page, NULL) == E_POINTER, "ChVol SetAll NA");
        IChannelAudioVolume_Release(cv);
    }

    IAudioStreamVolume *stv = NULL;
    if (IAudioClient_GetService(ac, &IID_IAudioStreamVolume, (void **)&stv) == S_OK && stv) {
        UINT32 nch = 0;
        CHECK(IAudioStreamVolume_GetChannelCount(stv, (UINT32 *)g_ro_page) == E_POINTER, "StrVol GetCount RO");
        CHECK(IAudioStreamVolume_GetChannelCount(stv, &nch) == S_OK && nch >= 1, "StrVol GetCount OK");
        CHECK(IAudioStreamVolume_GetChannelVolume(stv, 0, (float *)g_ro_page) == E_POINTER, "StrVol GetCh RO");
        CHECK(IAudioStreamVolume_SetAllVolumes(stv, nch, (const float *)g_na_page) == E_POINTER, "StrVol SetAll NA in");
        CHECK(IAudioStreamVolume_GetAllVolumes(stv, nch, (float *)g_ro_page) == E_POINTER, "StrVol GetAll RO out");
        CHECK(IAudioStreamVolume_GetAllVolumes(stv, nch, (float *)g_na_page) == E_POINTER, "StrVol GetAll NA out");
        float in_v[8], out_v[8];
        for (UINT32 i = 0; i < nch && i < 8; i++) in_v[i] = 0.5f;
        CHECK(IAudioStreamVolume_SetAllVolumes(stv, nch, in_v) == S_OK &&
              IAudioStreamVolume_GetAllVolumes(stv, nch, out_v) == S_OK && out_v[0] == 0.5f, "StrVol round-trip");
        IAudioStreamVolume_Release(stv);
    }

    /* CaptureClient (loopback): fault-safe GetNextPacketSize + NULL GetBuffer checks */
    IAudioClient *cap_ac = NULL;
    if (IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&cap_ac) == S_OK && cap_ac) {
        if (IAudioClient_Initialize(cap_ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 2000000, 0, mix, NULL) == S_OK) {
            IAudioCaptureClient *cc = NULL;
            if (IAudioClient_GetService(cap_ac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK && cc) {
                IAudioClient_Start(cap_ac);
                UINT32 nxt = 0;
                for (int i = 0; i < 60 && !nxt; i++) { Sleep(5); IAudioCaptureClient_GetNextPacketSize(cc, &nxt); }
                CHECK(IAudioCaptureClient_GetNextPacketSize(cc, NULL) == E_POINTER, "Cap GetNextPacketSize NULL");
                CHECK(IAudioCaptureClient_GetNextPacketSize(cc, (UINT32 *)g_ro_page) == E_POINTER, "Cap GetNextPacketSize RO");
                CHECK(IAudioCaptureClient_GetNextPacketSize(cc, (UINT32 *)g_na_page) == E_POINTER, "Cap GetNextPacketSize NA");

                BYTE *d = (BYTE *)(uintptr_t)0xdeadbeef;
                UINT32 fr = 0x1111;
                DWORD fl = 0x2222;
                UINT64 dp = 0x3333, qp = 0x4444;
                CHECK(IAudioCaptureClient_GetBuffer(cc, NULL, &fr, &fl, &dp, &qp) == E_POINTER && fr == 0x1111 && fl == 0x2222,
                      "Cap GetBuffer NULL data preserves other outs");
                CHECK(IAudioCaptureClient_GetBuffer(cc, &d, NULL, &fl, &dp, &qp) == E_POINTER && d == NULL && fl == 0x2222,
                      "Cap GetBuffer NULL frames clears data & preserves flags");
                HRESULT hr = IAudioCaptureClient_GetBuffer(cc, &d, &fr, &fl, &dp, &qp);
                CHECK(hr == S_OK || hr == AUDCLNT_S_BUFFER_EMPTY, "Cap GetBuffer works (hr=0x%08lx)", (unsigned long)hr);
                if (hr == S_OK) IAudioCaptureClient_ReleaseBuffer(cc, fr);
                IAudioClient_Stop(cap_ac);
                IAudioCaptureClient_Release(cc);
            }
        }
        IAudioClient_Release(cap_ac);
    }

    /* Meter */
    MeterIface *mi = NULL;
    if (IMMDevice_Activate(dev, &kIID_IAudioMeterInformation, CLSCTX_ALL, NULL, (void **)&mi) == S_OK && mi) {
        UINT mc = 0; DWORD hw = 99;
        CHECK(mi->lpVtbl->GetPeakValue(mi, (float *)g_ro_page) == E_POINTER, "Meter GetPeak RO");
        CHECK(mi->lpVtbl->GetMeteringChannelCount(mi, NULL) == E_POINTER, "Meter GetCount NULL");
        CHECK(mi->lpVtbl->GetMeteringChannelCount(mi, (UINT *)g_ro_page) == E_POINTER, "Meter GetCount RO");
        CHECK(mi->lpVtbl->GetMeteringChannelCount(mi, (UINT *)g_na_page) == E_POINTER, "Meter GetCount NA");
        CHECK(mi->lpVtbl->GetMeteringChannelCount(mi, &mc) == S_OK && mc >= 1, "Meter GetCount OK");
        CHECK(mi->lpVtbl->GetChannelsPeakValues(mi, mc, (float *)g_ro_page) == E_POINTER, "Meter GetChPeaks RO");
        CHECK(mi->lpVtbl->QueryHardwareSupport(mi, NULL) == E_POINTER, "Meter QueryHW NULL");
        CHECK(mi->lpVtbl->QueryHardwareSupport(mi, (DWORD *)g_ro_page) == E_POINTER, "Meter QueryHW RO");
        CHECK(mi->lpVtbl->QueryHardwareSupport(mi, &hw) == S_OK && hw == 0, "Meter QueryHW OK");
        mi->lpVtbl->Release(mi);
    }

    CoTaskMemFree(mix);
done_dev:
    if (ac3) IAudioClient3_Release(ac3);
    if (ac2) IAudioClient2_Release(ac2);
    if (ac) IAudioClient_Release(ac);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    check_ro_untouched("test_wasapi_and_volumes");
}

/* ================================================================== 3. EndpointVolume & SessionManager / SessionControl */

static void test_endpoint_vol_and_sessions(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) != S_OK || !en) return;
    if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) != S_OK || !dev) { IMMDeviceEnumerator_Release(en); return; }

    IAudioEndpointVolume *ev = NULL;
    IAudioEndpointVolumeEx *evx = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev) == S_OK && ev, "Activate EndpointVolume");
    if (ev) {
        CHECK(IAudioEndpointVolume_GetChannelCount(ev, (UINT *)g_ro_page) == E_POINTER, "EV GetCount RO");
        CHECK(IAudioEndpointVolume_GetChannelCount(ev, (UINT *)g_na_page) == E_POINTER, "EV GetCount NA");
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevel(ev, (float *)g_ro_page) == E_POINTER, "EV GetMasterDb RO");
        CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, (float *)g_ro_page) == E_POINTER, "EV GetMasterScalar RO");
        CHECK(IAudioEndpointVolume_GetChannelVolumeLevel(ev, 0, (float *)g_ro_page) == E_POINTER, "EV GetChDb RO");
        CHECK(IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 0, (float *)g_ro_page) == E_POINTER, "EV GetChScalar RO");
        CHECK(IAudioEndpointVolume_GetMute(ev, (BOOL *)g_ro_page) == E_POINTER, "EV GetMute RO");
        CHECK(IAudioEndpointVolume_QueryHardwareSupport(ev, (DWORD *)g_ro_page) == E_POINTER, "EV QueryHW RO");

        /* Multi-out non-clobber on GetVolumeStepInfo & GetVolumeRange */
        UINT s = 0x1234, c = 0x5678;
        CHECK(IAudioEndpointVolume_GetVolumeStepInfo(ev, &s, (UINT *)g_ro_page) == E_POINTER && s == 0x1234,
              "EV GetVolumeStepInfo non-clobber step");
        CHECK(IAudioEndpointVolume_GetVolumeStepInfo(ev, (UINT *)g_na_page, &c) == E_POINTER && c == 0x5678,
              "EV GetVolumeStepInfo non-clobber count");
        CHECK(IAudioEndpointVolume_GetVolumeStepInfo(ev, &s, &c) == S_OK && c == 101, "EV GetVolumeStepInfo OK");

        float mn = 1.0f, mx = 2.0f, inc = 3.0f;
        CHECK(IAudioEndpointVolume_GetVolumeRange(ev, &mn, &mx, (float *)g_ro_page) == E_POINTER && mn == 1.0f && mx == 2.0f,
              "EV GetVolumeRange non-clobber mn/mx");
        CHECK(IAudioEndpointVolume_GetVolumeRange(ev, &mn, (float *)g_na_page, &inc) == E_POINTER && mn == 1.0f && inc == 3.0f,
              "EV GetVolumeRange non-clobber mn/inc");
        CHECK(IAudioEndpointVolume_GetVolumeRange(ev, &mn, &mx, &inc) == S_OK && mn < mx && inc > 0.0f, "EV GetVolumeRange OK");

        if (IAudioEndpointVolume_QueryInterface(ev, &IID_IAudioEndpointVolumeEx, (void **)&evx) == S_OK && evx) {
            mn = 4.0f; mx = 5.0f; inc = 6.0f;
            CHECK(IAudioEndpointVolumeEx_GetVolumeRangeChannel(evx, 0, &mn, &mx, (float *)g_ro_page) == E_POINTER && mn == 4.0f && mx == 5.0f,
                  "EVEx GetVolumeRangeChannel non-clobber");
            CHECK(IAudioEndpointVolumeEx_GetVolumeRangeChannel(evx, 0, &mn, &mx, &inc) == S_OK && mn < mx, "EVEx GetVolumeRangeChannel OK");
            IAudioEndpointVolumeEx_Release(evx);
        }
        IAudioEndpointVolume_Release(ev);
    }

    IAudioSessionManager2 *sm = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm) == S_OK && sm, "Activate SessionManager2");
    if (sm) {
        IAudioSessionControl *sc = (IAudioSessionControl *)(uintptr_t)0xdeadbeef;
        ISimpleAudioVolume *sv = (ISimpleAudioVolume *)(uintptr_t)0xdeadbeef;
        CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, (const GUID *)g_na_page, 0, &sc) == E_POINTER && sc == NULL,
              "SM GetAudioSessionControl NA guid");
        CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, (IAudioSessionControl **)g_ro_page) == E_POINTER,
              "SM GetAudioSessionControl RO out");
        CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm, (const GUID *)g_na_page, 0, &sv) == E_POINTER && sv == NULL,
              "SM GetSimpleAudioVolume NA guid");
        CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm, NULL, 0, (ISimpleAudioVolume **)g_ro_page) == E_POINTER,
              "SM GetSimpleAudioVolume RO out");
        CHECK(IAudioSessionManager2_GetSessionEnumerator(sm, (IAudioSessionEnumerator **)g_ro_page) == E_POINTER,
              "SM GetSessionEnumerator RO out");

        IAudioSessionEnumerator *se = NULL;
        CHECK(IAudioSessionManager2_GetSessionEnumerator(sm, &se) == S_OK && se, "SM GetSessionEnumerator OK");
        if (se) {
            int n = -1;
            CHECK(IAudioSessionEnumerator_GetCount(se, (int *)g_ro_page) == E_POINTER, "SE GetCount RO");
            CHECK(IAudioSessionEnumerator_GetCount(se, &n) == S_OK && n >= 0, "SE GetCount OK");
            CHECK(IAudioSessionEnumerator_GetSession(se, 0, (IAudioSessionControl **)g_ro_page) == E_POINTER, "SE GetSession RO");
            IAudioSessionEnumerator_Release(se);
        }

        sc = NULL;
        CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc) == S_OK && sc, "SM GetAudioSessionControl OK");
        if (sc) {
            CHECK(IAudioSessionControl_GetGroupingParam(sc, NULL) == NULL_REF_HR, "SC GetGroupingParam NULL");
            CHECK(IAudioSessionControl_GetGroupingParam(sc, (GUID *)g_ro_page) == E_POINTER, "SC GetGroupingParam RO");
            CHECK(IAudioSessionControl_GetGroupingParam(sc, (GUID *)g_na_page) == E_POINTER, "SC GetGroupingParam NA");
            CHECK(IAudioSessionControl_SetGroupingParam(sc, NULL, NULL) == NULL_REF_HR, "SC SetGroupingParam NULL");
            CHECK(IAudioSessionControl_SetGroupingParam(sc, (const GUID *)g_na_page, NULL) == E_POINTER, "SC SetGroupingParam NA gp");
            GUID gp_in = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } }, gp_out = { 0 };
            CHECK(IAudioSessionControl_SetGroupingParam(sc, &gp_in, (const GUID *)g_na_page) == E_POINTER, "SC SetGroupingParam NA ctx");
            CHECK(IAudioSessionControl_SetGroupingParam(sc, &gp_in, NULL) == S_OK &&
                  IAudioSessionControl_GetGroupingParam(sc, &gp_out) == S_OK &&
                  memcmp(&gp_in, &gp_out, sizeof(gp_in)) == 0, "SC GroupingParam round-trip");

            IAudioSessionControl2 *sc2 = NULL;
            if (IAudioSessionControl_QueryInterface(sc, &IID_IAudioSessionControl2, (void **)&sc2) == S_OK && sc2) {
                DWORD pid = 0;
                CHECK(IAudioSessionControl2_GetProcessId(sc2, NULL) == E_POINTER, "SC2 GetProcessId NULL");
                CHECK(IAudioSessionControl2_GetProcessId(sc2, (DWORD *)g_ro_page) == E_POINTER, "SC2 GetProcessId RO");
                CHECK(IAudioSessionControl2_GetProcessId(sc2, (DWORD *)g_na_page) == E_POINTER, "SC2 GetProcessId NA");
                CHECK(IAudioSessionControl2_GetProcessId(sc2, &pid) == S_OK && pid == GetCurrentProcessId(), "SC2 GetProcessId OK");
                CHECK(IAudioSessionControl2_GetSessionIdentifier(sc2, (LPWSTR *)g_ro_page) == E_POINTER, "SC2 GetId RO");
                IAudioSessionControl2_Release(sc2);
            }
            IAudioSessionControl_Release(sc);
        }
        IAudioSessionManager2_Release(sm);
    }

    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    check_ro_untouched("test_endpoint_vol_and_sessions");
}

/* ================================================================== 4. Spatial Audio & Device Topology */

static void test_spatial_and_topology(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) != S_OK || !en) return;
    if (IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev) != S_OK || !dev) { IMMDeviceEnumerator_Release(en); return; }

    ISpatialAudioClient *sac = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac) == S_OK && sac, "Activate SpatialAudioClient");
    if (sac) {
        float x = 1.0f, y = 2.0f, z = 3.0f;
        CHECK(ISpatialAudioClient_GetStaticObjectPosition(sac, AudioObjectType_FrontLeft, &x, &y, (float *)g_ro_page) == E_POINTER &&
              x == 1.0f && y == 2.0f, "SAC GetStaticObjectPosition non-clobber");
        CHECK(ISpatialAudioClient_GetNativeStaticObjectTypeMask(sac, (AudioObjectType *)g_ro_page) == E_POINTER, "SAC GetNativeMask RO");
        CHECK(ISpatialAudioClient_GetMaxDynamicObjectCount(sac, (UINT32 *)g_ro_page) == E_POINTER, "SAC GetMaxDyn RO");
        CHECK(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac, (IAudioFormatEnumerator **)g_ro_page) == E_POINTER,
              "SAC GetFmtEnum RO");

        IAudioFormatEnumerator *afe = NULL;
        WAVEFORMATEX *fmt = NULL;
        CHECK(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac, &afe) == S_OK && afe, "SAC GetFmtEnum OK");
        if (afe) {
            UINT32 fc = 0;
            CHECK(IAudioFormatEnumerator_GetCount(afe, (UINT32 *)g_ro_page) == E_POINTER, "AFE GetCount RO");
            CHECK(IAudioFormatEnumerator_GetCount(afe, &fc) == S_OK && fc == 1, "AFE GetCount OK");
            CHECK(IAudioFormatEnumerator_GetFormat(afe, 0, (WAVEFORMATEX **)g_ro_page) == E_POINTER, "AFE GetFormat RO");
            CHECK(IAudioFormatEnumerator_GetFormat(afe, 0, &fmt) == S_OK && fmt, "AFE GetFormat OK");
        }

        if (fmt) {
            SpatialAudioObjectRenderStreamActivationParams ap;
            memset(&ap, 0, sizeof ap);
            ap.ObjectFormat = fmt;
            ap.StaticObjectTypeMask = AudioObjectType_FrontLeft;
            ap.MaxDynamicObjectCount = 2;
            ap.Category = AudioCategory_GameEffects;
            ap.EventHandle = CreateEventW(NULL, FALSE, FALSE, NULL);
            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_BLOB;
            pv.blob.cbSize = sizeof ap;
            pv.blob.pBlobData = (BYTE *)&ap;

            CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)g_ro_page) == E_POINTER,
                  "SAC ActivateStream RO out");
            ISpatialAudioObjectRenderStream *s = NULL;
            CHECK(ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&s) == S_OK && s,
                  "SAC ActivateStream OK");
            if (s) {
                /* ActivateSpatialAudioObject fault rollback: dynamic count must not leak */
                UINT32 dyn0 = 0, dyn1 = 0;
                CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(s, &dyn0) == S_OK && dyn0 == 2, "Spatial dyn0==2");
                CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_Dynamic, (ISpatialAudioObject **)g_ro_page) == E_POINTER,
                      "Spatial ActivateObject RO out");
                CHECK(ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(s, &dyn1) == S_OK && dyn1 == 2,
                      "Spatial dynamic slot rolled back after RO fault (%u)", dyn1);

                /* BeginUpdatingAudioObjects multi-out non-clobber */
                UINT32 c0 = 0x1111, f0 = 0x2222;
                CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, &c0, (UINT32 *)g_ro_page) == E_POINTER && c0 == 0x1111,
                      "Spatial BeginUpdate non-clobber count");
                CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, (UINT32 *)g_na_page, &f0) == E_POINTER && f0 == 0x2222,
                      "Spatial BeginUpdate non-clobber frames");

                ISpatialAudioObject *obj = NULL;
                CHECK(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_FrontLeft, &obj) == S_OK && obj,
                      "Spatial ActivateObject FrontLeft");
                if (obj) {
                    AudioObjectType ot = 0;
                    CHECK(ISpatialAudioObject_GetAudioObjectType(obj, (AudioObjectType *)g_ro_page) == E_POINTER, "SpatialObj GetType RO");
                    CHECK(ISpatialAudioObject_GetAudioObjectType(obj, &ot) == S_OK && ot == AudioObjectType_FrontLeft, "SpatialObj GetType OK");
                    CHECK(ISpatialAudioObject_IsActive(obj, (BOOL *)g_ro_page) == E_POINTER, "SpatialObj IsActive RO");

                    CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, &c0, &f0) == S_OK && f0 > 0, "Spatial BeginUpdate OK");
                    /* SpatialAudioObject::GetBuffer multi-out non-clobber */
                    BYTE *bptr = (BYTE *)(uintptr_t)0xdeadbeef;
                    UINT32 blen = 0x3333;
                    CHECK(ISpatialAudioObject_GetBuffer(obj, &bptr, (UINT32 *)g_ro_page) == E_POINTER && bptr == (BYTE *)(uintptr_t)0xdeadbeef,
                          "SpatialObj GetBuffer non-clobber buffer when bytes RO");
                    CHECK(ISpatialAudioObject_GetBuffer(obj, (BYTE **)g_na_page, &blen) == E_POINTER && blen == 0x3333,
                          "SpatialObj GetBuffer non-clobber bytes when buffer NA");
                    CHECK(ISpatialAudioObject_GetBuffer(obj, &bptr, &blen) == S_OK && bptr && blen > 0, "SpatialObj GetBuffer OK");
                    CHECK(ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s) == S_OK, "Spatial EndUpdate OK");
                    ISpatialAudioObject_Release(obj);
                }
                ISpatialAudioObjectRenderStream_Release(s);
            }
            CloseHandle(ap.EventHandle);
        }
        if (afe) IAudioFormatEnumerator_Release(afe);
        ISpatialAudioClient_Release(sac);
    }

    /* Device Topology */
    TopologyIface *top = NULL;
    CHECK(IMMDevice_Activate(dev, &kIID_IDeviceTopology, CLSCTX_ALL, NULL, (void **)&top) == S_OK && top, "Activate DeviceTopology");
    if (top) {
        UINT n = 0;
        CHECK(top->lpVtbl->GetConnectorCount(top, (UINT *)g_ro_page) == E_POINTER, "Topo GetConnCount RO");
        CHECK(top->lpVtbl->GetConnectorCount(top, &n) == S_OK && n == 1, "Topo GetConnCount OK");
        CHECK(top->lpVtbl->GetSubunitCount(top, (UINT *)g_ro_page) == E_POINTER, "Topo GetSubCount RO");
        CHECK(top->lpVtbl->GetSubunit(top, 0, (IUnknown **)g_ro_page) == E_POINTER, "Topo GetSubunit RO");
        ULONG tr0 = com_refcount((IUnknown *)top);
        CHECK(top->lpVtbl->GetConnector(top, 0, (ConnectorIface **)g_ro_page) == E_POINTER, "Topo GetConnector RO");
        CHECK(top->lpVtbl->GetPartById(top, 0x00010000, (PartIface **)g_ro_page) == E_POINTER, "Topo GetPartById RO");
        CHECK(com_refcount((IUnknown *)top) == tr0, "Topo refcount preserved after RO faults");

        ConnectorIface *con = NULL;
        CHECK(top->lpVtbl->GetConnector(top, 0, &con) == S_OK && con, "Topo GetConnector(0)");
        if (con) {
            int ty = -1, fl = -1; BOOL on = FALSE;
            CHECK(con->lpVtbl->GetType(con, (int *)g_ro_page) == E_POINTER, "Conn GetType RO");
            CHECK(con->lpVtbl->GetDataFlow(con, (int *)g_ro_page) == E_POINTER, "Conn GetDataFlow RO");
            CHECK(con->lpVtbl->IsConnected(con, (BOOL *)g_ro_page) == E_POINTER, "Conn IsConnected RO");
            CHECK(con->lpVtbl->GetConnectedTo(con, (ConnectorIface **)g_ro_page) == E_POINTER, "Conn GetConnectedTo RO");
            CHECK(con->lpVtbl->GetType(con, &ty) == S_OK && con->lpVtbl->GetDataFlow(con, &fl) == S_OK &&
                  con->lpVtbl->IsConnected(con, &on) == S_OK && on == TRUE, "Conn happy path");
            con->lpVtbl->Release(con);
        }

        PartIface *part = NULL;
        CHECK(top->lpVtbl->GetPartById(top, 0x00010000, &part) == S_OK && part, "Topo GetPartById OK");
        if (part) {
            ULONG pr0 = com_refcount((IUnknown *)top);
            CHECK(part->lpVtbl->GetLocalId(part, (UINT *)g_ro_page) == E_POINTER, "Part GetLocalId RO");
            CHECK(part->lpVtbl->GetPartType(part, (int *)g_ro_page) == E_POINTER, "Part GetPartType RO");
            CHECK(part->lpVtbl->GetSubType(part, (GUID *)g_ro_page) == E_POINTER, "Part GetSubType RO");
            CHECK(part->lpVtbl->GetControlInterfaceCount(part, (UINT *)g_ro_page) == E_POINTER, "Part GetCtrlCount RO");
            CHECK(part->lpVtbl->GetTopologyObject(part, (TopologyIface **)g_ro_page) == E_POINTER, "Part GetTopoObj RO");
            CHECK(com_refcount((IUnknown *)top) == pr0, "Part GetTopoObj refcount preserved on RO fault");
            void *aout = (void *)(uintptr_t)0xdeadbeef;
            CHECK(part->lpVtbl->Activate(part, CLSCTX_INPROC_SERVER, (REFIID)g_na_page, &aout) == E_POINTER && aout == NULL,
                  "Part Activate NA iid");
            CHECK(part->lpVtbl->Activate(part, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                  "Part Activate RO out");
            CHECK(part->lpVtbl->RegisterControlChangeCallback(part, (REFIID)g_na_page, (IUnknown *)part) == E_POINTER,
                  "Part RegisterCtrlCb NA iid");
            TopologyIface *t2 = NULL;
            CHECK(part->lpVtbl->GetTopologyObject(part, &t2) == S_OK && t2 == top, "Part GetTopoObj OK");
            if (t2) t2->lpVtbl->Release(t2);
            part->lpVtbl->Release(part);
        }
        top->lpVtbl->Release(top);
    }

    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    check_ro_untouched("test_spatial_and_topology");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx 0x%08lx", (unsigned long)hr);

    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;

    memset(g_ro_page, 0xA5, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    run_with_xmm_guard(test_enum_device_propstore, "enum_device_propstore");
    run_with_xmm_guard(test_wasapi_and_volumes, "wasapi_and_volumes");
    run_with_xmm_guard(test_endpoint_vol_and_sessions, "endpoint_vol_and_sessions");
    run_with_xmm_guard(test_spatial_and_topology, "spatial_and_topology");

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H89_P3_COM43_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H89_P3_COM43_1440 OK (%d checks)\n", g_checks);
    return 0;
}
