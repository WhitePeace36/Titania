/*
 * atiadlxx.dll / atiadlxy.dll: the AMD Display Library (ADL), part of AMD's Windows driver.
 *
 * Games and launchers ask ADL for the driver version (to warn about old drivers), the GPU's memory, clocks
 * and compute units, the monitors and their HDR capabilities, and sometimes temperature and load for an
 * overlay. On Windows the DLL exists only with AMD's driver installed, so the loader offers it only when an
 * AMD GPU is present (src/loader.cpp): programs that probe for it to detect an AMD GPU see what Windows
 * shows. Proton disables it by default and enables it per game; TITANIA_DLLOVERRIDES=atiadlxx=n does that.
 *
 * Adapters are numbered as ADL numbers them: one per monitor ("display source") of the GPU that drives the
 * monitors (the first, as DXGI lists it), one for each other AMD GPU. Only AMD GPUs are listed. The data is
 * real: Vulkan, the amdgpu kernel driver and its sysfs files (src/amd_gpu.cpp). What has no Linux
 * counterpart a program could use (Overdrive tuning, Crossfire, Eyefinity, the driver's settings) answers
 * ADL_ERR_NOT_SUPPORTED: the remaining ~1100 functions of the real DLL (amd_adl_stubs.inc).
 *
 * ADL_* (ADL 1) use one process-wide context; ADL2_* take a context, NULL meaning that one. All exports are
 * __cdecl; memory ADL returns comes from the program's ADL_MAIN_MALLOC_CALLBACK (__stdcall).
 */
#include "amd_gpu.h"
#include "display.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/nosuspend.h"
#include "util/readlink_str.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <dirent.h>
#include <errno.h>
#include <climits>
#include <new>
#include <string>
#include <time.h>
#include <unordered_map>
#include <vector>

enum {
    ADL_OK = 0, ADL_ERR = -1, ADL_ERR_NOT_INIT = -2, ADL_ERR_INVALID_PARAM = -3, ADL_ERR_INVALID_PARAM_SIZE = -4,
    ADL_ERR_INVALID_ADL_IDX = -5, ADL_ERR_INVALID_DISPLAY_IDX = -7, ADL_ERR_NOT_SUPPORTED = -8, ADL_ERR_NULL_POINTER = -9,
    ADL_ERR_INVALID_CALLBACK = -11,
};
#define ADL_MAX_PATH 256

typedef void *(WINAPI *adl_malloc_t)(int);

namespace {
struct ADLAdapterInfo {
    int iSize, iAdapterIndex; char strUDID[ADL_MAX_PATH]; int iBusNumber, iDeviceNumber, iFunctionNumber, iVendorID;
    char strAdapterName[ADL_MAX_PATH], strDisplayName[ADL_MAX_PATH]; int iPresent, iExist;
    char strDriverPath[ADL_MAX_PATH], strDriverPathExt[ADL_MAX_PATH], strPNPString[ADL_MAX_PATH]; int iOSDisplayIndex;
};
struct ADLVersionsInfo { char strDriverVer[ADL_MAX_PATH], strCatalystVersion[ADL_MAX_PATH], strCatalystWebLink[ADL_MAX_PATH]; };
struct ADLVersionsInfoX2 { char strDriverVer[ADL_MAX_PATH], strCatalystVersion[ADL_MAX_PATH], strCrimsonVersion[ADL_MAX_PATH], strCatalystWebLink[ADL_MAX_PATH]; };
struct ADLGraphicCoreInfo { int iGCGen, iNumCUs, iNumPEsPerCU, iNumSIMDs, iNumROPs, iReserved[11]; };
struct ADLMemoryInfo { LONGLONG iMemorySize; char strMemoryType[ADL_MAX_PATH]; LONGLONG iMemoryBandwidth; };
struct ADLDisplayID { int iDisplayLogicalIndex, iDisplayPhysicalIndex, iDisplayLogicalAdapterIndex, iDisplayPhysicalAdapterIndex; };
struct ADLDisplayInfo {
    ADLDisplayID displayID; int iDisplayControllerIndex; char strDisplayName[ADL_MAX_PATH], strDisplayManufacturerName[ADL_MAX_PATH];
    int iDisplayType, iDisplayOutputType, iDisplayConnector, iDisplayInfoMask, iDisplayInfoValue;
};
struct ADLMode {
    int iAdapterIndex; ADLDisplayID displayID; int iXPos, iYPos, iXRes, iYRes, iColourDepth; float fRefreshRate;
    int iOrientation, iModeFlag, iModeMask, iModeValue;
};
struct ADLDisplayMap { int iDisplayMapIndex; ADLMode displayMode; int iNumDisplayTarget, iFirstDisplayTargetArrayIndex, iDisplayMapMask, iDisplayMapValue; };
struct ADLDisplayTarget { ADLDisplayID displayID; int iDisplayMapIndex, iDisplayTargetMask, iDisplayTargetValue; };
struct ADLDDCInfo2 {
    int ulSize, ulSupportsDDC, ulManufacturerID, ulProductID; char cDisplayName[256];
    int ulMaxHResolution, ulMaxVResolution, ulMaxRefresh, ulPTMCx, ulPTMCy, ulPTMRefreshRate, ulDDCInfoFlag, bPackedPixelSupported,
        iPanelPixelFormat, ulSerialID, ulMinLuminanceData, ulAvgLuminanceData, ulMaxLuminanceData, iSupportedTransferFunction,
        iSupportedColorSpace, iNativeDisplayChromaticityRedX, iNativeDisplayChromaticityRedY, iNativeDisplayChromaticityGreenX,
        iNativeDisplayChromaticityGreenY, iNativeDisplayChromaticityBlueX, iNativeDisplayChromaticityBlueY,
        iNativeDisplayChromaticityWhitePointX, iNativeDisplayChromaticityWhitePointY, iDiffuseScreenReflectance,
        iSpecularScreenReflectance, iSupportedHDR, iFreesyncFlags, ulMinLuminanceNoDimmingData, ulMaxBacklightMaxLuminanceData,
        ulMinBacklightMaxLuminanceData, ulMaxBacklightMinLuminanceData, ulMinBacklightMinLuminanceData, ulScreenWidth, ulScreenHeight,
        iReserved[2];
};
struct ADLMVPUStatus { int iSize, iActiveAdapterCount, iStatus; struct { int iBus, iDevice, iFunction; } aAdapterLocation[4]; };
struct ADLODClockSetting { int iDefaultClock, iCurrentClock, iMaxClock, iMinClock, iRequestedClock, iStepClock; };
struct ADLAdapterODClockInfo { int iSize, iFlags; ADLODClockSetting sMemoryClock, sEngineClock; };
struct ADLPMActivity { int iSize, iEngineClock, iMemoryClock, iVddc, iActivityPercent, iCurrentPerformanceLevel, iCurrentBusSpeed, iCurrentBusLanes, iMaximumBusLanes, iReserved; };
struct ADLTemperature { int iSize, iTemperature; };
struct ADLMemoryInfo2 { LONGLONG iMemorySize; char strMemoryType[ADL_MAX_PATH]; LONGLONG iMemoryBandwidth, iHyperMemorySize, iInvisibleMemorySize, iVisibleMemorySize; };
struct ADLAdapterInfoX2 { ADLAdapterInfo info; int iInfoMask, iInfoValue; };   /* AdapterInfoX2: AdapterInfo + two ints */
struct ADLFreeSyncCap { int iCaps, iMinRefreshRateInMicroHz, iMaxRefreshRateInMicroHz; unsigned char ucLabelIndex; char cReserved[3]; int iReserved[4]; };
struct ADLOD6ParameterRange { int iMin, iMax, iStep; };
struct ADLOD6Capabilities { int iCapabilities, iSupportedStates, iNumberOfPerformanceLevels; ADLOD6ParameterRange sEngineClockRange, sMemoryClockRange; int iExtValue, iExtMask; };
struct ADLOD6PerformanceLevel { int iEngineClock, iMemoryClock; };
struct ADLOD6StateInfo { int iNumberOfPerformanceLevels, iExtValue, iExtMask; ADLOD6PerformanceLevel aLevels[1]; };
struct ADLOD6CurrentStatus { int iEngineClock, iMemoryClock, iActivityPercent, iCurrentPerformanceLevel, iCurrentBusSpeed, iCurrentBusLanes, iMaximumBusLanes, iExtValue, iExtMask; };
/* not in the SDK (what AGS passes; layout as AMD's DLL reads it): transfer function and colour space as ADL_TF_* /
 * ADL_CS_*, then the HDR metadata as doubles (green, blue, red, white, luminances), local dimming */
struct ADLSourceContentAttributes {
    UINT unknown, tf, colorspace, reserved;
    DOUBLE green[2], blue[2], red[2], white[2], min_lum, max_lum, max_cll, max_fall;
    UINT disable_local_dimming;
};
static_assert(sizeof(ADLMemoryInfo) == 272 && sizeof(ADLAdapterInfo) == 1572 && sizeof(ADLDDCInfo2) == 416, "ADL layouts");
static_assert(sizeof(ADLMemoryInfo2) == 296 && sizeof(ADLAdapterInfoX2) == 1580 && sizeof(ADLFreeSyncCap) == 32 && sizeof(ADLOD6Capabilities) == 44
              && sizeof(ADLOD6StateInfo) == 20 && sizeof(ADLOD6CurrentStatus) == 36 && offsetof(ADLSourceContentAttributes, green) == 16
              && offsetof(ADLSourceContentAttributes, disable_local_dimming) == 0x70, "ADL layouts");

struct Adapter {
    int gpu;                     /* index into tt_gpu_list */
    int display;                 /* the monitor of this display source, -1: none */
    char gdi[32];
    char pnp[ADL_MAX_PATH];
};
}   // namespace

struct ADLContextImpl {
    ADLContextImpl *next = nullptr;
    int refs = 1;                /* guarded by adl_lock (1 for live registry + 1 per in-flight Held) */
    adl_malloc_t alloc = nullptr;
    std::vector<Adapter> adapters;
    std::vector<tt_gpu_display> displays;
};

/* Non-recursive region mutex (tt_nosuspend active while held); held ONLY for context list/refcount ops. */
static pthread_mutex_t adl_lock = PTHREAD_MUTEX_INITIALIZER;
static ADLContextImpl *adl_contexts;   /* live contexts: a stale or foreign handle is rejected, not followed */
static ADLContextImpl *adl_default;    /* ADL_Main_Control_Create's */
static ADLContextImpl *adl_retired;    /* zero-ref contexts retired during tt_unwind_ending (reuses next) */

static void adl_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(adl_retire_hook, adl_drain_retired)
static void adl_repush_retired(void *p)
{
    auto *list = static_cast<ADLContextImpl *>(p);
    if (!list) return;
    ADLContextImpl *tail = list;
    while (tail->next) tail = tail->next;
    tt_mutex_lock_plain(&adl_lock);
    tail->next = adl_retired;
    __atomic_store_n(&adl_retired, list, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&adl_retire_hook);
    tt_mutex_unlock_plain(&adl_lock);
}
static void adl_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&adl_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&adl_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, adl_repush_retired, /*at_end=*/true);
    ADLContextImpl *list = nullptr;
    {
        tt::SysvScopedLock l(adl_lock);
        list = adl_retired;
        __atomic_store_n(&adl_retired, (ADLContextImpl *)nullptr, __ATOMIC_RELAXED);
        repush.held(list);
    }
    while (list) {
        ADLContextImpl *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}

static ADLContextImpl *build(adl_malloc_t alloc)
{
    const tt_gpu *g;
    int n = tt_gpu_list(&g);
    int cap = tt_wl_monitor_count();
    if (cap < 1) cap = 1;
    size_t dbytes = 0;
    if (!tt::checked_mul((size_t)cap, sizeof(tt_gpu_display), &dbytes)) return nullptr;
    tt_gpu_display *d = (tt_gpu_display *)malloc(dbytes);
    if (!d) return nullptr;
    tt::UnwindUndo d_undo(d, free);
    int nd = tt_gpu_displays(d, cap, true);
    ADLContextImpl *c = new (std::nothrow) ADLContextImpl();
    if (!c) { d_undo.end(); free(d); return nullptr; }
    c->alloc = alloc;
    c->displays.assign(d, d + nd);
    d_undo.end();
    free(d);
    std::vector<tt_display_adapter> adapters;
    tt_display_adapters(adapters);
    for (int i = 0; i < n; i++) {
        if (!tt_gpu_is_amd(g[i])) continue;
        const tt_display_adapter *matched = nullptr;
        for (const auto &a : adapters) {
            if (!a.pci || a.ven != g[i].vendor || a.dev != g[i].device) continue;
            if (a.pci_bus == (uint32_t)g[i].bus && a.pci_dev == (uint32_t)g[i].dev && a.pci_func == (uint32_t)g[i].func) {
                matched = &a;
                break;
            }
            if (!matched) matched = &a;
        }
        char pnp[ADL_MAX_PATH];
        if (matched) snprintf(pnp, sizeof pnp, "%s", tt_display_adapter_id(*matched).c_str());
        else snprintf(pnp, sizeof pnp, "PCI\\VEN_%04X&DEV_%04X&SUBSYS_%08X&REV_%02X\\3&%08X&0&%02X", g[i].vendor, g[i].device,
                      g[i].subsys, g[i].revision, g[i].bus << 16 | g[i].dev << 8 | g[i].func, g[i].dev << 3 | g[i].func);
        int sources = i == 0 && nd ? nd : 1;   /* the monitors hang off the first GPU */
        for (int k = 0; k < sources; k++) {
            Adapter a;
            memset(&a, 0, sizeof a);
            a.gpu = i;
            a.display = i == 0 && nd ? k : -1;
            if (a.display >= 0) snprintf(a.gdi, sizeof a.gdi, "%s", c->displays[(size_t)k].gdi);
            if (k) snprintf(a.pnp, sizeof a.pnp, "%s&%02d", pnp, k + 1);
            else snprintf(a.pnp, sizeof a.pnp, "%s", pnp);
            c->adapters.push_back(a);
        }
    }
    return c;
}

/* Acquire a refcounted context handle (NULL: ADL 1's) off-lock; drops ref safely on normal return or unwind. */
static void adl_release(void *p, tt::UnwindUndo *u = nullptr)
{
    if (!p) { if (u) u->end(); return; }
    ADLContextImpl *c = static_cast<ADLContextImpl *>(p);
    bool del = false;
    {
        tt::SysvScopedLock l(adl_lock);
        if (u) u->end();
        if (--c->refs == 0) del = true;
    }
    if (del) delete c;
    adl_drain_retired();
}
/* at_end=true unwind path: plain mutex lock without tt_nosuspend nesting (SIB-H14A-4);
 * defer delete intrusively during tt_unwind_ending to avoid glibc malloc arena deadlock. */
static void adl_release_unwind(void *p)
{
    if (!p) return;
    ADLContextImpl *c = static_cast<ADLContextImpl *>(p);
    tt_mutex_lock_plain(&adl_lock);
    if (--c->refs == 0) {
        c->next = adl_retired;
        __atomic_store_n(&adl_retired, c, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&adl_retire_hook);
    }
    tt_mutex_unlock_plain(&adl_lock);
}
struct Held {
    adl_malloc_t alloc = nullptr;
    int err = ADL_OK;
    tt::UnwindUndo on_unwind;
    ADLContextImpl *c = nullptr;
    static ADLContextImpl *acquire(void *handle, adl_malloc_t *alloc_out, int *err_out, tt::UnwindUndo *u)
    {
        tt::SysvScopedLock l(adl_lock);
        ADLContextImpl *r = handle ? nullptr : adl_default;
        for (ADLContextImpl *p = adl_contexts; handle && p; p = p->next) if (p == handle) { r = p; break; }
        if (!r) { *err_out = handle ? ADL_ERR_INVALID_PARAM : ADL_ERR_NOT_INIT; return nullptr; }
        r->refs++;
        if (u) u->held(r);
        *alloc_out = r->alloc;
        return r;
    }
    __attribute__((always_inline)) explicit Held(void *h)
        : on_unwind(nullptr, adl_release_unwind, true), c(acquire(h, &alloc, &err, &on_unwind)) {}
    __attribute__((always_inline)) ~Held()
    {
        adl_release(c, &on_unwind);
    }
    Held(const Held &) = delete;
    Held &operator=(const Held &) = delete;
};
/* Invoke the program's ADL_MAIN_MALLOC_CALLBACK off-lock inside tt::AppCall and verify the returned buffer is writable. */
static void *adl_call_alloc(adl_malloc_t fn, size_t bytes)
{
    if (!tt_code_callable((const void *)fn) || !bytes || bytes > (size_t)INT_MAX) return nullptr;
    void *p;
    { tt::AppCall app; p = fn((int)bytes); }
    if (!p || !tt_mem_writable(p, bytes)) return nullptr;
    return p;
}

static const tt_gpu &gpu_of(ADLContextImpl *c, int adapter)
{
    const tt_gpu *g;
    tt_gpu_list(&g);
    return g[c->adapters[(size_t)adapter].gpu];
}
static bool valid_adapter(ADLContextImpl *c, int i) { return i >= 0 && (size_t)i < c->adapters.size(); }

static bool unlink_ctx_locked(ADLContextImpl *c)
{
    bool removed = false;
    for (ADLContextImpl **p = &adl_contexts; *p; p = &(*p)->next) {
        if (*p == c) { *p = c->next; removed = true; break; }
    }
    if (adl_default == c) adl_default = nullptr;
    return removed;
}
/* ---- control */
static CDECL int tt_ADL2_Main_Control_Create(adl_malloc_t alloc, int enum_connected, void **out)
{
    (void)enum_connected;   /* every adapter is connected */
    if (!tt_code_callable((const void *)alloc)) return ADL_ERR_INVALID_CALLBACK;
    if (!out) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(out, sizeof *out)) return ADL_ERR_INVALID_PARAM;
    ADLContextImpl *c = build(alloc);
    if (!c) return ADL_ERR;
    {
        tt::SysvScopedLock l(adl_lock);
        c->next = adl_contexts; adl_contexts = c;
    }
    if (!tt_mem_writable(out, sizeof *out) || !tt_poke_copy(out, &c, sizeof c)) {
        ADLContextImpl *doomed = nullptr;
        {
            tt::SysvScopedLock l(adl_lock);
            if (unlink_ctx_locked(c) && --c->refs == 0) doomed = c;
        }
        delete doomed;
        return ADL_ERR_INVALID_PARAM;
    }
    return ADL_OK;
}
static CDECL int tt_ADL2_Main_Control_Destroy(void *handle)
{
    if (!handle) return ADL_ERR_NULL_POINTER;
    ADLContextImpl *doomed = nullptr;
    {
        tt::SysvScopedLock l(adl_lock);
        ADLContextImpl *c = nullptr;
        for (ADLContextImpl *p = adl_contexts; p; p = p->next) if (p == handle) { c = p; break; }
        if (!c) return ADL_ERR_INVALID_PARAM;
        unlink_ctx_locked(c);
        if (--c->refs == 0) doomed = c;
    }
    delete doomed;
    adl_drain_retired();
    return ADL_OK;
}
/* ADL 1: one context; a second Create keeps it and succeeds, as AMD's DLL answers (bug: ADL_OK_WARNING sent
 * callers that test != ADL_OK to their failure path, whose ADL_Main_Control_Destroy tore down the first user's
 * context) */
static CDECL int tt_ADL_Main_Control_Create(adl_malloc_t alloc, int enum_connected)
{
    (void)enum_connected;
    if (!tt_code_callable((const void *)alloc)) return ADL_ERR_INVALID_CALLBACK;
    {
        tt::SysvScopedLock l(adl_lock);
        if (adl_default) { adl_default->alloc = alloc; return ADL_OK; }
    }
    ADLContextImpl *c = build(alloc);
    if (!c) return ADL_ERR;
    {
        tt::SysvScopedLock l(adl_lock);
        if (adl_default) { adl_default->alloc = alloc; }
        else { c->next = adl_contexts; adl_contexts = c; adl_default = c; c = nullptr; }
    }
    delete c;
    return ADL_OK;
}
static CDECL int tt_ADL_Main_Control_Destroy(void)
{
    ADLContextImpl *doomed = nullptr;
    {
        tt::SysvScopedLock l(adl_lock);
        ADLContextImpl *c = adl_default;
        if (!c) return ADL_OK;   /* nothing to release */
        unlink_ctx_locked(c);
        if (--c->refs == 0) doomed = c;
    }
    delete doomed;
    adl_drain_retired();
    return ADL_OK;
}
static CDECL int tt_ADL_Main_Control_Refresh(void) { Held h(nullptr); return h.c ? ADL_OK : h.err; }
static CDECL int tt_ADL2_Main_Control_Refresh(void *ctx) { Held h(ctx); return h.c ? ADL_OK : h.err; }
static CDECL int tt_ADL2_Main_Control_IsFunctionValid(void *ctx, HMODULE, const char *name)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!name) return 0;
    std::string nm;
    if (!tt_peek_guest_astr(name, nm)) return 0;
    /* a function that does something: the ones with an implementation, not the not-supported stubs */
    extern bool tt_adl_implemented(const char *name);
    return tt_adl_implemented(nm.c_str()) ? 1 : 0;
}
static CDECL void *tt_ADL2_Main_Control_GetProcAddress(void *ctx, HMODULE, const char *name)
{
    Held h(ctx);
    if (!h.c || !name) return nullptr;
    std::string nm;
    if (!tt_peek_guest_astr(name, nm)) return nullptr;
    return tt_builtin_lookup("atiadlxx", nm.c_str());
}
static CDECL int tt_ADL_Main_Control_IsFunctionValid(HMODULE m, const char *name) { return tt_ADL2_Main_Control_IsFunctionValid(nullptr, m, name); }
static CDECL void *tt_ADL_Main_Control_GetProcAddress(HMODULE m, const char *name) { return tt_ADL2_Main_Control_GetProcAddress(nullptr, m, name); }

/* ---- versions */
static void versions(char *drv, char *catalyst, char *crimson, char *link)
{
    snprintf(drv, ADL_MAX_PATH, "%s", tt_amd_driver_version);
    *catalyst = 0;   /* Catalyst numbering ended with Crimson (2015) */
    if (crimson) snprintf(crimson, ADL_MAX_PATH, "%s", tt_amd_software_version);
    snprintf(link, ADL_MAX_PATH, "http://support.amd.com/drivers/xml/driver_09_us.xml");
}
static CDECL int tt_ADL2_Graphics_Versions_Get(void *ctx, ADLVersionsInfo *v)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!v) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(v, sizeof *v)) return ADL_ERR_INVALID_PARAM;
    ADLVersionsInfo out = {};
    versions(out.strDriverVer, out.strCatalystVersion, nullptr, out.strCatalystWebLink);
    return tt_poke_copy(v, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Graphics_Versions_Get(ADLVersionsInfo *v) { return tt_ADL2_Graphics_Versions_Get(nullptr, v); }
static CDECL int tt_ADL2_Graphics_VersionsX2_Get(void *ctx, ADLVersionsInfoX2 *v)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!v) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(v, sizeof *v)) return ADL_ERR_INVALID_PARAM;
    ADLVersionsInfoX2 out = {};
    versions(out.strDriverVer, out.strCatalystVersion, out.strCrimsonVersion, out.strCatalystWebLink);
    return tt_poke_copy(v, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Graphics_VersionsX2_Get(ADLVersionsInfoX2 *v) { return tt_ADL2_Graphics_VersionsX2_Get(nullptr, v); }
/* the driver of one GPU (hybrid systems may run two): one driver here */
static CDECL int tt_ADL2_Graphics_VersionsX3_Get(void *ctx, int i, ADLVersionsInfoX2 *v)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!v) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(v, sizeof *v)) return ADL_ERR_INVALID_PARAM;
    ADLVersionsInfoX2 out = {};
    versions(out.strDriverVer, out.strCatalystVersion, out.strCrimsonVersion, out.strCatalystWebLink);
    return tt_poke_copy(v, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}

static uint64_t adl_mono_ms(void)
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* Per-GPU cached sysfs/hwmon telemetry (short monotonic TTL for dynamic sensors/clocks,
 * once-cached for immutable PCI BAR / max link width fields). */
struct AdlActivitySnap {
    long long busy = -1;
    int s_lo = 0, s_hi = 0, s_cur = -1;
    int m_lo = 0, m_hi = 0, m_cur = -1;
    bool s_ok = false, m_ok = false;
    long long cur_link = 0;
};
struct AdlGpuSysfsCache {
    std::string temp_path;
    int temp_mc = -1;
    uint64_t temp_ts_ms = 0;
    bool temp_known = false;
    bool act_valid = false;
    uint64_t act_ts_ms = 0;
    AdlActivitySnap act{};
    bool vram_valid = false;
    uint64_t vram_ts_ms = 0;
    long long vram_used = -1;
    bool vis_vram_valid = false;
    long long vis_vram = -1;
    bool max_link_valid = false;
    long long max_link = -1;
};
static pthread_mutex_t g_adl_sysfs_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uint64_t, AdlGpuSysfsCache> g_adl_sysfs_cache;

static inline uint64_t adl_gpu_key(const tt_gpu &g)
{
    if (!g.pci) return 0;
    return (1ULL << 63) | ((uint64_t)(g.domain & 0xFFFFu) << 24) |
           ((uint64_t)(g.bus & 0xFFu) << 16) | ((uint64_t)(g.dev & 0xFFu) << 8) |
           (uint64_t)(g.func & 0xFFu);
}

static bool dpm_levels_read(const tt_gpu &g, const char *file, int *lo, int *hi, int *cur)
{
    char p[512]; tt_gpu_sysfs(g, p, sizeof p);
    if (!*p) return false;
    strncat(p, "/", sizeof p - strlen(p) - 1); strncat(p, file, sizeof p - strlen(p) - 1);
    FILE *f = fopen(p, "re");
    if (!f) return false;
    std::string line; bool any = false;
    *cur = -1;
    while (tt_getline_str(f, line)) {
        int lvl, mhz;
        if (sscanf(line.c_str(), "%d: %d", &lvl, &mhz) != 2 || mhz <= 0) continue;
        if (!any || mhz < *lo) *lo = mhz;
        if (!any || mhz > *hi) *hi = mhz;
        if (strchr(line.c_str(), '*')) *cur = mhz;
        any = true;
    }
    fclose(f);
    return any;
}

static long long adl_vram_used_cached(const tt_gpu &g)
{
    uint64_t key = adl_gpu_key(g);
    if (!key) return -1;
    constexpr uint64_t kVramTtlMs = 200ULL;
    uint64_t now = adl_mono_ms();
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end() && it->second.vram_valid && (now - it->second.vram_ts_ms) < kVramTtlMs)
            return it->second.vram_used;
    }
    long long v = tt_gpu_sysfs_int(g, "mem_info_vram_used", -1);
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end()) {
            it->second.vram_used = v;
            it->second.vram_ts_ms = now;
            it->second.vram_valid = true;
        } else if (tt::try_hash_insert_probe(g_adl_sysfs_cache)) {
            AdlGpuSysfsCache e{};
            e.vram_used = v; e.vram_ts_ms = now; e.vram_valid = true;
            g_adl_sysfs_cache.emplace(key, std::move(e));
        }
    }
    return v;
}

static long long adl_vis_vram_total_cached(const tt_gpu &g)
{
    uint64_t key = adl_gpu_key(g);
    if (!key) return -1;
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end() && it->second.vis_vram_valid)
            return it->second.vis_vram;
    }
    long long v = tt_gpu_sysfs_int(g, "mem_info_vis_vram_total", -1);
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end()) {
            it->second.vis_vram = v;
            it->second.vis_vram_valid = true;
        } else if (tt::try_hash_insert_probe(g_adl_sysfs_cache)) {
            AdlGpuSysfsCache e{};
            e.vis_vram = v; e.vis_vram_valid = true;
            g_adl_sysfs_cache.emplace(key, std::move(e));
        }
    }
    return v;
}

static long long adl_max_link_width_cached(const tt_gpu &g, long long fallback)
{
    uint64_t key = adl_gpu_key(g);
    if (!key) return fallback;
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end() && it->second.max_link_valid)
            return it->second.max_link >= 0 ? it->second.max_link : fallback;
    }
    long long v = tt_gpu_sysfs_int(g, "max_link_width", -1);
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end()) {
            it->second.max_link = v;
            it->second.max_link_valid = true;
        } else if (tt::try_hash_insert_probe(g_adl_sysfs_cache)) {
            AdlGpuSysfsCache e{};
            e.max_link = v; e.max_link_valid = true;
            g_adl_sysfs_cache.emplace(key, std::move(e));
        }
    }
    return v >= 0 ? v : fallback;
}

static AdlActivitySnap adl_activity_cached(const tt_gpu &g)
{
    uint64_t key = adl_gpu_key(g);
    if (!key) return {};
    constexpr uint64_t kActTtlMs = 200ULL;
    uint64_t now = adl_mono_ms();
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end() && it->second.act_valid && (now - it->second.act_ts_ms) < kActTtlMs)
            return it->second.act;
    }
    AdlActivitySnap snap{};
    snap.busy = tt_gpu_sysfs_int(g, "gpu_busy_percent", -1);
    snap.s_ok = dpm_levels_read(g, "pp_dpm_sclk", &snap.s_lo, &snap.s_hi, &snap.s_cur);
    snap.m_ok = dpm_levels_read(g, "pp_dpm_mclk", &snap.m_lo, &snap.m_hi, &snap.m_cur);
    snap.cur_link = tt_gpu_sysfs_int(g, "current_link_width", 0);
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end()) {
            it->second.act = snap;
            it->second.act_ts_ms = now;
            it->second.act_valid = true;
        } else if (tt::try_hash_insert_probe(g_adl_sysfs_cache)) {
            AdlGpuSysfsCache e{};
            e.act = snap; e.act_ts_ms = now; e.act_valid = true;
            g_adl_sysfs_cache.emplace(key, std::move(e));
        }
    }
    return snap;
}

/* GRAPHICS_PLATFORM_DESKTOP 0, MOBILE 1: a machine with a battery is a notebook */
static bool has_battery(void)
{
    static uint64_t g_batt_cache = 0; /* bit63: valid, bit62: has_battery, bits0..61: mono_ms */
    constexpr uint64_t kValidBit = 1ULL << 63;
    constexpr uint64_t kValBit   = 1ULL << 62;
    constexpr uint64_t kTsMask   = (1ULL << 62) - 1ULL;
    constexpr uint64_t kTtlMs    = 5000ULL;
    uint64_t now = adl_mono_ms() & kTsMask;
    uint64_t cur = __atomic_load_n(&g_batt_cache, __ATOMIC_ACQUIRE);
    if ((cur & kValidBit) && ((now - (cur & kTsMask)) & kTsMask) < kTtlMs)
        return (cur & kValBit) != 0;
    bool r = false;
    if (DIR *d = opendir("/sys/class/power_supply")) {
        while (dirent *e = readdir(d)) {
            char p[300]; snprintf(p, sizeof p, "/sys/class/power_supply/%s/scope", e->d_name);
            if (FILE *f = fopen(p, "re")) {                          /* "Device": a peripheral's battery, not the machine's */
                std::string t; bool dev = tt_getline_str(f, t) && !strncmp(t.c_str(), "Device", 6);
                fclose(f);
                if (dev) continue;
            }
            snprintf(p, sizeof p, "/sys/class/power_supply/%s/type", e->d_name);
            if (FILE *f = fopen(p, "re")) {
                std::string t; if (tt_getline_str(f, t) && !strncmp(t.c_str(), "Battery", 7)) r = true;
                fclose(f);
            }
        }
        closedir(d);
    }
    uint64_t next = kValidBit | (r ? kValBit : 0ULL) | now;
    __atomic_store_n(&g_batt_cache, next, __ATOMIC_RELEASE);
    return r;
}
static CDECL int tt_ADL2_Graphics_Platform_Get(void *ctx, int *platform)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!platform) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(platform, sizeof *platform)) return ADL_ERR_INVALID_PARAM;
    int v = has_battery() ? 1 : 0;
    return tt_poke_copy(platform, &v, sizeof v) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Graphics_Platform_Get(int *platform) { return tt_ADL2_Graphics_Platform_Get(nullptr, platform); }

/* ---- adapters */
static CDECL int tt_ADL2_Adapter_NumberOfAdapters_Get(void *ctx, int *n)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!n) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(n, sizeof *n)) return ADL_ERR_INVALID_PARAM;
    int cnt = (int)h.c->adapters.size();
    return tt_poke_copy(n, &cnt, sizeof cnt) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Adapter_NumberOfAdapters_Get(int *n) { return tt_ADL2_Adapter_NumberOfAdapters_Get(nullptr, n); }

static void adapter_info(ADLContextImpl *c, int i, ADLAdapterInfo *a)
{
    const Adapter &ad = c->adapters[(size_t)i];
    const tt_gpu &g = gpu_of(c, i);
    memset(a, 0, sizeof *a);
    a->iSize = sizeof *a;
    a->iAdapterIndex = i;
    snprintf(a->strPNPString, sizeof a->strPNPString, "%s", ad.pnp);
    /* the UDID: the PNP string with '\' as '_' and an 'A' */
    size_t k = 0;
    for (; ad.pnp[k] && k < sizeof a->strUDID - 2; k++) a->strUDID[k] = ad.pnp[k] == '\\' ? '_' : ad.pnp[k];
    a->strUDID[k] = 'A';
    a->iBusNumber = (int)g.bus; a->iDeviceNumber = (int)g.dev; a->iFunctionNumber = (int)g.func;
    a->iVendorID = 1002;   /* ADL reports the PCI vendor ID's hex digits as a decimal number */
    snprintf(a->strAdapterName, sizeof a->strAdapterName, "%s", g.name);
    snprintf(a->strDisplayName, sizeof a->strDisplayName, "%s", ad.gdi);
    a->iPresent = 1;
    a->iExist = 1;
    snprintf(a->strDriverPath, sizeof a->strDriverPath,
             "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\%04d", c->adapters[(size_t)i].gpu);
    a->iOSDisplayIndex = ad.display >= 0 ? ad.display : i;
}
static CDECL int tt_ADL2_Adapter_AdapterInfo_Get(void *ctx, ADLAdapterInfo *out, int size)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!out) return ADL_ERR_NULL_POINTER;
    int n = (int)h.c->adapters.size();
    if (size < (int)sizeof *out * n || size <= 0) return ADL_ERR_INVALID_PARAM_SIZE;
    if (n && !tt_mem_writable(out, sizeof *out * (size_t)n)) return ADL_ERR_INVALID_PARAM;
    for (int i = 0; i < n; i++) {
        ADLAdapterInfo item;
        adapter_info(h.c, i, &item);
        if (!tt_poke_copy(&out[i], &item, sizeof item)) return ADL_ERR_INVALID_PARAM;
    }
    return ADL_OK;
}
static CDECL int tt_ADL_Adapter_AdapterInfo_Get(ADLAdapterInfo *out, int size) { return tt_ADL2_Adapter_AdapterInfo_Get(nullptr, out, size); }
/* the array from the program's allocator */
static CDECL int tt_ADL2_Adapter_AdapterInfoX2_Get(void *ctx, ADLAdapterInfo **out)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!out) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(out, sizeof *out)) return ADL_ERR_INVALID_PARAM;
    int n = (int)h.c->adapters.size();
    size_t bytes = sizeof(ADLAdapterInfo) * (size_t)n;
    ADLAdapterInfo *buf = n ? (ADLAdapterInfo *)adl_call_alloc(h.alloc, bytes) : nullptr;
    if (n && (!buf || !tt_mem_writable(buf, bytes))) {
        ADLAdapterInfo *nullp = nullptr;
        (void)tt_poke_copy(out, &nullp, sizeof nullp);
        return ADL_ERR;
    }
    if (!tt_poke_copy(out, &buf, sizeof buf)) return ADL_ERR_INVALID_PARAM;
    for (int i = 0; i < n; i++) {
        ADLAdapterInfo item;
        adapter_info(h.c, i, &item);
        if (!tt_poke_copy(&buf[i], &item, sizeof item)) return ADL_ERR_INVALID_PARAM;
    }
    return ADL_OK;
}
static CDECL int tt_ADL_Adapter_AdapterInfoX2_Get(ADLAdapterInfo **out) { return tt_ADL2_Adapter_AdapterInfoX2_Get(nullptr, out); }

static CDECL int tt_ADL2_Adapter_Active_Get(void *ctx, int i, int *active)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!active) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(active, sizeof *active)) return ADL_ERR_INVALID_PARAM;
    int one = 1;   /* every display source listed has its monitor; GPUs without monitors count as active too */
    return tt_poke_copy(active, &one, sizeof one) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Adapter_Active_Get(int i, int *active) { return tt_ADL2_Adapter_Active_Get(nullptr, i, active); }

/* ADL_ASIC_DISCRETE 1, ADL_ASIC_INTEGRATED 2, ADL_ASIC_FUSION 0x20 (APU); valid bits ADL_ASIC_MASK */
static CDECL int tt_ADL2_Adapter_ASICFamilyType_Get(void *ctx, int i, int *type, int *valids)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!type || !valids) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(type, sizeof *type) || !tt_mem_writable(valids, sizeof *valids)) return ADL_ERR_INVALID_PARAM;
    int tv = gpu_of(h.c, i).integrated ? 0x2 | 0x20 : 0x1;
    int vv = 0xAF;
    return (tt_poke_copy(type, &tv, sizeof tv) && tt_poke_copy(valids, &vv, sizeof vv)) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Adapter_ASICFamilyType_Get(int i, int *type, int *valids) { return tt_ADL2_Adapter_ASICFamilyType_Get(nullptr, i, type, valids); }

/* the maximum clocks (MHz), as the function returns on Windows despite its name */
static CDECL int tt_ADL2_Adapter_ObservedClockInfo_Get(void *ctx, int i, int *core, int *mem)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!core || !mem) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(core, sizeof *core) || !tt_mem_writable(mem, sizeof *mem)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    int c_mhz = g.core_mhz, m_mhz = g.mem_mhz;
    return (tt_poke_copy(core, &c_mhz, sizeof c_mhz) && tt_poke_copy(mem, &m_mhz, sizeof m_mhz)) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Adapter_ObservedClockInfo_Get(int i, int *core, int *mem) { return tt_ADL2_Adapter_ObservedClockInfo_Get(nullptr, i, core, mem); }

/* ADL_GRAPHIC_CORE_GENERATION_PRE_GCN 1, _GCN 2, _RDNA 3; RDNA counts work group processors */
static CDECL int tt_ADL2_Adapter_Graphic_Core_Info_Get(void *ctx, int i, ADLGraphicCoreInfo *info)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!info) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(info, sizeof *info)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    if (!g.amdgpu) return ADL_ERR_NOT_SUPPORTED;   /* radeon (not amdgpu) kernel driver: nothing to read */
    ADLGraphicCoreInfo out = {};
    bool rdna = g.asic_family >= TT_ASIC_RDNA;
    out.iGCGen = rdna ? 3 : g.asic_family >= TT_ASIC_GCN1 ? 2 : 1;
    out.iNumCUs = rdna ? g.num_wgp : g.num_cu;
    out.iNumPEsPerCU = rdna ? 128 : 64;
    out.iNumSIMDs = out.iNumCUs * 4;   /* GCN: 4 SIMD16 per CU; RDNA: 2 SIMD32 per CU, 4 per WGP */
    out.iNumROPs = g.num_rops;
    return tt_poke_copy(info, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL2_Adapter_MemoryInfo_Get(void *ctx, int i, ADLMemoryInfo *mi)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!mi) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(mi, sizeof *mi)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    ADLMemoryInfo out = {};
    out.iMemorySize = (long long)g.local_bytes;
    snprintf(out.strMemoryType, sizeof out.strMemoryType, "%s", g.vram_type ? g.vram_type : "Unknown");
    out.iMemoryBandwidth = g.mem_bandwidth;   /* MB/s */
    return tt_poke_copy(mi, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Adapter_MemoryInfo_Get(int i, ADLMemoryInfo *mi) { return tt_ADL2_Adapter_MemoryInfo_Get(nullptr, i, mi); }
/* VRAM in use (MB): the kernel's count */
static CDECL int tt_ADL2_Adapter_VRAMUsage_Get(void *ctx, int i, int *mb)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!mb) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(mb, sizeof *mb)) return ADL_ERR_INVALID_PARAM;
    long long used = adl_vram_used_cached(gpu_of(h.c, i));
    if (used < 0) return ADL_ERR_NOT_SUPPORTED;
    int v = (int)(used >> 20);
    return tt_poke_copy(mb, &v, sizeof v) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
/* the memory size in MB the driver uses (the dedicated memory) */
static CDECL int tt_ADL2_Adapter_DedicatedVRAMUsage_Get(void *ctx, int i, int *mb) { return tt_ADL2_Adapter_VRAMUsage_Get(ctx, i, mb); }

/* ---- Crossfire: one GPU renders */
[[gnu::noinline]] static CDECL int tt_ADL2_Adapter_Crossfire_Caps(void *ctx, int i, int *preferred, int *n, void **combos)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    (void)preferred; (void)n; (void)combos;
    return ADL_ERR_NOT_SUPPORTED;
}
static CDECL int tt_ADL_Adapter_Crossfire_Caps(int i, int *preferred, int *n, void **combos) { return tt_ADL2_Adapter_Crossfire_Caps(nullptr, i, preferred, n, combos); }
static CDECL int tt_ADL2_Adapter_Crossfire_Get(void *ctx, int i, void *, void *) { return tt_ADL2_Adapter_Crossfire_Caps(ctx, i, nullptr, nullptr, nullptr); }
static CDECL int tt_ADL_Adapter_Crossfire_Get(int i, void *a, void *b) { return tt_ADL2_Adapter_Crossfire_Get(nullptr, i, a, b); }
static CDECL int tt_ADL_Display_MVPUStatus_Get(int i, ADLMVPUStatus *s)
{
    Held h(nullptr);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!s) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(s, sizeof *s)) return ADL_ERR_INVALID_PARAM;
    ADLMVPUStatus out = {};
    out.iSize = sizeof out;   /* no multi-GPU group active */
    return tt_poke_copy(s, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}

/* ---- displays */
/* the monitors of adapter i (-1: all) */
static size_t count_displays(const ADLContextImpl *c, int i, int display)
{
    size_t cnt = 0;
    for (size_t a = 0; a < c->adapters.size(); a++) {
        int disp = c->adapters[a].display;
        if ((i < 0 || (size_t)i == a) && disp >= 0 && (display == -1 || disp == display)) cnt++;
    }
    return cnt;
}
static CDECL int tt_ADL2_Display_DisplayInfo_Get(void *ctx, int i, int *n, ADLDisplayInfo **out, int force_detect)
{
    (void)force_detect;
    Held h(ctx);
    if (!h.c) return h.err;
    if (!n || !out) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(n, sizeof *n) || !tt_mem_writable(out, sizeof *out)) return ADL_ERR_INVALID_PARAM;
    if (i != -1 && !valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    size_t count = count_displays(h.c, i, -1);
    int zero_n = 0; ADLDisplayInfo *null_out = nullptr;
    if (!tt_poke_copy(n, &zero_n, sizeof zero_n) || !tt_poke_copy(out, &null_out, sizeof null_out)) return ADL_ERR_INVALID_PARAM;
    if (!count) return ADL_OK;
    size_t bytes = sizeof(ADLDisplayInfo) * count;
    ADLDisplayInfo *buf = (ADLDisplayInfo *)adl_call_alloc(h.alloc, bytes);
    if (!buf || !tt_mem_writable(buf, bytes)) {
        ADLDisplayInfo *nullp = nullptr;
        (void)tt_poke_copy(out, &nullp, sizeof nullp);
        return ADL_ERR;
    }
    if (!tt_poke_copy(out, &buf, sizeof buf)) return ADL_ERR_INVALID_PARAM;
    size_t k = 0;
    for (size_t a = 0; a < h.c->adapters.size(); a++) {
        if ((i >= 0 && (size_t)i != a) || h.c->adapters[a].display < 0) continue;
        const Adapter &ad = h.c->adapters[a];
        const tt_gpu_display &d = h.c->displays[(size_t)ad.display];
        ADLDisplayInfo o = {};
        o.displayID = { ad.display, ad.display, (int)a, (int)a };
        o.iDisplayControllerIndex = ad.display;
        snprintf(o.strDisplayName, sizeof o.strDisplayName, "%s", d.name);
        char mfg[4] = { (char)('@' + (d.mfg >> 10 & 31)), (char)('@' + (d.mfg >> 5 & 31)), (char)('@' + (d.mfg & 31)), 0 };
        snprintf(o.strDisplayManufacturerName, sizeof o.strDisplayManufacturerName, "%s", d.mfg ? mfg : "");
        o.iDisplayType = 2;           /* ADL_DT_LCD_PANEL */
        o.iDisplayOutputType = 4;     /* ADL_DOT_DIGITAL */
        o.iDisplayInfoValue = 1 | 2;  /* DISPLAYCONNECTED | DISPLAYMAPPED */
        o.iDisplayInfoMask = o.iDisplayInfoValue;
        if (!tt_poke_copy(&buf[k++], &o, sizeof o)) return ADL_ERR_INVALID_PARAM;
    }
    int cnt = (int)count;
    if (!tt_poke_copy(n, &cnt, sizeof cnt)) return ADL_ERR_INVALID_PARAM;
    return ADL_OK;
}
static CDECL int tt_ADL_Display_DisplayInfo_Get(int i, int *n, ADLDisplayInfo **out, int force) { return tt_ADL2_Display_DisplayInfo_Get(nullptr, i, n, out, force); }

static CDECL int tt_ADL2_Display_DisplayMapConfig_Get(void *ctx, int i, int *nmaps, ADLDisplayMap **maps, int *ntargets, ADLDisplayTarget **targets, int options)
{
    (void)options;
    Held h(ctx);
    if (!h.c) return h.err;
    if (!nmaps || !maps || !ntargets || !targets) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(nmaps, sizeof *nmaps) || !tt_mem_writable(maps, sizeof *maps) ||
        !tt_mem_writable(ntargets, sizeof *ntargets) || !tt_mem_writable(targets, sizeof *targets))
        return ADL_ERR_INVALID_PARAM;
    if (i != -1 && !valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    size_t count = count_displays(h.c, i, -1);
    int zero_n = 0; ADLDisplayMap *null_m = nullptr; ADLDisplayTarget *null_t = nullptr;
    if (!tt_poke_copy(nmaps, &zero_n, sizeof zero_n) || !tt_poke_copy(ntargets, &zero_n, sizeof zero_n) ||
        !tt_poke_copy(maps, &null_m, sizeof null_m) || !tt_poke_copy(targets, &null_t, sizeof null_t))
        return ADL_ERR_INVALID_PARAM;
    if (!count) return ADL_OK;
    int n = (int)count;
    /* each block the program's allocator gave stays in its out-pointer, for the program to free, even when the
     * other allocation fails (bug: a successful first block was lost) */
    size_t mbytes = sizeof(ADLDisplayMap) * count;
    ADLDisplayMap *mbuf = (ADLDisplayMap *)adl_call_alloc(h.alloc, mbytes);
    if (!mbuf || !tt_mem_writable(mbuf, mbytes)) {
        ADLDisplayMap *nullp = nullptr;
        (void)tt_poke_copy(maps, &nullp, sizeof nullp);
        return ADL_ERR;
    }
    if (!tt_poke_copy(maps, &mbuf, sizeof mbuf)) return ADL_ERR_INVALID_PARAM;
    /* Populate mbuf BEFORE the second guest allocator callback so mbuf is never written after it. */
    int k = 0;
    for (size_t a = 0; a < h.c->adapters.size(); a++) {
        if ((i >= 0 && (size_t)i != a) || h.c->adapters[a].display < 0) continue;
        const Adapter &ad = h.c->adapters[a];
        const tt_gpu_display &d = h.c->displays[(size_t)ad.display];
        ADLDisplayMap m = {};
        m.iDisplayMapIndex = k;
        m.displayMode.iAdapterIndex = (int)a;
        m.displayMode.displayID = { ad.display, ad.display, (int)a, (int)a };
        m.displayMode.iXPos = d.x; m.displayMode.iYPos = d.y; m.displayMode.iXRes = d.w; m.displayMode.iYRes = d.h;
        m.displayMode.iColourDepth = 32;
        m.displayMode.fRefreshRate = d.hz;
        m.displayMode.iModeMask = 0xFF;
        m.displayMode.iModeValue = 0x46;   /* as the driver reports a desktop mode: refresh rate rounded, progressive */
        m.iNumDisplayTarget = 1;
        m.iFirstDisplayTargetArrayIndex = k;
        m.iDisplayMapMask = 0xF;
        m.iDisplayMapValue = 4;            /* ADL_DISPLAY_DISPLAYMAP_MANNER_SINGLE */
        if (!tt_poke_copy(&mbuf[k], &m, sizeof m)) return ADL_ERR_INVALID_PARAM;
        k++;
    }
    size_t tbytes = sizeof(ADLDisplayTarget) * count;
    ADLDisplayTarget *tbuf = (ADLDisplayTarget *)adl_call_alloc(h.alloc, tbytes);
    if (!tbuf || !tt_mem_writable(tbuf, tbytes)) {
        ADLDisplayTarget *nullp = nullptr;
        (void)tt_poke_copy(targets, &nullp, sizeof nullp);
        return ADL_ERR;
    }
    if (!tt_poke_copy(targets, &tbuf, sizeof tbuf)) return ADL_ERR_INVALID_PARAM;
    k = 0;
    for (size_t a = 0; a < h.c->adapters.size(); a++) {
        if ((i >= 0 && (size_t)i != a) || h.c->adapters[a].display < 0) continue;
        const Adapter &ad = h.c->adapters[a];
        ADLDisplayTarget t = {};
        t.displayID = { ad.display, ad.display, (int)a, (int)a };
        t.iDisplayMapIndex = k;
        t.iDisplayTargetMask = t.iDisplayTargetValue = 1;   /* ADL_DISPLAY_DISPLAYTARGET_PREFERRED */
        if (!tt_poke_copy(&tbuf[k], &t, sizeof t)) return ADL_ERR_INVALID_PARAM;
        k++;
    }
    if (!tt_poke_copy(nmaps, &n, sizeof n) || !tt_poke_copy(ntargets, &n, sizeof n)) return ADL_ERR_INVALID_PARAM;
    return ADL_OK;
}
static CDECL int tt_ADL_Display_DisplayMapConfig_Get(int i, int *nm, ADLDisplayMap **m, int *nt, ADLDisplayTarget **t, int o) { return tt_ADL2_Display_DisplayMapConfig_Get(nullptr, i, nm, m, nt, t, o); }

/* EDID data and HDR capabilities (DXGI's IDXGIOutput6::GetDesc1) of a monitor */
static CDECL int tt_ADL2_Display_DDCInfo2_Get(void *ctx, int i, int display, ADLDDCInfo2 *info)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!info) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(info, sizeof *info)) return ADL_ERR_INVALID_PARAM;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (display < 0 || (size_t)display >= h.c->displays.size()) return ADL_ERR_INVALID_DISPLAY_IDX;
    const tt_gpu_display &d = h.c->displays[(size_t)display];
    ADLDDCInfo2 out = {};
    out.ulSize = sizeof out;
    out.ulSupportsDDC = 1;
    out.ulManufacturerID = d.mfg; out.ulProductID = d.product; out.ulSerialID = (int)d.serial;
    snprintf(out.cDisplayName, sizeof out.cDisplayName, "%s", d.name);
    out.ulMaxHResolution = d.max_w; out.ulMaxVResolution = d.max_h; out.ulMaxRefresh = (int)(d.max_hz + 0.5f);
    out.ulPTMCx = d.max_w; out.ulPTMCy = d.max_h; out.ulPTMRefreshRate = (int)(d.max_hz + 0.5f);
    out.iPanelPixelFormat = 0x4;                     /* RGB888 */
    out.iSupportedTransferFunction = 0x1 | 0x10;     /* sRGB, linear */
    out.iSupportedColorSpace = 0x1;                  /* sRGB */
    if (d.hdr10) {
        out.iSupportedHDR = 1;
        out.iPanelPixelFormat |= 0x8;                /* RGB101010 */
        out.iSupportedTransferFunction |= 0x4;       /* PQ */
        out.iSupportedColorSpace |= 0x8;             /* BT.2020 */
    }
    auto c = [](double v) { return (int)(v * 10000 + 0.5); };
    out.iNativeDisplayChromaticityRedX = c(d.red[0]); out.iNativeDisplayChromaticityRedY = c(d.red[1]);
    out.iNativeDisplayChromaticityGreenX = c(d.green[0]); out.iNativeDisplayChromaticityGreenY = c(d.green[1]);
    out.iNativeDisplayChromaticityBlueX = c(d.blue[0]); out.iNativeDisplayChromaticityBlueY = c(d.blue[1]);
    out.iNativeDisplayChromaticityWhitePointX = c(d.white[0]); out.iNativeDisplayChromaticityWhitePointY = c(d.white[1]);
    out.ulMinLuminanceData = (int)(d.min_lum * 10000 + 0.5);   /* 1/10000 nit */
    out.ulMaxLuminanceData = (int)(d.max_lum + 0.5);
    out.ulAvgLuminanceData = (int)(d.max_full_frame_lum + 0.5);
    return tt_poke_copy(info, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Display_DDCInfo2_Get(int i, int display, ADLDDCInfo2 *info) { return tt_ADL2_Display_DDCInfo2_Get(nullptr, i, display, info); }

/* ---- sensors: the amdgpu driver's sysfs files */
static int temperature_mc(const tt_gpu &g)   /* millidegrees Celsius, -1 unknown */
{
    uint64_t key = adl_gpu_key(g);
    if (!key) return -1;
    constexpr uint64_t kTempTtlMs = 200ULL;
    constexpr uint64_t kHwmonNegTtlMs = 5000ULL;
    uint64_t now = adl_mono_ms();
    std::string cached_path;
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end() && it->second.temp_known) {
            uint64_t ttl = it->second.temp_mc >= 0 ? kTempTtlMs : kHwmonNegTtlMs;
            if ((now - it->second.temp_ts_ms) < ttl)
                return it->second.temp_mc;
            if (!it->second.temp_path.empty() && tt::try_str_reserve(cached_path, it->second.temp_path.size()))
                cached_path.assign(it->second.temp_path);
        }
    }
    if (!cached_path.empty()) {
        int r = -1;
        if (FILE *f = fopen(cached_path.c_str(), "re")) {
            if (fscanf(f, "%d", &r) != 1) r = -1;
            fclose(f);
            tt::SysvScopedLock lk(g_adl_sysfs_mu);
            auto it = g_adl_sysfs_cache.find(key);
            if (it != g_adl_sysfs_cache.end()) {
                it->second.temp_mc = r;
                it->second.temp_ts_ms = now;
                it->second.temp_known = true;
            }
            return r;
        }
        if (errno != ENOENT && errno != ENODEV) return -1;
    }
    char dir[512]; tt_gpu_sysfs(g, dir, sizeof dir);
    if (!*dir) return -1;
    strncat(dir, "/hwmon", sizeof dir - strlen(dir) - 1);
    int r = -1;
    std::string found_path;
    if (DIR *d = opendir(dir)) {
        while (dirent *e = readdir(d)) {
            if (strncmp(e->d_name, "hwmon", 5)) continue;
            char p[800]; snprintf(p, sizeof p, "%s/%s/temp1_input", dir, e->d_name);
            if (FILE *f = fopen(p, "re")) {
                if (fscanf(f, "%d", &r) != 1) r = -1;
                fclose(f);
                if (r >= 0) {
                    if (tt::try_str_reserve(found_path, strlen(p))) found_path.assign(p);
                    break;
                }
            }
        }
        closedir(d);
    }
    {
        tt::SysvScopedLock lk(g_adl_sysfs_mu);
        auto it = g_adl_sysfs_cache.find(key);
        if (it != g_adl_sysfs_cache.end()) {
            it->second.temp_path = std::move(found_path);
            it->second.temp_mc = r;
            it->second.temp_ts_ms = now;
            it->second.temp_known = true;
        } else if (tt::try_hash_insert_probe(g_adl_sysfs_cache)) {
            AdlGpuSysfsCache e{};
            e.temp_path = std::move(found_path);
            e.temp_mc = r; e.temp_ts_ms = now; e.temp_known = true;
            g_adl_sysfs_cache.emplace(key, std::move(e));
        }
    }
    return r;
}
static CDECL int tt_ADL2_OverdriveN_Temperature_Get(void *ctx, int i, int type, int *t)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!t) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(t, sizeof *t)) return ADL_ERR_INVALID_PARAM;
    if (type != 1 /* ODNTemperatureType_Core */) return ADL_ERR_NOT_SUPPORTED;
    int mc = temperature_mc(gpu_of(h.c, i));
    if (mc < 0) return ADL_ERR_NOT_SUPPORTED;
    return tt_poke_copy(t, &mc, sizeof mc) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL2_Overdrive5_Temperature_Get(void *ctx, int i, int controller, ADLTemperature *t)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!t) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(t, sizeof *t)) return ADL_ERR_INVALID_PARAM;
    if (controller) return ADL_ERR_INVALID_PARAM;   /* one thermal controller */
    int mc = temperature_mc(gpu_of(h.c, i));
    if (mc < 0) return ADL_ERR_NOT_SUPPORTED;
    return tt_poke_copy(&t->iTemperature, &mc, sizeof mc) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Overdrive5_Temperature_Get(int i, int controller, ADLTemperature *t) { return tt_ADL2_Overdrive5_Temperature_Get(nullptr, i, controller, t); }
/* load and current clocks (10 kHz units) */
static CDECL int tt_ADL2_Overdrive5_CurrentActivity_Get(void *ctx, int i, ADLPMActivity *a)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!a) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(a, sizeof *a)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    AdlActivitySnap snap = adl_activity_cached(g);
    if (snap.busy < 0) return ADL_ERR_NOT_SUPPORTED;
    ADLPMActivity out = {};
    out.iSize = sizeof out;
    out.iEngineClock = (snap.s_ok && snap.s_cur >= 0 ? snap.s_cur : g.core_mhz) * 100;
    out.iMemoryClock = (snap.m_ok && snap.m_cur >= 0 ? snap.m_cur : g.mem_mhz) * 100;
    out.iActivityPercent = (int)snap.busy;
    out.iCurrentBusLanes = (int)snap.cur_link;
    out.iMaximumBusLanes = (int)adl_max_link_width_cached(g, snap.cur_link);
    return tt_poke_copy(a, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Overdrive5_CurrentActivity_Get(int i, ADLPMActivity *a) { return tt_ADL2_Overdrive5_CurrentActivity_Get(nullptr, i, a); }

/* Overdrive (tuning): not offered */
static CDECL int tt_ADL2_Overdrive_Caps(void *ctx, int i, int *supported, int *enabled, int *version)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!supported || !enabled || !version) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(supported, sizeof *supported) || !tt_mem_writable(enabled, sizeof *enabled) || !tt_mem_writable(version, sizeof *version))
        return ADL_ERR_INVALID_PARAM;
    int zero = 0;
    if (!tt_poke_copy(supported, &zero, sizeof zero) || !tt_poke_copy(enabled, &zero, sizeof zero) || !tt_poke_copy(version, &zero, sizeof zero))
        return ADL_ERR_INVALID_PARAM;
    return ADL_ERR_NOT_SUPPORTED;
}
static CDECL int tt_ADL_Overdrive_Caps(int i, int *s, int *e, int *v) { return tt_ADL2_Overdrive_Caps(nullptr, i, s, e, v); }
/* the clock ranges (10 kHz units): fixed at the GPU's maximum, nothing to tune */
static CDECL int tt_ADL_Display_ODClockInfo_Get(int i, ADLAdapterODClockInfo *ci)
{
    Held h(nullptr);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!ci) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(ci, sizeof *ci)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    ADLAdapterODClockInfo out = {};
    out.iSize = sizeof out;
    out.iFlags = 2;   /* ADL_DL_CLOCKINFO_FLAG_ALWAYSFULLSCREEN3D */
    auto fill = [](ADLODClockSetting &s, int mhz) {
        s.iDefaultClock = s.iCurrentClock = s.iMaxClock = s.iMinClock = s.iRequestedClock = mhz * 100;
        s.iStepClock = 500;
    };
    fill(out.sMemoryClock, g.mem_mhz);
    fill(out.sEngineClock, g.core_mhz);
    return tt_poke_copy(ci, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
/* the driver's performance log device: not available */
static CDECL int tt_ADL2_Device_PMLog_Device_Create(void *ctx, int i, unsigned *dev)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    unsigned zero = 0;
    if (dev && tt_mem_writable(dev, sizeof *dev)) (void)tt_poke_copy(dev, &zero, sizeof zero);
    return ADL_ERR_NOT_SUPPORTED;
}

/* ---- more adapter information */
/* the adapter of the primary monitor (the display source it hangs off), else the first */
static CDECL int tt_ADL2_Adapter_Primary_Get(void *ctx, int *primary)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!primary) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(primary, sizeof *primary)) return ADL_ERR_INVALID_PARAM;
    if (h.c->adapters.empty()) return ADL_ERR;
    int idx = 0;
    for (size_t a = 0; a < h.c->adapters.size(); a++) {
        int d = h.c->adapters[a].display;
        if (d >= 0 && h.c->displays[(size_t)d].primary) { idx = (int)a; break; }
    }
    return tt_poke_copy(primary, &idx, sizeof idx) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Adapter_Primary_Get(int *primary) { return tt_ADL2_Adapter_Primary_Get(nullptr, primary); }

/* AdapterInfoX2 of one adapter, or of all (-1), from the program's allocator; no info bits are claimed */
static CDECL int tt_ADL2_Adapter_AdapterInfoX4_Get(void *ctx, int i, int *n, ADLAdapterInfoX2 **out)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!out || (i == -1 && !n)) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(out, sizeof *out) || (n && !tt_mem_writable(n, sizeof *n))) return ADL_ERR_INVALID_PARAM;
    if (i != -1 && !valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    int first = i == -1 ? 0 : i, count = i == -1 ? (int)h.c->adapters.size() : 1;
    ADLAdapterInfoX2 *null_out = nullptr; int zero_n = 0;
    if (!tt_poke_copy(out, &null_out, sizeof null_out) || (n && !tt_poke_copy(n, &zero_n, sizeof zero_n))) return ADL_ERR_INVALID_PARAM;
    if (!count) return ADL_OK;
    size_t bytes = sizeof(ADLAdapterInfoX2) * (size_t)count;
    ADLAdapterInfoX2 *buf = (ADLAdapterInfoX2 *)adl_call_alloc(h.alloc, bytes);
    if (!buf || !tt_mem_writable(buf, bytes)) {
        ADLAdapterInfoX2 *nullp = nullptr;
        (void)tt_poke_copy(out, &nullp, sizeof nullp);
        return ADL_ERR;
    }
    if (!tt_poke_copy(out, &buf, sizeof buf)) return ADL_ERR_INVALID_PARAM;
    for (int k = 0; k < count; k++) {
        ADLAdapterInfoX2 o = {};
        adapter_info(h.c, first + k, &o.info);
        o.info.iSize = sizeof o;
        o.iInfoMask = o.iInfoValue = 0;
        if (!tt_poke_copy(&buf[k], &o, sizeof o)) return ADL_ERR_INVALID_PARAM;
    }
    if (n && !tt_poke_copy(n, &count, sizeof count)) return ADL_ERR_INVALID_PARAM;
    return ADL_OK;
}

/* MemoryInfo plus the system memory the GPU can use and the part of VRAM the CPU sees (the PCI BAR; all of it
 * with resizable BAR) */
static CDECL int tt_ADL2_Adapter_MemoryInfo2_Get(void *ctx, int i, ADLMemoryInfo2 *mi)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!mi) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(mi, sizeof *mi)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    ADLMemoryInfo2 out = {};
    out.iMemorySize = (long long)g.local_bytes;
    snprintf(out.strMemoryType, sizeof out.strMemoryType, "%s", g.vram_type ? g.vram_type : "Unknown");
    out.iMemoryBandwidth = g.mem_bandwidth;
    out.iHyperMemorySize = (long long)g.shared_bytes;
    long long vis = adl_vis_vram_total_cached(g);
    if (vis < 0 || vis > out.iMemorySize) vis = out.iMemorySize;
    out.iVisibleMemorySize = vis;
    out.iInvisibleMemorySize = out.iMemorySize - vis;
    return tt_poke_copy(mi, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Adapter_MemoryInfo2_Get(int i, ADLMemoryInfo2 *mi) { return tt_ADL2_Adapter_MemoryInfo2_Get(nullptr, i, mi); }

/* base, game and boost clock (MHz): the kernel reports the maximum engine clock only, which is the boost clock;
 * the others are given the same (a GPU at its maximum, as the driver's own ObservedClockInfo reports) */
static CDECL int tt_ADL_Adapter_ObservedGameClockInfo_Get(void *ctx, int i, int *base, int *game, int *boost, int *mem)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!base || !game || !boost || !mem) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(base, sizeof *base) || !tt_mem_writable(game, sizeof *game) ||
        !tt_mem_writable(boost, sizeof *boost) || !tt_mem_writable(mem, sizeof *mem))
        return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    int c_mhz = g.core_mhz, m_mhz = g.mem_mhz;
    return (tt_poke_copy(base, &c_mhz, sizeof c_mhz) && tt_poke_copy(game, &c_mhz, sizeof c_mhz) &&
            tt_poke_copy(boost, &c_mhz, sizeof c_mhz) && tt_poke_copy(mem, &m_mhz, sizeof m_mhz))
           ? ADL_OK : ADL_ERR_INVALID_PARAM;
}

/* ---- more display information */
/* the current mode of the monitors of one adapter (-1: all); a display index (-1: any) picks one */
static CDECL int tt_ADL2_Display_Modes_Get(void *ctx, int i, int display, int *n, ADLMode **modes)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!n || !modes) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(n, sizeof *n) || !tt_mem_writable(modes, sizeof *modes)) return ADL_ERR_INVALID_PARAM;
    if (i != -1 && !valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (display < -1 || display >= (int)h.c->displays.size()) return ADL_ERR_INVALID_DISPLAY_IDX;
    size_t count = count_displays(h.c, i, display);
    int zero_n = 0; ADLMode *null_m = nullptr;
    if (!tt_poke_copy(n, &zero_n, sizeof zero_n) || !tt_poke_copy(modes, &null_m, sizeof null_m)) return ADL_ERR_INVALID_PARAM;
    if (!count) return display == -1 ? ADL_OK : ADL_ERR_INVALID_DISPLAY_IDX;
    size_t mbytes = sizeof(ADLMode) * count;
    ADLMode *mbuf = (ADLMode *)adl_call_alloc(h.alloc, mbytes);
    if (!mbuf || !tt_mem_writable(mbuf, mbytes)) {
        ADLMode *nullp = nullptr;
        (void)tt_poke_copy(modes, &nullp, sizeof nullp);
        return ADL_ERR;
    }
    if (!tt_poke_copy(modes, &mbuf, sizeof mbuf)) return ADL_ERR_INVALID_PARAM;
    size_t k = 0;
    for (size_t a = 0; a < h.c->adapters.size(); a++) {
        int disp = h.c->adapters[a].display;
        if ((i >= 0 && (size_t)i != a) || disp < 0 || (display != -1 && disp != display)) continue;
        const Adapter &ad = h.c->adapters[a];
        const tt_gpu_display &d = h.c->displays[(size_t)ad.display];
        ADLMode m = {};
        m.iAdapterIndex = (int)a;
        m.displayID = { ad.display, ad.display, (int)a, (int)a };
        m.iXPos = d.x; m.iYPos = d.y; m.iXRes = d.w; m.iYRes = d.h;
        m.iColourDepth = 32;
        m.fRefreshRate = d.hz;
        m.iOrientation = 0;
        m.iModeMask = 0xFF;
        m.iModeValue = 0x02 | 0x04 | 0x40;   /* COLOURFORMAT_8888, ORIENTATION_SUPPORTED_000, REFRESHRATE_ROUNDED; progressive */
        if (!tt_poke_copy(&mbuf[k++], &m, sizeof m)) return ADL_ERR_INVALID_PARAM;
    }
    int cnt = (int)count;
    if (!tt_poke_copy(n, &cnt, sizeof cnt)) return ADL_ERR_INVALID_PARAM;
    return ADL_OK;
}
static CDECL int tt_ADL_Display_Modes_Get(int i, int display, int *n, ADLMode **modes) { return tt_ADL2_Display_Modes_Get(nullptr, i, display, n, modes); }

/* FreeSync: the monitor's variable refresh (src/amd_gpu.cpp) on an amdgpu GPU; one GPU, no Crossfire or Genlock */
static CDECL int tt_ADL2_Display_FreeSync_Cap(void *ctx, int i, int display, ADLFreeSyncCap *caps)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!caps) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(caps, sizeof *caps)) return ADL_ERR_INVALID_PARAM;
    if (display < 0 || (size_t)display >= h.c->displays.size()) return ADL_ERR_INVALID_DISPLAY_IDX;
    const tt_gpu_display &d = h.c->displays[(size_t)display];
    bool gpu = gpu_of(h.c, i).amdgpu;
    ADLFreeSyncCap out = {};
    out.iCaps = 0x10 | 0x20;                                  /* NOCFXORCFXSUPPORTED, NOGENLOCKORGENLOCKSUPPORTED */
    if (gpu) out.iCaps |= 0x2;                                /* GPUSUPPORTED */
    if (d.vrr) {
        out.iCaps |= 0x4;                                     /* DISPLAYSUPPORTED */
        out.iMinRefreshRateInMicroHz = (int)(d.vrr_min_hz * 1e6f + 0.5f);
        out.iMaxRefreshRateInMicroHz = (int)(d.vrr_max_hz * 1e6f + 0.5f);
    }
    if (gpu && d.vrr) {
        out.iCaps |= 0x1;                                     /* SUPPORTED */
        if (d.hz >= d.vrr_min_hz - 0.5f && d.hz <= d.vrr_max_hz + 0.5f) out.iCaps |= 0x8;   /* CURRENTMODESUPPORTED */
        out.ucLabelIndex = 1;                                 /* ADL_FREESYNC_LABEL_FREESYNC */
    }
    return tt_poke_copy(caps, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Display_FreeSync_Cap(int i, int display, ADLFreeSyncCap *caps) { return tt_ADL2_Display_FreeSync_Cap(nullptr, i, display, caps); }

/* Eyefinity (SLS): there is no display group, so no map index (-1); ADL_OK, as games take an error for a broken driver */
static CDECL int tt_ADL2_Display_SLSMapIndex_Get(void *ctx, int i, int ntargets, ADLDisplayTarget *targets, int *index)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;   /* -1 is not accepted either */
    if (!targets || !index) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(index, sizeof *index)) return ADL_ERR_INVALID_PARAM;
    if (ntargets <= 0) return ADL_ERR_INVALID_PARAM;
    int neg = -1;
    return tt_poke_copy(index, &neg, sizeof neg) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Display_SLSMapIndex_Get(int i, int ntargets, ADLDisplayTarget *targets, int *index) { return tt_ADL2_Display_SLSMapIndex_Get(nullptr, i, ntargets, targets, index); }

/* HDR output, as AGS's agsSetDisplayMode asks AMD's driver: DXVK's global colour space and metadata, which every
 * DXVK swap chain then uses (one state for all monitors: DXVK has no per-output one). The combinations DXGI has: */
static CDECL int tt_ADL2_Display_SourceContentAttribute_Set(void *ctx, int i, int display, const ADLSourceContentAttributes *a)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!a) return ADL_ERR_NULL_POINTER;
    ADLSourceContentAttributes snap = {};
    if (!tt_peek_copy(&snap, a, sizeof snap)) return ADL_ERR_INVALID_PARAM;
    if (display < 0 || (size_t)display >= h.c->displays.size()) return ADL_ERR_INVALID_DISPLAY_IDX;
    a = &snap;
    enum { TF_sRGB = 0x1, TF_PQ2084 = 0x4, TF_LINEAR_0_125 = 0x20, TF_GAMMA_22 = 0x80, CS_sRGB = 0x1, CS_BT709 = 0x4, CS_BT2020 = 0x8, CS_scRGB = 0x40 };
    UINT cs;
    if (a->colorspace == CS_BT2020 && a->tf == TF_PQ2084) cs = 12;                                   /* RGB_FULL_G2084_NONE_P2020 */
    else if (a->colorspace == CS_scRGB && a->tf == TF_LINEAR_0_125) cs = 1;                          /* RGB_FULL_G10_NONE_P709 */
    else if (a->colorspace == CS_BT2020 && a->tf == TF_GAMMA_22) cs = 17;                            /* RGB_FULL_G22_NONE_P2020 */
    else if ((a->colorspace == CS_sRGB || a->colorspace == CS_BT709) && (a->tf == TF_sRGB || a->tf == TF_GAMMA_22)) cs = 0;   /* RGB_FULL_G22_NONE_P709 */
    else return ADL_ERR_NOT_SUPPORTED;
    amd_ifaces::DXGI_HDR_METADATA_HDR10 md;
    memset(&md, 0, sizeof md);
    auto prim = [](double v) { return (uint16_t)(v < 0 ? 0 : v > 1.3 ? 65000 : v * 50000 + 0.5); };
    auto nits = [](double v) { return v > 0 && v < 65535 ? (uint16_t)(v + 0.5) : (uint16_t)0; };
    md.RedPrimary[0] = prim(a->red[0]); md.RedPrimary[1] = prim(a->red[1]);
    md.GreenPrimary[0] = prim(a->green[0]); md.GreenPrimary[1] = prim(a->green[1]);
    md.BluePrimary[0] = prim(a->blue[0]); md.BluePrimary[1] = prim(a->blue[1]);
    md.WhitePoint[0] = prim(a->white[0]); md.WhitePoint[1] = prim(a->white[1]);
    md.MaxMasteringLuminance = a->max_lum > 0 && a->max_lum < 4e9 ? (UINT)(a->max_lum + 0.5) : 0;
    md.MinMasteringLuminance = a->min_lum > 0 && a->min_lum < 4e5 ? (UINT)(a->min_lum * 10000 + 0.5) : 0;   /* 1/10000 nit */
    md.MaxContentLightLevel = nits(a->max_cll); md.MaxFrameAverageLightLevel = nits(a->max_fall);
    if (tt_amd_set_hdr(cs, md)) return ADL_OK;
    return cs == 0 ? ADL_OK : ADL_ERR;   /* SDR is what every swap chain shows without DXVK's HDR state */
}
static CDECL int tt_ADL_Display_SourceContentAttribute_Set(int i, int display, const ADLSourceContentAttributes *a) { return tt_ADL2_Display_SourceContentAttribute_Set(nullptr, i, display, a); }

/* the driver's application profiles: no profile database, so its recent-application lists are empty */
static CDECL int tt_ADL2_ApplicationProfiles_HitListsX3_Get(void *ctx, int type, int *n, void **list)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!n || !list) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(n, sizeof *n) || !tt_mem_writable(list, sizeof *list)) return ADL_ERR_INVALID_PARAM;
    if (type < 0 || type > 4 /* ADL_PX40_MRU .. ADL_MMD_PROFILED */) return ADL_ERR_INVALID_PARAM;
    int zero_n = 0; void *null_l = nullptr;
    return (tt_poke_copy(n, &zero_n, sizeof zero_n) && tt_poke_copy(list, &null_l, sizeof null_l)) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}

/* ---- Overdrive 6: the clock ranges and the current state (10 kHz units), read-only (no customisation) */
struct Clocks { int s_lo, s_hi, s_cur, m_lo, m_hi, m_cur; };
static Clocks clocks_from_snap(const tt_gpu &g, const AdlActivitySnap &snap)
{
    return {
        snap.s_ok ? snap.s_lo : g.core_mhz,
        snap.s_ok ? snap.s_hi : g.core_mhz,
        (snap.s_ok && snap.s_cur >= 0) ? snap.s_cur : g.core_mhz,
        snap.m_ok ? snap.m_lo : g.mem_mhz,
        snap.m_ok ? snap.m_hi : g.mem_mhz,
        (snap.m_ok && snap.m_cur >= 0) ? snap.m_cur : g.mem_mhz,
    };
}
static CDECL int tt_ADL2_Overdrive6_Capabilities_Get(void *ctx, int i, ADLOD6Capabilities *caps)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!caps) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(caps, sizeof *caps)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    if (!g.amdgpu) return ADL_ERR_NOT_SUPPORTED;
    AdlActivitySnap snap = adl_activity_cached(g);
    Clocks c = clocks_from_snap(g, snap);
    ADLOD6Capabilities out = {};
    if (snap.busy >= 0) out.iCapabilities = 0x4;   /* ADL_OD6_CAPABILITY_GPU_ACTIVITY_MONITOR */
    out.iSupportedStates = 0x1;                    /* ADL_OD6_SUPPORTEDSTATE_PERFORMANCE */
    out.iNumberOfPerformanceLevels = 2;
    out.sEngineClockRange = { c.s_lo * 100, c.s_hi * 100, 100 };
    out.sMemoryClockRange = { c.m_lo * 100, c.m_hi * 100, 100 };
    return tt_poke_copy(caps, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Overdrive6_Capabilities_Get(int i, ADLOD6Capabilities *caps) { return tt_ADL2_Overdrive6_Capabilities_Get(nullptr, i, caps); }
/* the performance state's two levels (lowest, highest); the caller sets iNumberOfPerformanceLevels to the levels
 * its structure holds */
static CDECL int tt_ADL2_Overdrive6_StateInfo_Get(void *ctx, int i, int type, ADLOD6StateInfo *info)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!info) return ADL_ERR_NULL_POINTER;
    int room = 0;
    if (!tt_mem_writable(info, sizeof *info) || !tt_peek_copy(&room, &info->iNumberOfPerformanceLevels, sizeof room)) return ADL_ERR_INVALID_PARAM;
    if (type == 2 || type == 5) return ADL_ERR_NOT_SUPPORTED;   /* the power-saving state */
    if (type != 1 && type != 3 && type != 4) return ADL_ERR_INVALID_PARAM;   /* DEFAULT_PERFORMANCE, CURRENT, CUSTOM_PERFORMANCE */
    const tt_gpu &g = gpu_of(h.c, i);
    if (!g.amdgpu) return ADL_ERR_NOT_SUPPORTED;
    if (room < 1) return ADL_ERR_INVALID_PARAM_SIZE;
    int n = room < 2 ? room : 2;
    size_t need_bytes = offsetof(ADLOD6StateInfo, aLevels) + (size_t)n * sizeof(ADLOD6PerformanceLevel);
    if (!tt_mem_writable(info, need_bytes)) return ADL_ERR_INVALID_PARAM;
    Clocks c = clocks_from_snap(g, adl_activity_cached(g));
    struct { ADLOD6StateInfo hdr; ADLOD6PerformanceLevel extra; } out = {};
    out.hdr.iNumberOfPerformanceLevels = n;
    out.hdr.iExtValue = out.hdr.iExtMask = 0;
    ADLOD6PerformanceLevel lvs[2] = { { c.s_lo * 100, c.m_lo * 100 }, { c.s_hi * 100, c.m_hi * 100 } };
    memcpy((uint8_t *)&out + offsetof(ADLOD6StateInfo, aLevels), lvs, (size_t)n * sizeof(ADLOD6PerformanceLevel));
    return tt_poke_copy(info, &out, need_bytes) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Overdrive6_StateInfo_Get(int i, int type, ADLOD6StateInfo *info) { return tt_ADL2_Overdrive6_StateInfo_Get(nullptr, i, type, info); }
static CDECL int tt_ADL2_Overdrive6_CurrentStatus_Get(void *ctx, int i, ADLOD6CurrentStatus *st)
{
    Held h(ctx);
    if (!h.c) return h.err;
    if (!valid_adapter(h.c, i)) return ADL_ERR_INVALID_ADL_IDX;
    if (!st) return ADL_ERR_NULL_POINTER;
    if (!tt_mem_writable(st, sizeof *st)) return ADL_ERR_INVALID_PARAM;
    const tt_gpu &g = gpu_of(h.c, i);
    if (!g.amdgpu) return ADL_ERR_NOT_SUPPORTED;
    AdlActivitySnap snap = adl_activity_cached(g);
    if (snap.busy < 0) return ADL_ERR_NOT_SUPPORTED;
    Clocks c = clocks_from_snap(g, snap);
    ADLOD6CurrentStatus out = {};
    out.iEngineClock = c.s_cur * 100;
    out.iMemoryClock = c.m_cur * 100;
    out.iActivityPercent = (int)snap.busy;
    out.iCurrentPerformanceLevel = c.s_cur * 2 > c.s_lo + c.s_hi ? 1 : 0;   /* the nearer of the two levels */
    out.iCurrentBusLanes = (int)snap.cur_link;
    out.iMaximumBusLanes = (int)adl_max_link_width_cached(g, snap.cur_link);
    return tt_poke_copy(st, &out, sizeof out) ? ADL_OK : ADL_ERR_INVALID_PARAM;
}
static CDECL int tt_ADL_Overdrive6_CurrentStatus_Get(int i, ADLOD6CurrentStatus *st) { return tt_ADL2_Overdrive6_CurrentStatus_Get(nullptr, i, st); }

/* every other function of the real DLL: not supported (cdecl: the caller pops whatever it pushed) */
static CDECL int adl_not_supported(void) { return ADL_ERR_NOT_SUPPORTED; }

#define A1(n) TT_X(ADL_##n)
#define A2(n) TT_X(ADL2_##n)
TT_EXPORTS("atiadlxx", atiadlxx,
    A1(Main_Control_Create), A2(Main_Control_Create), A1(Main_Control_Destroy), A2(Main_Control_Destroy), A1(Main_Control_Refresh),
    A2(Main_Control_Refresh), A1(Main_Control_IsFunctionValid), A2(Main_Control_IsFunctionValid), A1(Main_Control_GetProcAddress),
    A2(Main_Control_GetProcAddress),
    A1(Graphics_Versions_Get), A2(Graphics_Versions_Get), A1(Graphics_VersionsX2_Get), A2(Graphics_VersionsX2_Get),
    A1(Graphics_Platform_Get), A2(Graphics_Platform_Get),
    A1(Adapter_NumberOfAdapters_Get), A2(Adapter_NumberOfAdapters_Get), A1(Adapter_AdapterInfo_Get), A2(Adapter_AdapterInfo_Get),
    A1(Adapter_AdapterInfoX2_Get), A2(Adapter_AdapterInfoX2_Get), A1(Adapter_Active_Get), A2(Adapter_Active_Get),
    A1(Adapter_ASICFamilyType_Get), A2(Adapter_ASICFamilyType_Get), A1(Adapter_ObservedClockInfo_Get), A2(Adapter_ObservedClockInfo_Get),
    A2(Adapter_Graphic_Core_Info_Get), A1(Adapter_MemoryInfo_Get), A2(Adapter_MemoryInfo_Get), A2(Adapter_VRAMUsage_Get),
    A2(Adapter_DedicatedVRAMUsage_Get),
    A1(Adapter_Crossfire_Caps), A2(Adapter_Crossfire_Caps), A1(Adapter_Crossfire_Get), A2(Adapter_Crossfire_Get), A1(Display_MVPUStatus_Get),
    A1(Display_DisplayInfo_Get), A2(Display_DisplayInfo_Get), A1(Display_DisplayMapConfig_Get), A2(Display_DisplayMapConfig_Get),
    A1(Display_DDCInfo2_Get), A2(Display_DDCInfo2_Get),
    A2(OverdriveN_Temperature_Get), A1(Overdrive5_Temperature_Get), A2(Overdrive5_Temperature_Get), A1(Overdrive5_CurrentActivity_Get),
    A2(Overdrive5_CurrentActivity_Get), A1(Overdrive_Caps), A2(Overdrive_Caps), A1(Display_ODClockInfo_Get), A2(Device_PMLog_Device_Create),
    A2(Graphics_VersionsX3_Get), A1(Adapter_Primary_Get), A2(Adapter_Primary_Get), A2(Adapter_AdapterInfoX4_Get), A1(Adapter_MemoryInfo2_Get),
    A2(Adapter_MemoryInfo2_Get), A1(Adapter_ObservedGameClockInfo_Get), A1(Display_Modes_Get), A2(Display_Modes_Get), A1(Display_FreeSync_Cap),
    A2(Display_FreeSync_Cap), A1(Display_SLSMapIndex_Get), A2(Display_SLSMapIndex_Get), A1(Display_SourceContentAttribute_Set),
    A2(Display_SourceContentAttribute_Set), A2(ApplicationProfiles_HitListsX3_Get), A1(Overdrive6_Capabilities_Get), A2(Overdrive6_Capabilities_Get),
    A1(Overdrive6_StateInfo_Get), A2(Overdrive6_StateInfo_Get), A1(Overdrive6_CurrentStatus_Get), A2(Overdrive6_CurrentStatus_Get))
#undef A1
#undef A2

static const tt_export adl_stub_exports[] = {
#define ADL_NS(n) { n, (void *)adl_not_supported },
#include "amd_adl_stubs.inc"
#undef ADL_NS
};
static tt_export_table adl_stub_table = { "atiadlxx", adl_stub_exports, sizeof adl_stub_exports / sizeof *adl_stub_exports, NULL };
__attribute__((constructor)) static void adl_stub_register(void) { tt_register_exports(&adl_stub_table); }

bool tt_adl_implemented(const char *name)
{
    for (const tt_export &e : tt_exp_atiadlxx) if (!strcmp(e.name, name)) return true;
    return false;
}
