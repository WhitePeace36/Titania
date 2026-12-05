/*
 * Smaller builtin DLLs: gdi32 (incl. the D3DKMT entry points DXVK probes), shell32 known
 * folders, ole32, winmm, dwmapi, imm32, version, dbghelp, and a
 * few kernel32/advapi32/msvcrt functions DXVK imports.
 */
#include "user.h"
#include <sys/ioctl.h>
#include <linux/fs.h>
#include "hid.h"
#include "com.h"
#include "istream.h"
#include "gdi.h"
#include "display.h"
#include <initializer_list>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <wctype.h>
#include <errno.h>

#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)

/* ------------------------------------------------------------------ gdi32 */

typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT;

/* D3DKMT: no kernel-mode display driver interface on Linux. DXVK treats failures as
 * "feature unavailable" (shared resources via KMT handles, keyed mutexes, scanline). */
#define KMT_UNSUPPORTED(name) static WINAPI NTSTATUS tt_##name(void *p) { (void)p; return STATUS_NOT_SUPPORTED; }
 KMT_UNSUPPORTED(D3DKMTCreateDCFromMemory)  KMT_UNSUPPORTED(D3DKMTCreateKeyedMutex2)
KMT_UNSUPPORTED(D3DKMTDestroyAllocation) KMT_UNSUPPORTED(D3DKMTDestroyDCFromMemory)  KMT_UNSUPPORTED(D3DKMTDestroyKeyedMutex)
KMT_UNSUPPORTED(D3DKMTDestroySynchronizationObject) KMT_UNSUPPORTED(D3DKMTEscape)  KMT_UNSUPPORTED(D3DKMTOpenKeyedMutex)
KMT_UNSUPPORTED(D3DKMTOpenResource2) KMT_UNSUPPORTED(D3DKMTOpenResourceFromNtHandle) KMT_UNSUPPORTED(D3DKMTOpenSyncObjectFromNtHandle)
KMT_UNSUPPORTED(D3DKMTOpenSynchronizationObject) KMT_UNSUPPORTED(D3DKMTQueryResourceInfo) KMT_UNSUPPORTED(D3DKMTQueryResourceInfoFromNtHandle)
/* D3DKMTShareObjects takes 5 arguments (20 bytes on i386), unlike the 1-pointer D3DKMT_* calls above */
static WINAPI NTSTATUS tt_D3DKMTShareObjects(UINT count, const UINT *objects, void *attr, DWORD access, HANDLE *shared)
{ (void)count; (void)objects; (void)attr; (void)access; (void)shared; return STATUS_NOT_SUPPORTED; }
KMT_UNSUPPORTED(D3DKMTEnumAdapters2) KMT_UNSUPPORTED(D3DKMTQueryAdapterInfo)
  KMT_UNSUPPORTED(D3DKMTOpenAdapterFromDeviceName)
KMT_UNSUPPORTED(D3DKMTAcquireKeyedMutex) KMT_UNSUPPORTED(D3DKMTReleaseKeyedMutex)
/* the adapter-level calls every Windows display driver answers; wined3d (Wine's D3D on OpenGL)
 * needs them to set up its adapter. One adapter with a fixed LUID, one VidPn source per monitor.
 * Resource sharing and keyed mutexes above stay unsupported, as DXVK expects. */
struct LUID_ { DWORD LowPart; LONG HighPart; };
static const LUID_ kmt_luid = { 0x54540001, 0 };   /* "TT" */
static const UINT kmt_adapter = 0x40000001;
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromGdiDisplayName(void *p)
{
    struct D { WCHAR DeviceName[32]; UINT hAdapter; LUID_ AdapterLuid; UINT VidPnSourceId; } *d = (D *)p;
    if (!d) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    /* "\\.\DISPLAYn" */
    const WCHAR *n = d->DeviceName; int idx = 0;
    static const char pre[] = "\\\\.\\DISPLAY";
    for (int i = 0; pre[i]; i++) if (n[i] != (WCHAR)pre[i]) return (NTSTATUS)0xC0000034;   /* STATUS_OBJECT_NAME_NOT_FOUND */
    for (const WCHAR *c = n + 11; *c >= '0' && *c <= '9'; c++) idx = idx * 10 + (*c - '0');
    extern int tt_wl_monitor_count(void);
    if (idx < 1 || idx > tt_wl_monitor_count()) return (NTSTATUS)0xC0000034;
    d->hAdapter = kmt_adapter; d->AdapterLuid = kmt_luid; d->VidPnSourceId = (UINT)(idx - 1);
    return 0;
}
/* the monitor a window is on: the output the compositor shows its surface on (wl_surface.enter),
 * else its fullscreen monitor, else the primary; child windows use their toplevel */
static int window_monitor(HWND h)
{
    tt_window *w = tt_window_get(h);
    for (int depth = 0; w && !w->wl && w->parent && depth < 64; depth++) w = tt_window_get(w->parent);
    if (!w) return 0;
    int i = w->wl ? tt_wl_window_monitor(w->wl) : -1;
    if (i < 0 && w->fullscreen) i = w->fs_monitor;
    return i >= 0 && i < tt_wl_monitor_count() ? i : 0;
}
/* D3DKMT_OPENADAPTERFROMHDC: the source of the monitor the DC belongs to (display DCs: theirs;
 * window DCs: their window's; memory DCs: the primary). Not a DC: STATUS_INVALID_PARAMETER. */
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromHdc(void *p)
{
    struct D { HDC hDc; UINT hAdapter; LUID_ AdapterLuid; UINT VidPnSourceId; } *d = (D *)p;
    if (!d) return (NTSTATUS)0xC000000D;
    int kind = -1, mon = 0; HWND hwnd = nullptr;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(d->hDc);
        if (dc) { kind = dc->kind; mon = dc->monitor; hwnd = dc->hwnd; }
    }
    if (kind < 0) return (NTSTATUS)0xC000000D;
    if (kind == 1 && hwnd) mon = window_monitor(hwnd);
    else if (kind != 2 || mon < 0 || mon >= tt_wl_monitor_count()) mon = 0;
    d->hAdapter = kmt_adapter; d->AdapterLuid = kmt_luid; d->VidPnSourceId = (UINT)mon;
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromLuid(void *p)
{
    struct D { LUID_ AdapterLuid; UINT hAdapter; } *d = (D *)p;
    if (!d) return (NTSTATUS)0xC000000D;
    if (d->AdapterLuid.LowPart != kmt_luid.LowPart || d->AdapterLuid.HighPart != kmt_luid.HighPart) return (NTSTATUS)0xC0000225;   /* STATUS_NOT_FOUND */
    d->hAdapter = kmt_adapter;
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTCloseAdapter(void *p) { return p && *(UINT *)p == kmt_adapter ? 0 : (NTSTATUS)0xC000000D; }
/* D3DKMT_CREATEDEVICE { union { hAdapter; pAdapter }; Flags; hDevice; ... }: a device handle for our adapter
 * (wined3d keeps one per output; DXVK's shared-resource calls on it stay unsupported) */
static WINAPI NTSTATUS tt_D3DKMTCreateDevice(void *p)
{
    struct D { union { UINT hAdapter; void *pAdapter; }; UINT Flags; UINT hDevice; } *d = (D *)p;
    if (!d || d->hAdapter != kmt_adapter) return (NTSTATUS)0xC000000D;
    static UINT next = 0x40000100;
    d->hDevice = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED);
    return 0;
}
/* VidPn source ownership (D3D9Ex/DXGI exclusive fullscreen through the kernel thunks): which device owns
 * which source how. Rules from Wine's d3dkmt tests on Windows: the desktop compositor already shares every
 * source (SHARED: in use), one exclusive or emulated owner per source, a device cannot switch between
 * exclusive and shared/emulated, EXCLUSIVEGDI and unknown types are invalid. Only this process's devices
 * are seen (no cross-process display ownership on Wayland: the compositor arbitrates). */
enum { VIDPN_UNOWNED, VIDPN_SHARED, VIDPN_EXCLUSIVE, VIDPN_EXCLUSIVEGDI, VIDPN_EMULATED };
#define STATUS_GRAPHICS_PRESENT_OCCLUDED_ ((NTSTATUS)0xC01E0006)
#define STATUS_GRAPHICS_VIDPN_SOURCE_IN_USE_ ((NTSTATUS)0xC01E0342)
struct vidpn_owner { UINT device, source, type; };
static vidpn_owner vidpn_owners[64];   /* device 0: a free slot */
static pthread_mutex_t vidpn_lock = PTHREAD_MUTEX_INITIALIZER;
static void vidpn_release_locked(UINT device)
{
    for (auto &o : vidpn_owners) if (o.device == device) o = {};
}
static NTSTATUS vidpn_check_locked(UINT device, UINT source, UINT type)
{
    for (auto &o : vidpn_owners) {
        if (!o.device || o.source != source) continue;
        if (o.device == device) {
            if ((o.type == VIDPN_EXCLUSIVE && (type == VIDPN_SHARED || type == VIDPN_EMULATED)) ||
                (o.type == VIDPN_EMULATED && type == VIDPN_EXCLUSIVE))
                return (NTSTATUS)0xC000000D;
        } else if ((o.type == VIDPN_EXCLUSIVE || o.type == VIDPN_EMULATED) && (type == VIDPN_EXCLUSIVE || type == VIDPN_EMULATED))
            return STATUS_GRAPHICS_VIDPN_SOURCE_IN_USE_;
    }
    if (type == VIDPN_SHARED) return STATUS_GRAPHICS_VIDPN_SOURCE_IN_USE_;
    if (type == VIDPN_EXCLUSIVEGDI || type > VIDPN_EMULATED) return (NTSTATUS)0xC000000D;
    return 0;
}
static NTSTATUS vidpn_set_locked(UINT device, UINT source, UINT type)
{
    vidpn_owner *slot = nullptr;
    for (auto &o : vidpn_owners) {
        if (o.device == device && o.source == source) { o.type = type; return 0; }
        if (!o.device && !slot) slot = &o;
    }
    if (!slot) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    *slot = { device, source, type };
    return 0;
}
/* D3DKMT_SETVIDPNSOURCEOWNER { hDevice; const UINT *pType; const UINT *pVidPnSourceId; UINT VidPnSourceCount }:
 * no sources and no arrays releases everything the device owns; all checks pass before anything changes */
static WINAPI NTSTATUS tt_D3DKMTSetVidPnSourceOwner(void *p)
{
    struct D { UINT hDevice; const UINT *pType; const UINT *pVidPnSourceId; UINT VidPnSourceCount; } *d = (D *)p;
    if (!d || !d->hDevice || (d->VidPnSourceCount && (!d->pType || !d->pVidPnSourceId))) return (NTSTATUS)0xC000000D;
    pthread_mutex_lock(&vidpn_lock);
    NTSTATUS st = 0;
    for (UINT i = 0; i < d->VidPnSourceCount && !st; i++) st = vidpn_check_locked(d->hDevice, d->pVidPnSourceId[i], d->pType[i]);
    if (!st && !d->VidPnSourceCount && !d->pType && !d->pVidPnSourceId) vidpn_release_locked(d->hDevice);
    for (UINT i = 0; i < d->VidPnSourceCount && !st; i++) st = vidpn_set_locked(d->hDevice, d->pVidPnSourceId[i], d->pType[i]);
    pthread_mutex_unlock(&vidpn_lock);
    return st;
}
/* D3DKMT_CHECKVIDPNEXCLUSIVEOWNERSHIP { hAdapter; VidPnSourceId }: occluded while a device owns the source
 * exclusively (emulated ownership leaves the desktop visible) */
static WINAPI NTSTATUS tt_D3DKMTCheckVidPnExclusiveOwnership(void *p)
{
    struct D { UINT hAdapter; UINT VidPnSourceId; } *d = (D *)p;
    if (!d || d->hAdapter != kmt_adapter) return (NTSTATUS)0xC000000D;
    NTSTATUS st = 0;
    pthread_mutex_lock(&vidpn_lock);
    for (auto &o : vidpn_owners)
        if (o.device && o.source == d->VidPnSourceId && o.type == VIDPN_EXCLUSIVE) st = STATUS_GRAPHICS_PRESENT_OCCLUDED_;
    pthread_mutex_unlock(&vidpn_lock);
    return st;
}
/* D3DKMT_DESTROYDEVICE { hDevice }: the device's source ownership ends with it */
static WINAPI NTSTATUS tt_D3DKMTDestroyDevice(void *p)
{
    if (!p || !*(UINT *)p) return (NTSTATUS)0xC000000D;
    pthread_mutex_lock(&vidpn_lock);
    vidpn_release_locked(*(UINT *)p);
    pthread_mutex_unlock(&vidpn_lock);
    return 0;
}
/* D3DKMT_QUERYVIDEOMEMORYINFO: { HANDLE hProcess; UINT hAdapter; MemorySegmentGroup; UINT64 Budget, CurrentUsage,
 * CurrentReservation, AvailableForReservation; UINT PhysicalAdapterIndex; } */
static WINAPI NTSTATUS tt_D3DKMTQueryVideoMemoryInfo(void *p)
{
    struct D { HANDLE hProcess; UINT hAdapter; UINT Group; ULONGLONG Budget, CurrentUsage, CurrentReservation, AvailableForReservation; UINT PhysicalAdapterIndex; } *d = (D *)p;
    if (!d || d->hAdapter != kmt_adapter) return (NTSTATUS)0xC000000D;
    static ULONGLONG vram;
    if (!vram) {   /* the first GPU's VRAM (amdgpu exposes it in sysfs), else 2 GiB */
        FILE *f = fopen("/sys/class/drm/card0/device/mem_info_vram_total", "re");
        if (!f) f = fopen("/sys/class/drm/card1/device/mem_info_vram_total", "re");
        unsigned long long v = 0;
        if (f) { if (fscanf(f, "%llu", &v) != 1) v = 0; fclose(f); }
        vram = v ? v : 2ull << 30;
    }
    d->Budget = d->Group == 0 ? vram : vram / 2; d->CurrentUsage = 0; d->CurrentReservation = 0;
    d->AvailableForReservation = d->Budget / 2;
    return 0;
}
/* the vertical timing of monitor mon's current mode, for the beam position: the EDID's preferred
 * detailed timing when the monitor runs that mode, else a CVT reduced-blanking estimate (vblank
 * >= 460 us, >= 13 lines; what most panels at non-native modes use). Cached per monitor: the
 * EDID comes from sysfs, too slow for a scanline spin loop. Packed in one word (no torn reads):
 * vactive 16 | vtotal 16 | mode refresh mHz 20 | name hash 12. */
static uint64_t vtiming_cache[16];
static void kmt_vtiming(int mon, UINT *vactive, UINT *vtotal)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int h = m->native_h > 0 ? m->native_h : 1080, mhz = m->refresh_mhz > 0 ? m->refresh_mhz : 60000;
    uint32_t nh = 0;
    for (const char *c = m->name; *c; c++) nh = nh * 31 + (uint8_t)*c;
    uint64_t key = (uint64_t)(h & 0xffff) | (uint64_t)(mhz & 0xfffff) << 32 | (uint64_t)(nh & 0xfff) << 52;
    const uint64_t key_mask = 0xffff | 0xfffffull << 32 | 0xfffull << 52;
    uint64_t c = mon >= 0 && mon < 16 ? __atomic_load_n(&vtiming_cache[mon], __ATOMIC_RELAXED) : 0;
    if (c && (c & key_mask) == key) { *vactive = (UINT)h; *vtotal = (UINT)(c >> 16 & 0xffff); return; }
    tt_display_mon dm;
    tt_display_monitor(mon, &dm);
    uint64_t vt = 0;
    if (dm.pref_w == m->native_w && dm.pref_h == h && dm.pref_pixel_rate && dm.pref_htotal > 0 && dm.pref_vtotal > h) {
        /* only when the EDID timing gives the mode's refresh (within 0.5%) */
        uint64_t r = dm.pref_pixel_rate * 1000 / ((uint64_t)dm.pref_htotal * dm.pref_vtotal);
        if (r * 200 >= (uint64_t)mhz * 199 && r * 200 <= (uint64_t)mhz * 201) vt = (uint64_t)dm.pref_vtotal;
    }
    if (!vt) {
        int64_t frame_ns = 1000000000000LL / mhz, active_ns = frame_ns - 460000;
        vt = active_ns > frame_ns / 4 ? (uint64_t)((h * frame_ns + active_ns - 1) / active_ns) : (uint64_t)h * 4 / 3;
        if (vt < (uint64_t)h + 13) vt = (uint64_t)h + 13;
    }
    if (vt > 0xffff) vt = 0xffff;
    *vactive = (UINT)h; *vtotal = (UINT)vt;
    if (mon >= 0 && mon < 16) __atomic_store_n(&vtiming_cache[mon], key | vt << 16, __ATOMIC_RELAXED);
}
/* D3DKMT_GETSCANLINE { hAdapter; VidPnSourceId; BOOLEAN InVerticalBlank; UINT ScanLine }: the beam
 * position on the monitor's vblank grid (vblank.cpp, phase-locked to wp_presentation feedback).
 * Line 0 starts at the vblank's end, as on Windows: lines [0, vactive) are scanout, [vactive,
 * vtotal) the blanking interval that ends with the grid's vblank instant. */
static WINAPI NTSTATUS tt_D3DKMTGetScanLine(void *p)
{
    struct D { UINT hAdapter; UINT VidPnSourceId; BOOLEAN InVerticalBlank; UINT ScanLine; } *d = (D *)p;
    if (!d || d->hAdapter != kmt_adapter || d->VidPnSourceId >= (UINT)tt_wl_monitor_count()) return (NTSTATUS)0xC000000D;
    int mon = (int)d->VidPnSourceId;
    UINT vactive, vtotal;
    kmt_vtiming(mon, &vactive, &vtotal);
    tt_vblank_info v;
    int64_t now = tt_vblank_now();
    tt_vblank_query(mon, now, &v);
    UINT line = (UINT)((uint64_t)(now - v.last_ns) * vtotal / (uint64_t)v.period_ns);
    if (line >= vtotal) line = vtotal - 1;
    d->InVerticalBlank = line >= vactive;
    d->ScanLine = line;
    return 0;
}
/* D3DKMT_WAITFORVERTICALBLANKEVENT { hAdapter; hDevice; VidPnSourceId }: sleeps until the
 * monitor's next vblank. hDevice is optional (0 or a device of the adapter). */
static NTSTATUS vblank_args(UINT adapter, UINT source)
{
    if (adapter != kmt_adapter || source >= (UINT)tt_wl_monitor_count()) return (NTSTATUS)0xC000000D;
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTWaitForVerticalBlankEvent(void *p)
{
    struct D { UINT hAdapter, hDevice, VidPnSourceId; } *d = (D *)p;
    if (!d) return (NTSTATUS)0xC000000D;
    if (NTSTATUS st = vblank_args(d->hAdapter, d->VidPnSourceId)) return st;
    tt_vblank_wait((int)d->VidPnSourceId, tt_vblank_now());
    return 0;
}
/* D3DKMT_WAITFORVERTICALBLANKEVENT2 { hAdapter; hDevice; VidPnSourceId; NumObjects;
 * HANDLE ObjectHandleArray[8] }: the vblank or the first of the objects to be signaled.
 * The objects are waited on with millisecond timeouts, the rest of the interval on the grid. */
static WINAPI NTSTATUS tt_D3DKMTWaitForVerticalBlankEvent2(void *p)
{
    struct D { UINT hAdapter, hDevice, VidPnSourceId, NumObjects; HANDLE ObjectHandleArray[8]; } *d = (D *)p;
    if (!d || d->NumObjects > 8) return (NTSTATUS)0xC000000D;
    if (NTSTATUS st = vblank_args(d->hAdapter, d->VidPnSourceId)) return st;
    int mon = (int)d->VidPnSourceId;
    int64_t now = tt_vblank_now(), next = tt_vblank_next(mon, now);
    if (d->NumObjects) {
        DWORD r = tt_wait(d->NumObjects, d->ObjectHandleArray, false, (DWORD)((next - now) / 1000000), false);
        if (r == 0xFFFFFFFF) return (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE */
        if (r != 0x102 /* WAIT_TIMEOUT */) return 0;
    }
    tt_vblank_wait(mon, now);
    return 0;
}

TT_EXPORTS("gdi32", gdi32, 
    TT_X(D3DKMTCloseAdapter), TT_X(D3DKMTCreateDCFromMemory), TT_X(D3DKMTCreateDevice), TT_X(D3DKMTCreateKeyedMutex2), TT_X(D3DKMTDestroyAllocation),
    TT_X(D3DKMTDestroyDCFromMemory), TT_X(D3DKMTDestroyDevice), TT_X(D3DKMTDestroyKeyedMutex), TT_X(D3DKMTDestroySynchronizationObject),
    TT_X(D3DKMTEscape), TT_X(D3DKMTOpenAdapterFromLuid), TT_X(D3DKMTOpenKeyedMutex), TT_X(D3DKMTOpenResource2), TT_X(D3DKMTOpenResourceFromNtHandle),
    TT_X(D3DKMTOpenSyncObjectFromNtHandle), TT_X(D3DKMTOpenSynchronizationObject), TT_X(D3DKMTQueryResourceInfo),
    TT_X(D3DKMTQueryResourceInfoFromNtHandle), TT_X(D3DKMTShareObjects), TT_X(D3DKMTOpenAdapterFromHdc), TT_X(D3DKMTOpenAdapterFromGdiDisplayName),
    TT_X(D3DKMTEnumAdapters2), TT_X(D3DKMTQueryAdapterInfo), TT_X(D3DKMTCheckVidPnExclusiveOwnership), TT_X(D3DKMTSetVidPnSourceOwner),
    TT_X(D3DKMTQueryVideoMemoryInfo), TT_X(D3DKMTOpenAdapterFromDeviceName), TT_X(D3DKMTAcquireKeyedMutex), TT_X(D3DKMTReleaseKeyedMutex),
    TT_X(D3DKMTGetScanLine), TT_X(D3DKMTWaitForVerticalBlankEvent), TT_X(D3DKMTWaitForVerticalBlankEvent2))

/* ------------------------------------------------------------------ shell32: known folders */

/* create a folder and its missing parents (CSIDL_FLAG_CREATE) */
static void ensure_dir(const char *winpath)
{
    char *u = tt_win_to_unix(winpath);
    if (!u) return;
    for (char *p = u + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(u, 0755); *p = '/'; }
    mkdir(u, 0755);
    free(u);
}

/* a folder redirected or set in ...\Explorer\User Shell Folders (HKCU, or HKLM for the common
 * folders): the shell resolves through that key, as on Windows (registry.cpp seeds it). RegGetValue
 * expands the REG_EXPAND_SZ value. */
static bool shell_folder_value(bool common, const char *name, char *out, size_t n)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *rgv_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
    static rgv_t rgv;
    if (!rgv) rgv = (rgv_t)tt_builtin_lookup("advapi32", "RegGetValueW");
    if (!rgv) return false;
    WCHAR *wn = tt_u2w(name, -1), buf[MAX_PATH];
    DWORD len = sizeof buf;
    LONG r = rgv((HANDLE)(ULONG_PTR)(common ? 0x80000002 : 0x80000001),
                 (LPCWSTR)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", wn,
                 0x6 /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ */, nullptr, buf, &len);
    free(wn);
    if (r || !buf[0]) return false;
    char *u = tt_w2u(buf, -1);
    snprintf(out, n, "%s", u);
    free(u);
    return true;
}
/* CSIDL -> its User Shell Folders value name (common: in HKLM) */
static const char *shell_folder_name(int csidl, bool *common)
{
    static const struct { int id; bool common; const char *name; } names[] = {
        { 0x00, false, "Desktop" }, { 0x10, false, "Desktop" }, { 0x02, false, "Programs" }, { 0x05, false, "Personal" },
        { 0x06, false, "Favorites" }, { 0x07, false, "Startup" }, { 0x08, false, "Recent" }, { 0x09, false, "SendTo" },
        { 0x0B, false, "Start Menu" }, { 0x0D, false, "My Music" }, { 0x0E, false, "My Video" }, { 0x13, false, "NetHood" },
        { 0x15, false, "Templates" }, { 0x1A, false, "AppData" }, { 0x1B, false, "PrintHood" }, { 0x1C, false, "Local AppData" },
        { 0x20, false, "Cache" }, { 0x21, false, "Cookies" }, { 0x22, false, "History" }, { 0x27, false, "My Pictures" },
        { 0x30, false, "Administrative Tools" }, { 0x3B, false, "CD Burning" },
        { 0x16, true, "Common Start Menu" }, { 0x17, true, "Common Programs" }, { 0x18, true, "Common Startup" },
        { 0x19, true, "Common Desktop" }, { 0x23, true, "Common AppData" }, { 0x2D, true, "Common Templates" },
        { 0x2E, true, "Common Documents" }, { 0x2F, true, "Common Administrative Tools" }, { 0x35, true, "CommonMusic" },
        { 0x36, true, "CommonPictures" }, { 0x37, true, "CommonVideo" },
    };
    for (const auto &e : names) if (e.id == csidl) { *common = e.common; return e.name; }
    return nullptr;
}
/* CSIDL -> default Windows location; base: an environment variable (or a literal path) plus a suffix */
/* def: the default location (SHGFP_TYPE_DEFAULT), not a redirection in User Shell Folders */
static bool folder_path(int csidl, char *out, size_t n, bool def = false)
{
    /* a 32-bit program on 64-bit Windows (WOW64) gets the (x86) folders for the plain CSIDLs */
#define PF_NATIVE (sizeof(void *) == 4 ? "C:\\Program Files (x86)" : "C:\\Program Files")
    static const struct { int id; const char *base, *sub; } map[] = {
        { 0x00, "USERPROFILE", "\\Desktop" },                                       /* CSIDL_DESKTOP */
        { 0x10, "USERPROFILE", "\\Desktop" },                                       /* CSIDL_DESKTOPDIRECTORY */
        { 0x02, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs" },          /* CSIDL_PROGRAMS */
        { 0x05, "USERPROFILE", "\\Documents" },                                     /* CSIDL_PERSONAL */
        { 0x06, "USERPROFILE", "\\Favorites" },                                     /* CSIDL_FAVORITES */
        { 0x07, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" }, /* CSIDL_STARTUP */
        { 0x08, "APPDATA", "\\Microsoft\\Windows\\Recent" },                        /* CSIDL_RECENT */
        { 0x09, "APPDATA", "\\Microsoft\\Windows\\SendTo" },                        /* CSIDL_SENDTO */
        { 0x0B, "APPDATA", "\\Microsoft\\Windows\\Start Menu" },                    /* CSIDL_STARTMENU */
        { 0x0D, "USERPROFILE", "\\Music" },                                         /* CSIDL_MYMUSIC */
        { 0x0E, "USERPROFILE", "\\Videos" },                                        /* CSIDL_MYVIDEO */
        { 0x13, "APPDATA", "\\Microsoft\\Windows\\Network Shortcuts" },             /* CSIDL_NETHOOD */
        { 0x14, "C:\\windows", "\\Fonts" },                                         /* CSIDL_FONTS */
        { 0x15, "APPDATA", "\\Microsoft\\Windows\\Templates" },                     /* CSIDL_TEMPLATES */
        { 0x16, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu" },            /* CSIDL_COMMON_STARTMENU */
        { 0x17, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs" },  /* CSIDL_COMMON_PROGRAMS */
        { 0x18, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },   /* CSIDL_COMMON_STARTUP */
        { 0x19, "C:\\users\\Public", "\\Desktop" },                                /* CSIDL_COMMON_DESKTOPDIRECTORY */
        { 0x1A, "APPDATA", "" },                                                    /* CSIDL_APPDATA */
        { 0x1B, "APPDATA", "\\Microsoft\\Windows\\Printer Shortcuts" },             /* CSIDL_PRINTHOOD */
        { 0x1C, "LOCALAPPDATA", "" },                                               /* CSIDL_LOCAL_APPDATA */
        { 0x20, "LOCALAPPDATA", "\\Microsoft\\Windows\\INetCache" },                /* CSIDL_INTERNET_CACHE */
        { 0x21, "LOCALAPPDATA", "\\Microsoft\\Windows\\INetCookies" },              /* CSIDL_COOKIES */
        { 0x22, "LOCALAPPDATA", "\\Microsoft\\Windows\\History" },                  /* CSIDL_HISTORY */
        { 0x23, "C:\\ProgramData", "" },                                            /* CSIDL_COMMON_APPDATA */
        { 0x24, "C:\\windows", "" },                                                /* CSIDL_WINDOWS */
        { 0x25, "C:\\windows", "\\system32" },                                      /* CSIDL_SYSTEM */
        { 0x29, "C:\\windows", "\\SysWOW64" },                                      /* CSIDL_SYSTEMX86 (64-bit Windows: both bitnesses) */
        { 0x26, PF_NATIVE, "" },                                                    /* CSIDL_PROGRAM_FILES (WOW64: the (x86) one) */
        { 0x2A, "C:\\Program Files (x86)", "" },                                    /* CSIDL_PROGRAM_FILESX86 */
        { 0x27, "USERPROFILE", "\\Pictures" },                                      /* CSIDL_MYPICTURES */
        { 0x28, "USERPROFILE", "" },                                                /* CSIDL_PROFILE */
        { 0x2B, PF_NATIVE, "\\Common Files" },                                      /* CSIDL_PROGRAM_FILES_COMMON */
        { 0x2C, "C:\\Program Files (x86)", "\\Common Files" },                      /* CSIDL_PROGRAM_FILES_COMMONX86 */
        { 0x2D, "C:\\ProgramData", "\\Microsoft\\Windows\\Templates" },             /* CSIDL_COMMON_TEMPLATES */
        { 0x2E, "C:\\users\\Public", "\\Documents" },                              /* CSIDL_COMMON_DOCUMENTS */
        { 0x2F, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },   /* CSIDL_COMMON_ADMINTOOLS */
        { 0x30, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },              /* CSIDL_ADMINTOOLS */
        { 0x35, "C:\\users\\Public", "\\Music" },                                  /* CSIDL_COMMON_MUSIC */
        { 0x36, "C:\\users\\Public", "\\Pictures" },                               /* CSIDL_COMMON_PICTURES */
        { 0x37, "C:\\users\\Public", "\\Videos" },                                 /* CSIDL_COMMON_VIDEO */
        { 0x38, "C:\\windows", "\\Resources" },                                     /* CSIDL_RESOURCES */
        { 0x3B, "LOCALAPPDATA", "\\Microsoft\\Windows\\Burn\\Burn" },                  /* CSIDL_CDBURN_AREA */
    };
    for (const auto &e : map) {
        if (e.id != (csidl & 0xFF)) continue;
        bool common = false;
        const char *name = shell_folder_name(e.id, &common);
        if (!name || def || !shell_folder_value(common, name, out, n)) {
            char *v = e.base[1] == ':' ? strdup(e.base) : tt_env_get(e.base);
            if (!v) return false;
            snprintf(out, n, "%s%s", v, e.sub);
            free(v);
        }
        if (e.id == 0x00 || e.id == 0x05 || e.id == 0x10) ensure_dir(out);   /* Desktop and Documents always exist */
        return true;
    }
    return false;
}
/* the path is NUL-terminated even on failure; a CSIDL without a file system path (virtual folders,
 * unknown numbers) and flags other than SHGFP_TYPE_CURRENT/DEFAULT are E_INVALIDARG */
static WINAPI LONG tt_SHGetFolderPathW(HWND h, int csidl, HANDLE tok, DWORD f, LPWSTR path)
{
    (void)h; (void)tok; char p[MAX_PATH * 4];   /* UTF-8: up to MAX_PATH characters (review F12: cut at 260 bytes) */
    if (!path) return E_INVALIDARG;              /* review F12: wrote through NULL */
    *path = 0;
    if (f > 1 || !folder_path(csidl, p, sizeof p, f == 1)) return E_INVALIDARG;
    if (csidl & 0x8000) ensure_dir(p);
    tt_utf8_to_utf16(p, -1, path, MAX_PATH);
    path[MAX_PATH - 1] = 0;
    return S_OK;
}
static WINAPI LONG tt_SHGetFolderPathA(HWND h, int csidl, HANDLE tok, DWORD f, LPSTR path)
{
    (void)h; (void)tok; char p[MAX_PATH * 4];
    if (!path) return E_INVALIDARG;
    *path = 0;
    if (f > 1 || !folder_path(csidl, p, sizeof p, f == 1)) return E_INVALIDARG;
    if (csidl & 0x8000) ensure_dir(p);
    tt::UA a(p);   /* the ANSI code page */
    snprintf(path, MAX_PATH, "%s", a.c_str());
    return S_OK;
}
static WINAPI BOOL tt_SHGetSpecialFolderPathW(HWND h, LPWSTR p, int csidl, BOOL c) { return tt_SHGetFolderPathW(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK; }
static WINAPI BOOL tt_SHGetSpecialFolderPathA(HWND h, LPSTR p, int csidl, BOOL c) { return tt_SHGetFolderPathA(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK; }
static WINAPI void *tt_CoTaskMemAlloc(SIZE_T n);
static WINAPI LONG tt_SHGetKnownFolderPath(const GUID *id, DWORD f, HANDLE tok, LPWSTR *out)
{
    (void)f; (void)tok; char p[MAX_PATH]; char *up = tt_env_get("USERPROFILE");
    switch (id->d1) {
    case 0x3EB685DB: folder_path(0x1A, p, sizeof p); break;                             /* RoamingAppData */
    case 0xF1B32785: folder_path(0x1C, p, sizeof p); break;                             /* LocalAppData */
    case 0xA520A1A4: snprintf(p, sizeof p, "%s\\AppData\\LocalLow", up); ensure_dir(p); break;
    case 0xFDD39AD0: folder_path(0x05, p, sizeof p); ensure_dir(p); break;                /* Documents */
    case 0x4C5C32FF:                                                                     /* SavedGames */
        if (!shell_folder_value(false, "{4C5C32FF-BB9D-43b0-B5B4-2D72E54EAAA4}", p, sizeof p)) snprintf(p, sizeof p, "%s\\Saved Games", up);
        ensure_dir(p); break;
    case 0x62AB5D82: folder_path(0x23, p, sizeof p); break;                             /* ProgramData */
    case 0x5E6C858F: snprintf(p, sizeof p, "%s", up); break;
    case 0xB4BFCC3A: folder_path(0x10, p, sizeof p); ensure_dir(p); break;              /* Desktop */
    case 0x374DE290:                                                                     /* Downloads */
        if (!shell_folder_value(false, "{374DE290-123F-4565-9164-39C4925E467B}", p, sizeof p)) snprintf(p, sizeof p, "%s\\Downloads", up);
        ensure_dir(p); break;
    case 0x905E63B6: snprintf(p, sizeof p, "%s", PF_NATIVE); break;
    case 0xF38BF404: snprintf(p, sizeof p, "C:\\windows"); break;
    case 0x1AC14E77: snprintf(p, sizeof p, "C:\\windows\\system32"); break;
    case 0x33E28130: folder_path(0x27, p, sizeof p); ensure_dir(p); break;              /* Pictures */
    case 0x4BD8D571: folder_path(0x0D, p, sizeof p); ensure_dir(p); break;              /* Music */
    case 0x18989B1D: folder_path(0x0E, p, sizeof p); ensure_dir(p); break;              /* Videos */
    default: {
        /* the rest through the CSIDL table: { d1, d2, d3, CSIDL or -1 with a fixed path } */
        static const struct { DWORD d1; WORD d2, d3; int csidl; const char *path; } kf[] = {
            { 0x5CD7AEE2, 0x2219, 0x4A67, -1, "LOCALAPPDATA\\Programs" },                 /* UserProgramFiles */
            { 0xBCBD3057, 0xCA5C, 0x4622, -1, "LOCALAPPDATA\\Programs\\Common" },        /* UserProgramFilesCommon */
            { 0x905E63B6, 0xC1BF, 0x494E, 0x26, NULL },   /* ProgramFiles */
            { 0x7C5A40EF, 0xA0FB, 0x4BFC, 0x2A, NULL },   /* ProgramFilesX86 */
            { 0x6D809377, 0x6AF0, 0x444B, -1, "C:\\Program Files" },                  /* ProgramFilesX64 */
            { 0xF7F1ED05, 0x9F6D, 0x47A2, 0x2B, NULL },   /* ProgramFilesCommon */
            { 0xDE974D24, 0xD9C6, 0x4D3E, 0x2C, NULL },   /* ProgramFilesCommonX86 */
            { 0x6365D5A7, 0x0F0D, 0x45E5, -1, "C:\\Program Files\\Common Files" },   /* ProgramFilesCommonX64 */
            { 0xF38BF404, 0x1D43, 0x42F2, 0x24, NULL },   /* Windows */
            { 0x1AC14E77, 0x02E7, 0x4E5D, 0x25, NULL },   /* System */
            { 0xD65231B0, 0xB2F1, 0x4857, -1, "C:\\windows\\SysWOW64" },              /* SystemX86 */
            { 0xFD228CB7, 0xAE11, 0x4AE3, 0x14, NULL },   /* Fonts */
            { 0xA77F5D77, 0x2E2B, 0x44C3, 0x02, NULL },   /* Programs */
            { 0x0139D44E, 0x6AFE, 0x49F2, 0x17, NULL },   /* CommonPrograms */
            { 0x625B53C3, 0xAB48, 0x4EC1, 0x0B, NULL },   /* StartMenu */
            { 0xA4115719, 0xD62E, 0x491D, 0x16, NULL },   /* CommonStartMenu */
            { 0xB97D20BB, 0xF46A, 0x4C97, 0x07, NULL },   /* Startup */
            { 0x82A5EA35, 0xD9CD, 0x47C5, 0x18, NULL },   /* CommonStartup */
            { 0xC4AA340D, 0xF20F, 0x4863, 0x19, NULL },   /* PublicDesktop */
            { 0xED4824AF, 0xDCE4, 0x45A8, 0x2E, NULL },   /* PublicDocuments */
            { 0xDFDF76A2, 0xC82A, 0x4D63, -1, "C:\\users\\Public" },                  /* Public */
            { 0x0762D272, 0xC50A, 0x4BB0, -1, "C:\\users" },                            /* UserProfiles */
            { 0x4BD8D571, 0x6D19, 0x48D3, 0x0D, NULL },   /* Music */
            { 0x33E28130, 0x4E1E, 0x4676, 0x27, NULL },   /* Pictures */
            { 0xA63293E8, 0x664E, 0x48DB, 0x15, NULL },   /* Templates */
            { 0xAE50C081, 0xEBD2, 0x438A, 0x08, NULL },   /* Recent */
            { 0x8983036C, 0x27C0, 0x404B, 0x09, NULL },   /* SendTo */
            { 0x1777F761, 0x68AD, 0x4D8A, 0x06, NULL },   /* Favorites */
            { 0x352481E8, 0x33BE, 0x4251, 0x20, NULL },   /* InternetCache */
            { 0x2B0F765D, 0xC0E9, 0x4171, 0x21, NULL },   /* Cookies */
            { 0xD9DC8A3B, 0xB784, 0x432E, 0x22, NULL },   /* History */
            { 0x724EF170, 0xA42D, 0x4FEF, 0x30, NULL },   /* AdminTools */
            { 0xD0384E7D, 0xBAC3, 0x4797, 0x2F, NULL },   /* CommonAdminTools */
            { 0xB94237E7, 0x57AC, 0x4347, 0x2D, NULL },   /* CommonTemplates */
        };
        bool found = false;
        for (const auto &k : kf) {
            if (k.d1 != id->d1 || k.d2 != id->d2 || k.d3 != id->d3) continue;
            /* review 79 F6: the X64 program folders are not supported for 32-bit programs on 64-bit Windows (they use
             * %ProgramW6432%): the call fails */
            if (sizeof(void *) == 4 && (k.d1 == 0x6D809377 || k.d1 == 0x6365D5A7)) break;
            if (k.csidl >= 0) found = folder_path(k.csidl, p, sizeof p);
            else if (!strncmp(k.path, "LOCALAPPDATA", 12)) { char *l = tt_env_get("LOCALAPPDATA"); snprintf(p, sizeof p, "%s%s", l ? l : "", k.path + 12); free(l); found = true; }
            else { snprintf(p, sizeof p, "%s", k.path); found = true; }
            break;
        }
        if (!found) { free(up); *out = NULL; return E_FAIL; }
        if (f & 0x8000 /* KF_FLAG_CREATE */) ensure_dir(p);
        break;
    }
    }
    free(up);
    WCHAR *w = tt_u2w(p, -1); size_t l = (tt_wcslen(w) + 1) * 2;
    *out = ((LPWSTR)tt_CoTaskMemAlloc(l)); memcpy(*out, w, l); free(w);
    return S_OK;
}
static WINAPI LONG tt_SHCreateDirectoryExW(HWND h, LPCWSTR p, void *sa)
{
    (void)h; (void)sa; char *a = tt_w2u(p, -1), *u = tt_win_to_unix(a); free(a);
    for (char *c = u + 1; *c; c++) if (*c == '/') { *c = 0; mkdir(u, 0755); *c = '/'; }
    int r = mkdir(u, 0755); free(u);
    return r == 0 ? 0 : (errno == EEXIST ? 183 : 3);
}
static WINAPI int tt_SHCreateDirectory(HWND h, LPCWSTR p) { return (int)tt_SHCreateDirectoryExW(h, p, NULL); }   /* shell32 #165 */
static WINAPI LONG tt_SHCreateDirectoryExA(HWND h, LPCSTR p, void *sa) { WCHAR *w = tt_acp2w(p, -1); LONG r = tt_SHCreateDirectoryExW(h, w, sa); free(w); return r; }
/* A command line split into arguments by the C runtime's rules, in one block from alloc (argv, then the strings).
 * ucrt: the VC++ 2008+ runtime (ucrtbase); else msvcrt.dll's, which CommandLineToArgvW shares.
 * The program name (argv[0]) has no escapes: msvcrt.dll and CommandLineToArgvW take a leading quote to the next
 * one (the next argument may follow at once: "C:\a.exe"x), else up to a blank; the UCRT toggles on every quote up to
 * a blank outside quotes ("C:\a b"x is "C:\a bx"). A blank at the start makes it empty.
 * The others: 2n backslashes + quote are n backslashes and a quote toggle, 2n+1 backslashes + quote n backslashes
 * and a literal quote, other backslashes as they are. "" inside quotes is a literal quote: msvcrt.dll and
 * CommandLineToArgvW leave the quotes with it ("a""b c" is a"b and c, three quotes outside quotes one literal
 * quote), the UCRT stays inside (a"b c). Only space and tab separate.
 * quoted (optional, n / 2 + 3 entries): which arguments after argv[0] had a quoted part (msvcrt.dll expands no
 * wildcards there). */
extern "C" WCHAR **tt_cmdline_to_argv(const WCHAR *cl, bool ucrt, int *argc, void *(*alloc)(size_t), bool *quoted)
{
    size_t n = tt_wcslen(cl);
    /* at most n / 2 + 2 arguments (each one after argv[0] takes a character and a blank before the next) and the
     * NULL; the strings are no longer than the line, plus a terminator each */
    size_t np = n / 2 + 3;
    WCHAR **argv = (WCHAR **)alloc(sizeof(WCHAR *) * np + (n + np + 1) * sizeof(WCHAR));
    if (!argv) return NULL;
    WCHAR *o = (WCHAR *)(argv + np);
    const WCHAR *p = cl;
    int c = 0;
    argv[c++] = o;
    if (ucrt) {
        bool q = false; WCHAR ch;
        do {
            if (*p == '"') { q = !q; ch = *p++; continue; }
            *o++ = *p; ch = *p++;
        } while (ch && (q || (ch != ' ' && ch != '\t')));
        if (!ch) p--;          /* the terminator was copied */
        else o[-1] = 0;        /* the blank becomes it */
    } else {
        if (*p == '"') { p++; while (*p && *p != '"') *o++ = *p++; if (*p) p++; }
        else while (*p && *p != ' ' && *p != '\t') *o++ = *p++;
        *o++ = 0;
    }
    bool q = false;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (quoted) quoted[c] = false;
        argv[c++] = o;
        for (;;) {
            bool copy = true; size_t bs = 0;
            while (*p == '\\') { p++; bs++; }
            if (*p == '"') {
                if (!(bs & 1)) {
                    bool dbl = q && p[1] == '"';
                    if (dbl) p++;      /* the second quote is the literal one */
                    else { copy = false; if (quoted) quoted[c - 1] = true; }
                    if (!dbl || !ucrt) q = !q;
                }
                bs /= 2;
            }
            while (bs--) *o++ = '\\';
            if (!*p || (!q && (*p == ' ' || *p == '\t'))) break;
            if (copy) *o++ = *p;
            p++;
        }
        *o++ = 0;
    }
    argv[c] = NULL;
    *argc = c;
    return argv;
}
static void *local_alloc_fixed(size_t n) { return tt_local_alloc(n, false); }
static WINAPI LPWSTR *tt_CommandLineToArgvW(LPCWSTR cl, int *argc)
{
    if (!argc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    WCHAR self[MAX_PATH + 1];
    if (!cl || !*cl) {   /* an empty line: the program's path, one argument */
        typedef DWORD (WINAPI *gmfn_t)(HMODULE, WCHAR *, DWORD);
        static gmfn_t gmfn = (gmfn_t)tt_builtin_lookup("kernel32", "GetModuleFileNameW");
        DWORD l = gmfn(NULL, self, MAX_PATH);
        self[l < MAX_PATH ? l : MAX_PATH] = 0;
        size_t n = tt_wcslen(self);
        WCHAR **argv = (WCHAR **)tt_local_alloc(sizeof(WCHAR *) * 2 + (n + 1) * 2, false);
        argv[0] = (WCHAR *)(argv + 2); memcpy(argv[0], self, (n + 1) * 2); argv[1] = NULL;
        *argc = 1;
        return argv;
    }
    /* the caller frees the result with LocalFree. Bug: "" inside quotes stayed inside (the UCRT's rule), so
     * "a""b c" was one argument where Windows makes two, and """ outside quotes opened a quoted string */
    WCHAR **argv = tt_cmdline_to_argv(cl, false, argc, local_alloc_fixed, NULL);
    if (!argv) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return argv;
}
static WINAPI BOOL tt_IsUserAnAdmin(void) { return tt_elevated; }

TT_EXPORTS("shell32", shell32,
    TT_X(SHGetFolderPathW), TT_X(SHGetFolderPathA), TT_X(SHGetSpecialFolderPathW), TT_X(SHGetSpecialFolderPathA), TT_X(SHGetKnownFolderPath),
    TT_X(SHCreateDirectoryExW), TT_X(SHCreateDirectoryExA), TT_X(SHCreateDirectory), { "#165", (void *)tt_SHCreateDirectory }, TT_X(CommandLineToArgvW), TT_X(IsUserAnAdmin))

/* ------------------------------------------------------------------ ole32 */

/* Apartments: each thread joins the MTA or its own STA (COINIT_APARTMENTTHREADED); the first STA
 * is the main STA. Joining with the other model fails with RPC_E_CHANGED_MODE, as on Windows. */
enum { APT_STA = 0, APT_MTA = 1, APT_MAINSTA = 3 };
static __thread int com_init;
static __thread int com_apt = -1;
static int mta_users;           /* threads initialised into the MTA (implicit MTA for the others) */
static bool main_sta_taken;
/* The TEB's ReservedForOle points to ole32's per-thread SOleTlsData, made at the thread's first CoInitializeEx and
 * kept until the thread ends (freed with the TEB, src/process.cpp). Programs read its apartment flags directly:
 * Chromium's base::win::GetComApartmentTypeForThread (WebView2's EmbeddedBrowserWebView.dll fails environment creation
 * with CO_E_NOTINITIALIZED when an STA thread has no such block). Layout as Windows: thread base, small allocator,
 * apartment id, flags, TLS map index, TLS slot, CoInitialize count, OleInitialize count; the rest is not used here. */
namespace {
struct OleTls { void *thread_base, *sm_allocator; DWORD apartment_id, flags; LONG tls_map_index; void **tls_slot; DWORD com_inits, ole_inits; BYTE rest[0x100]; };
static_assert(__builtin_offsetof(OleTls, flags) == 2 * sizeof(void *) + 4, "SOleTlsData dwFlags");
constexpr DWORD OLETLS_DISABLE_OLE1DDE = 0x40, OLETLS_APARTMENTTHREADED = 0x80, OLETLS_MULTITHREADED = 0x100;
OleTls *ole_tls(bool make)
{
    OleTls *o = TEB_FIELD(OleTls *, TEB_ReservedForOle);
    if (!o && make && (o = (OleTls *)calloc(1, sizeof *o))) {
        o->apartment_id = (DWORD)syscall(SYS_gettid);
        TEB_FIELD(OleTls *, TEB_ReservedForOle) = o;
    }
    return o;
}
}
static WINAPI LONG tt_CoInitializeEx(void *r, DWORD m)
{
    (void)r;
    int want = (m & 2 /* COINIT_APARTMENTTHREADED */) ? APT_STA : APT_MTA;
    if (com_init) {
        if ((com_apt == APT_MTA) != (want == APT_MTA)) return (LONG)0x80010106;   /* RPC_E_CHANGED_MODE */
        com_init++;
        if (OleTls *o = ole_tls(false)) o->com_inits++;
        return S_FALSE;
    }
    com_init = 1;
    if (want == APT_MTA) { com_apt = APT_MTA; __atomic_add_fetch(&mta_users, 1, __ATOMIC_ACQ_REL); }
    else com_apt = __atomic_exchange_n(&main_sta_taken, true, __ATOMIC_ACQ_REL) ? APT_STA : APT_MAINSTA;
    if (OleTls *o = ole_tls(true)) {
        o->flags = (o->flags & ~(OLETLS_APARTMENTTHREADED | OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE)) |
                   (want == APT_MTA ? OLETLS_MULTITHREADED : OLETLS_APARTMENTTHREADED) | ((m & 4 /* COINIT_DISABLE_OLE1DDE */) ? OLETLS_DISABLE_OLE1DDE : 0);
        o->com_inits = 1;
    }
    return S_OK;
}
static WINAPI LONG tt_CoInitialize(void *r) { return tt_CoInitializeEx(r, 2); }
void tt_com_revoke_apartment(long apt);                   /* com_runtime.cpp */
/* the calling thread's apartment for class registrations: its STA (the thread id), the MTA (0, also
 * implicitly while any thread keeps the MTA alive) or none (-1) */
long tt_com_apartment(void)
{
    if (com_init && com_apt != APT_MTA) return (long)syscall(SYS_gettid);
    return com_init || __atomic_load_n(&mta_users, __ATOMIC_ACQUIRE) ? 0 : -1;
}
static WINAPI void tt_CoUninitialize(void)
{
    if (!com_init) return;
    OleTls *o = ole_tls(false);
    if (o && o->com_inits) o->com_inits--;
    if (--com_init) return;
    if (o) o->flags &= ~(OLETLS_APARTMENTTHREADED | OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE);   /* the block stays, as on Windows */
    if (com_apt == APT_MTA) { if (!__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL)) tt_com_revoke_apartment(0); }
    else tt_com_revoke_apartment((long)syscall(SYS_gettid));
    com_apt = -1;
}
/* CoIncrementMTAUsage keeps the MTA alive for threads that never call CoInitializeEx */
struct mta_cookie { DWORD magic; };
static WINAPI LONG tt_CoIncrementMTAUsage(void **cookie)
{
    if (!cookie) return E_INVALIDARG;
    mta_cookie *c = (mta_cookie *)tt_heap_alloc(sizeof *c, false);
    if (!c) return E_OUTOFMEMORY;
    c->magic = 0x4d544143;
    __atomic_add_fetch(&mta_users, 1, __ATOMIC_ACQ_REL);
    *cookie = c;
    return S_OK;
}
static WINAPI LONG tt_CoDecrementMTAUsage(void *cookie)
{
    mta_cookie *c = (mta_cookie *)cookie;
    if (!c || c->magic != 0x4d544143) return E_INVALIDARG;
    tt::kill_magic(c->magic);
    tt_heap_free(c);
    if (!__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL)) tt_com_revoke_apartment(0);
    return S_OK;
}
/* the calling thread's apartment; an uninitialised thread is in the implicit MTA when one exists */
static int current_apartment(bool *implicit)
{
    *implicit = false;
    if (com_init) return com_apt;
    if (__atomic_load_n(&mta_users, __ATOMIC_ACQUIRE)) { *implicit = true; return APT_MTA; }
    return -1;
}
static WINAPI LONG tt_CoGetApartmentType(int *type, int *qualifier)
{
    if (!type || !qualifier) return E_INVALIDARG;
    bool implicit; int a = current_apartment(&implicit);
    if (a < 0) { *type = -1; *qualifier = 0; return (LONG)0x800401F0; }   /* CO_E_NOTINITIALIZED */
    *type = a == APT_MAINSTA ? APT_MAINSTA : a;
    *qualifier = implicit ? 1 /* APTTYPEQUALIFIER_IMPLICIT_MTA */ : 0;
    return S_OK;
}

/* The context object behind CoGetContextToken/CoGetObjectContext: .NET and others query it for
 * IComThreadingInfo to learn the apartment. One object for the MTA, one per STA thread. */
namespace {
TT_GUID(IID_IComThreadingInfo_, 0x000001ce, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IUnknown_ctx, 0x00000000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
struct IComThreadingInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentApartmentType(int *type) = 0;
    virtual HRESULT WINAPI GetCurrentThreadType(int *type) = 0;
    virtual HRESULT WINAPI GetCurrentLogicalThreadId(GUID *id) = 0;
    virtual HRESULT WINAPI SetCurrentLogicalThreadId(const GUID &id) = 0;
};
struct ComContext final : IComThreadingInfo_ {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_ctx || iid == IID_IComThreadingInfo_) { *out = this; return S_OK; }
        *out = NULL; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }    /* lives as long as its apartment: never freed */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetCurrentApartmentType(int *type) override
    {
        if (!type) return E_POINTER;
        bool implicit; int a = current_apartment(&implicit);
        if (a < 0) return (HRESULT)0x800401F0;
        *type = a;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentThreadType(int *type) override
    {
        if (!type) return E_POINTER;
        bool implicit; int a = current_apartment(&implicit);
        *type = a == APT_STA || a == APT_MAINSTA ? 1 /* THDTYPE_PROCESSMESSAGES */ : 0 /* THDTYPE_BLOCKMESSAGES */;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentLogicalThreadId(GUID *id) override { if (!id) return E_POINTER; *id = logical_id(); return S_OK; }
    HRESULT WINAPI SetCurrentLogicalThreadId(const GUID &id) override { logical_id() = id; return S_OK; }
    static GUID &logical_id() { static thread_local GUID g; return g; }
};
ComContext mta_context;
thread_local ComContext *sta_context;
ComContext *current_context(void)
{
    bool implicit; int a = current_apartment(&implicit);
    if (a == APT_STA || a == APT_MAINSTA) { if (!sta_context) sta_context = new ComContext(); return sta_context; }
    return &mta_context;   /* the MTA (also the implicit one) */
}
}
static WINAPI LONG tt_CoGetContextToken(ULONG_PTR *token)
{
    if (!token) return E_POINTER;
    bool implicit;
    if (current_apartment(&implicit) < 0) { *token = 0; return (LONG)0x800401F0; }   /* CO_E_NOTINITIALIZED */
    *token = (ULONG_PTR)(tt::IUnknown *)current_context();
    return S_OK;
}
static WINAPI LONG tt_CoGetObjectContext(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    bool implicit;
    if (current_apartment(&implicit) < 0) { *out = NULL; return (LONG)0x800401F0; }
    return current_context()->QueryInterface(iid, out);
}
/* COM's wait: in an STA it keeps dispatching window messages (so cross-apartment calls and UI
 * stay alive), in the MTA it is a plain wait. COWAIT_WAITALL 1, COWAIT_ALERTABLE 2,
 * COWAIT_INPUTAVAILABLE 4; a timeout is RPC_S_CALLPENDING. */
static WINAPI LONG tt_CoWaitForMultipleHandles(DWORD flags, DWORD ms, ULONG n, const HANDLE *hs, DWORD *index)
{
    if (!index) return E_INVALIDARG;
    *index = 0;
    if (!n || !hs) return (LONG)0x80010120;   /* RPC_E_NO_SYNC */
    typedef DWORD (WINAPI *wfmo_t)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);
    typedef DWORD (WINAPI *mwfmo_t)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *peek_t)(void *, HWND, UINT, UINT, UINT);
    typedef BOOL (WINAPI *tm_t)(const void *);
    typedef LRESULT (WINAPI *dm_t)(const void *);
    static wfmo_t wfmo = (wfmo_t)tt_builtin_lookup("kernel32", "WaitForMultipleObjectsEx");
    static mwfmo_t mwfmo = (mwfmo_t)tt_builtin_lookup("user32", "MsgWaitForMultipleObjectsEx");
    static peek_t peek = (peek_t)tt_builtin_lookup("user32", "PeekMessageW");
    static tm_t tmsg = (tm_t)tt_builtin_lookup("user32", "TranslateMessage");
    static dm_t dmsg = (dm_t)tt_builtin_lookup("user32", "DispatchMessageW");
    bool all = flags & 1, alertable = flags & 2;
    bool implicit; int apt = current_apartment(&implicit);
    bool pump = (apt == APT_STA || apt == APT_MAINSTA) && mwfmo && peek && n < 64;
    DWORD r;
    if (!pump) r = wfmo(n, hs, all, ms, alertable);
    else {
        uint64_t start = tt_monotonic_100ns();
        for (;;) {
            DWORD left = ms;
            if (ms != INFINITE) { uint64_t el = (tt_monotonic_100ns() - start) / 10000; left = el >= ms ? 0 : ms - (DWORD)el; }
            r = mwfmo(n, hs, left, 0x04FF /* QS_ALLINPUT */, (all ? 1 : 0) | (alertable ? 2 : 0) | 4 /* MWMO_INPUTAVAILABLE */);
            if (r != WAIT_OBJECT_0 + n) break;
            if (flags & 4) { r = WAIT_OBJECT_0 + n; break; }   /* COWAIT_INPUTAVAILABLE: return to the caller */
            MSG m;
            while (peek(&m, NULL, 0, 0, 1 /* PM_REMOVE */)) { tmsg(&m); dmsg(&m); }
        }
    }
    if (r == WAIT_TIMEOUT) return (LONG)0x80010115;          /* RPC_S_CALLPENDING */
    if (r == WAIT_IO_COMPLETION) { *index = WAIT_IO_COMPLETION; return S_OK; }
    if (r == WAIT_FAILED) { DWORD e = tt_get_last_error(); return e ? (LONG)(0x80070000u | (e & 0xFFFF)) : E_FAIL; }   /* HRESULT_FROM_WIN32 */
    if (r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + n) { *index = r; return S_OK; }   /* the wait value tells the caller it was abandoned */
    *index = r - WAIT_OBJECT_0;
    return S_OK;
}
/* CoWaitForMultipleObjects (Windows 8+): CWMO_DEFAULT 0, CWMO_DISPATCH_CALLS 1, CWMO_DISPATCH_WINDOW_MESSAGES 2 */
static WINAPI LONG tt_CoWaitForMultipleObjects(DWORD flags, DWORD ms, ULONG n, const HANDLE *hs, DWORD *index)
{
    (void)flags;
    return tt_CoWaitForMultipleHandles(0, ms, n, hs, index);
}
TT_EXPORTS("ole32", ole32_apartment, TT_X(CoGetApartmentType), TT_X(CoGetContextToken), TT_X(CoGetObjectContext),
    TT_X(CoWaitForMultipleHandles), TT_X(CoWaitForMultipleObjects))
static WINAPI LONG tt_OleInitialize(void *r) { return tt_CoInitializeEx(r, 2); }
static WINAPI void tt_OleUninitialize(void) { tt_CoUninitialize(); }
/* builtin COM classes register themselves with TT_COM_CLASS (com.h) */
static tt_com_class *com_classes;
void tt_com_register(tt_com_class *c) { c->next = com_classes; com_classes = c; }
static tt_com_class *com_find(const GUID &clsid)
{
    for (tt_com_class *c = com_classes; c; c = c->next) if (*c->clsid == clsid) return c;
    return nullptr;
}
HRESULT tt_com_create(const GUID &clsid, const GUID &iid, void **out)
{
    tt_com_class *c = com_find(clsid);
    if (!c) {
        TT_TRACE("CoCreateInstance({%08x-%04x-%04x-...}) -> class not registered\n", clsid.d1, clsid.d2, clsid.d3);
        *out = nullptr;
        return REGDB_E_CLASSNOTREG;
    }
    TT_TRACE("CoCreateInstance(%s)\n", c->name);
    return c->create(iid, out);
}

namespace {
struct IClassFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
class ClassFactory final : public tt::Com<ClassFactory, IClassFactory> {
    tt_com_class *cls_;
public:
    explicit ClassFactory(tt_com_class *c) : cls_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (outer) { *out = nullptr; return CLASS_E_NOAGGREGATION; }
        return cls_->create(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
}

/* the class factory of a builtin class; CoGetClassObject/CoCreateInstance live in com_runtime.cpp */
HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    tt_com_class *cls = com_find(clsid);
    if (!cls) { *out = nullptr; return REGDB_E_CLASSNOTREG; }
    ClassFactory *f = new ClassFactory(cls);
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
static WINAPI void *tt_CoTaskMemAlloc(SIZE_T n) { return tt_heap_alloc(n ? n : 1, false); }
static WINAPI void *tt_CoTaskMemRealloc(void *p, SIZE_T n) { return tt_heap_realloc(p, n ? n : 1, false); }
static WINAPI void tt_CoTaskMemFree(void *p) { tt_heap_free(p); }
static WINAPI LONG tt_CoCreateGuid(GUID *g) { syscall(SYS_getrandom, g, sizeof *g, 0); g->d3 = (WORD)((g->d3 & 0x0FFF) | 0x4000); g->d4[0] = (BYTE)((g->d4[0] & 0x3F) | 0x80); return S_OK; }
static WINAPI int tt_StringFromGUID2(const GUID *g, LPWSTR s, int n)
{
    char b[40]; snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g->d1, g->d2, g->d3, g->d4[0], g->d4[1], g->d4[2], g->d4[3], g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
    if (n < 39) return 0;
    tt_utf8_to_utf16(b, -1, s, n); return 39;
}
static WINAPI LONG tt_CLSIDFromString(LPCWSTR s, GUID *g)
{
    char *a = tt_w2u(s, -1); unsigned d4[8];
    int r = sscanf(a, "{%8x-%4hx-%4hx-%2x%2x-%2x%2x%2x%2x%2x%2x}", &g->d1, &g->d2, &g->d3, &d4[0], &d4[1], &d4[2], &d4[3], &d4[4], &d4[5], &d4[6], &d4[7]);
    free(a);
    for (int i = 0; i < 8; i++) g->d4[i] = (BYTE)d4[i];
    return r == 11 ? S_OK : (LONG)0x800401F3;
}

static WINAPI LONG tt_CoInitializeSecurity(void *a, LONG b, void *c, void *d, DWORD e, DWORD f, void *g, DWORD h, void *i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return S_OK; }
static WINAPI LONG tt_CoSetProxyBlanket(void *a, DWORD b, DWORD c, void *d, DWORD e, DWORD f, void *g, DWORD h) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return S_OK; }
static WINAPI LONG tt_CoRegisterMessageFilter(void *a, void **b) { (void)a; if (b) *b = NULL; return S_OK; }
/* COM server security. A thread that runs an incoming cross-process call (src/orpc.cpp sets
 * tt_com_call_client) has a call context: IServerSecurity (client and server are the same user here, so
 * impersonating the client changes nothing and only the state is kept) and ICallingProcessInfo (a handle
 * of the calling process; Microsoft's GameInput service checks its callers with it). Outside a call the
 * calls fail with RPC_E_CALL_COMPLETE as on Windows (MicrosoftEdgeUpdate.exe delay-loads them). */
#define RPC_E_CALL_COMPLETE_ ((LONG)0x80010117)
extern __thread DWORD tt_com_call_client;
extern __thread bool tt_com_call_impersonating;   /* src/orpc.cpp: cleared for each call (Windows reverts at its end) */
#define call_impersonating tt_com_call_impersonating
TT_GUID(IID_IServerSecurity_, 0x0000013E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICallingProcessInfo_, 0x68C6A1B9, 0xDE39, 0x42C3, 0x8D, 0x28, 0xBF, 0x40, 0xA5, 0x12, 0x65, 0x41);
struct IServerSecurity_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryBlanket(DWORD *authn, DWORD *authz, WCHAR **princ, DWORD *level, DWORD *imp, void **privs, DWORD *caps) = 0;
    virtual HRESULT WINAPI ImpersonateClient() = 0;
    virtual HRESULT WINAPI RevertToSelf() = 0;
    virtual BOOL WINAPI IsImpersonating() = 0;
};
struct ICallingProcessInfo_ : tt::IUnknown { virtual HRESULT WINAPI OpenCallerProcessHandle(DWORD access, HANDLE *out) = 0; };
namespace {
struct CallContext;
struct CallingProcess final : tt::Com<CallingProcess, ICallingProcessInfo_> {   /* tear-off of CallContext */
    CallContext *outer;
    explicit CallingProcess(CallContext *o);
    ~CallingProcess();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI OpenCallerProcessHandle(DWORD access, HANDLE *out) override;
};
struct CallContext final : tt::Com<CallContext, IServerSecurity_> {
    DWORD pid;
    explicit CallContext(DWORD p) : pid(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_ICallingProcessInfo_) { *out = static_cast<ICallingProcessInfo_ *>(new CallingProcess(this)); return S_OK; }
        return qi(iid, out, { &IID_IServerSecurity_ });
    }
    HRESULT WINAPI QueryBlanket(DWORD *authn, DWORD *authz, WCHAR **princ, DWORD *level, DWORD *imp, void **privs, DWORD *caps) override
    {
        /* local RPC between processes of one user: NTLM-style defaults, as Windows reports for ncalrpc */
        if (authn) *authn = 10;   /* RPC_C_AUTHN_WINNT */
        if (authz) *authz = 0;    /* RPC_C_AUTHZ_NONE */
        if (princ) *princ = nullptr;
        if (level) *level = 6;    /* RPC_C_AUTHN_LEVEL_PKT_PRIVACY */
        if (imp) *imp = 3;        /* RPC_C_IMP_LEVEL_IMPERSONATE */
        if (privs) *privs = nullptr;
        if (caps) *caps = 0;
        return tt_com_call_client == pid ? S_OK : RPC_E_CALL_COMPLETE_;
    }
    HRESULT WINAPI ImpersonateClient() override { if (tt_com_call_client != pid) return RPC_E_CALL_COMPLETE_; call_impersonating = true; return S_OK; }
    HRESULT WINAPI RevertToSelf() override { if (tt_com_call_client != pid) return RPC_E_CALL_COMPLETE_; call_impersonating = false; return S_OK; }
    BOOL WINAPI IsImpersonating() override { return tt_com_call_client == pid && call_impersonating; }
};
CallingProcess::CallingProcess(CallContext *o) : outer(o) { outer->AddRef(); }
CallingProcess::~CallingProcess() { outer->Release(); }
HRESULT WINAPI CallingProcess::QueryInterface(const GUID &iid, void **out)
{
    if (out && !(iid == IID_ICallingProcessInfo_)) return outer->QueryInterface(iid, out);   /* IUnknown too: COM identity */
    return qi(iid, out, { &IID_ICallingProcessInfo_ });
}
HRESULT WINAPI CallingProcess::OpenCallerProcessHandle(DWORD access, HANDLE *out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    HANDLE h = ((op_t)tt_builtin_lookup("kernel32", "OpenProcess"))(access, FALSE, outer->pid);
    if (!h) {
        DWORD e = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetLastError"))();
        return (HRESULT)(0x80070000u | (e & 0xFFFF));
    }
    *out = h;
    return S_OK;
}
}
static WINAPI LONG tt_CoGetCallContext(const GUID &iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!tt_com_call_client) return RPC_E_CALL_COMPLETE_;
    CallContext *c = new CallContext(tt_com_call_client);
    HRESULT hr = c->QueryInterface(iid, out);
    c->Release();
    return hr;
}
static WINAPI LONG tt_CoImpersonateClient(void) { if (!tt_com_call_client) return RPC_E_CALL_COMPLETE_; call_impersonating = true; return S_OK; }
static WINAPI LONG tt_CoRevertToSelf(void) { if (!tt_com_call_client) return RPC_E_CALL_COMPLETE_; call_impersonating = false; return S_OK; }
/* the server process reference count (CoAddRefServerProcess/CoReleaseServerProcess) */
static volatile LONG server_refs;
static WINAPI ULONG tt_CoAddRefServerProcess(void) { return (ULONG)__atomic_add_fetch(&server_refs, 1, __ATOMIC_ACQ_REL); }
static WINAPI ULONG tt_CoReleaseServerProcess(void)
{
    LONG n = __atomic_load_n(&server_refs, __ATOMIC_ACQUIRE);
    while (n > 0 && !__atomic_compare_exchange_n(&server_refs, &n, n - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    /* the last reference: the class objects are suspended (new activations start a new server), as on Windows */
    if (n == 1) ((LONG (WINAPI *)(void))tt_builtin_lookup("ole32", "CoSuspendClassObjects"))();
    return (ULONG)(n > 0 ? n - 1 : 0);
}
/* streams of a CLSID (WriteClassStm/ReadClassStm, OleSaveToStream) */
struct IPersistStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *) = 0;
    virtual HRESULT WINAPI Save(IStream_ *, BOOL) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *) = 0;
};
TT_GUID(IID_IPersistStream_, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
static WINAPI LONG tt_WriteClassStm(IStream_ *s, const GUID *clsid)
{
    if (!s || !clsid) return E_INVALIDARG;
    return s->Write(clsid, 16, NULL);
}
static WINAPI LONG tt_ReadClassStm(IStream_ *s, GUID *clsid)
{
    if (!s || !clsid) return E_INVALIDARG;
    ULONG got = 0;
    LONG hr = s->Read(clsid, 16, &got);
    if (hr < 0) return hr;
    return got == 16 ? S_OK : (LONG)0x8003001E /* STG_E_READFAULT */;
}
static WINAPI LONG tt_OleSaveToStream(IPersistStream_ *obj, IStream_ *s)
{
    static const GUID null_clsid = {};
    if (!s) return E_INVALIDARG;
    if (!obj) return tt_WriteClassStm(s, &null_clsid);
    GUID clsid;
    LONG hr = obj->GetClassID(&clsid);
    if (hr >= 0) hr = tt_WriteClassStm(s, &clsid);
    if (hr >= 0) hr = obj->Save(s, TRUE);
    return hr;
}
/* OleLockRunning: through IRunnableObject when the object has it */
struct IRunnableObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetRunningClass(GUID *) = 0;
    virtual HRESULT WINAPI Run(void *) = 0;
    virtual BOOL WINAPI IsRunning() = 0;
    virtual HRESULT WINAPI LockRunning(BOOL, BOOL) = 0;
    virtual HRESULT WINAPI SetContainedObject(BOOL) = 0;
};
TT_GUID(IID_IRunnableObject_, 0x00000126, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
static WINAPI LONG tt_OleLockRunning(tt::IUnknown *obj, BOOL lock, BOOL last)
{
    if (!obj) return E_INVALIDARG;
    IRunnableObject_ *r = NULL;
    if (obj->QueryInterface(IID_IRunnableObject_, (void **)&r) < 0 || !r) return S_OK;
    LONG hr = r->LockRunning(lock, last);
    r->Release();
    return hr;
}
/* CoGetObject: the class monikers "new:{clsid}" and "Elevation:Administrator!new:{clsid}" (the process
 * is elevated already) create the object; other display names go through MkParseDisplayName + BindToObject. */
static WINAPI LONG tt_CoGetObject(const WCHAR *name, void *bind_opts, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (!name) return E_INVALIDARG;
    std::u16string n((const char16_t *)name);
    auto starts = [&](const char16_t *p) { size_t l = std::char_traits<char16_t>::length(p); if (n.size() < l) return false; for (size_t i = 0; i < l; i++) if (towlower(n[i]) != towlower(p[i])) return false; return true; };
    if (starts(u"Elevation:")) {
        size_t bang = n.find(u'!');
        if (bang == std::u16string::npos) return (LONG)0x800401E4 /* MK_E_SYNTAX */;
        n = n.substr(bang + 1);
    }
    if (starts(u"new:")) {
        std::u16string g = n.substr(4);
        if (!g.empty() && g[0] != u'{') g = u"{" + g + u"}";
        GUID clsid;
        if (tt_CLSIDFromString((const WCHAR *)g.c_str(), &clsid) < 0) return (LONG)0x800401E4;
        typedef LONG (WINAPI *cci_t)(const GUID &, void *, DWORD, const GUID &, void **);
        static cci_t cci = (cci_t)tt_builtin_lookup("ole32", "CoCreateInstance");
        return cci(clsid, NULL, 0x17 /* CLSCTX_ALL */, iid, out);
    }
    typedef HRESULT (WINAPI *cbc_t)(DWORD, void **);
    typedef HRESULT (WINAPI *mpdn_t)(void *, const WCHAR *, ULONG *, void **);
    typedef HRESULT (WINAPI *bm_t)(void *, DWORD, const GUID *, void **);
    auto cbc = (cbc_t)tt_builtin_lookup("ole32", "CreateBindCtx");
    auto mpdn = (mpdn_t)tt_builtin_lookup("ole32", "MkParseDisplayName");
    auto bm = (bm_t)tt_builtin_lookup("ole32", "BindMoniker");
    if (!cbc || !mpdn || !bm) return (LONG)0x800401E4;
    void *bc = nullptr, *mk = nullptr;
    HRESULT hr = cbc(0, &bc);
    if (hr < 0) return hr;
    if (bind_opts) {
        /* IBindCtx::SetBindOptions is slot 6 (after IUnknown 0-2, RegisterObjectBound 3, RevokeObjectBound 4, ReleaseBoundObjects 5) */
        struct bc_v { void *m[13]; };
        typedef HRESULT (WINAPI *sbo_t)(void *, void *);
        ((sbo_t)(*(bc_v **)bc)->m[6])(bc, bind_opts);
    }
    ULONG eaten = 0;
    hr = mpdn(bc, name, &eaten, &mk);
    if (hr >= 0 && mk) {
        hr = bm(mk, 0, &iid, out);
        ((tt::IUnknown *)mk)->Release();
    }
    ((tt::IUnknown *)bc)->Release();
    return hr;
}

TT_EXPORTS("ole32", ole32,
    TT_X(CoInitializeEx), TT_X(CoInitialize), TT_X(CoUninitialize), TT_X(OleInitialize), TT_X(OleUninitialize),
    TT_X(CoIncrementMTAUsage), TT_X(CoDecrementMTAUsage), TT_X(CoTaskMemAlloc), TT_X(CoTaskMemRealloc), TT_X(CoTaskMemFree), TT_X(CoCreateGuid),
    TT_X(StringFromGUID2), TT_X(CLSIDFromString), { "IIDFromString", (void *)tt_CLSIDFromString },
    TT_X(CoInitializeSecurity), TT_X(CoSetProxyBlanket), TT_X(CoRegisterMessageFilter), TT_X(CoGetCallContext), TT_X(CoImpersonateClient),
    TT_X(CoRevertToSelf), TT_X(CoAddRefServerProcess), TT_X(CoReleaseServerProcess), TT_X(WriteClassStm), TT_X(ReadClassStm), TT_X(OleSaveToStream),
    TT_X(OleLockRunning), TT_X(CoGetObject))

/* ------------------------------------------------------------------ winmm, dwmapi, imm32, version */

/* the finest period any caller asked for drives the KUSER_SHARED_DATA clocks (kuser.cpp), as
 * timeBeginPeriod drives the clock interrupt on Windows */
static int period_refs[16];   /* periods 1..15 ms; coarser ones change nothing */
static UINT nt_period;        /* NtSetTimerResolution's one request per process (ms, 0 = none) */
static bool nt_period_set;
static pthread_mutex_t period_lock = PTHREAD_MUTEX_INITIALIZER;
static void period_apply_locked(void)
{
    extern void tt_kuser_set_period(UINT ms);
    UINT best = 0;
    for (UINT i = 1; i < 16 && !best; i++) if (period_refs[i]) best = i;
    if (nt_period && (!best || nt_period < best)) best = nt_period;
    tt_kuser_set_period(best);
}
/* NtSetTimerResolution (process.cpp): Set=TRUE replaces the process's request (100 ns units),
 * Set=FALSE drops it; STATUS_TIMER_RESOLUTION_NOT_SET when there is none to drop */
LONG tt_timer_resolution_request(ULONG want, bool set)
{
    pthread_mutex_lock(&period_lock);
    LONG st = 0;
    if (set) {
        uint64_t ms = ((uint64_t)want + 9999) / 10000;   /* no wrap-around for huge requests */
        nt_period = ms < 1 ? 1 : ms < 16 ? (UINT)ms : 0;
        nt_period_set = true;
    } else if (nt_period_set) {
        nt_period = 0; nt_period_set = false;
    } else st = (LONG)0xC0000245;   /* STATUS_TIMER_RESOLUTION_NOT_SET */
    if (!st) period_apply_locked();
    pthread_mutex_unlock(&period_lock);
    return st;
}
static WINAPI UINT tt_timeBeginPeriod(UINT p)
{
    if (!p) return 97;   /* TIMERR_NOCANDO */
    if (p < 16) { pthread_mutex_lock(&period_lock); period_refs[p]++; period_apply_locked(); pthread_mutex_unlock(&period_lock); }
    return 0;
}
static WINAPI UINT tt_timeEndPeriod(UINT p)
{
    if (!p) return 97;
    if (p < 16) {
        pthread_mutex_lock(&period_lock);
        bool ok = period_refs[p] > 0;
        if (ok) { period_refs[p]--; period_apply_locked(); }
        pthread_mutex_unlock(&period_lock);
        if (!ok) return 97;
    }
    return 0;
}
/* TIMECAPS {wPeriodMin, wPeriodMax}; NULL or a short size is TIMERR_NOCANDO (Windows, Wine's timer.c; bug: NULL crashed) */
static WINAPI UINT tt_timeGetDevCaps(UINT *c, UINT n) { if (!c || n < 8) return 97 /* TIMERR_NOCANDO */; c[0] = 1; c[1] = 1000000; return 0; }
static WINAPI DWORD tt_winmm_timeGetTime(void) { return (DWORD)tt_tick_ms(); }   /* as kernel32's timeGetTime and GetTickCount */

static WINAPI LONG tt_DwmIsCompositionEnabled(BOOL *e) { *e = TRUE; return S_OK; }
/* the monitor whose vblanks are "the composition" for this process: the one its focus window is
 * on, else the primary. DwmFlush and DwmGetCompositionTimingInfo agree on it: a program that
 * predicts the next DwmFlush from qpcVBlank + qpcRefreshPeriod gets the grid it then waits on. */
static int dwm_monitor(void)
{
    int mon = tt_wl_focus_monitor();
    return mon < 0 || mon >= tt_wl_monitor_count() ? 0 : mon;
}
/* DwmFlush: returns at the next composition, i.e. the next vblank of dwm_monitor(), on the grid
 * of wp_presentation feedback. Not alertable. */
static WINAPI LONG tt_DwmFlush(void)
{
    tt_vblank_wait(dwm_monitor(), tt_vblank_now());
    return S_OK;
}
static WINAPI LONG tt_DwmGetWindowAttribute(HWND h, DWORD a, void *v, DWORD n)
{
    tt_window *w = tt_window_get(h);
    if (a == 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */ && w && n >= 16) { memcpy(v, &w->rect, 16); return S_OK; }
    if (n >= 4) memset(v, 0, n);
    return S_OK;
}
/* Audit 5.5 (was S_OK for anything): an invalid window is E_HANDLE; an attribute that cannot be set (the get-only
 * NCRENDERING_ENABLED 1, CAPTION_BUTTON_BOUNDS 5, EXTENDED_FRAME_BOUNDS 9, CLOAKED 14, VISIBLE_FRAME_BORDER_THICKNESS 37;
 * 0 and unknown ones), a size other than the 4 bytes of every settable one, or no value is E_INVALIDARG, as on Windows.
 * Known: 2-38, DWMWA_REDIRECTIONBITMAP_ALPHA 39 (SDK 26100) and the undocumented Mica switch 1029 (Windows 11 22000),
 * which apps still set by build number. Accepted values do not change how the compositor draws the window (no
 * server-side frame) */
static WINAPI LONG tt_DwmSetWindowAttribute(HWND h, DWORD a, const void *v, DWORD n)
{
    if (!tt_window_get(h)) return (LONG)0x80070006;   /* E_HANDLE */
    if (!a || (a > 39 && a != 1029) || a == 1 || a == 5 || a == 9 || a == 14 || a == 37 || !v || n != 4) return E_INVALIDARG;
    return S_OK;
}
/* (was S_OK for anything) An invalid window is E_HANDLE, no margins E_INVALIDARG; accepted margins change nothing on
 * screen (no server-side frame to extend), as with the attributes above */
static WINAPI LONG tt_DwmExtendFrameIntoClientArea(HWND h, const void *m)
{
    if (!tt_window_get(h)) return (LONG)0x80070006;   /* E_HANDLE */
    return m ? S_OK : E_INVALIDARG;
}
/* MMCSS scheduling of the compositor's own thread: Titania does not run the compositor, so there is nothing to boost */
static WINAPI LONG tt_DwmEnableMMCSS(BOOL e) { (void)e; return S_OK; }
/* DWM_TIMING_INFO (pack 1, 292 bytes): the vblank grid DwmFlush waits on (dwm_monitor) as QPC
 * values. The grid is kept on CLOCK_MONOTONIC (the compositor's clock, vblank.cpp); QPC is CLOCK_BOOTTIME
 * and counts host suspend, so the times are shifted by the suspended time (tt_suspend_bias_ns_at: checked
 * against the clocks in the call, so the first query after a resume is right; bug: after a
 * resume qpcVBlank and qpcCompose lay the whole suspend behind QueryPerformanceCounter). Since Windows 8.1 hwnd must be NULL. Integer rates are {Hz, 1} as
 * Windows reports them, fractional ones {mHz, 1000}. The composition fields follow the refresh
 * (the compositor composes once per vblank). */
#pragma pack(push, 1)
struct DWM_TIMING_INFO_ {
    UINT32 cbSize; UINT32 rateRefresh[2]; ULONGLONG qpcRefreshPeriod; UINT32 rateCompose[2];
    ULONGLONG qpcVBlank, cRefresh; UINT cDXRefresh; ULONGLONG qpcCompose, cFrame; UINT cDXPresent;
    ULONGLONG cRefreshFrame, cFrameSubmitted; UINT cDXPresentSubmitted; ULONGLONG cFrameConfirmed;
    UINT cDXPresentConfirmed; ULONGLONG cRefreshConfirmed; UINT cDXRefreshConfirmed; ULONGLONG cFramesLate;
    UINT cFramesOutstanding; ULONGLONG cFrameDisplayed, qpcFrameDisplayed, cRefreshFrameDisplayed, cFrameComplete,
        qpcFrameComplete, cFramePending, qpcFramePending, cFramesDisplayed, cFramesComplete, cFramesPending,
        cFramesAvailable, cFramesDropped, cFramesMissed, cRefreshNextDisplayed, cRefreshNextPresented,
        cRefreshesDisplayed, cRefreshesPresented, cRefreshStarted, cPixelsReceived, cPixelsDrawn, cBuffersEmpty;
};
#pragma pack(pop)
static_assert(sizeof(DWM_TIMING_INFO_) == 292 && __builtin_offsetof(DWM_TIMING_INFO_, qpcVBlank) == 28
              && __builtin_offsetof(DWM_TIMING_INFO_, qpcCompose) == 48 && __builtin_offsetof(DWM_TIMING_INFO_, cFrame) == 56, "dwmapi.h layout");
static WINAPI LONG tt_DwmGetCompositionTimingInfo(HWND h, void *t)
{
    DWM_TIMING_INFO_ *ti = (DWM_TIMING_INFO_ *)t;
    if (!ti) return E_INVALIDARG;
    if (ti->cbSize != sizeof *ti) return (LONG)0x88980090;   /* MILERR_MISMATCHED_SIZE */
    if (h) return E_INVALIDARG;
    tt_vblank_info v;
    int64_t now = tt_vblank_now();
    tt_vblank_query(dwm_monitor(), now, &v);
    memset(ti, 0, sizeof *ti);
    ti->cbSize = sizeof *ti;
    UINT num = v.refresh_mhz % 1000 ? (UINT)v.refresh_mhz : (UINT)(v.refresh_mhz / 1000), den = v.refresh_mhz % 1000 ? 1000 : 1;
    ti->rateRefresh[0] = ti->rateCompose[0] = num;
    ti->rateRefresh[1] = ti->rateCompose[1] = den;
    ti->qpcRefreshPeriod = (ULONGLONG)(v.period_ns / 100);
    int64_t bias = tt_suspend_bias_ns_at(now);   /* one reading for both: their distance is the grid's */
    ti->qpcVBlank = (ULONGLONG)((v.last_ns + bias) / 100);
    ti->cRefresh = v.count;
    ti->qpcCompose = (ULONGLONG)(((v.present_ns > 0 ? v.present_ns : v.last_ns) + bias) / 100);
    ti->cFrame = v.presents;
    return S_OK;
}
/* the test hook (TITANIA_TEST_HOOKS=1): feedback for monitor mon as a wp_presentation event would
 * give it (in: its time in ns, refresh ns, msc, vsync; NULL: none), then that monitor's state
 * now (out: period ns, last vblank ns, count, presents, anchored, refresh mHz). The times are on the
 * test's clock, QueryPerformanceCounter (* 100): shifted from and to the compositor's CLOCK_MONOTONIC here.
 * mon | 0x10000: a mode change instead, in[0] the new refresh in mHz as wl_output.mode gives it
 * (-1 restores the mode the monitor had at the first such call); mon | 0x20000: the same, seen
 * by a reader before the event thread told vblank.cpp. mon | 0x40000: out[0] is the monitor
 * DwmFlush and DwmGetCompositionTimingInfo use (mon ignored). mon | 0x80000: the feedback so far
 * is forgotten first (unanchored, no vsync seen, no presents). */
static WINAPI BOOL tt_TitaniaVblankTest(int mon, const LONGLONG *in, LONGLONG *out)
{
    static int saved_mhz[16], saved[16];
    const char *e = getenv("TITANIA_TEST_HOOKS");
    int op = mon & ~0xffff;
    mon &= 0xffff;
    if (!e || e[0] != '1' || mon >= tt_wl_monitor_count() || (op && op != 0x10000 && op != 0x20000 && op != 0x40000 && op != 0x80000)) return FALSE;
    if (op == 0x40000) { if (!out) return FALSE; out[0] = dwm_monitor(); return TRUE; }
    tt_monitor *m = tt_wl_monitor(mon);
    if (op == 0x80000) tt_vblank_test_forget(m->output);
    else if (op) {
        if (!in || mon >= 16) return FALSE;
        if (!saved[mon]) { saved[mon] = 1; saved_mhz[mon] = m->refresh_mhz; }
        m->refresh_mhz = in[0] == -1 ? saved_mhz[mon] : (int)in[0];
        if (op == 0x10000) tt_vblank_mode(m->output, m->refresh_mhz);
    } else if (in) tt_vblank_feedback(m->output, in[0] - tt_suspend_bias_ns(), in[1], (uint64_t)in[2], in[3] != 0);
    if (out) {
        tt_vblank_info v;
        tt_vblank_query(mon, tt_vblank_now(), &v);
        out[0] = v.period_ns; out[1] = v.last_ns + tt_suspend_bias_ns(); out[2] = (LONGLONG)v.count; out[3] = (LONGLONG)v.presents;
        out[4] = v.anchored; out[5] = v.refresh_mhz;
    }
    return TRUE;
}
/* deprecated since Windows 8.1: always E_NOTIMPL there */
static WINAPI LONG tt_DwmSetPresentParameters(HWND h, void *p) { (void)h; (void)p; return E_NOTIMPL; }
static WINAPI LONG tt_DwmGetColorizationColor(DWORD *c, BOOL *o) { *c = 0xFF336699; *o = TRUE; return S_OK; }
/* DWM_BLURBEHIND: same checks as DwmExtendFrameIntoClientArea; the compositor draws no blur for it */
static WINAPI LONG tt_DwmEnableBlurBehindWindow(HWND h, const void *b)
{
    if (!tt_window_get(h)) return (LONG)0x80070006;   /* E_HANDLE */
    return b ? S_OK : E_INVALIDARG;
}



TT_EXPORTS("winmm", winmm,
    TT_X(timeBeginPeriod), TT_X(timeEndPeriod), TT_X(timeGetDevCaps), { "timeGetTime", (void *)tt_winmm_timeGetTime })
    /* timeSetEvent/timeKillEvent: winmm_timer.cpp; MIDI output: winmm_midi.cpp */
TT_EXPORTS("dwmapi", dwmapi,
    TT_X(DwmIsCompositionEnabled), TT_X(DwmFlush), TT_X(DwmGetWindowAttribute), TT_X(DwmSetWindowAttribute), TT_X(DwmExtendFrameIntoClientArea),
    TT_X(DwmEnableMMCSS), TT_X(DwmGetCompositionTimingInfo), TT_X(DwmSetPresentParameters), TT_X(TitaniaVblankTest), TT_X(DwmGetColorizationColor), TT_X(DwmEnableBlurBehindWindow))
/* ------------------------------------------------------------------ kernel32/advapi32/msvcrt extras DXVK imports */

/* the open file fd lies in the prefix's drive_c (not on Z:, the host) */
static bool in_prefix_drive(int fd)
{
    char link[64], at[4096], *root = NULL;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, at, sizeof at - 1);
    if (n <= 0 || !tt_prefix) return false;
    at[n] = 0;
    std::string d = std::string(tt_prefix) + "/drive_c";
    root = realpath(d.c_str(), NULL);
    bool r = root && !strncmp(at, root, strlen(root)) && (at[strlen(root)] == '/' || !at[strlen(root)]);
    free(root);
    return r;
}
static WINAPI BOOL tt_DeviceIoControl(HANDLE h, DWORD c, void *i, DWORD in, void *o, DWORD on, DWORD *r, void *ov)
{
    tt::Ref f = tt::handle(h, 0);
    if (!f) { if (r) *r = 0; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (f->type == TT_OBJ_FILE && f->u.file.hid) return tt_hid_ioctl(f.get(), c, i, in, o, on, r, ov);
    if (f->type == TT_OBJ_FILE && f->u.file.disk) return tt_disk_ioctl(f.get(), c, i, in, o, on, r, ov);
    if (f->type == TT_OBJ_FILE && f->u.file.xusb) return tt_xusb_ioctl(f.get(), c, i, in, o, on, r, ov);
    if (r) *r = 0;
    /* FSCTL_SET_COMPRESSION / FSCTL_GET_COMPRESSION on files and directories of C: (NTFS): the Linux
     * file system's own compression flag where it has one (btrfs: FS_COMPR_FL); elsewhere the data
     * stays uncompressed, which programs cannot tell apart (the .NET Framework installer compresses
     * its assembly directories). Only files of the prefix get the flag (review 75 F9): elsewhere (Z:, the
     * host) it succeeds and changes nothing, as on a volume that compresses nothing. Setting needs
     * FILE_READ_DATA | FILE_WRITE_DATA on the handle, as the control code says. */
    if (f->type == TT_OBJ_FILE && !f->u.file.pipe && f->u.file.fd >= 0 && (c == 0x9C040 || c == 0x9003C)) {
        int fl = 0;
        bool have = ioctl(f->u.file.fd, FS_IOC_GETFLAGS, &fl) == 0;
        if (c == 0x9C040) {
            if (f->u.file.access && (f->u.file.access & 3) != 3) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
            if (!i || in < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            USHORT fmt; memcpy(&fmt, i, 2);
            if (fmt > 2 /* COMPRESSION_FORMAT_LZNT1 */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (have && !in_prefix_drive(f->u.file.fd)) have = false;
            if (have) { int nf = fmt ? (fl | FS_COMPR_FL) : (fl & ~FS_COMPR_FL); if (nf != fl && ioctl(f->u.file.fd, FS_IOC_SETFLAGS, &nf)) {} }
            return TRUE;
        }
        if (!o || on < 2) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        USHORT fmt = have && (fl & FS_COMPR_FL) ? 2 : 0;
        memcpy(o, &fmt, 2);
        if (r) *r = 2;
        return TRUE;
    }
    if (f->type == TT_OBJ_FILE) {   /* FSCTL_GET/SET/DELETE_REPARSE_POINT (file_reparse.cpp) */
        extern bool tt_reparse_fsctl(tt_object *o, ULONG code, const void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st, ULONG *ret);
        NTSTATUS st; ULONG n;
        if (tt_reparse_fsctl(f.get(), c, i, in, o, on, &st, &n)) {
            if (r) *r = n;
            if (st) { typedef DWORD (WINAPI *map_t)(NTSTATUS); tt_set_last_error(((map_t)tt_builtin_lookup("ntdll", "RtlNtStatusToDosError"))(st)); }
            return st == 0;
        }
    }
    TT_TRACE("DeviceIoControl(%p, %#x, in %u, out %u): not supported\n", h, c, in, on);
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_GetThreadContext(HANDLE h, CONTEXT *c)
{
    if (h == (HANDLE)(LONG_PTR)-2) {
        void (WINAPI *cap)(CONTEXT *) = ((void (WINAPI *)(CONTEXT*))tt_builtin_lookup("kernel32", "RtlCaptureContext"));
        DWORD f = c->ContextFlags; cap(c); c->ContextFlags = f;
        if ((f & (CONTEXT_ARCH | 0x10)) == (CONTEXT_ARCH | 0x10)) tt_dr_get(tt_current(), c);   /* its hardware breakpoints */
        return TRUE;
    }
    extern BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set);
    return tt_thread_context(h, c, false);
}
static WINAPI BOOL tt_SetThreadContext(HANDLE h, const CONTEXT *c)
{
    extern BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set);
    if (h == (HANDLE)(LONG_PTR)-2 && c && (c->ContextFlags & ~(DWORD)CONTEXT_ARCH) == 0x10) { tt_dr_set(tt_current(), c); return TRUE; }   /* its own debug registers */
    return tt_thread_context(h, (CONTEXT *)c, true);
}
/* The rights asked for (bug: every handle could do everything). None at all: ERROR_ACCESS_DENIED (SeAccessCheck grants
 * nothing for an empty mask; bug: OpenProcess(0) gave a handle). Mandatory integrity as Windows labels processes
 * (NO_WRITE_UP | NO_READ_UP, the process token's default label policy): a caller below the target's level loses the
 * process mapping's GenericRead | GenericWrite except READ_CONTROL and SYNCHRONIZE, the rule of SeAccessCheck
 * (tt_mic_denied, as access_check in security_access.cpp; mapping: Wine server/process.c, Windows' PsProcessType),
 * so it keeps TERMINATE, QUERY/SET_LIMITED_INFORMATION, SYNCHRONIZE, READ_CONTROL and the standard rights. The target's level is the one we started it with (a child of ours), else what its broker says of
 * itself; asked only when the caller is not the full administrator (tt_access_limited). */
bool tt_open_process_mic(pid_t pid, DWORD *rights, bool max)
{
    if (!tt_access_limited() || pid == getpid()) return true;
    DWORD me = tt_caller_il(), target = 0;
    if (me >= 16384) return true;
    if (!tt_spawn_child_il(pid, &target)) {
        uint64_t il = 0;
        target = tt_hbroker_vm(pid, TT_VM_IL, 0, 0, 0, 0, 0, &il, NULL) ? 8192u : (DWORD)il;
    }
    if (target <= me) return true;
    const DWORD low_ok = 0x001FFFFF & ~tt_mic_denied(3 /* NO_WRITE_UP | NO_READ_UP */, TT_PROCESS_GENERIC_READ, TT_PROCESS_GENERIC_WRITE, TT_PROCESS_GENERIC_EXECUTE);
    if (max) { *rights = low_ok | TT_PROCESS_ACCESS_TRACKED; return true; }   /* MAXIMUM_ALLOWED: what the label leaves */
    return *rights && !(*rights & ~(low_ok | TT_PROCESS_ACCESS_TRACKED));
}
static WINAPI HANDLE tt_OpenProcess(DWORD a, BOOL i, DWORD pid)
{
    extern HANDLE tt_spawn_open(DWORD pid);
    HANDLE h = pid ? tt_spawn_open(pid) : NULL;   /* our own pid gets a real handle too, as on Windows */
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }   /* what Windows returns for a process that does not exist */
    DWORD rights = tt_process_rights(a);
    if (rights == TT_PROCESS_ACCESS_TRACKED || !tt_open_process_mic((pid_t)pid, &rights, a & 0x02000000 /* MAXIMUM_ALLOWED */)) {
        tt_handle_close(h);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return NULL;
    }
    if (i) tt_handle_set_flags(h, 1, 1);
    if (rights) tt_handle_set_access(h, rights);
    return h;
}
static WINAPI BOOL tt_ProcessIdToSessionId(DWORD pid, DWORD *s) { (void)pid; *s = 1; return TRUE; }
static WINAPI BOOL tt_AllocateLocallyUniqueId(void *luid) { static uint64_t next = 0x1000; uint64_t v = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED); memcpy(luid, &v, 8); return TRUE; }
/* the psapi functions (K32* and the plain names) live in kernel32_ext.cpp */
typedef unsigned (WINAPI *beginthread_fn)(void *);
/* the routine runs from the CRT's own thread start: x86 enters it with esp = 8 mod 16, as Proton 11's ucrtbase
 * (its msvcrt/msvcr* give 12; this one builtin serves all of them. Bug: the thread start's 4) */
struct begin_pair { beginthread_fn fn; void *arg; HANDLE own; };
/* a _beginthread thread's own handle, which the CRT closes when the thread ends (by returning or _endthread) */
static __thread HANDLE begin_own;
static void close_own(void)
{
    if (HANDLE h = begin_own) { begin_own = NULL; ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle"))(h); }
}
static WINAPI DWORD begin_start(void *v)
{
    begin_pair p = *(begin_pair *)v; free(v);
    begin_own = p.own;
    DWORD r = tt_call_entry((DWORD (WINAPI *)(void *))p.fn, p.arg, TT_ENTRY_BEGINTHREAD);
    if (p.own) { close_own(); r = 0; }
    return r;
}
extern "C" void tt_crt_invalid_parameter(void);   /* msvcrt.cpp */
/* errno (the CRT's is ours, msvcrt.cpp _errno): EINVAL for no routine (after the invalid-parameter handler), EAGAIN
 * when the thread cannot be made, as Microsoft's CRT */
static uintptr_t begin_thread(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid, bool own)
{
    if (!fn) { tt_crt_invalid_parameter(); errno = EINVAL; return 0; }
    HANDLE (WINAPI *ct)(void *, SIZE_T, void *, void *, DWORD, DWORD *) = ((void* (WINAPI *)(void*, SIZE_T, void*, void*, DWORD, DWORD*))tt_builtin_lookup("kernel32", "CreateThread"));
    begin_pair *p = (begin_pair *)malloc(sizeof *p);
    if (!p) { errno = EAGAIN; return 0; }
    p->fn = fn; p->arg = arg; p->own = NULL;
    /* _beginthread: started suspended until the thread knows its handle (it may end before CreateThread returns) */
    DWORD t = 0; HANDLE h = ct(sec, stack, (void *)begin_start, p, own ? 4 /* CREATE_SUSPENDED */ : flags, &t);
    if (!h) { free(p); errno = EAGAIN; return 0; }
    if (own) {
        p->own = h;
        if (((DWORD (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "ResumeThread"))(h) == (DWORD)-1)
            TT_TRACE("_beginthread: ResumeThread of thread %u failed, it stays suspended\n", (unsigned)t);
    }
    if (tid) *tid = t;
    return (uintptr_t)h;
}
static CDECL uintptr_t tt__beginthreadex(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid)
{
    return begin_thread(sec, stack, fn, arg, flags, tid, false);
}
static CDECL void tt__endthreadex(unsigned code) { void (WINAPI *et)(DWORD) = ((void (WINAPI *)(DWORD))tt_builtin_lookup("kernel32", "ExitThread")); et(code); }
/* the handle may already be closed when the caller gets it, as Microsoft's CRT; failure: -1 (_beginthreadex: 0) */
static CDECL uintptr_t tt__beginthread(void (WINAPI *fn)(void *), unsigned stack, void *arg)
{
    uintptr_t h = begin_thread(NULL, stack, (beginthread_fn)(void *)fn, arg, 0, NULL, true);
    return h ? h : (uintptr_t)-1;
}
static CDECL void tt__endthread(void) { close_own(); tt__endthreadex(0); }
static CDECL void tt__assert(const char *m, const char *f, unsigned l) { tt_log("assertion failed: %s (%s:%u)\n", m, f, l); tt_exit_process(3); }
static CDECL void tt__wassert(const WCHAR *m, const WCHAR *f, unsigned l) { char *a = tt_w2u(m, -1), *b = tt_w2u(f, -1); tt__assert(a, b, l); }
extern void *tt_builtin_lookup(const char *, const char *);

TT_EXPORTS("kernel32", k32extra,
    TT_X(DeviceIoControl), TT_X(GetThreadContext), TT_X(SetThreadContext), TT_X(OpenProcess), TT_X(ProcessIdToSessionId),
    TT_X(AllocateLocallyUniqueId))
TT_EXPORTS("msvcrt", crtextra,
    TT_X(_beginthreadex), TT_X(_endthreadex), TT_X(_beginthread), TT_X(_endthread), TT_X(_assert), TT_X(_wassert))

/* ---- ProgIDs: HKCR\<ProgID>\CLSID first (native COM servers), then the builtin classes ---- */
struct progid_entry { const char *progid; const GUID *clsid; progid_entry *next; };
static progid_entry *progids;
void tt_com_register_progid(const char *progid, const GUID *clsid)
{
    progid_entry *e = (progid_entry *)calloc(1, sizeof *e);
    e->progid = progid; e->clsid = clsid; e->next = progids; progids = e;
}
static WINAPI HRESULT tt_CLSIDFromProgID(LPCWSTR progid, GUID *out)
{
    if (!progid || !out) return E_INVALIDARG;
    typedef LONG (WINAPI *rgv_fn)(void *, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
    static rgv_fn rgv = (rgv_fn)tt_builtin_lookup("advapi32", "RegGetValueW");
    char *a = nullptr;
    for (int pass = 0; pass < 2; pass++) {
        if (rgv) {
            WCHAR key[300], val[64]; DWORD len = sizeof val;
            size_t n = tt_wcslen(progid);
            if (n < 280) {
                memcpy(key, progid, n * 2);
                const char *suffix = "\\CLSID"; for (size_t i = 0; i <= 6; i++) key[n + i] = (WCHAR)suffix[i];
                if (!rgv((void *)(ULONG_PTR)0x80000000 /* HKEY_CLASSES_ROOT */, key, NULL, 0x2 /* RRF_RT_REG_SZ */, NULL, val, &len) && !tt_CLSIDFromString(val, out)) {
                    free(a);
                    return S_OK;
                }
            }
        }
        if (pass) break;
        a = tt_w2u(progid, -1);
        for (progid_entry *e = progids; e; e = e->next)
            if (!strcasecmp(e->progid, a)) { free(a); *out = *e->clsid; return S_OK; }
        /* a ProgID of a Microsoft redistributable that is not installed (MSXML 4.0): installed now (the window), then
         * the registry has it */
        if (tt_redist_class(a, REDIST_CLASS_MISSING) != 2) break;
    }
    free(a);
    memset(out, 0, sizeof *out);
    return (HRESULT)0x800401F3;   /* CO_E_CLASSSTRING */
}
static WINAPI HRESULT tt_CLSIDFromProgIDEx(LPCWSTR progid, GUID *out) { return tt_CLSIDFromProgID(progid, out); }
static WINAPI HRESULT tt_ProgIDFromCLSID(const GUID *clsid, LPWSTR *out)
{
    if (!clsid || !out) return E_INVALIDARG;
    for (progid_entry *e = progids; e; e = e->next)
        if (*e->clsid == *clsid) {
            /* the most specific (longest) name registered for the class */
            const char *best = e->progid;
            for (progid_entry *f = e->next; f; f = f->next) if (*f->clsid == *clsid && strlen(f->progid) > strlen(best)) best = f->progid;
            size_t n = strlen(best);
            WCHAR *w = (WCHAR *)tt_heap_alloc((n + 1) * 2, false);   /* CoTaskMemFree */
            for (size_t i = 0; i <= n; i++) w[i] = (WCHAR)best[i];
            *out = w;
            return S_OK;
        }
    *out = NULL;
    return REGDB_E_CLASSNOTREG;
}
TT_EXPORTS("ole32", ole32_progid, TT_X(CLSIDFromProgID), TT_X(CLSIDFromProgIDEx), TT_X(ProgIDFromCLSID))
