/*
 * sweep57_oracle.c - Sweep Pack 57: Multi-Step Audio/COM/Shell/GDI-Xform/Dialog Fuzzer #23
 *
 * Covers 5 audio endpoint, OLE moniker, shell known-folder/PIDL/propsys, GDI world-transform and
 * in-memory dialog domains (200 x 5 = 1,000 steps):
 *   1. fuzz.wasapi_ds   (200 steps): mmdevapi.dll via CoCreateInstance(CLSID_MMDeviceEnumerator)
 *                                    (EnumAudioEndpoints, IMMDeviceCollection GetCount/Item bounds,
 *                                    GetDefaultAudioEndpoint invalid flow/role, GetDevice invalid IDs,
 *                                    Register/UnregisterEndpointNotificationCallback) + propsys.dll
 *                                    PSCreateMemoryPropertyStore IPropertyStore Get/Set/GetAt/GetCount
 *                                    + dsound.dll (DirectSoundCreate8 invalid GUIDs, GetDeviceID)
 *   2. fuzz.ole_moniker (200 steps): ole32.dll (Create{Item,File,Class,Pointer,Anti}Moniker,
 *                                    IMoniker ComposeWith/IsEqual/Hash/GetDisplayName/Reduce/
 *                                    CommonPrefixWith/Inverse/IsSystemMoniker, GetRunningObjectTable
 *                                    IRunningObjectTable Register/IsRunning/GetObject/Revoke)
 *   3. fuzz.sh_known    (200 steps): shell32.dll (SHGetKnownFolderPath/SHGetKnownFolderIDList,
 *                                    ILCreateFromPathW/ILClone/ILIsEqual/ILFindLastID/ILRemoveLastID/
 *                                    ILCombine/ILGetSize/ILFree) + propsys.dll (PSGetPropertyDescription,
 *                                    PropVariantToStringAlloc/ToInt32/ToUInt64,
 *                                    InitPropVariantFromInt32Vector/StringVector)
 *   4. fuzz.gdi_xform   (200 steps): gdi32.dll (SetGraphicsMode, Set/Modify/GetWorldTransform,
 *                                    CombineTransform, SetMapMode, Set{Window,Viewport}ExtEx,
 *                                    LPtoDP/DPtoLP, SelectClipRgn/IntersectClipRect/ExcludeClipRect/
 *                                    OffsetClipRgn/GetClipBox, PatBlt into a DIB section,
 *                                    SetDIBits/GetDIBits pixel round-trip hashes)
 *   5. fuzz.user_dlg    (200 steps): user32.dll (CreateDialogIndirectParamW in-memory DLGTEMPLATE,
 *                                    GetDlgItem, Set/GetDlgItemTextW, Set/GetDlgItemInt,
 *                                    SendDlgItemMessageW, CheckDlgButton/IsDlgButtonChecked,
 *                                    MapDialogRect, DestroyWindow, MapVirtualKeyExW/VkKeyScanExW with
 *                                    HKL 0x04090409, MonitorFromPoint/MonitorFromRect/GetMonitorInfoW)
 *
 * Host independence: no device names, device counts, pointers, monitor sizes or user paths are
 * logged; audio rows only use argument-validation paths that do not depend on installed devices.
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x544954414E494157ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows (e.g. a failed
 * create) changes later slot state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

static const GUID SW_IID_IUnknown =
    { 0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_GUID_Bogus =
    { 0x5357A057u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

typedef struct { GUID fmtid; DWORD pid; } SW_PROPKEY;

/* PROPVARIANT overlay: vt + 3 reserved WORDs + 8/16-byte payload (16 bytes x86, 24 bytes x64). */
typedef struct {
    USHORT vt, r1, r2, r3;
    union { LONG l; ULONGLONG u64; WCHAR *pwsz; struct { ULONG c; void *p; } ca; } u;
} SW_PV;

static HRESULT (WINAPI *p_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static void    (WINAPI *p_CoTaskMemFree)(void *);
static void   *(WINAPI *p_CoTaskMemAlloc)(SIZE_T);
static HRESULT (WINAPI *p_PropVariantClear)(void *);

static void load_ole(void)
{
    HMODULE h = LoadLibraryA("ole32.dll");
    LOAD(h, CoCreateInstance);
    LOAD(h, CoTaskMemFree);
    LOAD(h, CoTaskMemAlloc);
    LOAD(h, PropVariantClear);
}

static void pv_clear(SW_PV *pv)
{
    if (p_PropVariantClear) p_PropVariantClear(pv);
    else memset(pv, 0, sizeof(*pv));
}

/* =========================================================================
 * DOMAIN 1: WASAPI endpoint enumerator + property store + DirectSound (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_MMDeviceEnumerator =
    { 0xBCDE0395u, 0xE52Fu, 0x467Cu, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID SW_IID_IMMDeviceEnumerator =
    { 0xA95664D2u, 0x9614u, 0x4F35u, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID SW_IID_IMMNotificationClient =
    { 0x7991EEC9u, 0x7E89u, 0x4D85u, { 0x83, 0x90, 0x6C, 0x70, 0x3C, 0xEC, 0x60, 0xC0 } };
static const GUID SW_IID_IPropertyStore =
    { 0x886D8EEBu, 0x8CF2u, 0x4446u, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };

/* Minimal IMMNotificationClient; static lifetime so late callbacks are harmless. */
typedef struct SW_NCVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *OnDeviceStateChanged)(void *, LPCWSTR, DWORD);
    HRESULT (STDMETHODCALLTYPE *OnDeviceAdded)(void *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *OnDeviceRemoved)(void *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *OnDefaultDeviceChanged)(void *, int, int, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *OnPropertyValueChanged)(void *, LPCWSTR, SW_PROPKEY);
} SW_NCVtbl;
typedef struct { const SW_NCVtbl *lpVtbl; volatile LONG ref; } SW_NC;

static ULONG STDMETHODCALLTYPE nc_addref(void *t) { return (ULONG)InterlockedIncrement(&((SW_NC *)t)->ref); }
static ULONG STDMETHODCALLTYPE nc_release(void *t) { return (ULONG)InterlockedDecrement(&((SW_NC *)t)->ref); }
static HRESULT STDMETHODCALLTYPE nc_qi(void *t, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (riid && (!memcmp(riid, &SW_IID_IUnknown, sizeof(GUID)) ||
                 !memcmp(riid, &SW_IID_IMMNotificationClient, sizeof(GUID)))) {
        *ppv = t;
        nc_addref(t);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE nc_state(void *t, LPCWSTR id, DWORD s) { (void)t; (void)id; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE nc_added(void *t, LPCWSTR id) { (void)t; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE nc_default(void *t, int f, int r, LPCWSTR id) { (void)t; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE nc_prop(void *t, LPCWSTR id, SW_PROPKEY k) { (void)t; (void)id; (void)k; return S_OK; }
static const SW_NCVtbl g_nc_vtbl = { nc_qi, nc_addref, nc_release, nc_state, nc_added, nc_added, nc_default, nc_prop };
static SW_NC g_nc[2] = { { &g_nc_vtbl, 1 }, { &g_nc_vtbl, 1 } };

static void fuzz_wasapi_ds(void)
{
    g_rng = 0x5741534150494453ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hProp = LoadLibraryA("propsys.dll");
    HMODULE hDs   = LoadLibraryA("dsound.dll");
    HRESULT (WINAPI *p_PSCreateMemoryPropertyStore)(const GUID *, void **);
    HRESULT (WINAPI *p_DirectSoundCreate8)(const GUID *, void **, void *);
    HRESULT (WINAPI *p_GetDeviceID)(const GUID *, GUID *);
    LOAD(hProp, PSCreateMemoryPropertyStore);
    LOAD(hDs, DirectSoundCreate8);
    LOAD(hDs, GetDeviceID);

    /* IMMDeviceEnumerator: 3 EnumAudioEndpoints, 4 GetDefaultAudioEndpoint, 5 GetDevice,
     * 6 RegisterEndpointNotificationCallback, 7 UnregisterEndpointNotificationCallback.
     * IMMDeviceCollection: 3 GetCount, 4 Item. IPropertyStore: 3 GetCount, 4 GetAt, 5 GetValue,
     * 6 SetValue, 7 Commit. */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Enum)(void *, int, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Default)(void *, int, int, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetDev)(void *, LPCWSTR, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Reg)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetCount)(void *, UINT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Item)(void *, UINT, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PsCount)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PsAt)(void *, DWORD, SW_PROPKEY *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PsGet)(void *, const SW_PROPKEY *, SW_PV *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PsSet)(void *, const SW_PROPKEY *, const SW_PV *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PsCommit)(void *);

    void *en = NULL;
    HRESULT hr_en = p_CoCreateInstance ? p_CoCreateInstance(&SW_CLSID_MMDeviceEnumerator, NULL, CLSCTX_INPROC_SERVER,
                                                            &SW_IID_IMMDeviceEnumerator, &en) : E_NOTIMPL;
    void *ps = NULL;
    HRESULT hr_ps = p_PSCreateMemoryPropertyStore ? p_PSCreateMemoryPropertyStore(&SW_IID_IPropertyStore, &ps) : E_NOTIMPL;
    printf("# wasapi_ds: enum_create=%08X ps_create=%08X\n", (unsigned)(SUCCEEDED(hr_en) ? 0 : hr_en),
           (unsigned)hr_ps);
    void *coll = NULL;
    int registered[2] = { 0, 0 };

    static const int kFlows[5] = { 0, 1, 2, 3, -1 };
    static const DWORD kMasks[5] = { 1, 0xF, 0x10, 0, 0x8 };
    static const WCHAR *kIds[4] = {
        L"", L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}", L"sweep57-bogus-endpoint",
        L"{0.0.1.00000000}.{5357A057-1111-2222-3344-5566778899AA}" };
    static const GUID kDsGuids[3] = {
        { 0x5357A057u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } },
        { 0xDEADBEEFu, 0x0000u, 0xFFFFu, { 1, 2, 3, 4, 5, 6, 7, 8 } },
        { 0x00000000u, 0x0000u, 0x0000u, { 0, 0, 0, 0, 0, 0, 0, 1 } } };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[128];
        snprintf(k, sizeof(k), "fuzz.wasapi_ds.%03d", step);
        uint32_t op = rng_u32(10);

        if (op == 0 && en) {
            uint32_t fi = rng_u32(5);
            uint32_t mi = rng_u32(5);
            uint32_t nul = rng_u32(6);
            void *c = NULL;
            HRESULT hr = VCALL(en, 3, PFN_Enum)(en, kFlows[fi], kMasks[mi], nul == 0 ? NULL : &c);
            if (SUCCEEDED(hr) && c) { com_rel(coll); coll = c; }
            else com_rel(c);
            snprintf(val, sizeof(val), "enum:%u:%u:%d:%08X:%d", fi, mi, nul == 0, (unsigned)hr, c != NULL);
            emit(k, val, "0", "-");
        } else if (op == 1 && coll) {
            /* Item(count) / Item(~0) are out of range whatever the device count is. */
            UINT n = 0;
            HRESULT h1 = VCALL(coll, 3, PFN_GetCount)(coll, &n);
            void *d1 = NULL, *d2 = NULL;
            HRESULT h2 = VCALL(coll, 4, PFN_Item)(coll, n, &d1);
            HRESULT h3 = VCALL(coll, 4, PFN_Item)(coll, 0xFFFFFFFFu, &d2);
            HRESULT h4 = VCALL(coll, 4, PFN_Item)(coll, 0, NULL);
            com_rel(d1);
            com_rel(d2);
            snprintf(val, sizeof(val), "coll:%08X:%08X:%08X:%08X:%d", (unsigned)h1, (unsigned)h2, (unsigned)h3,
                     (unsigned)h4, d1 != NULL || d2 != NULL);
            emit(k, val, "0", "-");
        } else if (op == 2 && en) {
            static const int kCases[5][3] = { { 3, 0, 1 }, { 0, 3, 1 }, { 2, 0, 1 }, { 0, 0, 0 }, { -1, -1, 1 } };
            uint32_t ci = rng_u32(5);
            void *d = NULL;
            HRESULT hr = VCALL(en, 4, PFN_Default)(en, kCases[ci][0], kCases[ci][1], kCases[ci][2] ? &d : NULL);
            com_rel(d);
            snprintf(val, sizeof(val), "def:%u:%08X", ci, (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 3 && en) {
            uint32_t ii = rng_u32(5);
            uint32_t nul = rng_u32(4);
            void *d = NULL;
            HRESULT hr = VCALL(en, 5, PFN_GetDev)(en, ii < 4 ? kIds[ii] : NULL, nul == 0 ? NULL : &d);
            com_rel(d);
            snprintf(val, sizeof(val), "getdev:%u:%d:%08X", ii, nul == 0, (unsigned)hr);
            emit(k, val, "0", "-");
        } else if ((op == 4 || op == 5) && en) {
            uint32_t ci = rng_u32(3);
            void *cl = ci < 2 ? (void *)&g_nc[ci] : NULL;
            HRESULT hr = VCALL(en, op == 4 ? 6 : 7, PFN_Reg)(en, cl);
            if (ci < 2 && hr == S_OK) registered[ci] = (op == 4);
            snprintf(val, sizeof(val), "%s:%u:%08X:%d", op == 4 ? "reg" : "unreg", ci, (unsigned)hr,
                     ci < 2 ? registered[ci] : -1);
            emit(k, val, "0", "-");
        } else if (op == 6 && ps) {
            uint32_t pid = rng_u32(6);
            uint32_t kind = rng_u32(3);
            uint32_t num = rng_u32(100000);
            SW_PROPKEY key;
            key.fmtid = SW_GUID_Bogus;
            key.pid = 2 + pid;
            SW_PV pv;
            memset(&pv, 0, sizeof(pv));
            static WCHAR s_str[] = L"sweep57-value";
            if (kind == 0) { pv.vt = VT_I4; pv.u.l = (LONG)num - 50000; }
            else if (kind == 1) { pv.vt = VT_LPWSTR; pv.u.pwsz = s_str; }
            else { pv.vt = VT_UI8; pv.u.u64 = (ULONGLONG)num << 20; }
            HRESULT hr = VCALL(ps, 6, PFN_PsSet)(ps, &key, &pv);
            HRESULT hc = VCALL(ps, 7, PFN_PsCommit)(ps);
            snprintf(val, sizeof(val), "ps_set:%u:%u:%08X:%08X", pid, kind, (unsigned)hr, (unsigned)hc);
            emit(k, val, "0", "-");
        } else if (op == 7 && ps) {
            uint32_t pid = rng_u32(8);
            SW_PROPKEY key;
            key.fmtid = SW_GUID_Bogus;
            key.pid = 2 + pid;
            SW_PV pv;
            memset(&pv, 0, sizeof(pv));
            HRESULT hr = VCALL(ps, 5, PFN_PsGet)(ps, &key, &pv);
            uint32_t h = 0;
            if (pv.vt == VT_I4) h = (uint32_t)pv.u.l;
            else if (pv.vt == VT_UI8) h = (uint32_t)(pv.u.u64 >> 20);
            else if (pv.vt == VT_LPWSTR && pv.u.pwsz) h = fnv(pv.u.pwsz, wcslen(pv.u.pwsz) * sizeof(WCHAR));
            snprintf(val, sizeof(val), "ps_get:%u:%08X:%u:%08X", pid, (unsigned)hr, (unsigned)pv.vt, h);
            pv_clear(&pv);
            emit(k, val, "0", "-");
        } else if (op == 8 && ps) {
            DWORD n = 0;
            HRESULT h1 = VCALL(ps, 3, PFN_PsCount)(ps, &n);
            uint32_t extra = rng_u32(3);
            SW_PROPKEY key;
            memset(&key, 0, sizeof(key));
            HRESULT h2 = VCALL(ps, 4, PFN_PsAt)(ps, n ? n - 1 + extra : extra, &key);
            snprintf(val, sizeof(val), "ps_at:%08X:%lu:%u:%08X:%lu", (unsigned)h1, (unsigned long)n, extra,
                     (unsigned)h2, SUCCEEDED(h2) ? (unsigned long)key.pid : 0ul);
            emit(k, val, "0", "-");
        } else if (op == 9 && p_DirectSoundCreate8 && p_GetDeviceID) {
            uint32_t which = rng_u32(5);
            uint32_t gi = rng_u32(3);
            if (which < 2) {
                void *ds = NULL;
                HRESULT hr = p_DirectSoundCreate8(&kDsGuids[gi], which == 0 ? &ds : NULL, NULL);
                com_rel(ds);
                snprintf(val, sizeof(val), "ds8:%u:%u:%08X", which, gi, (unsigned)hr);
            } else if (which == 2) {
                GUID out;
                memset(&out, 0xAB, sizeof(out));
                HRESULT hr = p_GetDeviceID(&kDsGuids[gi], &out);
                snprintf(val, sizeof(val), "devid:%u:%08X:%d", gi, (unsigned)hr,
                         !memcmp(&out, &kDsGuids[gi], sizeof(GUID)));
            } else if (which == 3) {
                GUID out;
                HRESULT hr = p_GetDeviceID(NULL, &out);
                snprintf(val, sizeof(val), "devid_nullsrc:%08X", (unsigned)hr);
            } else {
                HRESULT hr = p_GetDeviceID(&kDsGuids[gi], NULL);
                snprintf(val, sizeof(val), "devid_nulldst:%u:%08X", gi, (unsigned)hr);
            }
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    for (int i = 0; i < 2; i++)
        if (registered[i] && en) VCALL(en, 7, PFN_Reg)(en, &g_nc[i]);
    com_rel(coll);
    com_rel(ps);
    com_rel(en);
}

/* =========================================================================
 * DOMAIN 2: OLE monikers + Running Object Table (200 steps)
 * ========================================================================= */
/* Plain IUnknown object registered in the ROT (static lifetime). */
typedef struct SW_UnkVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
} SW_UnkVtbl;
typedef struct { const SW_UnkVtbl *lpVtbl; volatile LONG ref; } SW_Unk;
static HRESULT STDMETHODCALLTYPE unk_qi(void *t, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (riid && !memcmp(riid, &SW_IID_IUnknown, sizeof(GUID))) {
        *ppv = t;
        nc_addref(t);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static const SW_UnkVtbl g_unk_vtbl = { unk_qi, nc_addref, nc_release };
static SW_Unk g_unk = { &g_unk_vtbl, 1 };

#define MK_SLOTS 6
typedef struct { void *mk; int has_ptr; } SW_MK;

static int mk_sys(void *mk)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_IsSys)(void *, DWORD *);
    DWORD t = 0xFFFF;
    if (!mk) return -1;
    if (FAILED(VCALL(mk, 22, PFN_IsSys)(mk, &t))) return -2;
    return (int)t;
}

static void fuzz_ole_moniker(void)
{
    g_rng = 0x4F4C454D4F4E494BULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hOle = LoadLibraryA("ole32.dll");
    HRESULT (WINAPI *p_CreateItemMoniker)(LPCOLESTR, LPCOLESTR, void **);
    HRESULT (WINAPI *p_CreateFileMoniker)(LPCOLESTR, void **);
    HRESULT (WINAPI *p_CreateClassMoniker)(const GUID *, void **);
    HRESULT (WINAPI *p_CreatePointerMoniker)(void *, void **);
    HRESULT (WINAPI *p_CreateAntiMoniker)(void **);
    HRESULT (WINAPI *p_CreateBindCtx)(DWORD, void **);
    HRESULT (WINAPI *p_GetRunningObjectTable)(DWORD, void **);
    LOAD(hOle, CreateItemMoniker);
    LOAD(hOle, CreateFileMoniker);
    LOAD(hOle, CreateClassMoniker);
    LOAD(hOle, CreatePointerMoniker);
    LOAD(hOle, CreateAntiMoniker);
    LOAD(hOle, CreateBindCtx);
    LOAD(hOle, GetRunningObjectTable);
    if (!p_CreateItemMoniker || !p_CreateFileMoniker || !p_CreateClassMoniker || !p_CreatePointerMoniker ||
        !p_CreateAntiMoniker || !p_CreateBindCtx || !p_GetRunningObjectTable || !p_CoTaskMemFree) {
        printf("# ole_moniker: missing exports\n");
        return;
    }

    /* IMoniker: 10 Reduce, 11 ComposeWith, 13 IsEqual, 14 Hash, 17 Inverse, 18 CommonPrefixWith,
     * 20 GetDisplayName, 22 IsSystemMoniker. IRunningObjectTable: 3 Register, 4 Revoke,
     * 5 IsRunning, 6 GetObject. */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Reduce)(void *, void *, DWORD, void **, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Compose)(void *, void *, BOOL, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_IsEqual)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Hash)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Inverse)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Prefix)(void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DispName)(void *, void *, void *, LPOLESTR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_RotReg)(void *, DWORD, void *, void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_RotRevoke)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_RotIsRun)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_RotGetObj)(void *, void *, void **);

    void *bc = NULL, *rot = NULL;
    HRESULT hbc = p_CreateBindCtx(0, &bc);
    HRESULT hrot = p_GetRunningObjectTable(0, &rot);
    printf("# ole_moniker: bindctx=%08X rot=%08X\n", (unsigned)hbc, (unsigned)hrot);

    SW_MK s[MK_SLOTS];
    memset(s, 0, sizeof(s));
    DWORD cookies[4] = { 0, 0, 0, 0 };
    int cookie_live[4] = { 0, 0, 0, 0 };

    static const WCHAR *kItems[5] = { L"alpha", L"Beta", L"ALPHA", L"sweep57 item", L"" };
    static const WCHAR *kDelims[3] = { L"!", L"\\", L"" };
    static const WCHAR *kFiles[5] = { L"C:\\sw57\\a.txt", L"C:\\sw57\\B.txt", L"rel\\dir\\c.doc", L"..\\up.txt",
                                      L"\\\\server\\share\\d.bin" };
    static const GUID kClsids[3] = {
        { 0x0002DF01u, 0x0000u, 0x0000u, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } },
        { 0x5357A057u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } },
        { 0x00000303u, 0x0000u, 0x0000u, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[160];
        snprintf(k, sizeof(k), "fuzz.ole_moniker.%03d", step);
        uint32_t op = rng_u32(16);
        uint32_t a = rng_u32(MK_SLOTS);
        uint32_t b = rng_u32(MK_SLOTS);

        if (op <= 4) {
            void *mk = NULL;
            HRESULT hr;
            int ptr = 0;
            uint32_t sel = rng_u32(5);
            if (op == 0) {
                uint32_t di = rng_u32(3);
                hr = p_CreateItemMoniker(kDelims[di], kItems[sel], &mk);
                snprintf(val, sizeof(val), "item:%u:%u", di, sel);
            } else if (op == 1) {
                hr = p_CreateFileMoniker(kFiles[sel], &mk);
                snprintf(val, sizeof(val), "file:%u", sel);
            } else if (op == 2) {
                hr = p_CreateClassMoniker(&kClsids[sel % 3], &mk);
                snprintf(val, sizeof(val), "class:%u", sel % 3);
            } else if (op == 3) {
                hr = p_CreatePointerMoniker(sel == 0 ? NULL : (void *)&g_unk, &mk);
                ptr = 1;
                snprintf(val, sizeof(val), "ptr:%d", sel == 0);
            } else {
                hr = p_CreateAntiMoniker(&mk);
                snprintf(val, sizeof(val), "anti");
            }
            int sys = mk_sys(mk);
            if (SUCCEEDED(hr) && mk) { com_rel(s[a].mk); s[a].mk = mk; s[a].has_ptr = ptr; }
            else com_rel(mk);
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, ":%u:%08X:%d", a, (unsigned)hr, sys);
            emit(k, val, "0", "-");
        } else if (op == 5 && s[a].mk && s[b].mk) {
            uint32_t only = rng_u32(2);
            void *c = NULL;
            HRESULT hr = VCALL(s[a].mk, 11, PFN_Compose)(s[a].mk, s[b].mk, (BOOL)only, &c);
            int sys = mk_sys(c);
            int ptr = s[a].has_ptr || s[b].has_ptr;
            uint32_t dst = rng_u32(MK_SLOTS);
            if (SUCCEEDED(hr) && c) { com_rel(s[dst].mk); s[dst].mk = c; s[dst].has_ptr = ptr; }
            else com_rel(c);
            snprintf(val, sizeof(val), "compose:%u:%u:%u->%u:%08X:%d", a, b, only, dst, (unsigned)hr, sys);
            emit(k, val, "0", "-");
        } else if (op == 6 && s[a].mk && s[b].mk) {
            HRESULT hr = VCALL(s[a].mk, 13, PFN_IsEqual)(s[a].mk, s[b].mk);
            snprintf(val, sizeof(val), "equal:%u:%u:%08X", a, b, (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 7 && s[a].mk) {
            /* Pointer monikers hash the object address: log only the status for those. */
            DWORD h = 0;
            HRESULT hr = VCALL(s[a].mk, 14, PFN_Hash)(s[a].mk, &h);
            snprintf(val, sizeof(val), "hash:%u:%08X:%08lX", a, (unsigned)hr, s[a].has_ptr ? 0ul : (unsigned long)h);
            emit(k, val, "0", "-");
        } else if (op == 8 && s[a].mk) {
            LPOLESTR name = NULL;
            HRESULT hr = VCALL(s[a].mk, 20, PFN_DispName)(s[a].mk, bc, NULL, &name);
            size_t n = name ? wcslen(name) : 0;
            snprintf(val, sizeof(val), "dname:%u:%08X:%u:%08X", a, (unsigned)hr, (unsigned)n,
                     name ? fnv(name, n * sizeof(WCHAR)) : 0u);
            if (name) p_CoTaskMemFree(name);
            emit(k, val, "0", "-");
        } else if (op == 9 && s[a].mk) {
            void *left = NULL, *red = NULL;
            HRESULT hr = VCALL(s[a].mk, 10, PFN_Reduce)(s[a].mk, bc, 0, &left, &red);
            snprintf(val, sizeof(val), "reduce:%u:%08X:%d:%d", a, (unsigned)hr, mk_sys(red), left != NULL);
            com_rel(red);
            com_rel(left);
            emit(k, val, "0", "-");
        } else if (op == 10 && s[a].mk && s[b].mk) {
            void *pre = NULL;
            HRESULT hr = VCALL(s[a].mk, 18, PFN_Prefix)(s[a].mk, s[b].mk, &pre);
            snprintf(val, sizeof(val), "prefix:%u:%u:%08X:%d", a, b, (unsigned)hr, mk_sys(pre));
            com_rel(pre);
            emit(k, val, "0", "-");
        } else if (op == 11 && s[a].mk) {
            void *inv = NULL;
            HRESULT hr = VCALL(s[a].mk, 17, PFN_Inverse)(s[a].mk, &inv);
            int sys = mk_sys(inv);
            if (SUCCEEDED(hr) && inv) { com_rel(s[b].mk); s[b].mk = inv; s[b].has_ptr = 0; }
            else com_rel(inv);
            snprintf(val, sizeof(val), "inverse:%u->%u:%08X:%d", a, b, (unsigned)hr, sys);
            emit(k, val, "0", "-");
        } else if (op == 12 && rot && s[a].mk && !s[a].has_ptr) {
            uint32_t ci = rng_u32(4);
            uint32_t fl = rng_u32(3);
            if (cookie_live[ci]) {
                HRESULT hr = VCALL(rot, 4, PFN_RotRevoke)(rot, cookies[ci]);
                cookie_live[ci] = 0;
                snprintf(val, sizeof(val), "rot_revoke:%u:%08X", ci, (unsigned)hr);
            } else {
                DWORD cookie = 0;
                HRESULT hr = VCALL(rot, 3, PFN_RotReg)(rot, fl, &g_unk, s[a].mk, &cookie);
                if (SUCCEEDED(hr)) { cookies[ci] = cookie; cookie_live[ci] = 1; }
                snprintf(val, sizeof(val), "rot_reg:%u:%u:%u:%08X", a, ci, fl, (unsigned)hr);
            }
            emit(k, val, "0", "-");
        } else if (op == 13 && rot && s[a].mk) {
            HRESULT hr = VCALL(rot, 5, PFN_RotIsRun)(rot, s[a].mk);
            snprintf(val, sizeof(val), "rot_isrun:%u:%08X", a, (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 14 && rot && s[a].mk) {
            void *obj = NULL;
            HRESULT hr = VCALL(rot, 6, PFN_RotGetObj)(rot, s[a].mk, &obj);
            snprintf(val, sizeof(val), "rot_get:%u:%08X:%d", a, (unsigned)hr, obj != NULL);
            com_rel(obj);
            emit(k, val, "0", "-");
        } else if (op == 15) {
            uint32_t which = rng_u32(4);
            HRESULT hr;
            if (which == 0) hr = p_CreateAntiMoniker(NULL);
            else if (which == 1) { void *r = NULL; hr = p_GetRunningObjectTable(1, &r); com_rel(r); }
            else if (which == 2) hr = rot ? VCALL(rot, 4, PFN_RotRevoke)(rot, 0xFFFFFFF0u) : E_FAIL;
            else hr = p_CreateItemMoniker(L"!", L"x", NULL);
            snprintf(val, sizeof(val), "invalid:%u:%08X", which, (unsigned)hr);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    for (int i = 0; i < 4; i++)
        if (cookie_live[i] && rot) VCALL(rot, 4, PFN_RotRevoke)(rot, cookies[i]);
    for (int i = 0; i < MK_SLOTS; i++) com_rel(s[i].mk);
    com_rel(rot);
    com_rel(bc);
}

/* =========================================================================
 * DOMAIN 3: Shell known folders, PIDLs, propsys conversions (200 steps)
 * ========================================================================= */
static int pidl_count(const void *p)
{
    if (!p) return -1;
    const BYTE *b = (const BYTE *)p;
    int n = 0;
    for (;;) {
        USHORT cb;
        memcpy(&cb, b, sizeof(cb));
        if (!cb || n >= 64) break;
        b += cb;
        n++;
    }
    return n;
}

static UINT pidl_bytes(const void *p)
{
    if (!p) return 0;
    const BYTE *b = (const BYTE *)p;
    UINT total = 0;
    for (int n = 0; n < 64; n++) {
        USHORT cb;
        memcpy(&cb, b + total, sizeof(cb));
        if (!cb) break;
        total += cb;
    }
    return total + 2;
}

static int pidl_index_of(const void *p, const void *item)
{
    const BYTE *b = (const BYTE *)p;
    for (int n = 0; n < 64; n++) {
        if ((const void *)b == item) return n;
        USHORT cb;
        memcpy(&cb, b, sizeof(cb));
        if (!cb) return -1;
        b += cb;
    }
    return -1;
}

static const GUID kFolders[9] = {
    { 0xF38BF404u, 0x1D43u, 0x42F2u, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } }, /* Windows */
    { 0x1AC14E77u, 0x02E7u, 0x4E5Du, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } }, /* System */
    { 0x905E63B6u, 0xC1BFu, 0x494Eu, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } }, /* ProgramFiles */
    { 0xFD228CB7u, 0xAE11u, 0x4AE3u, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } }, /* Fonts */
    { 0xF1B32785u, 0x6FBAu, 0x4FCFu, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } }, /* LocalAppData */
    { 0x3EB685DBu, 0x65F9u, 0x4CF6u, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } }, /* RoamingAppData */
    { 0x0AC0837Cu, 0xBBF8u, 0x452Au, { 0x85, 0x0D, 0x79, 0xD0, 0x8E, 0x66, 0x7C, 0xA7 } }, /* ComputerFolder */
    { 0xB4BFCC3Au, 0xDB2Cu, 0x424Cu, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } }, /* Desktop */
    { 0x5357A057u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } }, /* bogus */
};

static void fuzz_sh_known(void)
{
    g_rng = 0x53484B4E4F574E31ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hSh = LoadLibraryA("shell32.dll");
    HMODULE hPs = LoadLibraryA("propsys.dll");
    HRESULT (WINAPI *p_SHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, WCHAR **);
    HRESULT (WINAPI *p_SHGetKnownFolderIDList)(const GUID *, DWORD, HANDLE, void **);
    void   *(WINAPI *p_ILCreateFromPathW)(const WCHAR *);
    void   *(WINAPI *p_ILClone)(const void *);
    BOOL    (WINAPI *p_ILIsEqual)(const void *, const void *);
    void   *(WINAPI *p_ILFindLastID)(const void *);
    BOOL    (WINAPI *p_ILRemoveLastID)(void *);
    void   *(WINAPI *p_ILCombine)(const void *, const void *);
    UINT    (WINAPI *p_ILGetSize)(const void *);
    void    (WINAPI *p_ILFree)(void *);
    HRESULT (WINAPI *p_PSGetPropertyDescription)(const SW_PROPKEY *, const GUID *, void **);
    HRESULT (WINAPI *p_PropVariantToStringAlloc)(const SW_PV *, WCHAR **);
    HRESULT (WINAPI *p_PropVariantToInt32)(const SW_PV *, LONG *);
    HRESULT (WINAPI *p_PropVariantToUInt64)(const SW_PV *, ULONGLONG *);
    HRESULT (WINAPI *p_InitPropVariantFromInt32Vector)(const LONG *, ULONG, SW_PV *);
    HRESULT (WINAPI *p_InitPropVariantFromStringVector)(const WCHAR **, ULONG, SW_PV *);
    LOAD(hSh, SHGetKnownFolderPath);
    LOAD(hSh, SHGetKnownFolderIDList);
    LOAD(hSh, ILCreateFromPathW);
    LOAD(hSh, ILClone);
    LOAD(hSh, ILIsEqual);
    LOAD(hSh, ILFindLastID);
    LOAD(hSh, ILRemoveLastID);
    LOAD(hSh, ILCombine);
    LOAD(hSh, ILGetSize);
    LOAD(hSh, ILFree);
    LOAD(hPs, PSGetPropertyDescription);
    LOAD(hPs, PropVariantToStringAlloc);
    LOAD(hPs, PropVariantToInt32);
    LOAD(hPs, PropVariantToUInt64);
    LOAD(hPs, InitPropVariantFromInt32Vector);
    LOAD(hPs, InitPropVariantFromStringVector);
    if (!p_SHGetKnownFolderPath || !p_SHGetKnownFolderIDList || !p_ILCreateFromPathW || !p_ILClone ||
        !p_ILIsEqual || !p_ILFindLastID || !p_ILRemoveLastID || !p_ILCombine || !p_ILGetSize || !p_ILFree ||
        !p_CoTaskMemFree || !p_CoTaskMemAlloc) {
        printf("# sh_known: missing shell32 exports\n");
        return;
    }

    static const DWORD kFlags[8] = { 0, 0x4000 /* DONT_VERIFY */, 0x1000 /* NO_ALIAS */, 0x400 /* DEFAULT_PATH */,
                                     0x200 /* NOT_PARENT_RELATIVE */, 0x100 /* SIMPLE_IDLIST */,
                                     0x80000000u /* ALIAS_ONLY */, 0x2 /* undefined */ };
    static const WCHAR *kPaths[5] = { L"C:\\Windows", L"C:\\Windows\\System32", L"C:\\", L"C:\\sw57_missing\\x.txt",
                                      L"C:\\Windows\\Fonts" };
    static const GUID SW_IID_IPropertyDescription =
        { 0x6F79D558u, 0x3E96u, 0x4549u, { 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14 } };
    static const SW_PROPKEY kKeys[5] = {
        { { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } }, 2 },  /* Title */
        { { 0xB725F130u, 0x47EFu, 0x101Au, { 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC } }, 12 }, /* Size */
        { { 0xB725F130u, 0x47EFu, 0x101Au, { 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC } }, 14 }, /* DateModified */
        { { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } }, 4 },  /* Author */
        { { 0x5357A057u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } }, 7 } };
    static const WCHAR *kStrs[6] = { L"123", L"-5", L"abc", L"4294967296", L"", L" 42" };

    void *pidl[4] = { NULL, NULL, NULL, NULL };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[160];
        snprintf(k, sizeof(k), "fuzz.sh_known.%03d", step);
        uint32_t op = rng_u32(12);
        uint32_t a = rng_u32(4);
        uint32_t b = rng_u32(4);

        if (op == 0) {
            /* Only the last path component of the fixed system folders is host-independent. */
            uint32_t fi = rng_u32(9);
            uint32_t fl = rng_u32(8);
            WCHAR *path = NULL;
            HRESULT hr = p_SHGetKnownFolderPath(&kFolders[fi], kFlags[fl], NULL, &path);
            char tail[40] = "-";
            if (path && fi <= 3) {
                const WCHAR *t = wcsrchr(path, L'\\');
                t = t ? t + 1 : path;
                size_t j = 0;
                for (; t[j] && j < sizeof(tail) - 1; j++) {
                    WCHAR c = t[j];
                    tail[j] = (char)(c >= L'A' && c <= L'Z' ? c + 32 : (c < 128 ? c : '?'));
                }
                tail[j] = 0;
            }
            snprintf(val, sizeof(val), "kfpath:%u:%u:%08X:%d:%s", fi, fl, (unsigned)hr, path != NULL, tail);
            if (path) p_CoTaskMemFree(path);
            emit(k, val, "0", "-");
        } else if (op == 1) {
            uint32_t fi = rng_u32(9);
            uint32_t fl = rng_u32(8);
            void *p = NULL;
            HRESULT hr = p_SHGetKnownFolderIDList(&kFolders[fi], kFlags[fl], NULL, &p);
            int cnt = pidl_count(p);
            if (p) { p_ILFree(pidl[a]); pidl[a] = p; }
            snprintf(val, sizeof(val), "kfidl:%u:%u->%u:%08X:%d", fi, fl, a, (unsigned)hr, cnt);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            uint32_t pi = rng_u32(5);
            SetLastError(0xDEADBEEF);
            void *p = p_ILCreateFromPathW(kPaths[pi]);
            DWORD gle = GetLastError();
            int cnt = pidl_count(p);
            if (p) { p_ILFree(pidl[a]); pidl[a] = p; }
            snprintf(val, sizeof(val), "ilpath:%u->%u:%d:%d", pi, a, p != NULL, cnt);
            char e[16];
            snprintf(e, sizeof(e), "%lu", p ? 0ul : (unsigned long)gle);
            emit(k, val, e, "-");
        } else if (op == 3) {
            void *c = p_ILClone(pidl[a]);
            int eq = (c && pidl[a]) ? p_ILIsEqual(c, pidl[a]) : -1;
            snprintf(val, sizeof(val), "ilclone:%u->%u:%d:%d:%d", a, b, c != NULL, pidl_count(c), eq);
            if (c) { p_ILFree(pidl[b]); pidl[b] = c; }
            emit(k, val, "0", "-");
        } else if (op == 4 && pidl[a] && pidl[b]) {
            BOOL eq = p_ILIsEqual(pidl[a], pidl[b]);
            snprintf(val, sizeof(val), "ilequal:%u:%u:%d", a, b, (int)eq);
            emit(k, val, "0", "-");
        } else if (op == 5 && pidl[a]) {
            void *last = p_ILFindLastID(pidl[a]);
            snprintf(val, sizeof(val), "illast:%u:%d:%d:%d", a, pidl_count(pidl[a]),
                     last ? pidl_index_of(pidl[a], last) : -9, pidl_count(last));
            emit(k, val, "0", "-");
        } else if (op == 6 && pidl[a]) {
            BOOL r = p_ILRemoveLastID(pidl[a]);
            snprintf(val, sizeof(val), "ilremove:%u:%d:%d", a, (int)r, pidl_count(pidl[a]));
            emit(k, val, "0", "-");
        } else if (op == 7) {
            uint32_t nulls = rng_u32(4);
            const void *x = (nulls & 1) ? NULL : pidl[a];
            const void *y = (nulls & 2) ? NULL : pidl[b];
            void *c = p_ILCombine(x, y);
            uint32_t dst = rng_u32(4);
            snprintf(val, sizeof(val), "ilcombine:%u:%u:%u->%u:%d:%d:%d:%d", a, b, nulls, dst, c != NULL,
                     pidl_count(x), pidl_count(y), pidl_count(c));
            if (c) { p_ILFree(pidl[dst]); pidl[dst] = c; }
            emit(k, val, "0", "-");
        } else if (op == 8) {
            UINT sz = p_ILGetSize(pidl[a]);
            uint32_t fr = rng_u32(4);
            snprintf(val, sizeof(val), "ilsize:%u:%d:%d", a, pidl[a] ? -1 : (int)sz, sz == pidl_bytes(pidl[a]));
            if (fr == 0) { p_ILFree(pidl[a]); pidl[a] = NULL; strcat(val, ":freed"); }
            emit(k, val, "0", "-");
        } else if (op == 9 && p_PSGetPropertyDescription) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CanName)(void *, WCHAR **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_PropType)(void *, USHORT *);
            uint32_t ki = rng_u32(6);
            void *pd = NULL;
            HRESULT hr = p_PSGetPropertyDescription(ki < 5 ? &kKeys[ki] : &kKeys[0],
                                                    ki < 5 ? &SW_IID_IPropertyDescription : &SW_GUID_Bogus, &pd);
            char name[48] = "-";
            USHORT vt = 0xFFFF;
            if (SUCCEEDED(hr) && pd) {
                WCHAR *cn = NULL;
                if (SUCCEEDED(VCALL(pd, 4, PFN_CanName)(pd, &cn)) && cn) {
                    size_t j = 0;
                    for (; cn[j] && j < sizeof(name) - 1; j++) name[j] = (char)(cn[j] < 128 ? cn[j] : '?');
                    name[j] = 0;
                    p_CoTaskMemFree(cn);
                }
                VCALL(pd, 5, PFN_PropType)(pd, &vt);
            }
            com_rel(pd);
            snprintf(val, sizeof(val), "psdesc:%u:%08X:%s:%u", ki, (unsigned)hr, name, (unsigned)vt);
            emit(k, val, "0", "-");
        } else if (op == 10 && p_PropVariantToStringAlloc && p_PropVariantToInt32 && p_PropVariantToUInt64) {
            /* Build a source PROPVARIANT, then convert it to string / int32 / uint64. */
            uint32_t kind = rng_u32(5);
            uint32_t si = rng_u32(6);
            uint32_t num = rng_u32(2000);
            SW_PV pv;
            memset(&pv, 0, sizeof(pv));
            HRESULT hi = S_OK;
            if (kind == 0) {
                /* InitPropVariantFromString is an SDK inline: VT_LPWSTR + CoTaskMemAlloc copy. */
                size_t n = (wcslen(kStrs[si]) + 1) * sizeof(WCHAR);
                pv.u.pwsz = (WCHAR *)p_CoTaskMemAlloc(n);
                if (pv.u.pwsz) { memcpy(pv.u.pwsz, kStrs[si], n); pv.vt = VT_LPWSTR; }
                else hi = E_OUTOFMEMORY;
            } else if (kind == 1) {
                pv.vt = VT_I4;
                pv.u.l = (LONG)num - 1000;
            } else if (kind == 2 && p_InitPropVariantFromInt32Vector) {
                LONG v[3] = { (LONG)num, -7, 1 << 20 };
                hi = p_InitPropVariantFromInt32Vector(v, 1 + si % 3, &pv);
            } else if (kind == 3 && p_InitPropVariantFromStringVector) {
                const WCHAR *sv[2] = { kStrs[si], kStrs[(si + 1) % 6] };
                hi = p_InitPropVariantFromStringVector(sv, 1 + num % 2, &pv);
            } else {
                pv.vt = VT_EMPTY;
            }
            WCHAR *str = NULL;
            LONG i32 = 0;
            ULONGLONG u64 = 0;
            HRESULT h1 = p_PropVariantToStringAlloc(&pv, &str);
            HRESULT h2 = p_PropVariantToInt32(&pv, &i32);
            HRESULT h3 = p_PropVariantToUInt64(&pv, &u64);
            size_t sl = str ? wcslen(str) : 0;
            snprintf(val, sizeof(val), "pvconv:%u:%u:%08X:%u:%08X:%u:%08X:%08X:%ld:%08X:%lu", kind, si, (unsigned)hi,
                     (unsigned)pv.vt, (unsigned)h1, (unsigned)sl, str ? fnv(str, sl * sizeof(WCHAR)) : 0u,
                     (unsigned)h2, (long)i32, (unsigned)h3, (unsigned long)(u64 & 0xFFFFFFFFu));
            if (str) p_CoTaskMemFree(str);
            pv_clear(&pv);
            emit(k, val, "0", "-");
        } else if (op == 11) {
            p_ILFree(pidl[a]);
            pidl[a] = NULL;
            p_ILFree(NULL);
            snprintf(val, sizeof(val), "ilfree:%u", a);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }
    for (int i = 0; i < 4; i++) p_ILFree(pidl[i]);
}

/* =========================================================================
 * DOMAIN 4: GDI world transforms, mapping, clipping and DIBs (200 steps)
 * ========================================================================= */
static uint32_t xform_hash(const XFORM *x)
{
    return fnv(x, sizeof(*x));
}

static void fuzz_gdi_xform(void)
{
    g_rng = 0x474449584652304DULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hG = LoadLibraryA("gdi32.dll");
    HDC     (WINAPI *p_CreateCompatibleDC)(HDC);
    BOOL    (WINAPI *p_DeleteDC)(HDC);
    HBITMAP (WINAPI *p_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
    HBITMAP (WINAPI *p_CreateBitmap)(int, int, UINT, UINT, const void *);
    HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
    BOOL    (WINAPI *p_DeleteObject)(HGDIOBJ);
    int     (WINAPI *p_SetGraphicsMode)(HDC, int);
    BOOL    (WINAPI *p_SetWorldTransform)(HDC, const XFORM *);
    BOOL    (WINAPI *p_ModifyWorldTransform)(HDC, const XFORM *, DWORD);
    BOOL    (WINAPI *p_GetWorldTransform)(HDC, XFORM *);
    BOOL    (WINAPI *p_CombineTransform)(XFORM *, const XFORM *, const XFORM *);
    int     (WINAPI *p_SetMapMode)(HDC, int);
    BOOL    (WINAPI *p_SetWindowExtEx)(HDC, int, int, SIZE *);
    BOOL    (WINAPI *p_SetViewportExtEx)(HDC, int, int, SIZE *);
    BOOL    (WINAPI *p_SetViewportOrgEx)(HDC, int, int, POINT *);
    BOOL    (WINAPI *p_LPtoDP)(HDC, POINT *, int);
    BOOL    (WINAPI *p_DPtoLP)(HDC, POINT *, int);
    int     (WINAPI *p_SelectClipRgn)(HDC, HRGN);
    int     (WINAPI *p_IntersectClipRect)(HDC, int, int, int, int);
    int     (WINAPI *p_ExcludeClipRect)(HDC, int, int, int, int);
    int     (WINAPI *p_OffsetClipRgn)(HDC, int, int);
    int     (WINAPI *p_GetClipBox)(HDC, RECT *);
    HRGN    (WINAPI *p_CreateRectRgn)(int, int, int, int);
    BOOL    (WINAPI *p_PatBlt)(HDC, int, int, int, int, DWORD);
    BOOL    (WINAPI *p_GdiFlush)(void);
    int     (WINAPI *p_SetDIBits)(HDC, HBITMAP, UINT, UINT, const void *, const BITMAPINFO *, UINT);
    int     (WINAPI *p_GetDIBits)(HDC, HBITMAP, UINT, UINT, void *, BITMAPINFO *, UINT);
    LOAD(hG, CreateCompatibleDC);
    LOAD(hG, DeleteDC);
    LOAD(hG, CreateDIBSection);
    LOAD(hG, CreateBitmap);
    LOAD(hG, SelectObject);
    LOAD(hG, DeleteObject);
    LOAD(hG, SetGraphicsMode);
    LOAD(hG, SetWorldTransform);
    LOAD(hG, ModifyWorldTransform);
    LOAD(hG, GetWorldTransform);
    LOAD(hG, CombineTransform);
    LOAD(hG, SetMapMode);
    LOAD(hG, SetWindowExtEx);
    LOAD(hG, SetViewportExtEx);
    LOAD(hG, SetViewportOrgEx);
    LOAD(hG, LPtoDP);
    LOAD(hG, DPtoLP);
    LOAD(hG, SelectClipRgn);
    LOAD(hG, IntersectClipRect);
    LOAD(hG, ExcludeClipRect);
    LOAD(hG, OffsetClipRgn);
    LOAD(hG, GetClipBox);
    LOAD(hG, CreateRectRgn);
    LOAD(hG, PatBlt);
    LOAD(hG, GdiFlush);
    LOAD(hG, SetDIBits);
    LOAD(hG, GetDIBits);
    if (!p_CreateCompatibleDC || !p_DeleteDC || !p_CreateDIBSection || !p_CreateBitmap || !p_SelectObject ||
        !p_DeleteObject || !p_SetGraphicsMode || !p_SetWorldTransform || !p_ModifyWorldTransform ||
        !p_GetWorldTransform || !p_CombineTransform || !p_SetMapMode || !p_SetWindowExtEx || !p_SetViewportExtEx ||
        !p_SetViewportOrgEx || !p_LPtoDP || !p_DPtoLP || !p_SelectClipRgn || !p_IntersectClipRect ||
        !p_ExcludeClipRect || !p_OffsetClipRgn || !p_GetClipBox || !p_CreateRectRgn || !p_PatBlt || !p_GdiFlush ||
        !p_SetDIBits || !p_GetDIBits) {
        printf("# gdi_xform: missing gdi32 exports\n");
        return;
    }

    HDC hdc = p_CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 64;
    bmi.bmiHeader.biHeight = -64;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP dib = hdc ? p_CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0) : NULL;
    HBITMAP ddb = p_CreateBitmap(16, 16, 1, 32, NULL);
    HGDIOBJ old = (hdc && dib) ? p_SelectObject(hdc, dib) : NULL;
    printf("# gdi_xform: dc=%d dib=%d ddb=%d\n", hdc != NULL, dib != NULL && bits != NULL, ddb != NULL);
    if (!hdc || !dib || !bits || !ddb) {
        if (ddb) p_DeleteObject(ddb);
        if (dib) p_DeleteObject(dib);
        if (hdc) p_DeleteDC(hdc);
        return;
    }
    memset(bits, 0x80, 64 * 64 * 4);

    /* Dyadic factors keep transform products exact in float. */
    static const FLOAT kF[8] = { 1.0f, -1.0f, 0.0f, 0.5f, 2.0f, 0.25f, 1.5f, -0.5f };
    static const FLOAT kD[5] = { 0.0f, 1.0f, -3.0f, 10.5f, 32.0f };
    static const int kGm[4] = { GM_ADVANCED, GM_COMPATIBLE, 0, 3 };
    static const int kMm[4] = { MM_TEXT, MM_ANISOTROPIC, 0, 9 };
    static const int kExt[5][2] = { { 1, 1 }, { 100, 100 }, { -50, 200 }, { 0, 10 }, { 3, 7 } };
    static const DWORD kRops[3] = { BLACKNESS, WHITENESS, DSTINVERT };
    static const WORD kBpp[3] = { 24, 32, 16 };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[192], e[16];
        snprintf(k, sizeof(k), "fuzz.gdi_xform.%03d", step);
        uint32_t op = rng_u32(14);
        XFORM x;
        uint32_t f0 = rng_u32(8);
        uint32_t f1 = rng_u32(8);
        uint32_t f2 = rng_u32(8);
        uint32_t f3 = rng_u32(8);
        uint32_t d0 = rng_u32(5);
        uint32_t d1 = rng_u32(5);
        x.eM11 = kF[f0]; x.eM12 = kF[f1]; x.eM21 = kF[f2]; x.eM22 = kF[f3]; x.eDx = kD[d0]; x.eDy = kD[d1];
        DWORD gle = 0;

        SetLastError(0);
        if (op == 0) {
            uint32_t gi = rng_u32(4);
            int r = p_SetGraphicsMode(hdc, kGm[gi]);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "gm:%d:%d", kGm[gi], r);
        } else if (op == 1) {
            BOOL r = p_SetWorldTransform(hdc, &x);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "setxf:%u%u%u%u%u%u:%d", f0, f1, f2, f3, d0, d1, (int)r);
        } else if (op == 2) {
            uint32_t mode = rng_u32(5);
            BOOL r = p_ModifyWorldTransform(hdc, &x, mode);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "modxf:%u%u%u%u%u%u:%u:%d", f0, f1, f2, f3, d0, d1, mode, (int)r);
        } else if (op == 3) {
            XFORM g;
            memset(&g, 0, sizeof(g));
            BOOL r = p_GetWorldTransform(hdc, &g);
            snprintf(val, sizeof(val), "getxf:%d:%08X", (int)r, r ? xform_hash(&g) : 0u);
        } else if (op == 4) {
            XFORM y, out;
            uint32_t g0 = rng_u32(8);
            uint32_t g1 = rng_u32(8);
            y.eM11 = kF[g0]; y.eM12 = 0.0f; y.eM21 = 0.0f; y.eM22 = kF[g1]; y.eDx = kD[d1]; y.eDy = kD[d0];
            memset(&out, 0, sizeof(out));
            BOOL r = p_CombineTransform(&out, &x, &y);
            snprintf(val, sizeof(val), "combine:%u%u%u%u%u%u:%u%u:%d:%08X", f0, f1, f2, f3, d0, d1, g0, g1, (int)r,
                     r ? xform_hash(&out) : 0u);
        } else if (op == 5) {
            uint32_t mi = rng_u32(4);
            int r = p_SetMapMode(hdc, kMm[mi]);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "mapmode:%d:%d", kMm[mi], r);
        } else if (op == 6) {
            uint32_t which = rng_u32(3);
            uint32_t ei = rng_u32(5);
            SIZE prev = { -1, -1 };
            POINT po = { -1, -1 };
            BOOL r;
            if (which == 0) r = p_SetWindowExtEx(hdc, kExt[ei][0], kExt[ei][1], &prev);
            else if (which == 1) r = p_SetViewportExtEx(hdc, kExt[ei][0], kExt[ei][1], &prev);
            else { r = p_SetViewportOrgEx(hdc, kExt[ei][0] / 4, kExt[ei][1] / 4, &po); prev.cx = po.x; prev.cy = po.y; }
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "ext:%u:%u:%d:%ld,%ld", which, ei, (int)r, (long)prev.cx, (long)prev.cy);
        } else if (op == 7 || op == 8) {
            POINT pt[3];
            for (int i = 0; i < 3; i++) {
                uint32_t px = rng_u32(201);
                uint32_t py = rng_u32(201);
                pt[i].x = (LONG)px - 100;
                pt[i].y = (LONG)py - 100;
            }
            BOOL r = op == 7 ? p_LPtoDP(hdc, pt, 3) : p_DPtoLP(hdc, pt, 3);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "%s:%d:%ld,%ld:%ld,%ld:%ld,%ld", op == 7 ? "lp2dp" : "dp2lp", (int)r,
                     (long)pt[0].x, (long)pt[0].y, (long)pt[1].x, (long)pt[1].y, (long)pt[2].x, (long)pt[2].y);
        } else if (op >= 9 && op <= 11) {
            uint32_t c0 = rng_u32(64);
            uint32_t c1 = rng_u32(64);
            uint32_t c2 = rng_u32(64);
            uint32_t c3 = rng_u32(64);
            int l = (int)(c0 < c2 ? c0 : c2), t = (int)(c1 < c3 ? c1 : c3);
            int r_ = (int)(c0 < c2 ? c2 : c0), b_ = (int)(c1 < c3 ? c3 : c1);
            int ty;
            if (op == 9) {
                uint32_t none = rng_u32(4);
                HRGN rg = none ? p_CreateRectRgn(l, t, r_, b_) : NULL;
                ty = p_SelectClipRgn(hdc, rg);
                if (rg) p_DeleteObject(rg);
                snprintf(val, sizeof(val), "selclip:%d:%d,%d,%d,%d:%d", none == 0, l, t, r_, b_, ty);
            } else if (op == 10) {
                uint32_t ex = rng_u32(2);
                ty = ex ? p_ExcludeClipRect(hdc, l, t, r_, b_) : p_IntersectClipRect(hdc, l, t, r_, b_);
                snprintf(val, sizeof(val), "%s:%d,%d,%d,%d:%d", ex ? "exclip" : "inclip", l, t, r_, b_, ty);
            } else {
                int dx = (int)c0 - 32, dy = (int)c1 - 32;
                ty = p_OffsetClipRgn(hdc, dx, dy);
                snprintf(val, sizeof(val), "offclip:%d,%d:%d", dx, dy, ty);
            }
            RECT box = { 0, 0, 0, 0 };
            int bt = p_GetClipBox(hdc, &box);
            size_t ln = strlen(val);
            snprintf(val + ln, sizeof(val) - ln, ":box%d:%ld,%ld,%ld,%ld", bt, (long)box.left, (long)box.top,
                     (long)box.right, (long)box.bottom);
        } else if (op == 12) {
            uint32_t ri = rng_u32(3);
            uint32_t px = rng_u32(64);
            uint32_t py = rng_u32(64);
            uint32_t w = rng_u32(48);
            uint32_t h = rng_u32(48);
            BOOL r = p_PatBlt(hdc, (int)px - 8, (int)py - 8, (int)w - 8, (int)h - 8, kRops[ri]);
            p_GdiFlush();
            snprintf(val, sizeof(val), "patblt:%u:%u,%u,%u,%u:%d:%08X", ri, px, py, w, h, (int)r,
                     fnv(bits, 64 * 64 * 4));
        } else {
            /* SetDIBits into an unselected 16x16 DDB, read back as 32bpp. */
            uint32_t bi = rng_u32(3);
            uint32_t start = rng_u32(20);
            uint32_t lines = rng_u32(20);
            /* src covers 24 scanlines so cLines past biHeight never over-reads it. */
            unsigned char src[24 * 16 * 4], dst[16 * 16 * 4];
            for (size_t i = 0; i < sizeof(src); i++) {
                uint32_t v = rng_u32(256);
                src[i] = (unsigned char)v;
            }
            BITMAPINFO sb;
            memset(&sb, 0, sizeof(sb));
            sb.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            sb.bmiHeader.biWidth = 16;
            sb.bmiHeader.biHeight = 16;
            sb.bmiHeader.biPlanes = 1;
            sb.bmiHeader.biBitCount = kBpp[bi];
            sb.bmiHeader.biCompression = BI_RGB;
            int set = p_SetDIBits(hdc, ddb, start, lines, src, &sb, DIB_RGB_COLORS);
            DWORD g1 = set ? 0 : GetLastError();
            BITMAPINFO gb;
            memset(&gb, 0, sizeof(gb));
            gb.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            int q = p_GetDIBits(hdc, ddb, 0, 16, NULL, &gb, DIB_RGB_COLORS);
            BITMAPINFO rb = sb;
            rb.bmiHeader.biBitCount = 32;
            memset(dst, 0, sizeof(dst));
            int got = p_GetDIBits(hdc, ddb, 0, 16, dst, &rb, DIB_RGB_COLORS);
            gle = g1;
            snprintf(val, sizeof(val), "dibrt:%u:%u:%u:%d:%d:%u:%lu:%d:%08X", (unsigned)kBpp[bi], start, lines, set, q,
                     (unsigned)gb.bmiHeader.biBitCount, (unsigned long)gb.bmiHeader.biSizeImage, got,
                     fnv(dst, sizeof(dst)));
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        emit(k, val, e, "-");
    }

    p_SelectObject(hdc, old);
    p_DeleteObject(dib);
    p_DeleteObject(ddb);
    p_DeleteDC(hdc);
}

/* =========================================================================
 * DOMAIN 5: In-memory dialogs, keyboard layout maps, monitors (200 steps)
 * ========================================================================= */
#define DLG_CHECK 100
#define DLG_EDIT 101
#define DLG_STATIC 102
#define DLG_LIST 103
#define DLG_TRI 104

static size_t tpl_str(WORD *w, size_t i, const WCHAR *s)
{
    do { w[i++] = (WORD)*s; } while (*s++);
    return i;
}

static size_t tpl_item(WORD *w, size_t i, DWORD style, short x, short y, short cx, short cy, WORD id, WORD atom,
                       const WCHAR *cls, const WCHAR *text)
{
    if (i & 1) w[i++] = 0;                                        /* DWORD align */
    w[i++] = LOWORD(style | WS_CHILD | WS_VISIBLE); w[i++] = HIWORD(style | WS_CHILD | WS_VISIBLE);
    w[i++] = 0; w[i++] = 0;                                       /* exstyle */
    w[i++] = (WORD)x; w[i++] = (WORD)y; w[i++] = (WORD)cx; w[i++] = (WORD)cy;
    w[i++] = id;
    if (cls) i = tpl_str(w, i, cls);
    else { w[i++] = 0xFFFF; w[i++] = atom; }
    i = tpl_str(w, i, text);
    w[i++] = 0;                                                   /* no creation data */
    return i;
}

/* Hidden WS_POPUP dialog with 5 controls; bad_class swaps the listbox for an unregistered class. */
static void tpl_build(WORD *w, int bad_class)
{
    size_t i = 0;
    DWORD style = WS_POPUP | DS_SETFONT;
    w[i++] = LOWORD(style); w[i++] = HIWORD(style);
    w[i++] = 0; w[i++] = 0;
    w[i++] = 5;                                                   /* cdit */
    w[i++] = 0; w[i++] = 0; w[i++] = 200; w[i++] = 120;
    w[i++] = 0; w[i++] = 0;                                       /* no menu, default class */
    i = tpl_str(w, i, L"Sweep57");
    w[i++] = 8;
    i = tpl_str(w, i, L"MS Shell Dlg");
    i = tpl_item(w, i, BS_AUTOCHECKBOX, 5, 5, 60, 10, DLG_CHECK, 0x0080, NULL, L"Check");
    i = tpl_item(w, i, ES_AUTOHSCROLL | WS_BORDER, 5, 20, 80, 12, DLG_EDIT, 0x0081, NULL, L"");
    i = tpl_item(w, i, SS_LEFT, 5, 35, 80, 10, DLG_STATIC, 0x0082, NULL, L"Static");
    i = tpl_item(w, i, LBS_NOTIFY | WS_VSCROLL, 90, 5, 80, 60, DLG_LIST, 0x0083,
                 bad_class ? L"Sweep57NoSuchClass" : NULL, L"");
    i = tpl_item(w, i, BS_AUTO3STATE, 5, 50, 60, 10, DLG_TRI, 0x0080, NULL, L"Tri");
    (void)i;
}

static INT_PTR CALLBACK sw_dlgproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    return m == WM_INITDIALOG;
}

static void fuzz_user_dlg(void)
{
    g_rng = 0x55534552444C4731ULL;
    const uint64_t dom_seed = g_rng;
    HMODULE hU = LoadLibraryA("user32.dll");
    HWND    (WINAPI *p_CreateDialogIndirectParamW)(HINSTANCE, const DLGTEMPLATE *, HWND, DLGPROC, LPARAM);
    HWND    (WINAPI *p_GetDlgItem)(HWND, int);
    BOOL    (WINAPI *p_SetDlgItemTextW)(HWND, int, LPCWSTR);
    UINT    (WINAPI *p_GetDlgItemTextW)(HWND, int, LPWSTR, int);
    BOOL    (WINAPI *p_SetDlgItemInt)(HWND, int, UINT, BOOL);
    UINT    (WINAPI *p_GetDlgItemInt)(HWND, int, BOOL *, BOOL);
    LRESULT (WINAPI *p_SendDlgItemMessageW)(HWND, int, UINT, WPARAM, LPARAM);
    BOOL    (WINAPI *p_CheckDlgButton)(HWND, int, UINT);
    UINT    (WINAPI *p_IsDlgButtonChecked)(HWND, int);
    BOOL    (WINAPI *p_MapDialogRect)(HWND, RECT *);
    BOOL    (WINAPI *p_DestroyWindow)(HWND);
    UINT    (WINAPI *p_MapVirtualKeyExW)(UINT, UINT, HKL);
    SHORT   (WINAPI *p_VkKeyScanExW)(WCHAR, HKL);
    HMONITOR (WINAPI *p_MonitorFromPoint)(POINT, DWORD);
    HMONITOR (WINAPI *p_MonitorFromRect)(const RECT *, DWORD);
    BOOL    (WINAPI *p_GetMonitorInfoW)(HMONITOR, MONITORINFO *);
    BOOL    (WINAPI *p_PeekMessageW)(MSG *, HWND, UINT, UINT, UINT);
    LRESULT (WINAPI *p_DispatchMessageW)(const MSG *);
    LOAD(hU, CreateDialogIndirectParamW);
    LOAD(hU, GetDlgItem);
    LOAD(hU, SetDlgItemTextW);
    LOAD(hU, GetDlgItemTextW);
    LOAD(hU, SetDlgItemInt);
    LOAD(hU, GetDlgItemInt);
    LOAD(hU, SendDlgItemMessageW);
    LOAD(hU, CheckDlgButton);
    LOAD(hU, IsDlgButtonChecked);
    LOAD(hU, MapDialogRect);
    LOAD(hU, DestroyWindow);
    LOAD(hU, MapVirtualKeyExW);
    LOAD(hU, VkKeyScanExW);
    LOAD(hU, MonitorFromPoint);
    LOAD(hU, MonitorFromRect);
    LOAD(hU, GetMonitorInfoW);
    LOAD(hU, PeekMessageW);
    LOAD(hU, DispatchMessageW);
    if (!p_CreateDialogIndirectParamW || !p_GetDlgItem || !p_SetDlgItemTextW || !p_GetDlgItemTextW ||
        !p_SetDlgItemInt || !p_GetDlgItemInt || !p_SendDlgItemMessageW || !p_CheckDlgButton ||
        !p_IsDlgButtonChecked || !p_MapDialogRect || !p_DestroyWindow || !p_MapVirtualKeyExW || !p_VkKeyScanExW ||
        !p_MonitorFromPoint || !p_MonitorFromRect || !p_GetMonitorInfoW || !p_PeekMessageW || !p_DispatchMessageW) {
        printf("# user_dlg: missing user32 exports\n");
        return;
    }

    static DWORD tpl_ok[128], tpl_bad[128];   /* DLGTEMPLATE must be DWORD aligned */
    tpl_build((WORD *)tpl_ok, 0);
    tpl_build((WORD *)tpl_bad, 1);
    HKL hkl = (HKL)(ULONG_PTR)0x04090409u;
    HWND dlg[2] = { NULL, NULL };

    static const int kIds[7] = { DLG_CHECK, DLG_EDIT, DLG_STATIC, DLG_LIST, DLG_TRI, 999, 0 };
    static const WCHAR *kTexts[5] = { L"hello", L"", L"-42", L"12345678901", L"Sweep 57 dialog text" };
    static const int kCch[4] = { 0, 1, 4, 64 };
    static const UINT kVals[5] = { 0, 7, 0xFFFFFFF6u /* -10 */, 65536, 0x7FFFFFFFu };
    static const UINT kVks[8] = { 'A', '1', VK_SPACE, VK_RETURN, VK_F1, VK_SHIFT, VK_OEM_1, VK_NUMPAD5 };
    static const WCHAR kChars[8] = { L'a', L'A', L'1', L'!', L'@', L' ', 0x00E9, 0x20AC };
    static const POINT kPts[5] = { { 0, 0 }, { 1, 1 }, { -30000, -30000 }, { 30000, 30000 }, { -1, -1 } };
    static const RECT kRects[4] = { { 0, 0, 10, 10 }, { -500, -500, -400, -400 }, { -10, -10, 5, 5 }, { 5, 5, 5, 5 } };
    static const DWORD kMiSize[4] = { sizeof(MONITORINFO), sizeof(MONITORINFO) + CCHDEVICENAME * sizeof(WCHAR), 0, 10 };

    for (int step = 0; step < 200; step++) {
        step_seed(dom_seed, step);
        char k[48], val[192], e[16];
        snprintf(k, sizeof(k), "fuzz.user_dlg.%03d", step);
        uint32_t op = rng_u32(12);
        uint32_t s = rng_u32(2);
        uint32_t ii = rng_u32(7);
        HWND d = dlg[s];
        DWORD gle = 0;
        SetLastError(0);

        if (op == 0) {
            uint32_t bad = rng_u32(5);
            if (dlg[s]) { p_DestroyWindow(dlg[s]); dlg[s] = NULL; }
            HWND h = p_CreateDialogIndirectParamW(GetModuleHandleW(NULL),
                                                  (const DLGTEMPLATE *)(bad == 0 ? tpl_bad : tpl_ok), NULL,
                                                  sw_dlgproc, 0);
            gle = h ? 0 : GetLastError();
            dlg[s] = h;
            snprintf(val, sizeof(val), "create:%u:%d:%d", s, bad == 0, h != NULL);
        } else if (op == 1) {
            HWND c = p_GetDlgItem(d, kIds[ii]);
            gle = c ? 0 : GetLastError();
            snprintf(val, sizeof(val), "item:%u:%d:%d:%d", s, d != NULL, kIds[ii], c != NULL);
        } else if (op == 2) {
            uint32_t ti = rng_u32(5);
            uint32_t ci = rng_u32(4);
            BOOL r = p_SetDlgItemTextW(d, kIds[ii], kTexts[ti]);
            WCHAR buf[64];
            memset(buf, 0, sizeof(buf));
            UINT n = p_GetDlgItemTextW(d, kIds[ii], buf, kCch[ci]);
            gle = GetLastError();
            snprintf(val, sizeof(val), "text:%u:%d:%u:%u:%d:%u:%08X", s, kIds[ii], ti, (unsigned)kCch[ci], (int)r,
                     n, fnv(buf, (n < 64 ? n : 63) * sizeof(WCHAR)));
        } else if (op == 3) {
            uint32_t vi = rng_u32(5);
            uint32_t sg = rng_u32(2);
            uint32_t sg2 = rng_u32(2);
            uint32_t id = rng_u32(2);
            int cid = id ? DLG_EDIT : kIds[ii];
            BOOL r = p_SetDlgItemInt(d, cid, kVals[vi], (BOOL)sg);
            BOOL ok = 2;
            UINT got = p_GetDlgItemInt(d, cid, &ok, (BOOL)sg2);
            gle = GetLastError();
            snprintf(val, sizeof(val), "int:%u:%d:%u:%u%u:%d:%u:%d", s, cid, vi, sg, sg2, (int)r, got, (int)ok);
        } else if (op == 4) {
            static const UINT kMsgs[6] = { LB_ADDSTRING, LB_GETCOUNT, LB_RESETCONTENT, LB_GETTEXTLEN,
                                           LB_FINDSTRINGEXACT, LB_DELETESTRING };
            uint32_t mi = rng_u32(6);
            uint32_t ti = rng_u32(5);
            uint32_t idx = rng_u32(4);
            WPARAM wp = (mi == 4) ? (WPARAM)-1 : (WPARAM)idx;
            LPARAM lp = (mi == 0 || mi == 4) ? (LPARAM)kTexts[ti] : 0;
            LRESULT r = p_SendDlgItemMessageW(d, DLG_LIST, kMsgs[mi], wp, lp);
            gle = GetLastError();
            snprintf(val, sizeof(val), "lbmsg:%u:%u:%u:%u:%ld", s, mi, ti, idx, (long)r);
        } else if (op == 5) {
            uint32_t st = rng_u32(4);
            uint32_t which = rng_u32(3);
            int cid = which == 0 ? DLG_CHECK : which == 1 ? DLG_TRI : DLG_EDIT;
            BOOL r = p_CheckDlgButton(d, cid, st);
            UINT q = p_IsDlgButtonChecked(d, cid);
            gle = GetLastError();
            snprintf(val, sizeof(val), "check:%u:%d:%u:%d:%u", s, cid, st, (int)r, q);
        } else if (op == 6) {
            uint32_t r0 = rng_u32(100);
            uint32_t r1 = rng_u32(100);
            uint32_t r2 = rng_u32(200);
            uint32_t r3 = rng_u32(200);
            RECT rc = { (LONG)r0, (LONG)r1, (LONG)r2, (LONG)r3 };
            BOOL r = p_MapDialogRect(d, &rc);
            gle = r ? 0 : GetLastError();
            snprintf(val, sizeof(val), "maprect:%u:%u,%u,%u,%u:%d:%ld,%ld,%ld,%ld", s, r0, r1, r2, r3, (int)r,
                     (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);
        } else if (op == 7) {
            BOOL r = p_DestroyWindow(d);
            gle = r ? 0 : GetLastError();
            dlg[s] = NULL;
            snprintf(val, sizeof(val), "destroy:%u:%d:%d", s, d != NULL, (int)r);
        } else if (op == 8) {
            uint32_t type = rng_u32(6);
            uint32_t src = rng_u32(2);
            uint32_t vi = rng_u32(8);
            uint32_t sc = rng_u32(0x80);
            UINT code = (type == 1 || type == 3 || src) ? sc : kVks[vi];
            UINT r = p_MapVirtualKeyExW(code, type, hkl);
            snprintf(val, sizeof(val), "mapvk:%u:%u:%08X", type, code, r);
        } else if (op == 9) {
            uint32_t ci = rng_u32(8);
            SHORT r = p_VkKeyScanExW(kChars[ci], hkl);
            snprintf(val, sizeof(val), "vkscan:%04X:%04X", (unsigned)kChars[ci], (unsigned)(USHORT)r);
        } else {
            uint32_t pi = rng_u32(5);
            uint32_t fl = rng_u32(4);
            uint32_t mi = rng_u32(4);
            HMONITOR mon = op == 10 ? p_MonitorFromPoint(kPts[pi], fl) : p_MonitorFromRect(&kRects[pi % 4], fl);
            struct { MONITORINFO m; WCHAR dev[CCHDEVICENAME]; } mx;
            memset(&mx, 0, sizeof(mx));
            mx.m.cbSize = kMiSize[mi];
            BOOL r = p_GetMonitorInfoW(mon, &mx.m);
            const MONITORINFO *mi_ = &mx.m;
            gle = r ? 0 : GetLastError();
            /* Monitor sizes are host-specific: log only primary flag, origin and work-area containment. */
            int origin = r && mi_->rcMonitor.left == 0 && mi_->rcMonitor.top == 0;
            int inside = r && mi_->rcWork.left >= mi_->rcMonitor.left && mi_->rcWork.top >= mi_->rcMonitor.top &&
                         mi_->rcWork.right <= mi_->rcMonitor.right && mi_->rcWork.bottom <= mi_->rcMonitor.bottom;
            snprintf(val, sizeof(val), "%s:%u:%u:%u:%d:%d:%lu:%d:%d", op == 10 ? "monpt" : "monrc", pi, fl, mi,
                     mon != NULL, (int)r, r ? (unsigned long)(mi_->dwFlags & MONITORINFOF_PRIMARY) : 0ul, origin,
                     inside);
        }
        MSG msg;
        while (p_PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) p_DispatchMessageW(&msg);
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        emit(k, val, e, "-");
    }
    for (int i = 0; i < 2; i++)
        if (dlg[i]) p_DestroyWindow(dlg[i]);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE hOle = LoadLibraryA("ole32.dll");
    HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
    void    (WINAPI *p_CoUninitialize)(void);
    LOAD(hOle, CoInitializeEx);
    LOAD(hOle, CoUninitialize);
    load_ole();
    if (p_CoInitializeEx) p_CoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    printf("# sweep57_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_wasapi_ds();
    fuzz_ole_moniker();
    fuzz_sh_known();
    fuzz_gdi_xform();
    fuzz_user_dlg();

    if (p_CoUninitialize) p_CoUninitialize();
    return 0;
}
