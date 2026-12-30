/* Regression test for Bug Hunt 51 H51-PRF-06 + H51-UNI-08 + H51-UNI-07:
 * - H51-PRF-06: BB0 XMM6-15 spill elimination (TT_NOSP + value-based tt_poke) in audio, shlwapi_str,
 *               ntdll_rtl_ext, propsys, opencl, nls, winspool + AudioComBox -> tt::ComBoxNode/ComBoxPin
 * - H51-UNI-08: GuidHash -> util/guid_hash.h, FreeGuard -> tt::Malloc<T>, try_vec_* -> tt::try_vec_grow
 * - H51-UNI-07: unchecked (UINT)s.size() tt_SysAllocStringLen -> tt_alloc_bstr
 */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal COM interfaces for mmdevapi / propsys / activeds ---- */
typedef struct IMMDeviceCollection_t IMMDeviceCollection_t;
typedef struct IMMDevice_t IMMDevice_t;
typedef struct IMMEndpoint_t IMMEndpoint_t;
typedef struct IDeviceTopology_t IDeviceTopology_t;
typedef struct IConnector_t IConnector_t;
typedef struct IPart_t IPart_t;
typedef struct IAudioSessionEnumerator_t IAudioSessionEnumerator_t;
typedef struct IAudioSessionManager2_t IAudioSessionManager2_t;
typedef struct IAudioEndpointVolume_t IAudioEndpointVolume_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnumAudioEndpoints)(void *, int, DWORD, IMMDeviceCollection_t **);
    HRESULT (WINAPI *GetDefaultAudioEndpoint)(void *, int, int, IMMDevice_t **);
} IMMDeviceEnumeratorVtbl_t;
typedef struct { const IMMDeviceEnumeratorVtbl_t *lpVtbl; } IMMDeviceEnumerator_t;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, UINT *);
} IMMDeviceCollectionVtbl_t;
struct IMMDeviceCollection_t { const IMMDeviceCollectionVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Activate)(void *, REFIID, DWORD, void *, void **);
    HRESULT (WINAPI *OpenPropertyStore)(void *, DWORD, void **);
    HRESULT (WINAPI *GetId)(void *, LPWSTR *);
    HRESULT (WINAPI *GetState)(void *, DWORD *);
} IMMDeviceVtbl_t;
struct IMMDevice_t { const IMMDeviceVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDataFlow)(void *, int *);
} IMMEndpointVtbl_t;
struct IMMEndpoint_t { const IMMEndpointVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetConnectorCount)(void *, UINT *);
    HRESULT (WINAPI *GetConnector)(void *, UINT, IConnector_t **);
    HRESULT (WINAPI *GetSubunitCount)(void *, UINT *);
    HRESULT (WINAPI *GetSubunit)(void *, UINT, void **);
    HRESULT (WINAPI *GetPartById)(void *, UINT, IPart_t **);
} IDeviceTopologyVtbl_t;
struct IDeviceTopology_t { const IDeviceTopologyVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetType)(void *, int *);
    HRESULT (WINAPI *GetDataFlow)(void *, int *);
    HRESULT (WINAPI *ConnectTo)(void *, IConnector_t *);
    HRESULT (WINAPI *Disconnect)(void *);
    HRESULT (WINAPI *IsConnected)(void *, BOOL *);
} IConnectorVtbl_t;
struct IConnector_t { const IConnectorVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetName)(void *, LPWSTR *);
    HRESULT (WINAPI *GetLocalId)(void *, UINT *);
    HRESULT (WINAPI *GetGlobalId)(void *, LPWSTR *);
    HRESULT (WINAPI *GetPartType)(void *, int *);
    HRESULT (WINAPI *GetSubType)(void *, GUID *);
    HRESULT (WINAPI *GetControlInterfaceCount)(void *, UINT *);
    HRESULT (WINAPI *GetControlInterface)(void *, UINT, void **);
    HRESULT (WINAPI *EnumPartsIncoming)(void *, void **);
    HRESULT (WINAPI *EnumPartsOutgoing)(void *, void **);
    HRESULT (WINAPI *GetTopologyObject)(void *, IDeviceTopology_t **);
} IPartVtbl_t;
struct IPart_t { const IPartVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, int *);
} IAudioSessionEnumeratorVtbl_t;
struct IAudioSessionEnumerator_t { const IAudioSessionEnumeratorVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAudioSessionControl)(void *, const GUID *, DWORD, void **);
    HRESULT (WINAPI *GetSimpleAudioVolume)(void *, const GUID *, DWORD, void **);
    HRESULT (WINAPI *GetSessionEnumerator)(void *, IAudioSessionEnumerator_t **);
    HRESULT (WINAPI *RegisterSessionNotification)(void *, void *);
    HRESULT (WINAPI *UnregisterSessionNotification)(void *, void *);
} IAudioSessionManager2Vtbl_t;
struct IAudioSessionManager2_t { const IAudioSessionManager2Vtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *RegisterControlChangeNotify)(void *, void *);
    HRESULT (WINAPI *UnregisterControlChangeNotify)(void *, void *);
} IAudioEndpointVolumeVtbl_t;
struct IAudioEndpointVolume_t { const IAudioEndpointVolumeVtbl_t *lpVtbl; };

/* Callback mock for ComBoxNode/ComBoxPin AddRef/Release parity */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
} DummyCb;

static HRESULT WINAPI cb_qi(void *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = self;
    ((DummyCb *)self)->refs++;
    ((DummyCb *)self)->addrefs++;
    return S_OK;
}
static ULONG WINAPI cb_addref(void *self)
{
    DummyCb *c = (DummyCb *)self;
    InterlockedIncrement(&c->addrefs);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI cb_release(void *self)
{
    DummyCb *c = (DummyCb *)self;
    InterlockedIncrement(&c->releases);
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT WINAPI cb_on_notify(void *self, void *arg) { (void)self; (void)arg; return S_OK; }

static const void *const g_cb_vtbl[4] = {
    (const void *)cb_qi,
    (const void *)cb_addref,
    (const void *)cb_release,
    (const void *)cb_on_notify,
};

static const GUID kCLSID_MMDeviceEnumerator = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID kIID_IMMDeviceEnumerator  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID kIID_IMMEndpoint          = { 0x1BE09788, 0x6894, 0x4089, { 0x85, 0x86, 0x9A, 0x2A, 0x6C, 0x26, 0x5A, 0xC5 } };
static const GUID kIID_IDeviceTopology      = { 0x2A07407E, 0x6497, 0x4A18, { 0x97, 0x87, 0x32, 0xF7, 0x9B, 0xD0, 0xD9, 0x8F } };
static const GUID kIID_IPart                = { 0xAE2DE0E4, 0x5BCA, 0x4F2D, { 0xAA, 0x46, 0x5D, 0x13, 0xF8, 0xFD, 0xB3, 0xA9 } };
static const GUID kIID_IAudioSessionManager2= { 0x77AA99A0, 0x1BD6, 0x484F, { 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F } };
static const GUID kIID_IAudioEndpointVolume = { 0x5CDF2C82, 0x841E, 0x4546, { 0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A } };
static const GUID kIID_IPropertyStore       = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };
static const GUID kIID_INamedPropertyStore  = { 0x71604B0F, 0x97B0, 0x4764, { 0x85, 0x77, 0x2F, 0x13, 0xE9, 0x8A, 0x14, 0x22 } };
static const GUID kCLSID_ADsSecDesc         = { 0x9EB016E0, 0x706B, 0x11D0, { 0xA9, 0x35, 0x00, 0xAA, 0x00, 0x6B, 0xB1, 0x8E } };
static const GUID kIID_IADsSecDesc          = { 0xB8C787CA, 0x9BDD, 0x11D0, { 0x85, 0x2C, 0x00, 0xC0, 0x4F, 0xD8, 0xD5, 0x03 } };

static void test_shlwapi_guid(void)
{
    HMODULE hSh = LoadLibraryA("shlwapi.dll");
    CHECK(hSh != NULL, "LoadLibrary(shlwapi)");
    if (!hSh) return;
    typedef BOOL (WINAPI *fn_gfsA)(LPCSTR, GUID *);
    typedef BOOL (WINAPI *fn_gfsW)(LPCWSTR, GUID *);
    typedef int (WINAPI *fn_sfgA)(const GUID *, LPSTR, int);
    typedef int (WINAPI *fn_sfgW)(const GUID *, LPWSTR, int);
    fn_gfsA pGfsA = (fn_gfsA)GetProcAddress(hSh, (LPCSTR)(uintptr_t)269);
    fn_gfsW pGfsW = (fn_gfsW)GetProcAddress(hSh, (LPCSTR)(uintptr_t)270);
    fn_sfgA pSfgA = (fn_sfgA)GetProcAddress(hSh, "SHStringFromGUIDA");
    fn_sfgW pSfgW = (fn_sfgW)GetProcAddress(hSh, "SHStringFromGUIDW");
    if (!pGfsA) pGfsA = (fn_gfsA)GetProcAddress(hSh, "GUIDFromStringA");
    if (!pGfsW) pGfsW = (fn_gfsW)GetProcAddress(hSh, "GUIDFromStringW");
    CHECK(pSfgA && pSfgW, "SHStringFromGUIDA/W resolved");
    char sa[64] = {0};
    WCHAR sw[64] = {0};
    if (pSfgA) {
        int n = pSfgA(&kIID_IMMDeviceEnumerator, sa, 64);
        CHECK(n == 39, "SHStringFromGUIDA n=%d", n);
        CHECK(pSfgA(&kIID_IMMDeviceEnumerator, sa, 10) == 0, "SHStringFromGUIDA short buf");
    }
    if (pSfgW) {
        int n = pSfgW(&kIID_IMMDeviceEnumerator, sw, 64);
        CHECK(n == 39, "SHStringFromGUIDW n=%d", n);
    }
    if (pGfsA && sa[0]) {
        GUID g = {0};
        CHECK(pGfsA(sa, &g) == TRUE, "GUIDFromStringA ok");
        CHECK(memcmp(&g, &kIID_IMMDeviceEnumerator, sizeof(g)) == 0, "GUIDFromStringA match");
        CHECK(pGfsA("not-a-guid", &g) == FALSE, "GUIDFromStringA invalid");
    }
    if (pGfsW && sw[0]) {
        GUID g = {0};
        CHECK(pGfsW(sw, &g) == TRUE, "GUIDFromStringW ok");
        CHECK(memcmp(&g, &kIID_IMMDeviceEnumerator, sizeof(g)) == 0, "GUIDFromStringW match");
    }
}

static void test_ntdll_rtl_ext(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    CHECK(hNt != NULL, "GetModuleHandle(ntdll)");
    if (!hNt) return;

    typedef SIZE_T (WINAPI *fn_alpc_sz)(ULONG);
    typedef LONG (WINAPI *fn_alpc_init)(ULONG, void *, SIZE_T, SIZE_T *);
    typedef void *(WINAPI *fn_alpc_get)(void *, ULONG);
    fn_alpc_sz pAlpcSz = (fn_alpc_sz)GetProcAddress(hNt, "AlpcGetHeaderSize");
    fn_alpc_init pAlpcInit = (fn_alpc_init)GetProcAddress(hNt, "AlpcInitializeMessageAttribute");
    fn_alpc_get pAlpcGet = (fn_alpc_get)GetProcAddress(hNt, "AlpcGetMessageAttribute");
    if (pAlpcSz && pAlpcInit && pAlpcGet) {
        SIZE_T need = pAlpcSz(0x80000000u);
        BYTE buf[256] = {0};
        SIZE_T req = 0;
        LONG st = pAlpcInit(0x80000000u, buf, sizeof(buf), &req);
        CHECK(st == 0 && req == need && req > 8, "AlpcInitializeMessageAttribute st=0x%lx req=%lu", (unsigned long)st, (unsigned long)req);
        void *attr = pAlpcGet(buf, 0x80000000u);
        CHECK(attr != NULL && (BYTE *)attr > buf, "AlpcGetMessageAttribute attr=%p", attr);
        CHECK(pAlpcGet(buf, 0) == NULL, "AlpcGetMessageAttribute flag=0 NULL");
    }

    typedef LONG (WINAPI *fn_comp_ws)(USHORT, ULONG *, ULONG *);
    fn_comp_ws pCompWs = (fn_comp_ws)GetProcAddress(hNt, "RtlGetCompressionWorkSpaceSize");
    if (pCompWs) {
        ULONG cws = 0, dws = 0;
        CHECK(pCompWs(2 /* LZNT1 */, &cws, &dws) == 0 && cws > 0 && dws > 0, "RtlGetCompressionWorkSpaceSize");
    }

    typedef BOOLEAN (WINAPI *fn_prod)(DWORD, DWORD, DWORD, DWORD, DWORD *);
    fn_prod pProd = (fn_prod)GetProcAddress(hNt, "RtlGetProductInfo");
    if (pProd) {
        DWORD pt = 0;
        CHECK(pProd(10, 0, 0, 0, &pt) == TRUE && pt != 0, "RtlGetProductInfo pt=0x%lx", (unsigned long)pt);
    }

    typedef void *(WINAPI *fn_rva)(const void *, void *, DWORD);
    fn_rva pRva = (fn_rva)GetProcAddress(hNt, "RtlAddressInSectionTable");
    if (pRva) {
        BYTE *base = (BYTE *)GetModuleHandleA(NULL);
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
        void *p = pRva(nt, base, sec->VirtualAddress);
        CHECK(p == base + sec->PointerToRawData, "RtlAddressInSectionTable p=%p", p);
    }

    typedef LONG (WINAPI *fn_get_len)(ULONG, ULONG *);
    typedef LONG (WINAPI *fn_init_ctx)(void *, ULONG, void **);
    typedef void *(WINAPI *fn_loc_leg)(void *, ULONG *);
    typedef ULONG64 (WINAPI *fn_get_mask)(void *);
    fn_get_len pGetLen = (fn_get_len)GetProcAddress(hNt, "RtlGetExtendedContextLength");
    fn_init_ctx pInitCtx = (fn_init_ctx)GetProcAddress(hNt, "RtlInitializeExtendedContext");
    fn_loc_leg pLocLeg = (fn_loc_leg)GetProcAddress(hNt, "RtlLocateLegacyContext");
    fn_get_mask pGetMask = (fn_get_mask)GetProcAddress(hNt, "RtlGetExtendedFeaturesMask");
    if (pGetLen && pInitCtx && pLocLeg && pGetMask) {
        ULONG len = 0;
        LONG st = pGetLen(CONTEXT_ALL, &len);
        CHECK(st == 0 && len >= sizeof(CONTEXT), "RtlGetExtendedContextLength st=0x%lx len=%lu", (unsigned long)st, (unsigned long)len);
        void *mem = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len + 64);
        CHECK(mem != NULL, "HeapAlloc ctx");
        if (mem) {
            void *ex = NULL;
            st = pInitCtx(mem, CONTEXT_ALL, &ex);
            CHECK(st == 0 && ex != NULL, "RtlInitializeExtendedContext st=0x%lx", (unsigned long)st);
            if (st == 0 && ex) {
                ULONG leg_len = 0;
                void *leg = pLocLeg(ex, &leg_len);
                CHECK(leg != NULL && leg_len >= sizeof(CONTEXT), "RtlLocateLegacyContext leg=%p len=%lu", leg, (unsigned long)leg_len);
                (void)pGetMask(ex);
            }
            HeapFree(GetProcessHeap(), 0, mem);
        }
    }

    typedef LONG (WINAPI *fn_pkg)(HANDLE, WCHAR *, SIZE_T *, WCHAR *, SIZE_T *, BOOLEAN *);
    fn_pkg pPkg = (fn_pkg)GetProcAddress(hNt, "RtlQueryPackageIdentity");
    if (pPkg) {
        BOOLEAN pkged = TRUE;
        LONG st = pPkg((HANDLE)(intptr_t)-4, NULL, NULL, NULL, NULL, &pkged);
        CHECK(st != 0 && pkged == FALSE, "RtlQueryPackageIdentity st=0x%lx pkged=%u", (unsigned long)st, (unsigned)pkged);
    }

    typedef LONG (WINAPI *fn_wow)(USHORT *, void **, void **);
    fn_wow pWow = (fn_wow)GetProcAddress(hNt, "RtlWow64GetCurrentCpuArea");
    if (pWow) {
        USHORT mach = 0x1234;
        void *c1 = (void *)1, *c2 = (void *)1;
        LONG st = pWow(&mach, &c1, &c2);
        CHECK(st != 0 && mach == 0 && c1 == NULL && c2 == NULL, "RtlWow64GetCurrentCpuArea");
    }
}

static void test_nls_and_winspool(void)
{
    CHECK(IsNLSDefinedString(COMPARE_STRING, 0, NULL, L"Hello World 123", -1) == TRUE, "IsNLSDefinedString ASCII");
    static const WCHAR bad_surr[2] = { 0xD800, 0 };
    CHECK(IsNLSDefinedString(COMPARE_STRING, 0, NULL, bad_surr, 1) == FALSE, "IsNLSDefinedString unpaired surrogate");
    CHECK(IsNLSDefinedString(99, 0, NULL, L"a", 1) == FALSE, "IsNLSDefinedString bad func");

    HMODULE hSp = LoadLibraryA("winspool.drv");
    CHECK(hSp != NULL, "LoadLibrary(winspool.drv)");
    if (hSp) {
        typedef BOOL (WINAPI *fn_ivd)(const void *, size_t);
        fn_ivd pW = (fn_ivd)GetProcAddress(hSp, "IsValidDevmodeW");
        fn_ivd pA = (fn_ivd)GetProcAddress(hSp, "IsValidDevmodeA");
        if (pW && pA) {
            DEVMODEW dmw;
            memset(&dmw, 0, sizeof(dmw));
            dmw.dmSize = sizeof(dmw);
            dmw.dmFields = DM_ORIENTATION;
            CHECK(pW(&dmw, sizeof(dmw)) == TRUE, "IsValidDevmodeW valid");
            CHECK(pW(&dmw, 8) == FALSE, "IsValidDevmodeW short");
            DEVMODEA dma;
            memset(&dma, 0, sizeof(dma));
            dma.dmSize = sizeof(dma);
            dma.dmFields = DM_ORIENTATION;
            CHECK(pA(&dma, sizeof(dma)) == TRUE, "IsValidDevmodeA valid");
            CHECK(pA(NULL, sizeof(dma)) == FALSE, "IsValidDevmodeA NULL");
        }
    }
}

static void test_propsys(void)
{
    HMODULE hPs = LoadLibraryA("propsys.dll");
    CHECK(hPs != NULL, "LoadLibrary(propsys.dll)");
    if (!hPs) return;
    typedef HRESULT (WINAPI *fn_mem)(REFIID, void **);
    typedef HRESULT (WINAPI *fn_init_ft)(const FILETIME *, void *);
    typedef HRESULT (WINAPI *fn_init_clsid)(const GUID *, void *);
    typedef HRESULT (WINAPI *fn_init_buf)(const void *, UINT, void *);
    typedef SHORT (WINAPI *fn_to_i16)(const void *, SHORT);
    typedef HRESULT (WINAPI *fn_clear)(void *);
    fn_mem pMem = (fn_mem)GetProcAddress(hPs, "PSCreateMemoryPropertyStore");
    fn_init_ft pFt = (fn_init_ft)GetProcAddress(hPs, "InitPropVariantFromFileTime");
    fn_init_clsid pClsid = (fn_init_clsid)GetProcAddress(hPs, "InitPropVariantFromCLSID");
    fn_init_buf pBuf = (fn_init_buf)GetProcAddress(hPs, "InitPropVariantFromBuffer");
    fn_to_i16 pI16 = (fn_to_i16)GetProcAddress(hPs, "PropVariantToInt16WithDefault");
    HMODULE hOle = LoadLibraryA("ole32.dll");
    fn_clear pClear = hOle ? (fn_clear)GetProcAddress(hOle, "PropVariantClear") : NULL;
    if (pMem) {
        IUnknown *ps = NULL;
        HRESULT hr = pMem(&kIID_IPropertyStore, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "PSCreateMemoryPropertyStore hr=0x%lx", (unsigned long)hr);
        if (ps) {
            IUnknown *nps = NULL;
            hr = IUnknown_QueryInterface(ps, &kIID_INamedPropertyStore, (void **)&nps);
            CHECK(hr == S_OK && nps != NULL, "MemoryPropertyStore::QI(INamedPropertyStore)");
            if (nps) IUnknown_Release(nps);
            IUnknown *bad = (IUnknown *)1;
            hr = IUnknown_QueryInterface(ps, &kIID_IMMDeviceEnumerator, (void **)&bad);
            CHECK(hr == E_NOINTERFACE && bad == NULL, "MemoryPropertyStore::QI(bad)");
            IUnknown_Release(ps);
        }
    }
    BYTE pv[24];
    if (pFt && pClear) {
        FILETIME ft = { 0x11223344u, 0x01D80000u };
        memset(pv, 0, sizeof(pv));
        CHECK(pFt(&ft, pv) == S_OK, "InitPropVariantFromFileTime");
        pClear(pv);
    }
    if (pClsid && pClear) {
        memset(pv, 0, sizeof(pv));
        CHECK(pClsid(&kIID_IPropertyStore, pv) == S_OK, "InitPropVariantFromCLSID");
        pClear(pv);
    }
    if (pBuf && pClear) {
        BYTE data[4] = { 1, 2, 3, 4 };
        memset(pv, 0, sizeof(pv));
        CHECK(pBuf(data, sizeof(data), pv) == S_OK, "InitPropVariantFromBuffer");
        pClear(pv);
    }
    if (pI16) {
        memset(pv, 0, sizeof(pv));
        CHECK(pI16(pv, 42) == 42, "PropVariantToInt16WithDefault empty");
    }
}

static void test_audio_combox_and_nosp(void)
{
    IMMDeviceEnumerator_t *en = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &kIID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%lx", (unsigned long)hr);
    if (!en) return;

    IMMDeviceCollection_t *col = NULL;
    hr = en->lpVtbl->EnumAudioEndpoints(en, 0 /* eRender */, 0xF /* DEVICE_STATEMASK_ALL */, &col);
    CHECK(hr == S_OK && col != NULL, "EnumAudioEndpoints hr=0x%lx", (unsigned long)hr);
    if (col) {
        UINT cnt = 999;
        CHECK(col->lpVtbl->GetCount(col, &cnt) == S_OK, "DeviceCollection::GetCount");
        CHECK(col->lpVtbl->GetCount(col, NULL) == E_POINTER, "DeviceCollection::GetCount(NULL)");
        col->lpVtbl->Release(col);
    }

    IMMDevice_t *dev = NULL;
    hr = en->lpVtbl->GetDefaultAudioEndpoint(en, 0 /* eRender */, 0 /* eConsole */, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
    if (dev) {
        IMMEndpoint_t *ep = NULL;
        hr = dev->lpVtbl->QI(dev, &kIID_IMMEndpoint, (void **)&ep);
        CHECK(hr == S_OK && ep != NULL, "MMDevice::QI(IMMEndpoint)");
        if (ep) {
            int flow = -1;
            CHECK(ep->lpVtbl->GetDataFlow(ep, &flow) == S_OK && flow == 0, "IMMEndpoint::GetDataFlow=%d", flow);
            ep->lpVtbl->Release(ep);
        }

        IDeviceTopology_t *topo = NULL;
        hr = dev->lpVtbl->Activate(dev, &kIID_IDeviceTopology, CLSCTX_ALL, NULL, (void **)&topo);
        CHECK(hr == S_OK && topo != NULL, "Activate(IDeviceTopology) hr=0x%lx", (unsigned long)hr);
        if (topo) {
            UINT cc = 0, sc = 99;
            CHECK(topo->lpVtbl->GetConnectorCount(topo, &cc) == S_OK && cc == 1, "GetConnectorCount=%u", cc);
            CHECK(topo->lpVtbl->GetSubunitCount(topo, &sc) == S_OK && sc == 0, "GetSubunitCount=%u", sc);
            IConnector_t *con = NULL;
            CHECK(topo->lpVtbl->GetConnector(topo, 0, &con) == S_OK && con != NULL, "GetConnector(0)");
            if (con) {
                int ct = -1, df = -1;
                BOOL isc = FALSE;
                CHECK(con->lpVtbl->GetType(con, &ct) == S_OK && ct == 0, "Connector::GetType=%d", ct);
                CHECK(con->lpVtbl->GetDataFlow(con, &df) == S_OK && df == 0, "Connector::GetDataFlow=%d", df);
                CHECK(con->lpVtbl->IsConnected(con, &isc) == S_OK && isc == TRUE, "Connector::IsConnected=%d", isc);
                IPart_t *part = NULL;
                CHECK(con->lpVtbl->QI(con, &kIID_IPart, (void **)&part) == S_OK && part != NULL, "Connector::QI(IPart)");
                if (part) {
                    UINT lid = 0;
                    GUID sub = {0};
                    CHECK(part->lpVtbl->GetLocalId(part, &lid) == S_OK && lid == 0x00010000u, "Part::GetLocalId=0x%x", lid);
                    CHECK(part->lpVtbl->GetSubType(part, &sub) == S_OK, "Part::GetSubType");
                    part->lpVtbl->Release(part);
                }
                con->lpVtbl->Release(con);
            }
            topo->lpVtbl->Release(topo);
        }

        /* Verify AudioComBox -> tt::ComBoxNode/ComBoxPin on SessionManager & EndpointVolume */
        IAudioSessionManager2_t *sm = NULL;
        hr = dev->lpVtbl->Activate(dev, &kIID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm);
        CHECK(hr == S_OK && sm != NULL, "Activate(IAudioSessionManager2)");
        if (sm) {
            IAudioSessionEnumerator_t *se = NULL;
            CHECK(sm->lpVtbl->GetSessionEnumerator(sm, &se) == S_OK && se != NULL, "GetSessionEnumerator");
            if (se) {
                int scnt = -1;
                CHECK(se->lpVtbl->GetCount(se, &scnt) == S_OK && scnt >= 0, "SessionEnumerator::GetCount=%d", scnt);
                CHECK(se->lpVtbl->GetCount(se, NULL) == E_POINTER, "SessionEnumerator::GetCount(NULL)");
                se->lpVtbl->Release(se);
            }
            DummyCb cb = { g_cb_vtbl, 1, 0, 0 };
            CHECK(sm->lpVtbl->RegisterSessionNotification(sm, &cb) == S_OK, "RegisterSessionNotification");
            CHECK(cb.addrefs == 1 && cb.refs == 2, "ComBoxNode AddRef on register refs=%ld", (long)cb.refs);
            CHECK(sm->lpVtbl->UnregisterSessionNotification(sm, &cb) == S_OK, "UnregisterSessionNotification");
            CHECK(cb.releases == 1 && cb.refs == 1, "ComBoxNode Release on unregister refs=%ld", (long)cb.refs);
            sm->lpVtbl->Release(sm);
        }

        IAudioEndpointVolume_t *ev = NULL;
        hr = dev->lpVtbl->Activate(dev, &kIID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
        CHECK(hr == S_OK && ev != NULL, "Activate(IAudioEndpointVolume)");
        if (ev) {
            DummyCb cb = { g_cb_vtbl, 1, 0, 0 };
            CHECK(ev->lpVtbl->RegisterControlChangeNotify(ev, &cb) == S_OK, "RegisterControlChangeNotify");
            CHECK(cb.addrefs == 1 && cb.refs == 2, "EndpointVolume ComBoxNode AddRef refs=%ld", (long)cb.refs);
            CHECK(ev->lpVtbl->UnregisterControlChangeNotify(ev, &cb) == S_OK, "UnregisterControlChangeNotify");
            CHECK(cb.releases == 1 && cb.refs == 1, "EndpointVolume ComBoxNode Release refs=%ld", (long)cb.refs);
            ev->lpVtbl->Release(ev);
        }
        dev->lpVtbl->Release(dev);
    }
    en->lpVtbl->Release(en);
}

static int CALLBACK dpa_cmp(void *a, void *b, LPARAM lp)
{
    (void)lp;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static void test_uni08_uni07(void)
{
    /* 1. kernelbase ProtectedPolicy (GuidHash -> tt::GuidHash) */
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (hKb) {
        typedef BOOL (WINAPI *fn_setpp)(const GUID *, ULONG_PTR, ULONG_PTR *);
        typedef BOOL (WINAPI *fn_qrypp)(const GUID *, ULONG_PTR *);
        fn_setpp pSet = (fn_setpp)GetProcAddress(hKb, "SetProtectedPolicy");
        fn_qrypp pQry = (fn_qrypp)GetProcAddress(hKb, "QueryProtectedPolicy");
        if (pSet && pQry) {
            GUID g = { 0x12345678, 0x9ABC, 0xDEF0, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            ULONG_PTR oldv = 99, qv = 0;
            CHECK(pSet(&g, 0x5A5Au, &oldv) == TRUE && oldv == 0, "SetProtectedPolicy");
            CHECK(pQry(&g, &qv) == TRUE && qv == 0x5A5Au, "QueryProtectedPolicy qv=0x%lx", (unsigned long)qv);
        }
    }

    /* 2. DPA_Sort (FreeGuard -> tt::Malloc) */
    HMODULE hCc = LoadLibraryA("comctl32.dll");
    if (hCc) {
        typedef void *(WINAPI *fn_create)(int);
        typedef int (WINAPI *fn_ins)(void *, int, void *);
        typedef BOOL (WINAPI *fn_sort)(void *, int (CALLBACK *)(void *, void *, LPARAM), LPARAM);
        typedef void *(WINAPI *fn_get)(void *, int);
        typedef BOOL (WINAPI *fn_destroy)(void *);
        fn_create pCr = (fn_create)GetProcAddress(hCc, "DPA_Create");
        fn_ins pIn = (fn_ins)GetProcAddress(hCc, "DPA_InsertPtr");
        fn_sort pSo = (fn_sort)GetProcAddress(hCc, "DPA_Sort");
        fn_get pGe = (fn_get)GetProcAddress(hCc, "DPA_GetPtr");
        fn_destroy pDe = (fn_destroy)GetProcAddress(hCc, "DPA_Destroy");
        if (pCr && pIn && pSo && pGe && pDe) {
            void *d = pCr(4);
            CHECK(d != NULL, "DPA_Create");
            if (d) {
                pIn(d, 0x7fffffff, (void *)(uintptr_t)30);
                pIn(d, 0x7fffffff, (void *)(uintptr_t)10);
                pIn(d, 0x7fffffff, (void *)(uintptr_t)20);
                CHECK(pSo(d, dpa_cmp, 0) == TRUE, "DPA_Sort");
                CHECK((uintptr_t)pGe(d, 0) == 10 && (uintptr_t)pGe(d, 1) == 20 && (uintptr_t)pGe(d, 2) == 30, "DPA_Sort order");
                pDe(d);
            }
        }
    }

    /* 3. WriteWatch (FreeGuard -> std::optional<tt::Malloc<uint64_t>>) */
    void *ww = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        ((volatile BYTE *)ww)[0] = 0x42;
        void *addrs[16];
        ULONG_PTR cnt = 16;
        DWORD gran = 0;
        UINT r = GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 65536, addrs, &cnt, &gran);
        CHECK(r == 0 && cnt >= 1 && addrs[0] == ww, "GetWriteWatch r=%u cnt=%lu", r, (unsigned long)cnt);
        VirtualFree(ww, 0, MEM_RELEASE);
    }

    /* 4. CFB storage commit (FreeGuard -> tt::Malloc<uint8_t>) */
    WCHAR tmp_dir[MAX_PATH] = {0}, tmp_file[MAX_PATH] = {0};
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"h51", 0, tmp_file)) {
        IStorage *stg = NULL;
        HRESULT hr = StgCreateDocfile(tmp_file, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
        if (stg) {
            IStream *stm = NULL;
            hr = IStorage_CreateStream(stg, L"S", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            CHECK(hr == S_OK && stm != NULL, "CreateStream hr=0x%lx", (unsigned long)hr);
            if (stm) {
                ULONG wr = 0;
                CHECK(IStream_Write(stm, "hello", 5, &wr) == S_OK && wr == 5, "IStream::Write");
                IStream_Release(stm);
            }
            CHECK(IStorage_Commit(stg, STGC_DEFAULT) == S_OK, "IStorage::Commit");
            IStorage_Release(stg);
        }
        DeleteFileW(tmp_file);
    }

    /* 5. H51-UNI-07: activeds IADsSecurityDescriptor get_Owner/put_Owner (tt_alloc_bstr) */
    HMODULE hAds = LoadLibraryA("activeds.dll");
    if (hAds) {
        typedef HRESULT (WINAPI *fn_sd2v)(const WCHAR *, void *, DWORD, BYTE *, DWORD, VARIANT *);
        fn_sd2v pSd2v = (fn_sd2v)GetProcAddress(hAds, "ConvertSecDescriptorToVariant");
        CHECK(pSd2v != NULL, "GetProcAddress(ConvertSecDescriptorToVariant)");
        if (pSd2v) {
            typedef struct {
                HRESULT (WINAPI *QI)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                void *disp[4];
                void *rev[4];
                HRESULT (WINAPI *get_Owner)(void *, BSTR *);
                HRESULT (WINAPI *put_Owner)(void *, BSTR);
            } IADsSDVtbl_t;
            typedef struct { const IADsSDVtbl_t *lpVtbl; } IADsSD_t;
            BYTE raw_sd[20];
            memset(raw_sd, 0, sizeof(raw_sd));
            raw_sd[0] = 1;    /* SECURITY_DESCRIPTOR_REVISION */
            raw_sd[3] = 0x80; /* SE_SELF_RELATIVE (0x8000 LE) */
            VARIANT v;
            VariantInit(&v);
            HRESULT hr = pSd2v(NULL, NULL, 0, raw_sd, sizeof(raw_sd), &v);
            CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL, "ConvertSecDescriptorToVariant hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
                IADsSD_t *sd = NULL;
                hr = ((IADsSD_t *)v.pdispVal)->lpVtbl->QI(v.pdispVal, &kIID_IADsSecDesc, (void **)&sd);
                CHECK(hr == S_OK && sd != NULL, "QI(IADsSecurityDescriptor) hr=0x%lx", (unsigned long)hr);
                if (sd) {
                    BSTR owner = SysAllocString(L"S-1-5-18");
                    CHECK(sd->lpVtbl->put_Owner(sd, owner) == S_OK, "put_Owner");
                    SysFreeString(owner);
                    BSTR got = NULL;
                    CHECK(sd->lpVtbl->get_Owner(sd, &got) == S_OK && got != NULL && wcscmp(got, L"S-1-5-18") == 0, "get_Owner round-trip");
                    if (got) SysFreeString(got);
                    sd->lpVtbl->Release(sd);
                }
                VariantClear(&v);
            }
        }
    }

    /* 6. licensing slc.dll (GuidHash -> tt::GuidHash) */
    HMODULE hSlc = LoadLibraryA("slc.dll");
    if (hSlc) {
        typedef HRESULT (WINAPI *fn_slopen)(HANDLE *);
        typedef HRESULT (WINAPI *fn_slclose)(HANDLE);
        fn_slopen pOpen = (fn_slopen)GetProcAddress(hSlc, "SLOpen");
        fn_slclose pClose = (fn_slclose)GetProcAddress(hSlc, "SLClose");
        if (pOpen && pClose) {
            HANDLE h = NULL;
            CHECK(pOpen(&h) == S_OK && h != NULL, "SLOpen");
            if (h) CHECK(pClose(h) == S_OK, "SLClose");
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_shlwapi_guid();
    test_ntdll_rtl_ext();
    test_nls_and_winspool();
    test_propsys();
    test_audio_combox_and_nosp();
    test_uni08_uni07();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H51_P1_PERF6_UNI8_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H51_P1_PERF6_UNI8_1440 OK\n");
    return 0;
}
