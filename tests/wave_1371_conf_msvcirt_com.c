/*
 * Wave 1371 — Win11 10.0.26100 Conformance Burn-Down Regression Tests:
 *   1. wintypes.dll: ApiInformation (NULL/empty validation + member metadata),
 *      RoParseTypeName (empty/NULL E_INVALIDARG, leading whitespace, single-digit arity, '-'),
 *      RoResolveNamespace (output zeroing on E_INVALIDARG, embedded NUL, '..' rejection,
 *      default WinMetadata prefix resolution).
 *   2. dinput8.dll: PCENH keyboard dwButtons == 128, EnumObjects == 128 (DIK_KANA not found),
 *      Unacquire + Acquire resets keyboard GetDeviceState to zero even while key is held.
 *   3. msvcirt.dll: streambuf sgetc/xsgetn/snextc/sbumpc underflow & gptr-on-EOF semantics,
 *      filebuf::close invalid-fd preservation, strstreambuf default increase=1 & NULL-buf end_buffer,
 *      ios::operator= precision/width signed-char truncation, ios::pword aliasing x_statebuf,
 *      ostream float/double 3-digit exponents & 1.#INF/1.#IO/-1.#INF/1.#QNAN,
 *      istream get(streambuf&)/read_str/read_int/read_uint/read_streambuf, ios::sync_with_stdio ties.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <math.h>
#include <limits.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifdef _WIN64
#define IRT_CALL __cdecl
#define M(x64, x86) x64
#else
#define IRT_CALL __thiscall
#define M(x64, x86) x86
#endif

/* ================================================================== 1. wintypes */

typedef void *HSTRING;
typedef struct {
    void *Reserved1;
    char Reserved2[sizeof(void *) == 8 ? 24 : 20];
} HSTRING_HEADER_T;

typedef struct IApiInformationStaticsVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *IsTypePresent)(void *, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsMethodPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsMethodPresentWithArity)(void *, HSTRING, HSTRING, uint32_t, uint8_t *);
    HRESULT (WINAPI *IsEventPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsPropertyPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsReadOnlyPropertyPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsWriteablePropertyPresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsEnumNamedValuePresent)(void *, HSTRING, HSTRING, uint8_t *);
    HRESULT (WINAPI *IsApiContractPresentByMajor)(void *, HSTRING, uint16_t, uint8_t *);
    HRESULT (WINAPI *IsApiContractPresentByMajorAndMinor)(void *, HSTRING, uint16_t, uint16_t, uint8_t *);
} IApiInformationStaticsVtbl_;

typedef struct { IApiInformationStaticsVtbl_ *v; } IApiInformationStatics_;

static const GUID kIID_IApiInformationStatics = {
    0x997439fe, 0xf681, 0x4a11, { 0xb4, 0x16, 0xc1, 0x3a, 0x47, 0xe8, 0xba, 0x36 }
};

static void test_wintypes(void)
{
    HMODULE h_cb = LoadLibraryA("combase.dll");
    HMODULE h_wt = LoadLibraryA("wintypes.dll");
    CHECK(h_cb && h_wt, "LoadLibrary combase/wintypes");
    if (!h_cb || !h_wt) return;

    HRESULT (WINAPI *pRoInit)(DWORD) = (void *)GetProcAddress(h_cb, "RoInitialize");
    void    (WINAPI *pRoUninit)(void) = (void *)GetProcAddress(h_cb, "RoUninitialize");
    HRESULT (WINAPI *pRoGetAF)(HSTRING, const GUID *, void **) = (void *)GetProcAddress(h_cb, "RoGetActivationFactory");
    HRESULT (WINAPI *pWCS)(const WCHAR *, UINT32, HSTRING *) = (void *)GetProcAddress(h_cb, "WindowsCreateString");
    HRESULT (WINAPI *pWCSR)(const WCHAR *, UINT32, HSTRING_HEADER_T *, HSTRING *) = (void *)GetProcAddress(h_cb, "WindowsCreateStringReference");
    HRESULT (WINAPI *pWDS)(HSTRING) = (void *)GetProcAddress(h_cb, "WindowsDeleteString");
    const WCHAR *(WINAPI *pWGSRB)(HSTRING, UINT32 *) = (void *)GetProcAddress(h_cb, "WindowsGetStringRawBuffer");
    HRESULT (WINAPI *pParse)(HSTRING, DWORD *, HSTRING **) = (void *)GetProcAddress(h_wt, "RoParseTypeName");
    HRESULT (WINAPI *pResolve)(HSTRING, HSTRING, DWORD, const HSTRING *, DWORD *, HSTRING **, DWORD *, HSTRING **) =
        (void *)GetProcAddress(h_wt, "RoResolveNamespace");

    CHECK(pRoInit && pRoUninit && pRoGetAF && pWCS && pWCSR && pWDS && pWGSRB && pParse && pResolve, "wintypes/combase exports");
    if (!pRoInit || !pRoGetAF || !pWCS || !pWCSR || !pWDS || !pWGSRB || !pParse || !pResolve) return;

    CHECK(pRoInit(1 /* RO_INIT_MULTITHREADED */) == S_OK, "RoInitialize");

    /* 1a. ApiInformation */
    HSTRING cls = NULL;
    pWCS(L"Windows.Foundation.Metadata.ApiInformation", 42, &cls);
    IApiInformationStatics_ *ai = NULL;
    HRESULT hr = pRoGetAF(cls, &kIID_IApiInformationStatics, (void **)&ai);
    CHECK(hr == S_OK && ai != NULL, "RoGetActivationFactory(ApiInformation) hr=0x%08lx", (unsigned long)hr);
    if (ai) {
        uint8_t ret = 9;
        HSTRING s_fc = NULL, s_ai = NULL, s_itp = NULL, s_dw = NULL, s_add = NULL, s_st = NULL, s_id = NULL;
        HSTRING s_ff = NULL, s_gn = NULL, s_gc = NULL, s_lo = NULL;
        pWCS(L"Windows.Foundation.FoundationContract", 37, &s_fc);
        pWCS(L"Windows.Foundation.Metadata.IApiInformationStatics", 50, &s_ai);
        pWCS(L"IsTypePresent", 13, &s_itp);
        pWCS(L"Windows.Devices.Enumeration.IDeviceWatcher", 42, &s_dw);
        pWCS(L"Added", 5, &s_add);
        pWCS(L"Status", 6, &s_st);
        pWCS(L"Id", 2, &s_id);
        pWCS(L"Windows.Gaming.Input.ForceFeedback.IForceFeedbackEffect", 55, &s_ff);
        pWCS(L"Gain", 4, &s_gn);
        pWCS(L"Windows.Foundation.Metadata.GCPressureAmount", 44, &s_gc);
        pWCS(L"Low", 3, &s_lo);

        /* NULL first param -> E_INVALIDARG on all 10 methods */
        CHECK(ai->v->IsTypePresent(ai, NULL, &ret) == E_INVALIDARG, "IsTypePresent(NULL)");
        CHECK(ai->v->IsMethodPresent(ai, NULL, s_itp, &ret) == E_INVALIDARG, "IsMethodPresent(NULL)");
        CHECK(ai->v->IsMethodPresentWithArity(ai, NULL, s_itp, 1, &ret) == E_INVALIDARG, "IsMethodPresentWithArity(NULL)");
        CHECK(ai->v->IsEventPresent(ai, NULL, s_add, &ret) == E_INVALIDARG, "IsEventPresent(NULL)");
        CHECK(ai->v->IsPropertyPresent(ai, NULL, s_st, &ret) == E_INVALIDARG, "IsPropertyPresent(NULL)");
        CHECK(ai->v->IsReadOnlyPropertyPresent(ai, NULL, s_id, &ret) == E_INVALIDARG, "IsReadOnlyPropertyPresent(NULL)");
        CHECK(ai->v->IsWriteablePropertyPresent(ai, NULL, s_gn, &ret) == E_INVALIDARG, "IsWriteablePropertyPresent(NULL)");
        CHECK(ai->v->IsEnumNamedValuePresent(ai, NULL, s_lo, &ret) == E_INVALIDARG, "IsEnumNamedValuePresent(NULL)");
        CHECK(ai->v->IsApiContractPresentByMajor(ai, NULL, 1, &ret) == E_INVALIDARG, "IsApiContractPresentByMajor(NULL)");
        CHECK(ai->v->IsApiContractPresentByMajorAndMinor(ai, NULL, 1, 0, &ret) == E_INVALIDARG, "IsApiContractPresentByMajorAndMinor(NULL)");

        /* Member & type metadata queries */
        ret = 0; CHECK(ai->v->IsTypePresent(ai, s_fc, &ret) == S_OK && ret == 1, "IsTypePresent(FoundationContract)");
        ret = 0; CHECK(ai->v->IsMethodPresent(ai, s_ai, s_itp, &ret) == S_OK && ret == 1, "IsMethodPresent(IsTypePresent)");
        ret = 1; CHECK(ai->v->IsMethodPresent(ai, s_ai, NULL, &ret) == S_OK && ret == 0, "IsMethodPresent(NULL name)");
        ret = 0; CHECK(ai->v->IsMethodPresentWithArity(ai, s_ai, s_itp, 1, &ret) == S_OK && ret == 1, "IsMethodPresentWithArity(1)");
        ret = 1; CHECK(ai->v->IsMethodPresentWithArity(ai, s_ai, s_itp, 0, &ret) == S_OK && ret == 0, "IsMethodPresentWithArity(0)");
        ret = 1; CHECK(ai->v->IsMethodPresentWithArity(ai, s_ai, s_itp, 2, &ret) == S_OK && ret == 0, "IsMethodPresentWithArity(2)");
        ret = 0; CHECK(ai->v->IsEventPresent(ai, s_dw, s_add, &ret) == S_OK && ret == 1, "IsEventPresent(Added)");
        ret = 0; CHECK(ai->v->IsPropertyPresent(ai, s_dw, s_st, &ret) == S_OK && ret == 1, "IsPropertyPresent(Status)");
        ret = 1; CHECK(ai->v->IsReadOnlyPropertyPresent(ai, s_dw, s_id, &ret) == S_OK && ret == 0, "IsReadOnlyPropertyPresent(Id=false)");
        ret = 0; CHECK(ai->v->IsReadOnlyPropertyPresent(ai, s_dw, s_st, &ret) == S_OK && ret == 1, "IsReadOnlyPropertyPresent(Status=true)");
        ret = 0; CHECK(ai->v->IsWriteablePropertyPresent(ai, s_ff, s_gn, &ret) == S_OK && ret == 1, "IsWriteablePropertyPresent(Gain=true)");
        ret = 0; CHECK(ai->v->IsEnumNamedValuePresent(ai, s_gc, s_lo, &ret) == S_OK && ret == 1, "IsEnumNamedValuePresent(Low=true)");
        ret = 1; CHECK(ai->v->IsEnumNamedValuePresent(ai, s_gc, s_gc, &ret) == S_OK && ret == 0, "IsEnumNamedValuePresent(bad=false)");

        pWDS(s_fc); pWDS(s_ai); pWDS(s_itp); pWDS(s_dw); pWDS(s_add); pWDS(s_st);
        pWDS(s_id); pWDS(s_ff); pWDS(s_gn); pWDS(s_gc); pWDS(s_lo);
        ai->v->Release(ai);
    }
    pWDS(cls);

    /* 1b. RoParseTypeName */
    DWORD nparts = 99;
    HSTRING *parts = NULL;
    CHECK(pParse(NULL, &nparts, &parts) == E_INVALIDARG, "RoParseTypeName(NULL)");
    HSTRING h_empty = NULL, h_ws = NULL, h_a10 = NULL, h_dash = NULL, h_a9 = NULL;
    pWCS(L"", 0, &h_empty);
    pWCS(L" a", 2, &h_ws);
    pWCS(L"a`10<b1,b2,b3,b4,b5,b6,b7,b8,b9,b10>", 36, &h_a10);
    pWCS(L"-", 1, &h_dash);
    pWCS(L"a`9<b1,b2,b3,b4,b5,b6,b7,b8,b9>", 31, &h_a9);
    CHECK(pParse(h_empty, &nparts, &parts) == E_INVALIDARG, "RoParseTypeName(empty)");
    CHECK(pParse(h_ws, &nparts, &parts) == (HRESULT)0x80000011, "RoParseTypeName(leading ws)");
    CHECK(pParse(h_a10, &nparts, &parts) == (HRESULT)0x80000011, "RoParseTypeName(arity 10)");
    CHECK(pParse(h_dash, &nparts, &parts) == S_OK && nparts == 1 && wcscmp(pWGSRB(parts[0], NULL), L"-") == 0, "RoParseTypeName('-')");
    if (parts) { pWDS(parts[0]); CoTaskMemFree(parts); parts = NULL; }
    CHECK(pParse(h_a9, &nparts, &parts) == S_OK && nparts == 10, "RoParseTypeName(arity 9)");
    if (parts) { for (DWORD i = 0; i < nparts; i++) pWDS(parts[i]); CoTaskMemFree(parts); parts = NULL; }
    CHECK(pParse(h_dash, (DWORD *)(uintptr_t)0x1, &parts) == E_POINTER, "RoParseTypeName bad partsCount -> E_POINTER");
    CHECK(pParse(h_dash, &nparts, (HSTRING **)(uintptr_t)0x1) == E_POINTER, "RoParseTypeName bad parts -> E_POINTER");
    pWDS(h_empty); pWDS(h_ws); pWDS(h_a10); pWDS(h_dash); pWDS(h_a9);

    /* 1c. RoResolveNamespace */
    HSTRING_HEADER_T hdr;
    HSTRING h_nul = NULL, h_dd = NULL, h_nf = NULL, h_xaml = NULL, h_bs = NULL, h_sl = NULL, h_col = NULL;
    pWCSR(L"Windows.Foundation\0", 19, &hdr, &h_nul);
    DWORD c1 = 0xdeadbeef, c2 = 0xdeadbeef;
    HSTRING *p1 = (HSTRING *)(uintptr_t)0xdeadbeef, *p2 = (HSTRING *)(uintptr_t)0xdeadbeef;
    CHECK(pResolve(h_nul, NULL, 0, NULL, &c1, &p1, NULL, NULL) == E_INVALIDARG && c1 == 0 && p1 == NULL, "RoResolveNamespace embedded NUL");

    pWCS(L"Windows..Foundation", 19, &h_dd);
    p1 = (HSTRING *)(uintptr_t)0xdeadbeef; p2 = (HSTRING *)(uintptr_t)0xdeadbeef; c1 = 0xdeadbeef;
    CHECK(pResolve(h_dd, NULL, 0, NULL, &c1, NULL, NULL, &p2) == E_INVALIDARG && c1 == 0 && p2 == NULL, "RoResolveNamespace unpaired zeros all");
    CHECK(pResolve(h_dd, NULL, 0, NULL, &c1, &p1, NULL, NULL) == (HRESULT)0x8000000F && c1 == 0 && p1 == NULL, "RoResolveNamespace '..' not found");

    /* Unwritable out-pointers & packageGraphDirs -> E_POINTER; path separators rejected */
    pWCS(L"Windows.Foundation", 18, &h_bs);
    CHECK(pResolve(h_bs, NULL, 0, NULL, (DWORD *)(uintptr_t)0x1, &p1, NULL, NULL) == E_POINTER, "RoResolveNamespace bad count -> E_POINTER");
    CHECK(pResolve(h_bs, NULL, 0, NULL, &c1, (HSTRING **)(uintptr_t)0x1, NULL, NULL) == E_POINTER && c1 == 0, "RoResolveNamespace bad paths -> E_POINTER");
    CHECK(pResolve(h_bs, NULL, 1, (const HSTRING *)(uintptr_t)0x1, &c1, &p1, NULL, NULL) == E_POINTER, "RoResolveNamespace bad packageGraphDirs -> E_POINTER");
    pWDS(h_bs);
    pWCS(L"Windows\\Foundation", 18, &h_bs);
    pWCS(L"Windows/Foundation", 18, &h_sl);
    pWCS(L"C:Windows.Foundation", 20, &h_col);
    CHECK(pResolve(h_bs, NULL, 0, NULL, &c1, &p1, NULL, NULL) == (HRESULT)0x8000000F, "RoResolveNamespace rejects backslash");
    CHECK(pResolve(h_sl, NULL, 0, NULL, &c1, &p1, NULL, NULL) == (HRESULT)0x8000000F, "RoResolveNamespace rejects slash");
    CHECK(pResolve(h_col, NULL, 0, NULL, &c1, &p1, NULL, NULL) == (HRESULT)0x8000000F, "RoResolveNamespace rejects colon");
    pWDS(h_bs); pWDS(h_sl); pWDS(h_col);

#ifdef _WIN64
#define W1371_WINMD_DIR L"c:\\windows\\system32\\winmetadata\\"
#else
#define W1371_WINMD_DIR L"c:\\windows\\sysnative\\winmetadata\\"
#endif
    pWCS(L"Windows.Foundation.NonExistent", 30, &h_nf);
    CHECK(pResolve(h_nf, NULL, 0, NULL, &c1, &p1, NULL, NULL) == S_OK && c1 == 1 && p1 &&
          _wcsicmp(pWGSRB(p1[0], NULL), W1371_WINMD_DIR L"windows.foundation.winmd") == 0,
          "RoResolveNamespace(Windows.Foundation.NonExistent)");
    if (p1) { pWDS(p1[0]); CoTaskMemFree(p1); p1 = NULL; }

    pWCS(L"Windows.UI.Xaml", 15, &h_xaml);
    CHECK(pResolve(h_xaml, NULL, 0, NULL, &c1, &p1, NULL, NULL) == S_OK && c1 == 1 && p1 &&
          _wcsicmp(pWGSRB(p1[0], NULL), W1371_WINMD_DIR L"windows.ui.xaml.winmd") == 0,
          "RoResolveNamespace(Windows.UI.Xaml)");
    if (p1) { pWDS(p1[0]); CoTaskMemFree(p1); p1 = NULL; }
#undef W1371_WINMD_DIR

    pWDS(h_dd); pWDS(h_nf); pWDS(h_xaml);
    pRoUninit();
    FreeLibrary(h_wt);
    FreeLibrary(h_cb);
}

/* ================================================================== 2. dinput */

static const GUID kIID_IDirectInput8A = { 0xBF798030, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kGUID_SysKeyboard   = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kGUID_Key           = { 0x55728220, 0xD33C, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

typedef struct {
    DWORD dwSize, dwFlags, dwDevType, dwAxes, dwButtons, dwPOVs;
    DWORD dwFFSamplePeriod, dwFFMinTimeResolution, dwFirmwareRevision, dwHardwareRevision, dwFFDriverVersion;
} DIDEVCAPS_T;

typedef struct {
    DWORD dwSize; GUID guidType; DWORD dwOfs, dwType, dwFlags;
    char tszName[260];
    DWORD dwFFMaxForce, dwFFForceResolution;
    WORD wCollectionNumber, wDesignatorIndex, wUsagePage, wUsage;
    DWORD dwDimension; WORD wExponent, wReportId;
} DIDEVICEOBJECTINSTANCEA_T;

typedef struct {
    const GUID *pguid; DWORD dwOfs, dwType, dwFlags;
} DIOBJECTDATAFORMAT_T;

typedef struct {
    DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs;
    DIOBJECTDATAFORMAT_T *rgodf;
} DIDATAFORMAT_T;

typedef struct IDirectInput8AVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateDevice)(void *, const GUID *, void **, void *);
} IDirectInput8AVtbl_;
typedef struct { IDirectInput8AVtbl_ *v; } IDirectInput8A_;

typedef struct IDirectInputDevice8AVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCapabilities)(void *, DIDEVCAPS_T *);
    HRESULT (WINAPI *EnumObjects)(void *, BOOL (WINAPI *)(const DIDEVICEOBJECTINSTANCEA_T *, void *), void *, DWORD);
    HRESULT (WINAPI *GetProperty)(void *, const GUID *, void *);
    HRESULT (WINAPI *SetProperty)(void *, const GUID *, const void *);
    HRESULT (WINAPI *Acquire)(void *);
    HRESULT (WINAPI *Unacquire)(void *);
    HRESULT (WINAPI *GetDeviceState)(void *, DWORD, void *);
    HRESULT (WINAPI *GetDeviceData)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetDataFormat)(void *, const DIDATAFORMAT_T *);
    HRESULT (WINAPI *SetEventNotification)(void *, HANDLE);
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
    HRESULT (WINAPI *GetObjectInfo)(void *, DIDEVICEOBJECTINSTANCEA_T *, DWORD, DWORD);
} IDirectInputDevice8AVtbl_;
typedef struct { IDirectInputDevice8AVtbl_ *v; } IDirectInputDevice8A_;

static BOOL WINAPI count_di_objs(const DIDEVICEOBJECTINSTANCEA_T *oi, void *ctx)
{
    (void)oi;
    (*(int *)ctx)++;
    return 1;
}

static void test_dinput(void)
{
    HMODULE h_di = LoadLibraryA("dinput8.dll");
    CHECK(h_di != NULL, "LoadLibrary dinput8.dll");
    if (!h_di) return;

    HRESULT (WINAPI *pCreate)(HINSTANCE, DWORD, REFIID, void **, void *) =
        (void *)GetProcAddress(h_di, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create export");
    if (!pCreate) { FreeLibrary(h_di); return; }

    IDirectInput8A_ *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleA(NULL), 0x0800, &kIID_IDirectInput8A, (void **)&di, NULL);
    CHECK(hr == S_OK && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) { FreeLibrary(h_di); return; }

    IDirectInputDevice8A_ *kb = NULL;
    hr = di->v->CreateDevice(di, &kGUID_SysKeyboard, (void **)&kb, NULL);
    CHECK(hr == S_OK && kb != NULL, "CreateDevice(SysKeyboard) hr=0x%08lx", (unsigned long)hr);
    if (kb) {
        DIDEVCAPS_T caps;
        memset(&caps, 0, sizeof caps);
        caps.dwSize = sizeof caps;
        CHECK(kb->v->GetCapabilities(kb, &caps) == S_OK, "GetCapabilities");
        CHECK(caps.dwButtons == 128, "PCENH keyboard dwButtons=%lu expected 128", (unsigned long)caps.dwButtons);

        int nobj = 0;
        CHECK(kb->v->EnumObjects(kb, count_di_objs, &nobj, 0 /* DIDFT_ALL */) == S_OK && nobj == 128,
              "EnumObjects count=%d expected 128", nobj);

        DIDEVICEOBJECTINSTANCEA_T oi;
        memset(&oi, 0, sizeof oi);
        oi.dwSize = sizeof oi;
        /* DIK_KANA (0x70) must not exist on PCENH keyboard */
        CHECK(kb->v->GetObjectInfo(kb, &oi, 0x70, 1 /* DIPH_BYOFFSET */) == (HRESULT)0x80070002 /* DIERR_NOTFOUND */,
              "DIK_KANA not found on PCENH");

        /* Unacquire + Acquire resets keyboard state even while key is held */
        DIOBJECTDATAFORMAT_T odfs[256];
        for (DWORD i = 0; i < 256; i++) {
            odfs[i].pguid = &kGUID_Key;
            odfs[i].dwOfs = i;
            odfs[i].dwType = (i << 8) | 0x0000000C /* DIDFT_BUTTON */ | 0x80000000 /* DIDFT_OPTIONAL */;
            odfs[i].dwFlags = 0;
        }
        DIDATAFORMAT_T df = { sizeof df, sizeof(DIOBJECTDATAFORMAT_T), 2 /* DIDF_RELAXIS */, 256, 256, odfs };
        CHECK(kb->v->SetDataFormat(kb, &df) == S_OK, "SetDataFormat");
        CHECK(kb->v->SetCooperativeLevel(kb, NULL, 0x08 | 0x02 /* DISCL_BACKGROUND|DISCL_NONEXCLUSIVE */) == S_OK, "SetCoop");
        CHECK(kb->v->Acquire(kb) == S_OK, "Acquire 1");

        keybd_event('Q', 0x10, 0, 0);
        BYTE st[256];
        memset(st, 0, sizeof st);
        CHECK(kb->v->GetDeviceState(kb, sizeof st, st) == S_OK && st[0x10] == 0x80, "Q held before Unacquire");

        CHECK(kb->v->Unacquire(kb) == S_OK, "Unacquire");
        CHECK(kb->v->Acquire(kb) == S_OK, "Acquire 2");
        memset(st, 0xcd, sizeof st);
        CHECK(kb->v->GetDeviceState(kb, sizeof st, st) == S_OK && st[0x10] == 0, "Q state reset to 0 after Unacquire+Acquire");

        keybd_event('Q', 0x10, KEYEVENTF_KEYUP, 0);
        kb->v->Unacquire(kb);
        kb->v->Release(kb);
    }
    di->v->Release(di);
    FreeLibrary(h_di);
}

/* ================================================================== 3. msvcirt */

struct sb_l {
    const void *const *vtable;
    int allocated, unbuffered, stored_char;
    char *base, *ebuf, *pbase, *pptr, *epptr, *eback, *gptr, *egptr;
    int do_lock;
    CRITICAL_SECTION lock;
};
struct fb_l { struct sb_l base; int fd, close; };
struct ssb_l { struct sb_l base; int dynamic, increase, unknown, constant; void *f_alloc, *f_free; };
struct ios_l {
    const void *const *vtable;
    struct sb_l *sb;
    int state, special[4], delbuf;
    void *tie;
    LONG flags;
    int precision;
    char fill;
    int width, do_lock;
    CRITICAL_SECTION lock;
};
struct ostream_l { const int *vbtable; int unknown; struct ios_l base_ios; };
struct istream_l { const int *vbtable; int extract_delim, count; struct ios_l base_ios; };

static int g_uf_calls = 0;
static struct sb_l *g_uf_this = NULL;
static int g_uf_eof = 0;

static int IRT_CALL mock_underflow(struct sb_l *self)
{
    (void)self;
    g_uf_calls++;
    if (g_uf_this->unbuffered) return g_uf_eof ? -1 : 'Z';
    if (g_uf_this->gptr < g_uf_this->egptr) return (unsigned char)*g_uf_this->gptr;
    return g_uf_eof ? -1 : (unsigned char)*(g_uf_this->gptr = g_uf_this->eback);
}

static void test_msvcirt(void)
{
    HMODULE h = LoadLibraryA("msvcirt.dll");
    CHECK(h != NULL, "LoadLibrary msvcirt.dll");
    if (!h) return;

    typedef void *(IRT_CALL *fn1_t)(void *);
    typedef int   (IRT_CALL *fn1i_t)(void *);
    typedef void *(IRT_CALL *fn2_t)(void *, void *);
    typedef void *(IRT_CALL *fn2i_t)(void *, int);
    typedef int   (IRT_CALL *fn3i_t)(void *, char *, int);
    typedef void *(IRT_CALL *fn3b_t)(void *, void *, BOOL);
    typedef void *(IRT_CALL *fn4b_t)(void *, char *, int, char *);
    typedef void *(IRT_CALL *fn_flt_t)(void *, float);
    typedef void *(IRT_CALL *fn_dbl_t)(void *, double);
    typedef void *(IRT_CALL *fn_gsb_t)(void *, void *, char);
    typedef LONG *(IRT_CALL *iword_t)(const void *, int);
    typedef void **(IRT_CALL *pword_t)(const void *, int);

    fn1_t  p_sb_ctor   = (void *)GetProcAddress(h, M("??0streambuf@@IEAA@XZ", "??0streambuf@@IAE@XZ"));
    fn1_t  p_sb_dtor   = (void *)GetProcAddress(h, M("??1streambuf@@UEAA@XZ", "??1streambuf@@UAE@XZ"));
    fn1i_t p_sb_sgetc  = (void *)GetProcAddress(h, M("?sgetc@streambuf@@QEAAHXZ", "?sgetc@streambuf@@QAEHXZ"));
    fn1i_t p_sb_sbumpc = (void *)GetProcAddress(h, M("?sbumpc@streambuf@@QEAAHXZ", "?sbumpc@streambuf@@QAEHXZ"));
    fn1i_t p_sb_snextc = (void *)GetProcAddress(h, M("?snextc@streambuf@@QEAAHXZ", "?snextc@streambuf@@QAEHXZ"));
    fn3i_t p_sb_xsgetn = (void *)GetProcAddress(h, M("?xsgetn@streambuf@@UEAAHPEADH@Z", "?xsgetn@streambuf@@UAEHPADH@Z"));
    fn1_t  p_fb_ctor   = (void *)GetProcAddress(h, M("??0filebuf@@QEAA@XZ", "??0filebuf@@QAE@XZ"));
    fn1_t  p_fb_dtor   = (void *)GetProcAddress(h, M("??1filebuf@@UEAA@XZ", "??1filebuf@@UAE@XZ"));
    fn1_t  p_fb_close  = (void *)GetProcAddress(h, M("?close@filebuf@@QEAAPEAV1@XZ", "?close@filebuf@@QAEPAV1@XZ"));
    fn1_t  p_ssb_ctor  = (void *)GetProcAddress(h, M("??0strstreambuf@@QEAA@XZ", "??0strstreambuf@@QAE@XZ"));
    fn4b_t p_ssb_bctor = (void *)GetProcAddress(h, M("??0strstreambuf@@QEAA@PEADH0@Z", "??0strstreambuf@@QAE@PADH0@Z"));
    fn1_t  p_ssb_dtor  = (void *)GetProcAddress(h, M("??1strstreambuf@@UEAA@XZ", "??1strstreambuf@@UAE@XZ"));
    fn1_t  p_ios_ctor  = (void *)GetProcAddress(h, M("??0ios@@IEAA@XZ", "??0ios@@IAE@XZ"));
    fn2_t  p_ios_assign = (void *)GetProcAddress(h, M("??4ios@@IEAAAEAV0@AEBV0@@Z", "??4ios@@IAEAAV0@ABV0@@Z"));
    fn1_t  p_ios_dtor  = (void *)GetProcAddress(h, M("??1ios@@UEAA@XZ", "??1ios@@UAE@XZ"));
    iword_t p_iword    = (void *)GetProcAddress(h, M("?iword@ios@@QEBAAEAJH@Z", "?iword@ios@@QBEAAJH@Z"));
    pword_t p_pword    = (void *)GetProcAddress(h, M("?pword@ios@@QEBAAEAPEAXH@Z", "?pword@ios@@QBEAAPAXH@Z"));
    int (__cdecl *p_xalloc)(void) = (void *)GetProcAddress(h, "?xalloc@ios@@SAHXZ");
    fn3b_t p_os_ctor   = (void *)GetProcAddress(h, M("??0ostream@@QEAA@PEAVstreambuf@@@Z", "??0ostream@@QAE@PAVstreambuf@@@Z"));
    fn1_t  p_os_vdtor  = (void *)GetProcAddress(h, M("??_Dostream@@QEAAXXZ", "??_Dostream@@QAEXXZ"));
    fn_flt_t p_os_flt  = (void *)GetProcAddress(h, M("??6ostream@@QEAAAEAV0@M@Z", "??6ostream@@QAEAAV0@M@Z"));
    fn_dbl_t p_os_dbl  = (void *)GetProcAddress(h, M("??6ostream@@QEAAAEAV0@N@Z", "??6ostream@@QAEAAV0@N@Z"));
    fn3b_t p_is_ctor   = (void *)GetProcAddress(h, M("??0istream@@QEAA@PEAVstreambuf@@@Z", "??0istream@@QAE@PAVstreambuf@@@Z"));
    fn1_t  p_is_vdtor  = (void *)GetProcAddress(h, M("??_Distream@@QEAAXXZ", "??_Distream@@QAEXXZ"));
    fn_gsb_t p_is_gsb  = (void *)GetProcAddress(h, M("?get@istream@@QEAAAEAV1@AEAVstreambuf@@D@Z", "?get@istream@@QAEAAV1@AAVstreambuf@@D@Z"));
    fn2_t  p_is_rstr   = (void *)GetProcAddress(h, M("??5istream@@QEAAAEAV0@PEAD@Z", "??5istream@@QAEAAV0@PAD@Z"));
    fn2_t  p_is_rint   = (void *)GetProcAddress(h, M("??5istream@@QEAAAEAV0@AEAH@Z", "??5istream@@QAEAAV0@AAH@Z"));
    fn2_t  p_is_ruint  = (void *)GetProcAddress(h, M("??5istream@@QEAAAEAV0@AEAI@Z", "??5istream@@QAEAAV0@AAI@Z"));
    fn2_t  p_is_rsbf   = (void *)GetProcAddress(h, M("??5istream@@QEAAAEAV0@PEAVstreambuf@@@Z", "??5istream@@QAEAAV0@PAVstreambuf@@@Z"));
    void (__cdecl *p_sync)(void) = (void *)GetProcAddress(h, "?sync_with_stdio@ios@@SAXXZ");
    void *p_cin = GetProcAddress(h, "?cin@@3Vistream_withassign@@A");

    CHECK(p_sb_ctor && p_sb_sgetc && p_sb_sbumpc && p_sb_snextc && p_sb_xsgetn && p_fb_close &&
          p_ssb_ctor && p_ssb_bctor && p_ios_assign && p_iword && p_pword && p_xalloc &&
          p_os_flt && p_os_dbl && p_is_gsb && p_is_rstr && p_is_rint && p_is_ruint && p_is_rsbf && p_sync,
          "msvcirt exports");
    if (!p_sb_ctor || !p_os_flt || !p_is_rstr) { FreeLibrary(h); return; }

    /* 3a. streambuf sgetc/xsgetn/sbumpc/snextc underflow & EOF gptr++ */
    struct sb_l sb;
    const void *vt[11];
    char buf[32] = "WorstTestEver";
    p_sb_ctor(&sb);
    memcpy(vt, sb.vtable, sizeof vt);
    vt[8] = (const void *)mock_underflow;
    sb.vtable = vt;
    sb.base = sb.eback = sb.gptr = buf;
    sb.ebuf = sb.egptr = buf + 13;
    g_uf_this = &sb; g_uf_calls = 0; g_uf_eof = 0;
    CHECK(p_sb_sgetc(&sb) == 'W' && g_uf_calls == 1, "sgetc calls underflow even when gptr < egptr");
    char out[16];
    CHECK(p_sb_xsgetn(&sb, out, 5) == 5 && g_uf_calls == 2, "xsgetn calls underflow before copy");
    sb.gptr = sb.egptr; g_uf_eof = 1;
    CHECK(p_sb_sbumpc(&sb) == -1 && sb.gptr == sb.egptr + 1, "sbumpc increments gptr on EOF");
    sb.gptr = sb.egptr; g_uf_calls = 0;
    CHECK(p_sb_snextc(&sb) == -1 && sb.gptr == sb.egptr + 1 && g_uf_calls == 2, "snextc calls underflow twice & gptr++ on EOF");
    sb.vtable = (const void *const *)vt[0]; /* restore before dtor? no, vt has original dtor at [0] */
    sb.vtable = vt;
    p_sb_dtor(&sb);

    /* 3b. filebuf::close invalid fd preservation */
    struct fb_l fb;
    p_fb_ctor(&fb);
    fb.fd = 999;
    CHECK(p_fb_close(&fb) == NULL && fb.fd == 999, "filebuf::close preserves invalid fd");
    fb.fd = -1;
    p_fb_dtor(&fb);

    /* 3c. strstreambuf default increase=1 & NULL buffer end_buffer */
    struct ssb_l ssb;
    p_ssb_ctor(&ssb);
    CHECK(ssb.increase == 1, "strstreambuf default increase=%d expected 1", ssb.increase);
    p_ssb_dtor(&ssb);

    p_ssb_bctor(&ssb, NULL, 16, buf);
    CHECK(ssb.base.ebuf == (char *)(uintptr_t)16 && ssb.base.epptr == (char *)(uintptr_t)16, "strstreambuf(NULL, 16, put)");
    p_ssb_dtor(&ssb);

    p_ssb_bctor(&ssb, NULL, -1, NULL);
    CHECK(ssb.base.ebuf == (char *)(uintptr_t)-1 && ssb.base.egptr == (char *)(uintptr_t)-1, "strstreambuf(NULL, -1, NULL)");
    p_ssb_dtor(&ssb);

    /* 3d. ios_assign precision/width signed-char truncation + pword == iword addr */
    struct ios_l i1, i2;
    p_ios_ctor(&i1); p_ios_ctor(&i2);
    i2.precision = (int)0xabababab;
    i2.width = (int)0xcccccccc;
    p_ios_assign(&i1, &i2);
    CHECK(i1.precision == (signed char)0xab && i1.width == (signed char)0xcc, "ios_assign truncates prec/width to signed char");
    int xidx = p_xalloc();
    CHECK((void *)p_pword(&i1, xidx) == (void *)p_iword(&i1, xidx), "ios::pword aliases x_statebuf");
    p_ios_dtor(&i1); p_ios_dtor(&i2);

    /* 3e. ostream float/double MSVC exponent & INF/NAN */
    struct ssb_l osb;
    struct ostream_l os;
    char obuf[64];
    p_ssb_bctor(&osb, obuf, sizeof obuf, obuf);
    p_os_ctor(&os, &osb.base, TRUE);
    os.base_ios.flags = 0x0800 /* scientific */ | 0x0400 /* showpos */;
    os.base_ios.precision = 0;
    p_os_flt(&os, 20.0f);
    CHECK(osb.base.pptr - osb.base.pbase == 7 && memcmp(obuf, "+2e+001", 7) == 0, "ostream float 3-digit exp");

    osb.base.pptr = osb.base.pbase;
    os.base_ios.flags = 0; os.base_ios.precision = 6;
    p_os_flt(&os, (float)INFINITY);
    CHECK(osb.base.pptr - osb.base.pbase == 6 && memcmp(obuf, "1.#INF", 6) == 0, "ostream +INF");

    osb.base.pptr = osb.base.pbase;
    os.base_ios.precision = 4;
    p_os_flt(&os, (float)INFINITY);
    CHECK(osb.base.pptr - osb.base.pbase == 5 && memcmp(obuf, "1.#IO", 5) == 0, "ostream +INF prec=4");

    osb.base.pptr = osb.base.pbase;
    os.base_ios.precision = 6;
    p_os_flt(&os, (float)-INFINITY);
    CHECK(osb.base.pptr - osb.base.pbase == 7 && memcmp(obuf, "-1.#INF", 7) == 0, "ostream -INF");

    osb.base.pptr = osb.base.pbase;
    p_os_dbl(&os, (double)NAN);
    CHECK(osb.base.pptr - osb.base.pbase == 7 && memcmp(obuf, "1.#QNAN", 7) == 0, "ostream QNAN");
    p_os_vdtor(&os);
    p_ssb_dtor(&osb);

    /* 3f. istream get_sb, read_str, read_int, read_uint, read_streambuf */
    struct ssb_l isb, sink;
    struct istream_l is;
    char ibuf[32];
    strcpy(ibuf, "abc\xce" "def");
    p_ssb_bctor(&isb, ibuf, 7, NULL);
    p_ssb_bctor(&sink, obuf, 2, obuf);
    p_is_ctor(&is, &isb.base, TRUE);
    /* get_sb with failing sink drains to EOF and sets failbit|eofbit; delim -50 (0xce) doesn't stop */
    p_is_gsb(&is, &sink.base, (char)-50);
    CHECK(is.count == 7 && is.base_ios.state == 3, "istream::get(sb, -50) count=%d state=%d", is.count, is.base_ios.state);

    /* read_str with 0 chars read must NOT overwrite dest */
    is.base_ios.state = 0; is.base_ios.flags = 0; is.base_ios.width = 6;
    strcpy(ibuf, " a");
    isb.base.eback = isb.base.gptr = ibuf; isb.base.egptr = ibuf + 2;
    char dst[8] = "AAAAAAA";
    p_is_rstr(&is, dst);
    CHECK(strcmp(dst, "AAAAAAA") == 0 && is.base_ios.state == 2, "istream >> str 0-read preserves dst");

    /* read_int clamps without failbit */
    is.base_ios.state = 0; is.base_ios.flags = 0;
    strcpy(ibuf, "2147483648");
    isb.base.eback = isb.base.gptr = ibuf; isb.base.egptr = ibuf + 10;
    int iv = 0;
    p_is_rint(&is, &iv);
    CHECK(iv == 2147483647 && is.base_ios.state == 1, "istream >> int clamps without failbit");

    /* read_uint negative overflow wraps to 1u without failbit */
    is.base_ios.state = 0; is.base_ios.flags = 0;
    strcpy(ibuf, "-9999999999999");
    isb.base.eback = isb.base.gptr = ibuf; isb.base.egptr = ibuf + 14;
    unsigned uv = 0;
    p_is_ruint(&is, &uv);
    CHECK(uv == 1u && is.base_ios.state == 1, "istream >> uint -9999999999999 == 1u state=%d", is.base_ios.state);

    /* read_streambuf with full sink drains to EOF (gptr == egptr + 1) */
    is.base_ios.state = 0; is.base_ios.flags = 0;
    strcpy(ibuf, "abcdef");
    isb.base.eback = isb.base.gptr = ibuf; isb.base.egptr = ibuf + 6;
    sink.base.pptr = sink.base.epptr;
    p_is_rsbf(&is, &sink.base);
    CHECK(is.base_ios.state == 2 && isb.base.gptr == ibuf + 7, "istream >> sb drains on full sink");

    p_is_vdtor(&is);
    p_ssb_dtor(&isb);
    p_ssb_dtor(&sink);

    /* 3g. ios::sync_with_stdio leaves cin.tie == NULL */
    p_sync();
    if (p_cin) {
        const int *vb = *(const int *const *)p_cin;
        struct ios_l *cin_ios = (struct ios_l *)((char *)p_cin + vb[1]);
        CHECK(cin_ios->tie == NULL, "sync_with_stdio sets cin.tie == NULL");
    }

    FreeLibrary(h);
}

int main(void)
{
    test_wintypes();
    test_dinput();
    test_msvcirt();
    printf("wave_1371_conf_msvcirt_com: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1371_CONF_MSVCIRT_COM OK\n");
    return g_fail ? 1 : 0;
}
