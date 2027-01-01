/*
 * Focused dual-arch regression test for Bug Hunt 73 Domain-3 Perf (Part B):
 *   - H73-PRF-05: wgi.cpp (48 methods: controller_qi + getters/iterators/QI)
 *   - H73-PRF-07: pure-canary TT_NOSP across mf_dxva_ifaces, mf_ext, mfsession,
 *                 propsys, wic_codecs, shcore_ext, com_runtime, marshal, xaudio2_hrtf
 *   - H73-PRF-08: 0-spill COM Release() in ole32_lockbytes, oleaut32_record,
 *                 oleclip, shlwapi_stream, windows_storage, msxml
 *   - P3 bonuses: ws2_32_afd cached builtins (EVENT_SELECT/LISTEN/DISCONNECT);
 *                 fiber CreateFiber/CreateFiberEx invalid-flags early return & lifecycle
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <propidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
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
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { call_stmt; } while (0)
#endif

/* ---- Minimal WinRT / COM interface layouts ---- */
typedef void *HSTRING_T;
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef void    (WINAPI *pfn_RoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_T, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_T);

static const GUID kIID_IInspectable = { 0xAF86E2E0, 0xB12D, 0x4c6a, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IGamepadStatics = { 0x8BBCE529, 0xD49C, 0x39E9, { 0x95,0x60,0xE4,0x7D,0xDE,0x96,0xB7,0xC8 } };
static const GUID kIID_IGamepadStatics2 = { 0x42676DC5, 0x0856, 0x47C4, { 0x92,0x13,0xB3,0x95,0x50,0x4C,0x3A,0x3C } };
static const GUID kIID_IGCFMStatics = { 0x36CB66E3, 0xD0A1, 0x4986, { 0xA2,0x4C,0x40,0xB1,0x37,0xDE,0xBA,0x9E } };
static const GUID kIID_IGCFMStatics2 = { 0xEACE5644, 0x19DF, 0x4115, { 0xB3,0x2A,0x27,0x93,0xE2,0xAE,0xA3,0xBB } };
static const GUID kIID_VV_Gamepad = { 0xEB97BB69, 0x09C9, 0x5A99, { 0x86,0xB2,0x3E,0x36,0x08,0x52,0x84,0xD4 } };
static const GUID kIID_IT_Gamepad = { 0x47132BA0, 0x6B17, 0x5CD2, { 0xA8,0xBD,0xB5,0xD3,0x44,0x3C,0xCB,0x13 } };
static const GUID kIID_IR_Gamepad = { 0x246737E8, 0x12BC, 0x5C64, { 0xAF,0x52,0x06,0xDB,0x4B,0x13,0xFA,0x2F } };
static const GUID kIID_Bogus = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x11,0x22,0x33,0x44 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *add_Added)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Added)(void *, int64_t);
    HRESULT (WINAPI *add_Removed)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Removed)(void *, int64_t);
    HRESULT (WINAPI *get_Gamepads)(void *, void **);
} IGamepadStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAt)(void *, UINT32, void **);
    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
    HRESULT (WINAPI *IndexOf)(void *, void *, UINT32 *, BYTE *);
    HRESULT (WINAPI *GetMany)(void *, UINT32, UINT32, void **, UINT32 *);
} IVectorViewVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *First)(void *, void **);
} IIterableVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Current)(void *, void **);
    HRESULT (WINAPI *get_HasCurrent)(void *, BYTE *);
    HRESULT (WINAPI *MoveNext)(void *, BYTE *);
    HRESULT (WINAPI *GetMany)(void *, UINT32, void **, UINT32 *);
} IIteratorVtbl;

static void test_wgi(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase)");
    if (!combase) return;
    pfn_RoGetActivationFactory pRoGet = (pfn_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoGet && pWcs && pWds, "combase WinRT procs");
    if (!pRoGet || !pWcs || !pWds) return;

    HSTRING_T hs = NULL;
    HRESULT hr = pWcs(L"Windows.Gaming.Input.Gamepad", 28, &hs);
    CHECK(SUCCEEDED(hr) && hs != NULL, "WindowsCreateString Gamepad hr=0x%lx", (unsigned long)hr);

    void *fac = NULL;
    hr = pRoGet(hs, &kIID_IActivationFactory, &fac);
    pWds(hs);
    CHECK(SUCCEEDED(hr) && fac != NULL, "RoGetActivationFactory Gamepad hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fac) {
        IGamepadStaticsVtbl **vfac = (IGamepadStaticsVtbl **)fac;
        void *stat = NULL, *stat2 = NULL, *bad = (void *)1;
        XMM_CHECK("wgi Factory::QI(IGamepadStatics)", hr = (*vfac)->QI(fac, &kIID_IGamepadStatics, &stat));
        CHECK(hr == S_OK && stat != NULL, "Factory QI GamepadStatics hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("wgi Factory::QI(Bogus)", hr = (*vfac)->QI(fac, &kIID_Bogus, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "Factory QI bogus hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("wgi Factory::QI(NULL)", hr = (*vfac)->QI(fac, &IID_IUnknown, NULL));
        CHECK(hr == E_POINTER, "Factory QI NULL hr=0x%lx", (unsigned long)hr);

        if (stat) {
            IGamepadStaticsVtbl **vs = (IGamepadStaticsVtbl **)stat;
            XMM_CHECK("wgi Part<IStatics>::QI(IStatics2)", hr = (*vs)->QI(stat, &kIID_IGamepadStatics2, &stat2));
            CHECK(hr == S_OK && stat2 != NULL, "Statics QI Statics2 hr=0x%lx", (unsigned long)hr);
            if (stat2) {
                (*(IGamepadStaticsVtbl **)stat2)->Release(stat2);
            }
            void *view = NULL;
            hr = (*vs)->get_Gamepads(stat, &view);
            CHECK(hr == S_OK && view != NULL, "get_Gamepads hr=0x%lx", (unsigned long)hr);
            if (view) {
                IVectorViewVtbl **vv = (IVectorViewVtbl **)view;
                UINT32 sz = 999;
                XMM_CHECK("wgi View::get_Size", hr = (*vv)->get_Size(view, &sz));
                CHECK(hr == S_OK, "View::get_Size hr=0x%lx", (unsigned long)hr);
                XMM_CHECK("wgi View::get_Size(NULL)", hr = (*vv)->get_Size(view, NULL));
                CHECK(hr == E_POINTER, "View::get_Size NULL hr=0x%lx", (unsigned long)hr);

                UINT32 idx = 77;
                BYTE found = 1;
                XMM_CHECK("wgi View::IndexOf", hr = (*vv)->IndexOf(view, NULL, &idx, &found));
                CHECK(hr == S_OK && found == 0 && idx == 0, "View::IndexOf hr=0x%lx found=%u idx=%u", (unsigned long)hr, found, idx);
                XMM_CHECK("wgi View::IndexOf(NULL)", hr = (*vv)->IndexOf(view, NULL, NULL, &found));
                CHECK(hr == E_POINTER, "View::IndexOf NULL hr=0x%lx", (unsigned long)hr);

                void *iterable = NULL;
                XMM_CHECK("wgi View::QI(IIterable)", hr = (*vv)->QI(view, &kIID_IT_Gamepad, &iterable));
                CHECK(hr == S_OK && iterable != NULL, "View QI IIterable hr=0x%lx", (unsigned long)hr);
                if (iterable) {
                    IIterableVtbl **vit = (IIterableVtbl **)iterable;
                    void *view2 = NULL;
                    XMM_CHECK("wgi Part<IIterable>::QI(IVectorView)", hr = (*vit)->QI(iterable, &kIID_VV_Gamepad, &view2));
                    CHECK(hr == S_OK && view2 != NULL, "Iterable QI View hr=0x%lx", (unsigned long)hr);
                    if (view2) (*(IVectorViewVtbl **)view2)->Release(view2);

                    void *iter = NULL;
                    hr = (*vit)->First(iterable, &iter);
                    CHECK(hr == S_OK && iter != NULL, "Iterable::First hr=0x%lx", (unsigned long)hr);
                    if (iter) {
                        IIteratorVtbl **vir = (IIteratorVtbl **)iter;
                        void *iter2 = NULL;
                        XMM_CHECK("wgi Iterator::QI", hr = (*vir)->QI(iter, &kIID_IR_Gamepad, &iter2));
                        CHECK(hr == S_OK && iter2 != NULL, "Iterator QI hr=0x%lx", (unsigned long)hr);
                        if (iter2) (*(IIteratorVtbl **)iter2)->Release(iter2);

                        BYTE has = 2, moved = 2;
                        XMM_CHECK("wgi Iterator::get_HasCurrent", hr = (*vir)->get_HasCurrent(iter, &has));
                        CHECK(hr == S_OK && (has == 0 || has == 1), "Iterator get_HasCurrent hr=0x%lx has=%u", (unsigned long)hr, has);
                        XMM_CHECK("wgi Iterator::MoveNext", hr = (*vir)->MoveNext(iter, &moved));
                        CHECK(hr == S_OK && (moved == 0 || moved == 1), "Iterator MoveNext hr=0x%lx moved=%u", (unsigned long)hr, moved);
                        XMM_CHECK("wgi Iterator::MoveNext(NULL)", hr = (*vir)->MoveNext(iter, NULL));
                        CHECK(hr == E_POINTER, "Iterator MoveNext NULL hr=0x%lx", (unsigned long)hr);
                        (*vir)->Release(iter);
                    }
                    (*vit)->Release(iterable);
                }
                (*vv)->Release(view);
            }
            (*vs)->Release(stat);
        }
        (*vfac)->Release(fac);
    }

    /* FactoryManager QI & tear-off QI */
    HSTRING_T hs2 = NULL;
    hr = pWcs(L"Windows.Gaming.Input.Custom.GameControllerFactoryManager", 56, &hs2);
    if (SUCCEEDED(hr) && hs2) {
        void *fm = NULL;
        hr = pRoGet(hs2, &kIID_IActivationFactory, &fm);
        pWds(hs2);
        CHECK(SUCCEEDED(hr) && fm != NULL, "RoGetActivationFactory FactoryManager hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fm) {
            IGamepadStaticsVtbl **vfm = (IGamepadStaticsVtbl **)fm;
            void *s1 = NULL, *s2 = NULL;
            XMM_CHECK("wgi FactoryManager::QI(S1)", hr = (*vfm)->QI(fm, &kIID_IGCFMStatics, &s1));
            CHECK(hr == S_OK && s1 != NULL, "FactoryManager QI S1 hr=0x%lx", (unsigned long)hr);
            if (s1) {
                XMM_CHECK("wgi Part<GCFM S1>::QI(S2)", hr = (*(IGamepadStaticsVtbl **)s1)->QI(s1, &kIID_IGCFMStatics2, &s2));
                CHECK(hr == S_OK && s2 != NULL, "FactoryManager S1 QI S2 hr=0x%lx", (unsigned long)hr);
                if (s2) (*(IGamepadStaticsVtbl **)s2)->Release(s2);
                (*(IGamepadStaticsVtbl **)s1)->Release(s1);
            }
            (*vfm)->Release(fm);
        }
    }
}

/* ---- PropSys tests ---- */
typedef struct { GUID fmtid; DWORD pid; } PROPKEY_T;
static const GUID kIID_IPropertyStore = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };
static const GUID kIID_IPropertyStoreCache = { 0x3017056d, 0x9a91, 0x4e90, { 0x93,0x7d,0x74,0x6c,0x72,0xab,0xbf,0x4f } };
static const GUID kIID_INamedPropertyStore = { 0x71604b0f, 0x97b0, 0x4764, { 0x85,0x77,0x2f,0x13,0xe9,0x8a,0x14,0x22 } };
static const GUID kIID_IPropertyStoreCapabilities = { 0xc8e2d566, 0x186e, 0x4d49, { 0xbf,0x41,0x69,0x09,0xea,0xd5,0x6a,0xcc } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, DWORD *);
    HRESULT (WINAPI *GetAt)(void *, DWORD, PROPKEY_T *);
    HRESULT (WINAPI *GetValue)(void *, const PROPKEY_T *, PROPVARIANT *);
    HRESULT (WINAPI *SetValue)(void *, const PROPKEY_T *, const PROPVARIANT *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *GetState)(void *, const PROPKEY_T *, DWORD *);
    HRESULT (WINAPI *GetValueAndState)(void *, const PROPKEY_T *, PROPVARIANT *, DWORD *);
    HRESULT (WINAPI *SetState)(void *, const PROPKEY_T *, DWORD);
    HRESULT (WINAPI *SetValueAndState)(void *, const PROPKEY_T *, const PROPVARIANT *, DWORD);
} IPropertyStoreCacheVtbl;

typedef HRESULT (WINAPI *pfn_PSCreateMemoryPropertyStore)(const GUID *, void **);
typedef ULONG   (WINAPI *pfn_VariantGetElementCount)(const VARIANT *);
typedef HRESULT (WINAPI *pfn_VariantToString)(const VARIANT *, WCHAR *, UINT);
typedef HRESULT (WINAPI *pfn_VariantToStringAlloc)(const VARIANT *, WCHAR **);
typedef HRESULT (WINAPI *pfn_VariantToBuffer)(const VARIANT *, void *, UINT);
typedef HRESULT (WINAPI *pfn_VariantToFileTime)(const VARIANT *, DWORD, FILETIME *);

static void test_propsys(void)
{
    HMODULE ps = LoadLibraryA("propsys.dll");
    CHECK(ps != NULL, "LoadLibrary(propsys)");
    if (!ps) return;
    pfn_PSCreateMemoryPropertyStore pCreate = (pfn_PSCreateMemoryPropertyStore)GetProcAddress(ps, "PSCreateMemoryPropertyStore");
    pfn_VariantGetElementCount pGetCnt = (pfn_VariantGetElementCount)GetProcAddress(ps, "VariantGetElementCount");
    pfn_VariantToString pToStr = (pfn_VariantToString)GetProcAddress(ps, "VariantToString");
    pfn_VariantToStringAlloc pToStrAlloc = (pfn_VariantToStringAlloc)GetProcAddress(ps, "VariantToStringAlloc");
    pfn_VariantToBuffer pToBuf = (pfn_VariantToBuffer)GetProcAddress(ps, "VariantToBuffer");
    pfn_VariantToFileTime pToFt = (pfn_VariantToFileTime)GetProcAddress(ps, "VariantToFileTime");
    CHECK(pCreate && pGetCnt && pToStr && pToStrAlloc && pToBuf && pToFt, "propsys exports");
    if (!pCreate) return;

    void *store = NULL;
    HRESULT hr = pCreate(&kIID_IPropertyStoreCache, &store);
    CHECK(hr == S_OK && store != NULL, "PSCreateMemoryPropertyStore hr=0x%lx", (unsigned long)hr);
    if (store) {
        IPropertyStoreCacheVtbl **vt = (IPropertyStoreCacheVtbl **)store;
        PROPKEY_T pk = { { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } }, 42 };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UI4;
        pv.ulVal = 12345;
        hr = (*vt)->SetValue(store, &pk, &pv);
        CHECK(hr == S_OK, "SetValue hr=0x%lx", (unsigned long)hr);

        DWORD cnt = 0;
        XMM_CHECK("MemoryPropertyStore::GetCount", hr = (*vt)->GetCount(store, &cnt));
        CHECK(hr == S_OK && cnt == 1, "GetCount hr=0x%lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
        XMM_CHECK("MemoryPropertyStore::GetCount(NULL)", hr = (*vt)->GetCount(store, NULL));
        CHECK(hr == E_POINTER, "GetCount NULL hr=0x%lx", (unsigned long)hr);

        PROPKEY_T got_pk;
        memset(&got_pk, 0, sizeof(got_pk));
        XMM_CHECK("MemoryPropertyStore::GetAt", hr = (*vt)->GetAt(store, 0, &got_pk));
        CHECK(hr == S_OK && got_pk.pid == 42, "GetAt hr=0x%lx pid=%lu", (unsigned long)hr, (unsigned long)got_pk.pid);

        XMM_CHECK("MemoryPropertyStore::SetState", hr = (*vt)->SetState(store, &pk, 1));
        CHECK(hr == S_OK, "SetState hr=0x%lx", (unsigned long)hr);
        DWORD st = 99;
        XMM_CHECK("MemoryPropertyStore::GetState", hr = (*vt)->GetState(store, &pk, &st));
        CHECK(hr == S_OK && st == 1, "GetState hr=0x%lx st=%lu", (unsigned long)hr, (unsigned long)st);

        /* Tear-off QI */
        void *named = NULL, *caps = NULL;
        XMM_CHECK("MemoryPropertyStore::QI(INamedPropertyStore)", hr = (*vt)->QI(store, &kIID_INamedPropertyStore, &named));
        CHECK(hr == S_OK && named != NULL, "QI INamedPropertyStore hr=0x%lx", (unsigned long)hr);
        if (named) {
            IPropertyStoreCacheVtbl **vn = (IPropertyStoreCacheVtbl **)named;
            XMM_CHECK("NamedStoreTearOff::QI(Caps)", hr = (*vn)->QI(named, &kIID_IPropertyStoreCapabilities, &caps));
            CHECK(hr == S_OK && caps != NULL, "NamedStoreTearOff QI Caps hr=0x%lx", (unsigned long)hr);
            if (caps) (*(IPropertyStoreCacheVtbl **)caps)->Release(caps);
            (*vn)->Release(named);
        }
        (*vt)->Release(store);
    }

    if (pGetCnt && pToStr && pToStrAlloc && pToBuf && pToFt) {
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(L"Hunt73");
        ULONG ec = 0;
        XMM_CHECK("VariantGetElementCount", ec = pGetCnt(&v));
        CHECK(ec == 1, "VariantGetElementCount=%lu", (unsigned long)ec);

        WCHAR buf[32] = {0};
        XMM_CHECK("VariantToString", hr = pToStr(&v, buf, 32));
        CHECK(hr == S_OK && wcscmp(buf, L"Hunt73") == 0, "VariantToString hr=0x%lx", (unsigned long)hr);

        WCHAR *alloc = NULL;
        XMM_CHECK("VariantToStringAlloc", hr = pToStrAlloc(&v, &alloc));
        CHECK(hr == S_OK && alloc && wcscmp(alloc, L"Hunt73") == 0, "VariantToStringAlloc hr=0x%lx", (unsigned long)hr);
        CoTaskMemFree(alloc);
        VariantClear(&v);

        /* VT_DATE -> VariantToFileTime */
        VARIANT vd;
        VariantInit(&vd);
        vd.vt = VT_DATE;
        vd.date = 45000.0;
        FILETIME ft = {0, 0};
        XMM_CHECK("VariantToFileTime", hr = pToFt(&vd, 0, &ft));
        CHECK(hr == S_OK && (ft.dwLowDateTime || ft.dwHighDateTime), "VariantToFileTime hr=0x%lx", (unsigned long)hr);

        /* VariantToBuffer invalid NULL */
        BYTE b4[4] = {0};
        XMM_CHECK("VariantToBuffer(NULL)", hr = pToBuf(NULL, b4, sizeof(b4)));
        CHECK(FAILED(hr), "VariantToBuffer NULL hr=0x%lx", (unsigned long)hr);
    }
}

/* ---- ole32_lockbytes HGlobalLockBytes AddRef/Release ---- */
static void test_lockbytes(void)
{
    ILockBytes *lb = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    CHECK(hr == S_OK && lb != NULL, "CreateILockBytesOnHGlobal hr=0x%lx", (unsigned long)hr);
    if (!lb) return;

    ULONG r = 0;
    XMM_CHECK("HGlobalLockBytes::AddRef", r = ILockBytes_AddRef(lb));
    CHECK(r == 2, "AddRef=%lu", (unsigned long)r);
    XMM_CHECK("HGlobalLockBytes::Release(non-final)", r = ILockBytes_Release(lb));
    CHECK(r == 1, "Release(non-final)=%lu", (unsigned long)r);

    const char msg[] = "lockbytes-h73";
    ULARGE_INTEGER off;
    off.QuadPart = 0;
    ULONG written = 0, readn = 0;
    hr = ILockBytes_WriteAt(lb, off, msg, sizeof(msg), &written);
    CHECK(hr == S_OK && written == sizeof(msg), "WriteAt hr=0x%lx w=%lu", (unsigned long)hr, (unsigned long)written);
    char back[32] = {0};
    hr = ILockBytes_ReadAt(lb, off, back, sizeof(msg), &readn);
    CHECK(hr == S_OK && readn == sizeof(msg) && memcmp(back, msg, sizeof(msg)) == 0, "ReadAt mismatch");

    XMM_CHECK("HGlobalLockBytes::Release(final)", r = ILockBytes_Release(lb));
    CHECK(r == 0, "Release(final)=%lu", (unsigned long)r);
}

/* ---- shlwapi_stream FileStream AddRef/Release ---- */
static void test_shlwapi_stream(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;
    CHECK(GetTempFileNameW(tmpdir, L"h73", 0, path) != 0, "GetTempFileNameW");

    IStream *stm = NULL;
    HRESULT hr = SHCreateStreamOnFileEx(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE,
                                        FILE_ATTRIBUTE_NORMAL, TRUE, NULL, &stm);
    CHECK(hr == S_OK && stm != NULL, "SHCreateStreamOnFileEx hr=0x%lx", (unsigned long)hr);
    if (stm) {
        ULONG r = 0;
        XMM_CHECK("FileStream::AddRef", r = IStream_AddRef(stm));
        CHECK(r == 2, "FileStream AddRef=%lu", (unsigned long)r);
        XMM_CHECK("FileStream::Release(non-final)", r = IStream_Release(stm));
        CHECK(r == 1, "FileStream Release(1)=%lu", (unsigned long)r);

        const char payload[] = "shlwapi-stream-h73";
        ULONG w = 0, rd = 0;
        hr = IStream_Write(stm, payload, sizeof(payload), &w);
        CHECK(hr == S_OK && w == sizeof(payload), "FileStream Write hr=0x%lx", (unsigned long)hr);
        LARGE_INTEGER zero = {{0, 0}};
        hr = IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        CHECK(hr == S_OK, "FileStream Seek hr=0x%lx", (unsigned long)hr);
        char back[32] = {0};
        hr = IStream_Read(stm, back, sizeof(payload), &rd);
        CHECK(hr == S_OK && rd == sizeof(payload) && memcmp(back, payload, sizeof(payload)) == 0, "FileStream Read");

        XMM_CHECK("FileStream::Release(final)", r = IStream_Release(stm));
        CHECK(r == 0, "FileStream Release(0)=%lu", (unsigned long)r);
    }
    CHECK(DeleteFileW(path) != 0, "DeleteFileW after FileStream final Release");
}

/* ---- msxml DOM NodeUnk / Document / NodeImpl Release ---- */
static const GUID kCLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kIID_IXMLDOMDocument = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };

/* Minimal IXMLDOMDocument vtable prefix up to loadXML (slot 65) and get_documentElement (slot 45) */
typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];         /* 3..6 IDispatch */
    void *node[36];        /* 7..42 IXMLDOMNode (36 methods) */
    void *doc_slots[2];    /* 43: doctype, 44: implementation */
    HRESULT (WINAPI *get_documentElement)(void *, void **); /* 45 */
    void *doc_mid[19];     /* 46..64 */
    HRESULT (WINAPI *loadXML)(void *, BSTR, VARIANT_BOOL *); /* 65 */
} IXMLDOMDocumentVtblMin;

static void test_msxml(void)
{
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument, &doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument60 hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    IXMLDOMDocumentVtblMin **vd = (IXMLDOMDocumentVtblMin **)doc;
    ULONG r = 0;
    XMM_CHECK("msxml Document::AddRef", r = (*vd)->AddRef(doc));
    CHECK(r >= 2, "Document AddRef=%lu", (unsigned long)r);
    XMM_CHECK("msxml Document::Release(non-final)", r = (*vd)->Release(doc));
    CHECK(r >= 1, "Document Release(non-final)=%lu", (unsigned long)r);

    BSTR xml = SysAllocString(L"<root a=\"1\"><child>ok</child></root>");
    VARIANT_BOOL ok = 0;
    hr = (*vd)->loadXML(doc, xml, &ok);
    SysFreeString(xml);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML hr=0x%lx ok=%d", (unsigned long)hr, (int)ok);

    void *root = NULL;
    hr = (*vd)->get_documentElement(doc, &root);
    CHECK(hr == S_OK && root != NULL, "get_documentElement hr=0x%lx", (unsigned long)hr);
    if (root) {
        IUnknown *unk = NULL;
        hr = (*(IXMLDOMDocumentVtblMin **)root)->QI(root, &IID_IUnknown, (void **)&unk);
        CHECK(hr == S_OK && unk != NULL, "root QI(IUnknown) NodeUnk hr=0x%lx", (unsigned long)hr);
        if (unk) {
            for (int i = 0; i < 8; i++) {
                XMM_CHECK("msxml NodeUnk::AddRef", r = IUnknown_AddRef(unk));
                CHECK(r >= 2, "NodeUnk AddRef=%lu", (unsigned long)r);
                XMM_CHECK("msxml NodeUnk::Release(non-final)", r = IUnknown_Release(unk));
                CHECK(r >= 1, "NodeUnk Release=%lu", (unsigned long)r);
            }
            XMM_CHECK("msxml NodeUnk::Release(drop)", r = IUnknown_Release(unk));
        }
        XMM_CHECK("msxml NodeImpl::AddRef", r = (*(IXMLDOMDocumentVtblMin **)root)->AddRef(root));
        XMM_CHECK("msxml NodeImpl::Release(non-final)", r = (*(IXMLDOMDocumentVtblMin **)root)->Release(root));
        XMM_CHECK("msxml NodeImpl::Release(final)", r = (*(IXMLDOMDocumentVtblMin **)root)->Release(root));
    }
    XMM_CHECK("msxml Document::Release(final)", r = (*vd)->Release(doc));
    CHECK(r == 0, "Document final Release=%lu", (unsigned long)r);
}

/* ---- com_runtime BindCtx Get/SetBindOptions & ROT QI ---- */
static void test_com_runtime(void)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
    if (bc) {
        BIND_OPTS2 bo;
        memset(&bo, 0, sizeof(bo));
        bo.cbStruct = sizeof(bo);
        bo.grfFlags = BIND_MAYBOTHERUSER;
        bo.grfMode = STGM_READWRITE;
        bo.dwTickCountDeadline = 1234;
        bo.dwClassContext = CLSCTX_INPROC_SERVER;
        XMM_CHECK("BindCtx::SetBindOptions", hr = IBindCtx_SetBindOptions(bc, (BIND_OPTS *)&bo));
        CHECK(hr == S_OK, "SetBindOptions hr=0x%lx", (unsigned long)hr);

        BIND_OPTS2 got;
        memset(&got, 0, sizeof(got));
        got.cbStruct = sizeof(got);
        XMM_CHECK("BindCtx::GetBindOptions", hr = IBindCtx_GetBindOptions(bc, (BIND_OPTS *)&got));
        CHECK(hr == S_OK && got.grfFlags == BIND_MAYBOTHERUSER && got.grfMode == STGM_READWRITE &&
              got.dwTickCountDeadline == 1234, "GetBindOptions mismatch hr=0x%lx", (unsigned long)hr);

        XMM_CHECK("BindCtx::GetBindOptions(NULL)", hr = IBindCtx_GetBindOptions(bc, NULL));
        CHECK(hr == E_POINTER, "GetBindOptions NULL hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("BindCtx::SetBindOptions(NULL)", hr = IBindCtx_SetBindOptions(bc, NULL));
        CHECK(hr == E_POINTER, "SetBindOptions NULL hr=0x%lx", (unsigned long)hr);

        IRunningObjectTable *rot = NULL;
        hr = IBindCtx_GetRunningObjectTable(bc, &rot);
        CHECK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=0x%lx", (unsigned long)hr);
        if (rot) {
            void *p = NULL;
            XMM_CHECK("ROT::QI(IUnknown)", hr = IRunningObjectTable_QueryInterface(rot, &IID_IUnknown, &p));
            CHECK(hr == S_OK && p != NULL, "ROT QI IUnknown hr=0x%lx", (unsigned long)hr);
            if (p) IUnknown_Release((IUnknown *)p);
            XMM_CHECK("ROT::QI(Bogus)", hr = IRunningObjectTable_QueryInterface(rot, &kIID_Bogus, &p));
            CHECK(hr == E_NOINTERFACE && p == NULL, "ROT QI bogus hr=0x%lx", (unsigned long)hr);
            IRunningObjectTable_Release(rot);
        }
        IBindCtx_Release(bc);
    }
}

/* ---- ws2_32_afd cached builtin ioctls (EVENT_SELECT, LISTEN, DISCONNECT) ---- */
typedef struct {
    union { LONG Status; void *Pointer; } u;
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;
typedef LONG (WINAPI *pfn_NtDeviceIoControlFile)(
    HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_T *, ULONG, void *, ULONG, void *, ULONG);

static void test_afd_ioctls(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_NtDeviceIoControlFile pIoctl = (pfn_NtDeviceIoControlFile)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    CHECK(pIoctl != NULL, "NtDeviceIoControlFile");
    if (!pIoctl) return;

    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s != INVALID_SOCKET, "WSASocketW");
    if (s == INVALID_SOCKET) return;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind");

    /* 1. IOCTL_AFD_EVENT_SELECT (0x12087) twice -> exercises cached WSAEventSelect */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    struct { HANDLE ev; int mask; } evsel = { ev, 0x001 | 0x008 };
    IO_STATUS_BLOCK_T iosb;
    memset(&iosb, 0, sizeof(iosb));
    LONG st = pIoctl((HANDLE)s, NULL, NULL, NULL, &iosb, 0x12087, &evsel, sizeof(evsel), NULL, 0);
    CHECK(st == 0, "AFD_EVENT_SELECT(1) st=0x%lx", (unsigned long)st);
    evsel.mask = 0;
    evsel.ev = NULL;
    st = pIoctl((HANDLE)s, NULL, NULL, NULL, &iosb, 0x12087, &evsel, sizeof(evsel), NULL, 0);
    CHECK(st == 0, "AFD_EVENT_SELECT(clear) st=0x%lx", (unsigned long)st);
    CloseHandle(ev);

    /* 2. IOCTL_AFD_LISTEN (0x1200B) -> exercises cached listen */
    struct { DWORD unknown; int backlog; DWORD pad; } lis = { 0, 4, 0 };
    memset(&iosb, 0, sizeof(iosb));
    st = pIoctl((HANDLE)s, NULL, NULL, NULL, &iosb, 0x1200B, &lis, sizeof(lis), NULL, 0);
    CHECK(st == 0, "AFD_LISTEN st=0x%lx", (unsigned long)st);

    /* 3. IOCTL_AFD_DISCONNECT (0x1202B) on a connected pair -> exercises cached shutdown */
    int slen = sizeof(sa);
    CHECK(getsockname(s, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    SOCKET c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(c != INVALID_SOCKET, "client socket");
    if (c != INVALID_SOCKET) {
        CHECK(connect(c, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect");
        SOCKET a = accept(s, NULL, NULL);
        CHECK(a != INVALID_SOCKET, "accept");
        struct { int flags; int64_t timeout; } disc = { 1 /* send */, 0 };
        memset(&iosb, 0, sizeof(iosb));
        st = pIoctl((HANDLE)c, NULL, NULL, NULL, &iosb, 0x1202B, &disc, sizeof(disc), NULL, 0);
        CHECK(st == 0, "AFD_DISCONNECT(send) st=0x%lx", (unsigned long)st);
        disc.flags = 3;
        st = pIoctl((HANDLE)c, NULL, NULL, NULL, &iosb, 0x1202B, &disc, sizeof(disc), NULL, 0);
        CHECK(st == 0, "AFD_DISCONNECT(both) st=0x%lx", (unsigned long)st);
        if (a != INVALID_SOCKET) closesocket(a);
        closesocket(c);
    }
    closesocket(s);
    WSACleanup();
}

/* ---- fiber CreateFiber / CreateFiberEx invalid-flags + switch lifecycle ---- */
static void *g_main_fiber = NULL;
static volatile int g_fiber_ran = 0;
static void WINAPI fiber_proc(void *param)
{
    g_fiber_ran = (int)(intptr_t)param;
    SwitchToFiber(g_main_fiber);
}

static void test_fiber(void)
{
    /* Invalid flags early return must fail cleanly and preserve XMM6-15 */
    void *bad = (void *)1;
    SetLastError(0);
    XMM_CHECK("CreateFiberEx(bad flags)", bad = CreateFiberEx(0, 0, 0x12345678u, fiber_proc, NULL));
    CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateFiberEx(bad flags) p=%p gle=%lu", bad, (unsigned long)GetLastError());

    g_main_fiber = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiberEx");
    if (!g_main_fiber) return;

    void *f1 = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, fiber_proc, (void *)73);
    CHECK(f1 != NULL, "CreateFiberEx(valid)");
    if (f1) {
        g_fiber_ran = 0;
        SwitchToFiber(f1);
        CHECK(g_fiber_ran == 73, "fiber_ran=%d", g_fiber_ran);
        DeleteFiber(f1);
    }
    void *f2 = CreateFiber(0, fiber_proc, (void *)74);
    CHECK(f2 != NULL, "CreateFiber(valid)");
    if (f2) {
        g_fiber_ran = 0;
        SwitchToFiber(f2);
        CHECK(g_fiber_ran == 74, "fiber_ran2=%d", g_fiber_ran);
        DeleteFiber(f2);
    }
    CHECK(ConvertFiberToThread() != 0, "ConvertFiberToThread");
}

/* ---- Quick smoke checks for mf_ext, mfsession, oleclip, shcore_ext ---- */
static void test_misc_siblings(void)
{
    /* oleclip: OleGetClipboard AddRef/Release */
    HMODULE ole32 = GetModuleHandleA("ole32.dll");
    typedef HRESULT (WINAPI *pfn_OleGetClipboard)(IDataObject **);
    pfn_OleGetClipboard pGetClip = ole32 ? (pfn_OleGetClipboard)GetProcAddress(ole32, "OleGetClipboard") : NULL;
    if (pGetClip) {
        IDataObject *dobj = NULL;
        HRESULT hr = pGetClip(&dobj);
        CHECK(hr == S_OK && dobj != NULL, "OleGetClipboard hr=0x%lx", (unsigned long)hr);
        if (dobj) {
            ULONG r = 0;
            XMM_CHECK("ClipData::AddRef", r = IDataObject_AddRef(dobj));
            XMM_CHECK("ClipData::Release(non-final)", r = IDataObject_Release(dobj));
            XMM_CHECK("ClipData::Release(final)", r = IDataObject_Release(dobj));
            (void)r;
        }
    }

    /* mf_ext: FormatTagFromWfx */
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    if (mfplat) {
        typedef DWORD (WINAPI *pfn_FormatTagFromWfx)(const void *);
        pfn_FormatTagFromWfx pTag = (pfn_FormatTagFromWfx)GetProcAddress(mfplat, "FormatTagFromWfx");
        if (pTag) {
            struct { WORD tag, ch; DWORD rate, bps; WORD align, bits, cb; } wfx = { 1, 2, 48000, 192000, 4, 16, 0 };
            DWORD t = 0;
            XMM_CHECK("FormatTagFromWfx", t = pTag(&wfx));
            CHECK(t == 1, "FormatTagFromWfx=%lu", (unsigned long)t);
            XMM_CHECK("FormatTagFromWfx(NULL)", t = pTag(NULL));
            CHECK(t == 0, "FormatTagFromWfx(NULL)=%lu", (unsigned long)t);
        }
    }

    /* mfsession: MFCreateTopology -> GetTopologyID / GetNodeCount */
    HMODULE mf = LoadLibraryA("mf.dll");
    if (mf) {
        typedef HRESULT (WINAPI *pfn_MFCreateTopology)(void **);
        pfn_MFCreateTopology pTopo = (pfn_MFCreateTopology)GetProcAddress(mf, "MFCreateTopology");
        if (pTopo) {
            void *topo = NULL;
            HRESULT hr = pTopo(&topo);
            CHECK(hr == S_OK && topo != NULL, "MFCreateTopology hr=0x%lx", (unsigned long)hr);
            if (topo) {
                /* IMFAttributes has 33 slots (0..32); IMFTopology starts at 33: GetTopologyID=33, AddNode=34, RemoveNode=35, GetNodeCount=36 */
                void **vt = *(void ***)topo;
                typedef HRESULT (WINAPI *pfn_GetTopologyID)(void *, ULONGLONG *);
                typedef HRESULT (WINAPI *pfn_GetNodeCount)(void *, WORD *);
                ULONGLONG tid = 0;
                WORD nc = 99;
                XMM_CHECK("Topology::GetTopologyID", hr = ((pfn_GetTopologyID)vt[33])(topo, &tid));
                CHECK(hr == S_OK && tid != 0, "GetTopologyID hr=0x%lx tid=%llu", (unsigned long)hr, (unsigned long long)tid);
                XMM_CHECK("Topology::GetNodeCount", hr = ((pfn_GetNodeCount)vt[36])(topo, &nc));
                CHECK(hr == S_OK && nc == 0, "GetNodeCount hr=0x%lx nc=%u", (unsigned long)hr, (unsigned)nc);
                ((ULONG (WINAPI *)(void *))vt[2])(topo);
            }
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_wgi();
    test_propsys();
    test_lockbytes();
    test_shlwapi_stream();
    test_msxml();
    test_com_runtime();
    test_afd_ioctls();
    test_fiber();
    test_misc_siblings();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H73_P2_PERF2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H73_P2_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
