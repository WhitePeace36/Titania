/* Regression test for Bug Hunt 86 P3 COM11 (H84-AV-12 Part 11):
 * Fault-safe COM/BSTR/CoTaskMem/PROPVARIANT/scalar out-parameter clears & publishes
 * + safe SysvScopedLock verification across src/shell_ext.cpp and src/propsys.cpp.
 *
 * Verifies:
 *   1. shell_ext (shell32.dll / ole32.dll / oleacc.dll / uxtheme.dll):
 *      SHGetMalloc/CoGetMalloc/IMalloc, StringFromCLSID, RoGetAgileReference/IAgileReference,
 *      SHCreateAssociationRegistration/IApplicationAssociationRegistration, DllGetVersion,
 *      SHQueryUserNotificationState, GetCurrentProcessExplicitAppUserModelID,
 *      CreateStdAccessibleObject/StdAccessible (+ IOleWindow, IEnumVARIANT, IServiceProvider,
 *      accLocation/get_accHelpTopic/Next multi-out non-clobber), GetOleaccVersionInfo,
 *      PropMgrClient_LookupProp, SHELL32_SHGetThreadUndoManager/ThreadUndoManager/UndoUnitsEnum,
 *      SHELL32_SimpleRatingToFilterCondition, SHELL32_GenerateAppID, SHELL32_CreateQosRecorder,
 *      SHELL32_CommandLineFromMsiDescriptor, SHELL32_CPL_CategoryIdArrayFromVariant multi-out,
 *      SHCreateCategoryEnum, GetBufferedPaintTargetRect/GetBufferedPaintBits.
 *   2. propsys (propsys.dll):
 *      PSCreateMemoryPropertyStore (IPropertyStore, IPropertyStoreCache::GetValueAndState multi-out,
 *      INamedPropertyStore, IPersistSerializedPropStorage2::GetPropertyStorage/Buffer multi-out,
 *      IPersistStream), PSGetPropertyKeyFromName/PSGetNameFromPropertyKey/PSStringFromPropertyKey/
 *      PSPropertyKeyFromString, PSGetPropertySystem/IPropertyDescription2 (GetRelativeDescription &
 *      GetConditionType multi-out)/IPropertyEnumTypeList/IPropertyEnumType2/ICondition2
 *      (GetComparisonInfo & GetInputTerms multi-out, Clone), PSCreateSimplePropertyChange,
 *      PSCreatePropertyChangeArray, PSCreateMultiplexPropertyStore, DllGetClassObject,
 *      PropVariantToVariant/VariantToPropVariant/PropVariantToStrRet,
 *      PropVariantToStringVectorAlloc/PropVariantToUInt32VectorAlloc/StgSerializePropVariant multi-out,
 *      StgDeserializePropVariant, InitPropVariantFromBooleanVector/InitVariantFromBooleanArray/
 *      InitVariantFromStringArray, PSPropertyBag_Read*.
 *   3. NULL, PAGE_READONLY, PAGE_NOACCESS out-params, multi-out-param non-clobber,
 *      zero COM refcount leaks, RO page untouched, and x64 XMM6-15 preservation.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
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
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_END(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

static void *g_ro_page;
static void *g_na_page;

static void check_ro_untouched(void)
{
    const unsigned char *p = (const unsigned char *)g_ro_page;
    for (size_t i = 0; i < 4096; i++) {
        if (p[i] != 0xAA) {
            CHECK(0, "RO page corrupted at offset %zu (got 0x%02x)", i, p[i]);
            return;
        }
    }
}

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    HRESULT hr;
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        IUnknown *p = (IUnknown *)rw;
        p->lpVtbl->Release(p);
    }
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ---- Local ABI structs & IIDs ---- */
static const IID kIID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IClassFactory_t = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IMalloc_t = { 0x00000002, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IAgileReference_t = { 0xC03F6A43, 0x65A4, 0x9818, { 0x98,0x7E,0xE0,0xB8,0x10,0xD2,0xA6,0xF2 } };
static const IID kIID_IAppAssocReg_t = { 0x4E530B0A, 0xE611, 0x4C77, { 0xA3,0xAC,0x90,0x31,0xD0,0x22,0x28,0x1B } };
static const IID kIID_IAccessible_t = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81,0x0C,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const IID kIID_IOleWindow_t = { 0x00000114, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IEnumVARIANT_t = { 0x00020404, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IServiceProvider_t = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA } };
static const IID kIID_IOleUndoManager_t = { 0xD001F200, 0xEF97, 0x11CE, { 0x9B,0xC9,0x00,0xAA,0x00,0x60,0x8E,0x01 } };
static const IID kIID_IPropertyStore_t = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const IID kIID_IPropertyStoreCache_t = { 0x3017056D, 0x9A91, 0x4E90, { 0x93,0x7D,0x74,0x6C,0x72,0xAB,0xBF,0x4F } };
static const IID kIID_INamedPropertyStore_t = { 0x71604B0F, 0x97B0, 0x4764, { 0x85,0x77,0x2F,0x13,0xE9,0x8A,0x14,0x22 } };
static const IID kIID_IPersistSerializedPropStorage2_t = { 0x77EFFA68, 0x4F98, 0x4366, { 0xBA,0x72,0x57,0x3B,0x3D,0x88,0x05,0x71 } };
static const IID kIID_IPersistStream_t = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IPropertySystem_t = { 0xCA724E8A, 0xC3E6, 0x442B, { 0x88,0xA4,0x6F,0xB0,0xDB,0x80,0x35,0xA3 } };
static const IID kIID_IPropertyDescription_t = { 0x6F79D558, 0x3E96, 0x4549, { 0xA1,0xD1,0x7D,0x75,0xD2,0x28,0x88,0x14 } };
static const IID kIID_IPropertyDescription2_t = { 0x57D2EDED, 0x5062, 0x400E, { 0xB1,0x07,0x5D,0xAE,0x79,0xFE,0x57,0xA6 } };
static const IID kIID_IPropertyEnumTypeList_t = { 0xA99400F4, 0x3D84, 0x4557, { 0x94,0xBA,0x12,0x42,0xFB,0x2C,0xC9,0xA6 } };
static const IID kIID_IPropertyEnumType2_t = { 0x9B6E051C, 0x5DDD, 0x4321, { 0x90,0x70,0xFE,0x2A,0xCB,0x55,0xE7,0x94 } };
static const IID kIID_ICondition2_t = { 0x0DB8851D, 0x2E5B, 0x47EB, { 0x92,0x08,0xD2,0x8C,0x32,0x5A,0x01,0xD7 } };
static const IID kIID_IPropertyChange_t = { 0xF917BC8A, 0x1BBA, 0x4478, { 0xA2,0x45,0x1B,0xDE,0x03,0xEB,0x94,0x31 } };
static const IID kIID_IPropertyChangeArray_t = { 0x380F5CAD, 0x1B5E, 0x42F2, { 0x80,0x5D,0x63,0x7F,0xD3,0x92,0xD3,0x1E } };
static const IID kCLSID_InMemoryPropertyStore_t = { 0x9A02E012, 0x6303, 0x4E1E, { 0xB9,0xA1,0x63,0x0F,0x80,0x25,0x92,0xC5 } };

typedef struct { GUID fmtid; DWORD pid; } PKEY_t;
typedef struct {
    VARTYPE vt; WORD r1, r2, r3;
    union {
        ULONG ulVal;
        WCHAR *pwszVal;
        struct { ULONG cElems; void *pElems; } ca;
        uint64_t u64;
    };
} PV_t;

typedef struct { DWORD cbSize, dwMajor, dwMinor, dwBuild, dwPlatform; } DVI_t;

/* Local COM vtables */
typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Resolve)(void *, const IID *, void **);
} AgileRefVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryCurrentDefault)(void *, const WCHAR *, int, int, WCHAR **);
    HRESULT (WINAPI *QueryAppIsDefault)(void *, const WCHAR *, int, int, const WCHAR *, BOOL *);
} AppAssocVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const IID *, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, const IID *, LCID, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_accParent)(void *, IDispatch **);
    HRESULT (WINAPI *get_accChildCount)(void *, LONG *);
    HRESULT (WINAPI *get_accChild)(void *, VARIANT, IDispatch **);
    HRESULT (WINAPI *get_accName)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accValue)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accDescription)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accRole)(void *, VARIANT, VARIANT *);
    HRESULT (WINAPI *get_accState)(void *, VARIANT, VARIANT *);
    HRESULT (WINAPI *get_accHelp)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accHelpTopic)(void *, BSTR *, VARIANT, LONG *);
    HRESULT (WINAPI *get_accKeyboardShortcut)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *get_accFocus)(void *, VARIANT *);
    HRESULT (WINAPI *get_accSelection)(void *, VARIANT *);
    HRESULT (WINAPI *get_accDefaultAction)(void *, VARIANT, BSTR *);
    HRESULT (WINAPI *accSelect)(void *, LONG, VARIANT);
    HRESULT (WINAPI *accLocation)(void *, LONG *, LONG *, LONG *, LONG *, VARIANT);
    HRESULT (WINAPI *accNavigate)(void *, LONG, VARIANT, VARIANT *);
    HRESULT (WINAPI *accHitTest)(void *, LONG, LONG, VARIANT *);
} AccVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, VARIANT *, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} EnumVarVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, void *);
    HRESULT (WINAPI *Close)(void *, void *, BOOL);
    HRESULT (WINAPI *Add)(void *, void *);
    HRESULT (WINAPI *GetOpenParentState)(void *, DWORD *);
    HRESULT (WINAPI *DiscardFrom)(void *, void *);
    HRESULT (WINAPI *UndoTo)(void *, void *);
    HRESULT (WINAPI *RedoTo)(void *, void *);
    HRESULT (WINAPI *EnumUndoable)(void *, void **);
    HRESULT (WINAPI *EnumRedoable)(void *, void **);
} UndoMgrVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} EnumPtrVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, DWORD *);
    HRESULT (WINAPI *GetAt)(void *, DWORD, PKEY_t *);
    HRESULT (WINAPI *GetValue)(void *, const PKEY_t *, PV_t *);
    HRESULT (WINAPI *SetValue)(void *, const PKEY_t *, const PV_t *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *GetState)(void *, const PKEY_t *, DWORD *);
    HRESULT (WINAPI *GetValueAndState)(void *, const PKEY_t *, PV_t *, DWORD *);
    HRESULT (WINAPI *SetState)(void *, const PKEY_t *, DWORD);
    HRESULT (WINAPI *SetValueAndState)(void *, const PKEY_t *, const PV_t *, DWORD);
} PropStoreCacheVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNamedValue)(void *, const WCHAR *, PV_t *);
    HRESULT (WINAPI *SetNamedValue)(void *, const WCHAR *, const PV_t *);
    HRESULT (WINAPI *GetNameCount)(void *, DWORD *);
    HRESULT (WINAPI *GetNameAt)(void *, DWORD, BSTR *);
} NamedPropStoreVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetFlags)(void *, int);
    HRESULT (WINAPI *SetPropertyStorage)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetPropertyStorage)(void *, void **, DWORD *);
    HRESULT (WINAPI *GetPropertyStorageSize)(void *, DWORD *);
    HRESULT (WINAPI *GetPropertyStorageBuffer)(void *, void *, DWORD, DWORD *);
} SerializedStore2Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPropertyKey)(void *, PKEY_t *);
    HRESULT (WINAPI *GetCanonicalName)(void *, WCHAR **);
    HRESULT (WINAPI *GetPropertyType)(void *, VARTYPE *);
    HRESULT (WINAPI *GetDisplayName)(void *, WCHAR **);
    HRESULT (WINAPI *GetEditInvitation)(void *, WCHAR **);
    HRESULT (WINAPI *GetTypeFlags)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetViewFlags)(void *, DWORD *);
    HRESULT (WINAPI *GetDefaultColumnWidth)(void *, UINT *);
    HRESULT (WINAPI *GetDisplayType)(void *, int *);
    HRESULT (WINAPI *GetColumnState)(void *, DWORD *);
    HRESULT (WINAPI *GetGroupingRange)(void *, int *);
    HRESULT (WINAPI *GetRelativeDescriptionType)(void *, int *);
    HRESULT (WINAPI *GetRelativeDescription)(void *, const PV_t *, const PV_t *, WCHAR **, WCHAR **);
    HRESULT (WINAPI *GetSortDescription)(void *, int *);
    HRESULT (WINAPI *GetSortDescriptionLabel)(void *, BOOL, WCHAR **);
    HRESULT (WINAPI *GetAggregationType)(void *, int *);
    HRESULT (WINAPI *GetConditionType)(void *, int *, int *);
    HRESULT (WINAPI *GetEnumTypeList)(void *, const IID *, void **);
    HRESULT (WINAPI *CoerceToCanonicalValue)(void *, PV_t *);
    HRESULT (WINAPI *FormatForDisplay)(void *, const PV_t *, DWORD, WCHAR **);
    HRESULT (WINAPI *IsValueCanonical)(void *, const PV_t *);
    HRESULT (WINAPI *GetImageReferenceForValue)(void *, const PV_t *, WCHAR **);
} PropDesc2Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, UINT *);
    HRESULT (WINAPI *GetAt)(void *, UINT, const IID *, void **);
    HRESULT (WINAPI *GetConditionAt)(void *, UINT, const IID *, void **);
} EnumTypeListVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetEnumType)(void *, int *);
    HRESULT (WINAPI *GetValue)(void *, PV_t *);
    HRESULT (WINAPI *GetRangeMinValue)(void *, PV_t *);
    HRESULT (WINAPI *GetRangeSetValue)(void *, PV_t *);
    HRESULT (WINAPI *GetDisplayText)(void *, WCHAR **);
    HRESULT (WINAPI *GetImageReference)(void *, WCHAR **);
} EnumType2Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const IID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
    HRESULT (WINAPI *GetConditionType)(void *, int *);
    HRESULT (WINAPI *GetSubConditions)(void *, const IID *, void **);
    HRESULT (WINAPI *GetComparisonInfo)(void *, WCHAR **, int *, PV_t *);
    HRESULT (WINAPI *GetValueType)(void *, WCHAR **);
    HRESULT (WINAPI *GetValueNormalization)(void *, WCHAR **);
    HRESULT (WINAPI *GetInputTerms)(void *, void **, void **, void **);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetLocale)(void *, WCHAR **);
    HRESULT (WINAPI *GetLeafConditionInfo)(void *, PKEY_t *, int *, PV_t *);
} Condition2Vtbl;

/* ================================================================== Part 1: shell_ext.cpp */

static void test_shell_ext(void)
{
    HMODULE hShell = LoadLibraryA("shell32.dll");
    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    HMODULE hOleacc = LoadLibraryA("oleacc.dll");
    HMODULE hUx = LoadLibraryA("uxtheme.dll");
    CHECK(hShell && hOle32 && hOleacc && hUx, "LoadLibrary shell32/ole32/oleacc/uxtheme");
    if (!hShell || !hOle32 || !hOleacc || !hUx) return;

    /* 1. SHGetMalloc / CoGetMalloc / StringFromCLSID / RoGetAgileReference */
    typedef HRESULT (WINAPI *fn_SHGetMalloc)(void **);
    typedef HRESULT (WINAPI *fn_CoGetMalloc)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_StringFromCLSID)(const IID *, WCHAR **);
    typedef HRESULT (WINAPI *fn_RoGetAgileRef)(DWORD, const IID *, IUnknown *, void **);
    fn_SHGetMalloc pSHGetMalloc = (fn_SHGetMalloc)(void *)GetProcAddress(hShell, "SHGetMalloc");
    fn_CoGetMalloc pCoGetMalloc = (fn_CoGetMalloc)(void *)GetProcAddress(hOle32, "CoGetMalloc");
    fn_StringFromCLSID pStrClsid = (fn_StringFromCLSID)(void *)GetProcAddress(hOle32, "StringFromCLSID");
    fn_RoGetAgileRef pRoAgile = (fn_RoGetAgileRef)(void *)GetProcAddress(hOle32, "RoGetAgileReference");
    CHECK(pSHGetMalloc && pCoGetMalloc && pStrClsid && pRoAgile, "resolve malloc/agile exports");

    if (pSHGetMalloc && pCoGetMalloc) {
        CHECK(pSHGetMalloc(NULL) == E_INVALIDARG, "SHGetMalloc(NULL)");
        CHECK(pSHGetMalloc((void **)g_ro_page) == E_POINTER, "SHGetMalloc(RO)");
        CHECK(pSHGetMalloc((void **)g_na_page) == E_POINTER, "SHGetMalloc(NA)");
        CHECK(pCoGetMalloc(1, NULL) == E_INVALIDARG, "CoGetMalloc(NULL)");
        CHECK(pCoGetMalloc(1, (void **)g_ro_page) == E_POINTER, "CoGetMalloc(RO)");
        CHECK(pCoGetMalloc(1, (void **)g_na_page) == E_POINTER, "CoGetMalloc(NA)");
        IUnknown *m = NULL;
        CHECK(pSHGetMalloc((void **)&m) == S_OK && m != NULL, "SHGetMalloc(RW)");
        if (m) {
            check_qi_fault_safe("TaskMalloc", m, &kIID_IMalloc_t);
            if (pRoAgile) {
                ULONG mbase = peek_refcount(m);
                CHECK(pRoAgile(0, &kIID_IUnknown_t, m, NULL) == E_INVALIDARG, "RoGetAgileReference(NULL)");
                CHECK(pRoAgile(0, &kIID_IUnknown_t, m, (void **)g_ro_page) == E_INVALIDARG, "RoGetAgileReference(RO)");
                CHECK(pRoAgile(0, &kIID_IUnknown_t, m, (void **)g_na_page) == E_INVALIDARG, "RoGetAgileReference(NA)");
                CHECK(peek_refcount(m) == mbase, "RoGetAgileReference fault ref leak");
                void *ar = NULL;
                CHECK(pRoAgile(0, &kIID_IUnknown_t, m, &ar) == S_OK && ar != NULL, "RoGetAgileReference(RW)");
                if (ar) {
                    check_qi_fault_safe("AgileRef", (IUnknown *)ar, &kIID_IAgileReference_t);
                    AgileRefVtbl *av = *(AgileRefVtbl **)ar;
                    ULONG mbase2 = peek_refcount(m);
                    CHECK(av->Resolve(ar, &kIID_IUnknown_t, NULL) == E_POINTER, "AgileRef::Resolve(NULL)");
                    CHECK(av->Resolve(ar, &kIID_IUnknown_t, (void **)g_ro_page) == E_POINTER, "AgileRef::Resolve(RO)");
                    CHECK(av->Resolve(ar, &kIID_IUnknown_t, (void **)g_na_page) == E_POINTER, "AgileRef::Resolve(NA)");
                    CHECK(peek_refcount(m) == mbase2, "AgileRef::Resolve fault ref leak");
                    void *res = NULL;
                    CHECK(av->Resolve(ar, &kIID_IUnknown_t, &res) == S_OK && res != NULL, "AgileRef::Resolve(RW)");
                    if (res) ((IUnknown *)res)->lpVtbl->Release((IUnknown *)res);
                    av->Release(ar);
                }
            }
            m->lpVtbl->Release(m);
        }
    }
    if (pStrClsid) {
        CHECK(pStrClsid(&kIID_IUnknown_t, NULL) == E_INVALIDARG, "StringFromCLSID(NULL)");
        CHECK(pStrClsid(&kIID_IUnknown_t, (WCHAR **)g_ro_page) == E_POINTER, "StringFromCLSID(RO)");
        CHECK(pStrClsid(&kIID_IUnknown_t, (WCHAR **)g_na_page) == E_POINTER, "StringFromCLSID(NA)");
        WCHAR *s = NULL;
        CHECK(pStrClsid(&kIID_IUnknown_t, &s) == S_OK && s != NULL, "StringFromCLSID(RW)");
        if (s) CoTaskMemFree(s);
    }

    /* 2. SHCreateAssociationRegistration */
    typedef HRESULT (WINAPI *fn_SHCreateAssocReg)(const IID *, void **);
    fn_SHCreateAssocReg pAssocReg = (fn_SHCreateAssocReg)(void *)GetProcAddress(hShell, "SHCreateAssociationRegistration");
    if (pAssocReg) {
        CHECK(pAssocReg(&kIID_IAppAssocReg_t, NULL) == E_POINTER, "SHCreateAssocReg(NULL)");
        CHECK(pAssocReg(&kIID_IAppAssocReg_t, (void **)g_ro_page) == E_POINTER, "SHCreateAssocReg(RO)");
        CHECK(pAssocReg(&kIID_IAppAssocReg_t, (void **)g_na_page) == E_POINTER, "SHCreateAssocReg(NA)");
        void *ar = NULL;
        CHECK(pAssocReg(&kIID_IAppAssocReg_t, &ar) == S_OK && ar != NULL, "SHCreateAssocReg(RW)");
        if (ar) {
            check_qi_fault_safe("AppAssocReg", (IUnknown *)ar, &kIID_IAppAssocReg_t);
            AppAssocVtbl *v = *(AppAssocVtbl **)ar;
            CHECK(v->QueryCurrentDefault(ar, L".txt", 0, 1, (WCHAR **)g_ro_page) == E_POINTER, "QueryCurrentDefault(RO)");
            CHECK(v->QueryAppIsDefault(ar, L".txt", 0, 1, L"Notepad", (BOOL *)g_ro_page) == E_POINTER, "QueryAppIsDefault(RO)");
            v->Release(ar);
        }
    }

    /* 3. shell32 DllGetVersion, SHQueryUserNotificationState, GetCurrentProcessExplicitAppUserModelID */
    typedef HRESULT (WINAPI *fn_DllGetVer)(DVI_t *);
    typedef HRESULT (WINAPI *fn_SHQueryUNS)(DWORD *);
    typedef HRESULT (WINAPI *fn_GetAppID)(WCHAR **);
    fn_DllGetVer pDllGetVer = (fn_DllGetVer)(void *)GetProcAddress(hShell, "DllGetVersion");
    fn_SHQueryUNS pQueryUns = (fn_SHQueryUNS)(void *)GetProcAddress(hShell, "SHQueryUserNotificationState");
    fn_GetAppID pGetAppId = (fn_GetAppID)(void *)GetProcAddress(hShell, "GetCurrentProcessExplicitAppUserModelID");
    if (pDllGetVer) {
        XMM_BEGIN();
        CHECK(pDllGetVer(NULL) == E_INVALIDARG, "shell32 DllGetVersion(NULL)");
        CHECK(pDllGetVer((DVI_t *)g_ro_page) == E_INVALIDARG, "shell32 DllGetVersion(RO)");
        CHECK(pDllGetVer((DVI_t *)g_na_page) == E_INVALIDARG, "shell32 DllGetVersion(NA)");
        DVI_t dvi = { sizeof(DVI_t), 0, 0, 0, 0 };
        CHECK(pDllGetVer(&dvi) == S_OK && dvi.dwMajor >= 10, "shell32 DllGetVersion(RW)");
        XMM_END("shell32 DllGetVersion");
    }
    if (pQueryUns) {
        CHECK(FAILED(pQueryUns(NULL)), "SHQueryUserNotificationState(NULL)");
        CHECK(FAILED(pQueryUns((DWORD *)g_ro_page)), "SHQueryUserNotificationState(RO)");
        CHECK(FAILED(pQueryUns((DWORD *)g_na_page)), "SHQueryUserNotificationState(NA)");
        DWORD uns = 0;
        CHECK(pQueryUns(&uns) == S_OK, "SHQueryUserNotificationState(RW)");
    }
    if (pGetAppId) {
        CHECK(pGetAppId(NULL) == E_INVALIDARG, "GetCurrentProcessExplicitAppUserModelID(NULL)");
        CHECK(pGetAppId((WCHAR **)g_ro_page) == E_INVALIDARG, "GetCurrentProcessExplicitAppUserModelID(RO)");
        CHECK(pGetAppId((WCHAR **)g_na_page) == E_INVALIDARG, "GetCurrentProcessExplicitAppUserModelID(NA)");
    }

    /* 4. oleacc: CreateStdAccessibleObject / StdAccessible / multi-out non-clobber / PropMgrClient_LookupProp */
    typedef HRESULT (WINAPI *fn_CreateStdAcc)(HWND, LONG, const IID *, void **);
    typedef void (WINAPI *fn_GetOleaccVer)(DWORD *, DWORD *);
    typedef HRESULT (WINAPI *fn_PropMgrLookup)(void *, void *, DWORD, void *, void *, void *, void *);
    fn_CreateStdAcc pCreateAcc = (fn_CreateStdAcc)(void *)GetProcAddress(hOleacc, "CreateStdAccessibleObject");
    fn_GetOleaccVer pOleaccVer = (fn_GetOleaccVer)(void *)GetProcAddress(hOleacc, "GetOleaccVersionInfo");
    fn_PropMgrLookup pLookup = (fn_PropMgrLookup)(void *)GetProcAddress(hOleacc, "PropMgrClient_LookupProp");
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"AccTitle", WS_OVERLAPPEDWINDOW, 10, 10, 100, 80, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW for oleacc");
    if (pCreateAcc && hwnd) {
        CHECK(pCreateAcc(hwnd, (LONG)0xFFFFFFFC, &kIID_IAccessible_t, NULL) == E_INVALIDARG, "CreateStdAcc(NULL)");
        CHECK(pCreateAcc(hwnd, (LONG)0xFFFFFFFC, &kIID_IAccessible_t, (void **)g_ro_page) == E_INVALIDARG, "CreateStdAcc(RO)");
        CHECK(pCreateAcc(hwnd, (LONG)0xFFFFFFFC, &kIID_IAccessible_t, (void **)g_na_page) == E_INVALIDARG, "CreateStdAcc(NA)");
        void *acc = NULL;
        CHECK(pCreateAcc(hwnd, (LONG)0xFFFFFFFC, &kIID_IAccessible_t, &acc) == S_OK && acc != NULL, "CreateStdAcc(RW)");
        if (acc) {
            check_qi_fault_safe("StdAccessible", (IUnknown *)acc, &kIID_IAccessible_t);
            check_qi_fault_safe("StdAccessible(IOleWindow)", (IUnknown *)acc, &kIID_IOleWindow_t);
            check_qi_fault_safe("StdAccessible(IEnumVARIANT)", (IUnknown *)acc, &kIID_IEnumVARIANT_t);
            check_qi_fault_safe("StdAccessible(IServiceProvider)", (IUnknown *)acc, &kIID_IServiceProvider_t);
            AccVtbl *av = *(AccVtbl **)acc;
            VARIANT self; VariantInit(&self); self.vt = VT_I4; self.lVal = 0;

            CHECK(av->get_accParent(acc, NULL) == E_POINTER, "get_accParent(NULL)");
            CHECK(av->get_accParent(acc, (IDispatch **)g_ro_page) == E_POINTER, "get_accParent(RO)");
            CHECK(av->get_accName(acc, self, (BSTR *)g_ro_page) == E_POINTER, "get_accName(RO)");
            CHECK(av->get_accHelp(acc, self, (BSTR *)g_ro_page) == E_POINTER, "get_accHelp(RO)");

            XMM_BEGIN();
            CHECK(av->get_accSelection(acc, NULL) == E_POINTER, "get_accSelection(NULL)");
            CHECK(av->get_accSelection(acc, (VARIANT *)g_ro_page) == E_POINTER, "get_accSelection(RO)");
            CHECK(av->accNavigate(acc, 1, self, NULL) == E_POINTER, "accNavigate(NULL)");
            CHECK(av->accNavigate(acc, 1, self, (VARIANT *)g_ro_page) == E_POINTER, "accNavigate(RO)");
            XMM_END("StdAccessible Selection/Navigate");

            /* Multi-out non-clobber: accLocation */
            LONG sx = 0x11112222, sy = 0x33334444, sw = 0x55556666;
            CHECK(av->accLocation(acc, &sx, &sy, &sw, (LONG *)g_ro_page, self) == E_POINTER, "accLocation(h=RO)");
            CHECK(sx == 0x11112222 && sy == 0x33334444 && sw == 0x55556666, "accLocation non-clobber");

            /* Multi-out non-clobber: get_accHelpTopic */
            BSTR sb = (BSTR)(uintptr_t)0xCAFEBABEu;
            CHECK(av->get_accHelpTopic(acc, &sb, self, (LONG *)g_ro_page) == E_POINTER, "get_accHelpTopic(id=RO)");
            CHECK(sb == (BSTR)(uintptr_t)0xCAFEBABEu, "get_accHelpTopic non-clobber");

            /* IEnumVARIANT::Next multi-out non-clobber + Clone fault-safe */
            void *ev = NULL;
            if (SUCCEEDED(av->QI(acc, &kIID_IEnumVARIANT_t, &ev)) && ev) {
                EnumVarVtbl *evv = *(EnumVarVtbl **)ev;
                ULONG fetched = 0x77778888u;
                CHECK(evv->Next(ev, 1, (VARIANT *)g_ro_page, &fetched) == E_POINTER, "AccEnum::Next(rgVar=RO)");
                CHECK(fetched == 0x77778888u, "AccEnum::Next non-clobber");
                CHECK(evv->Clone(ev, NULL) == E_POINTER, "AccEnum::Clone(NULL)");
                CHECK(evv->Clone(ev, (void **)g_ro_page) == E_POINTER, "AccEnum::Clone(RO)");
                evv->Release(ev);
            }
            av->Release(acc);
        }
    }
    if (hwnd) DestroyWindow(hwnd);
    if (pOleaccVer) {
        DWORD v1 = 0, v2 = 0x5678;
        pOleaccVer((DWORD *)g_ro_page, &v2);
        pOleaccVer(&v1, (DWORD *)g_ro_page);
        CHECK(v1 == 0x00070002u && v2 == 0u, "GetOleaccVersionInfo fault-safe independent writes");
    }
    if (pLookup) {
        XMM_BEGIN();
        CHECK(pLookup(NULL, NULL, 0, g_ro_page, g_ro_page, NULL, NULL) == S_OK, "PropMgrClient_LookupProp(RO)");
        XMM_END("PropMgrClient_LookupProp");
    }

    /* 5. shell32 Win26100 extensions */
    typedef HRESULT (WINAPI *fn_GetUndoMgr)(void **, BOOL);
    typedef HRESULT (WINAPI *fn_RatingCond)(UINT, void **);
    typedef HRESULT (WINAPI *fn_GenAppID)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *fn_CreateQos)(const IID *, void **);
    typedef HRESULT (WINAPI *fn_MsiCmd)(const WCHAR *, WCHAR *, DWORD *);
    typedef HRESULT (WINAPI *fn_CplCat)(const VARIANT *, int *, UINT, UINT *);
    typedef HRESULT (WINAPI *fn_CatEnum)(const void *, DWORD, const IID *, void **);
    fn_GetUndoMgr pUndo = (fn_GetUndoMgr)(void *)GetProcAddress(hShell, "SHELL32_SHGetThreadUndoManager");
    fn_RatingCond pRate = (fn_RatingCond)(void *)GetProcAddress(hShell, "SHELL32_SimpleRatingToFilterCondition");
    fn_GenAppID pGenId = (fn_GenAppID)(void *)GetProcAddress(hShell, "SHELL32_GenerateAppID");
    fn_CreateQos pQos = (fn_CreateQos)(void *)GetProcAddress(hShell, "SHELL32_CreateQosRecorder");
    fn_MsiCmd pMsi = (fn_MsiCmd)(void *)GetProcAddress(hShell, "SHELL32_CommandLineFromMsiDescriptor");
    fn_CplCat pCpl = (fn_CplCat)(void *)GetProcAddress(hShell, "SHELL32_CPL_CategoryIdArrayFromVariant");
    fn_CatEnum pCat = (fn_CatEnum)(void *)GetProcAddress(hShell, "SHCreateCategoryEnum");

    if (pUndo) {
        CHECK(pUndo(NULL, TRUE) == E_POINTER, "SHGetThreadUndoManager(NULL)");
        CHECK(pUndo((void **)g_ro_page, TRUE) == E_POINTER, "SHGetThreadUndoManager(RO)");
        void *um = NULL;
        CHECK(pUndo(&um, TRUE) == S_OK && um != NULL, "SHGetThreadUndoManager(RW)");
        if (um) {
            check_qi_fault_safe("ThreadUndoManager", (IUnknown *)um, &kIID_IOleUndoManager_t);
            UndoMgrVtbl *uv = *(UndoMgrVtbl **)um;
            CHECK(uv->EnumUndoable(um, (void **)g_ro_page) == E_POINTER, "EnumUndoable(RO)");
            void *en = NULL;
            if (SUCCEEDED(uv->EnumUndoable(um, &en)) && en) {
                EnumPtrVtbl *ev = *(EnumPtrVtbl **)en;
                ULONG f = 0x5555AAAAu;
                CHECK(ev->Next(en, 1, (void **)g_ro_page, &f) == E_POINTER, "UndoUnitsEnum::Next(rgelt=RO)");
                CHECK(f == 0x5555AAAAu, "UndoUnitsEnum::Next non-clobber");
                CHECK(ev->Clone(en, (void **)g_ro_page) == E_POINTER, "UndoUnitsEnum::Clone(RO)");
                ev->Release(en);
            }
            uv->Release(um);
        }
    }
    if (pRate) {
        CHECK(pRate(50, NULL) == E_POINTER, "SimpleRatingToFilterCondition(NULL)");
        CHECK(pRate(50, (void **)g_ro_page) == E_POINTER, "SimpleRatingToFilterCondition(RO)");
        void *fc = NULL;
        CHECK(pRate(50, &fc) == S_OK && fc != NULL, "SimpleRatingToFilterCondition(RW)");
        if (fc) {
            check_qi_fault_safe("FilterCondition", (IUnknown *)fc, &kIID_IUnknown_t);
            ((IUnknown *)fc)->lpVtbl->Release((IUnknown *)fc);
        }
    }
    if (pGenId) {
        CHECK(pGenId(L"C:\\app.exe", NULL, NULL, (WCHAR **)g_ro_page) == E_POINTER, "GenerateAppID(RO)");
        WCHAR *aid = NULL;
        CHECK(pGenId(L"C:\\app.exe", NULL, NULL, &aid) == S_OK && aid != NULL, "GenerateAppID(RW)");
        if (aid) CoTaskMemFree(aid);
    }
    if (pQos) {
        CHECK(pQos(&kIID_IUnknown_t, NULL) == E_POINTER, "CreateQosRecorder(NULL)");
        CHECK(pQos(&kIID_IUnknown_t, (void **)g_ro_page) == E_POINTER, "CreateQosRecorder(RO)");
        void *q = NULL;
        CHECK(pQos(&kIID_IUnknown_t, &q) == S_OK && q != NULL, "CreateQosRecorder(RW)");
        if (q) ((IUnknown *)q)->lpVtbl->Release((IUnknown *)q);
    }
    if (pMsi) {
        XMM_BEGIN();
        CHECK(pMsi(L"desc", (WCHAR *)g_ro_page, (DWORD *)g_ro_page) == E_POINTER, "CommandLineFromMsiDescriptor(RO)");
        XMM_END("CommandLineFromMsiDescriptor");
    }
    if (pCpl) {
        VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 3;
        int sarr = 0x12345678;
        CHECK(pCpl(&v, &sarr, 1, (UINT *)g_ro_page) == E_POINTER, "CPL_CategoryIdArrayFromVariant(pc=RO)");
        CHECK(sarr == 0x12345678, "CPL_CategoryIdArrayFromVariant(pc=RO) non-clobber");
        UINT scout = 0x99887766u;
        CHECK(pCpl(&v, (int *)g_ro_page, 1, &scout) == E_INVALIDARG, "CPL_CategoryIdArrayFromVariant(arr=RO)");
        CHECK(scout == 0x99887766u, "CPL_CategoryIdArrayFromVariant(arr=RO) non-clobber");
    }
    if (pCat) {
        CHECK(pCat(NULL, 0, &kIID_IUnknown_t, (void **)g_ro_page) == E_POINTER, "SHCreateCategoryEnum(RO)");
        void *ce = NULL;
        if (SUCCEEDED(pCat(NULL, 0, &kIID_IUnknown_t, &ce)) && ce) {
            EnumPtrVtbl *ev = *(EnumPtrVtbl **)ce;
            ULONG f = 0x13579BDFu;
            CHECK(ev->Next(ce, 1, (void **)g_ro_page, &f) == E_POINTER, "EmptyShellEnum::Next(rgelt=RO)");
            CHECK(f == 0x13579BDFu, "EmptyShellEnum::Next non-clobber");
            ev->Release(ce);
        }
    }

    /* 6. uxtheme fault-safe out-params */
    typedef HRESULT (WINAPI *fn_GetBpRect)(HANDLE, RECT *);
    typedef HRESULT (WINAPI *fn_GetBpBits)(HANDLE, void **, int *);
    fn_GetBpRect pBpRect = (fn_GetBpRect)(void *)GetProcAddress(hUx, "GetBufferedPaintTargetRect");
    fn_GetBpBits pBpBits = (fn_GetBpBits)(void *)GetProcAddress(hUx, "GetBufferedPaintBits");
    if (pBpRect) CHECK(pBpRect(NULL, (RECT *)g_ro_page) == E_POINTER, "GetBufferedPaintTargetRect(RO)");
    if (pBpBits) CHECK(FAILED(pBpBits(NULL, (void **)g_ro_page, (int *)g_ro_page)), "GetBufferedPaintBits(RO)");
}

/* ================================================================== Part 2: propsys.cpp */

static void test_propsys(void)
{
    HMODULE hPs = LoadLibraryA("propsys.dll");
    CHECK(hPs != NULL, "LoadLibrary propsys.dll");
    if (!hPs) return;

    typedef HRESULT (WINAPI *fn_CreateMemStore)(const IID *, void **);
    typedef HRESULT (WINAPI *fn_KeyFromName)(const WCHAR *, PKEY_t *);
    typedef HRESULT (WINAPI *fn_NameFromKey)(const PKEY_t *, WCHAR **);
    typedef HRESULT (WINAPI *fn_StrFromKey)(const PKEY_t *, WCHAR *, UINT);
    typedef HRESULT (WINAPI *fn_KeyFromStr)(const WCHAR *, PKEY_t *);
    typedef HRESULT (WINAPI *fn_GetPropSys)(const IID *, void **);
    typedef HRESULT (WINAPI *fn_GetDescByName)(const WCHAR *, const IID *, void **);
    typedef HRESULT (WINAPI *fn_CreateSimpleChg)(DWORD, const PKEY_t *, const PV_t *, const IID *, void **);
    typedef HRESULT (WINAPI *fn_CreateChgArr)(const PKEY_t *, const DWORD *, const PV_t *, UINT, const IID *, void **);
    typedef HRESULT (WINAPI *fn_CreateMux)(IUnknown **, DWORD, const IID *, void **);
    typedef HRESULT (WINAPI *fn_DllGetClassObj)(const IID *, const IID *, void **);
    typedef HRESULT (WINAPI *fn_PvToVar)(const PV_t *, VARIANT *);
    typedef HRESULT (WINAPI *fn_VarToPv)(const VARIANT *, PV_t *);
    typedef HRESULT (WINAPI *fn_PvToStrRet)(const PV_t *, void *);
    typedef HRESULT (WINAPI *fn_PvToStrVecAlloc)(const PV_t *, WCHAR ***, ULONG *);
    typedef HRESULT (WINAPI *fn_PvToU32VecAlloc)(const PV_t *, ULONG **, ULONG *);
    typedef HRESULT (WINAPI *fn_StgSer)(const PV_t *, void **, ULONG *);
    typedef HRESULT (WINAPI *fn_StgDeser)(const void *, ULONG, PV_t *);
    typedef HRESULT (WINAPI *fn_InitPvBoolVec)(const BOOL *, ULONG, PV_t *);
    typedef HRESULT (WINAPI *fn_InitVarBoolArr)(const BOOL *, ULONG, VARIANT *);
    typedef HRESULT (WINAPI *fn_InitVarStrArr)(const WCHAR *const *, ULONG, VARIANT *);
    typedef HRESULT (WINAPI *fn_PbReadDword)(void *, const WCHAR *, DWORD *);
    typedef HRESULT (WINAPI *fn_PbReadBstr)(void *, const WCHAR *, BSTR *);
    typedef HRESULT (WINAPI *fn_PbReadType)(void *, const WCHAR *, PV_t *, VARTYPE);
    typedef HRESULT (WINAPI *fn_PbReadUnk)(void *, const WCHAR *, const IID *, void **);

    fn_CreateMemStore pCreateMem = (fn_CreateMemStore)(void *)GetProcAddress(hPs, "PSCreateMemoryPropertyStore");
    fn_KeyFromName pKeyFromName = (fn_KeyFromName)(void *)GetProcAddress(hPs, "PSGetPropertyKeyFromName");
    fn_NameFromKey pNameFromKey = (fn_NameFromKey)(void *)GetProcAddress(hPs, "PSGetNameFromPropertyKey");
    fn_StrFromKey pStrFromKey = (fn_StrFromKey)(void *)GetProcAddress(hPs, "PSStringFromPropertyKey");
    fn_KeyFromStr pKeyFromStr = (fn_KeyFromStr)(void *)GetProcAddress(hPs, "PSPropertyKeyFromString");
    fn_GetPropSys pGetSys = (fn_GetPropSys)(void *)GetProcAddress(hPs, "PSGetPropertySystem");
    fn_GetDescByName pDescByName = (fn_GetDescByName)(void *)GetProcAddress(hPs, "PSGetPropertyDescriptionByName");
    fn_CreateSimpleChg pSimpleChg = (fn_CreateSimpleChg)(void *)GetProcAddress(hPs, "PSCreateSimplePropertyChange");
    fn_CreateChgArr pChgArr = (fn_CreateChgArr)(void *)GetProcAddress(hPs, "PSCreatePropertyChangeArray");
    fn_CreateMux pCreateMux = (fn_CreateMux)(void *)GetProcAddress(hPs, "PSCreateMultiplexPropertyStore");
    fn_DllGetClassObj pDllGco = (fn_DllGetClassObj)(void *)GetProcAddress(hPs, "DllGetClassObject");
    fn_PvToVar pPvToVar = (fn_PvToVar)(void *)GetProcAddress(hPs, "PropVariantToVariant");
    fn_VarToPv pVarToPv = (fn_VarToPv)(void *)GetProcAddress(hPs, "VariantToPropVariant");
    fn_PvToStrRet pPvToStrRet = (fn_PvToStrRet)(void *)GetProcAddress(hPs, "PropVariantToStrRet");
    fn_PvToStrVecAlloc pPvToStrVecAlloc = (fn_PvToStrVecAlloc)(void *)GetProcAddress(hPs, "PropVariantToStringVectorAlloc");
    fn_PvToU32VecAlloc pPvToU32VecAlloc = (fn_PvToU32VecAlloc)(void *)GetProcAddress(hPs, "PropVariantToUInt32VectorAlloc");
    fn_StgSer pStgSer = (fn_StgSer)(void *)GetProcAddress(hPs, "StgSerializePropVariant");
    fn_StgDeser pStgDeser = (fn_StgDeser)(void *)GetProcAddress(hPs, "StgDeserializePropVariant");
    fn_InitPvBoolVec pInitPvBool = (fn_InitPvBoolVec)(void *)GetProcAddress(hPs, "InitPropVariantFromBooleanVector");
    fn_InitVarBoolArr pInitVarBool = (fn_InitVarBoolArr)(void *)GetProcAddress(hPs, "InitVariantFromBooleanArray");
    fn_InitVarStrArr pInitVarStr = (fn_InitVarStrArr)(void *)GetProcAddress(hPs, "InitVariantFromStringArray");
    fn_PbReadDword pPbDword = (fn_PbReadDword)(void *)GetProcAddress(hPs, "PSPropertyBag_ReadDWORD");
    fn_PbReadBstr pPbBstr = (fn_PbReadBstr)(void *)GetProcAddress(hPs, "PSPropertyBag_ReadBSTR");
    fn_PbReadType pPbType = (fn_PbReadType)(void *)GetProcAddress(hPs, "PSPropertyBag_ReadType");
    fn_PbReadUnk pPbUnk = (fn_PbReadUnk)(void *)GetProcAddress(hPs, "PSPropertyBag_ReadUnknown");

    CHECK(pCreateMem && pKeyFromName && pNameFromKey && pStrFromKey && pKeyFromStr && pGetSys && pDescByName,
          "propsys core exports resolved");

    /* 1. PSGetPropertyKeyFromName (0-spill + READONLY/NOACCESS fix!) */
    PKEY_t pkTitle;
    memset(&pkTitle, 0, sizeof(pkTitle));
    if (pKeyFromName) {
        XMM_BEGIN();
        CHECK(pKeyFromName(L"System.Title", NULL) == E_POINTER, "PSGetPropertyKeyFromName(NULL)");
        CHECK(pKeyFromName(L"System.Title", (PKEY_t *)g_ro_page) == E_POINTER, "PSGetPropertyKeyFromName(RO)");
        CHECK(pKeyFromName(L"System.Title", (PKEY_t *)g_na_page) == E_POINTER, "PSGetPropertyKeyFromName(NA)");
        CHECK(pKeyFromName((const WCHAR *)g_na_page, &pkTitle) == E_POINTER, "PSGetPropertyKeyFromName(name=NA)");
        CHECK(pKeyFromName(L"System.Title", &pkTitle) == S_OK && pkTitle.pid != 0, "PSGetPropertyKeyFromName(RW)");
        XMM_END("PSGetPropertyKeyFromName");
    }
    if (pNameFromKey && pStrFromKey && pKeyFromStr) {
        CHECK(pNameFromKey(&pkTitle, (WCHAR **)g_ro_page) == E_POINTER, "PSGetNameFromPropertyKey(RO)");
        WCHAR *nm = NULL;
        CHECK(pNameFromKey(&pkTitle, &nm) == S_OK && nm != NULL, "PSGetNameFromPropertyKey(RW)");
        if (nm) CoTaskMemFree(nm);
        CHECK(pStrFromKey(&pkTitle, (WCHAR *)g_ro_page, 64) == E_POINTER, "PSStringFromPropertyKey(RO)");
        WCHAR kbuf[64] = { 0 };
        CHECK(pStrFromKey(&pkTitle, kbuf, 64) == S_OK, "PSStringFromPropertyKey(RW)");
        CHECK(pKeyFromStr(kbuf, (PKEY_t *)g_ro_page) == E_POINTER, "PSPropertyKeyFromString(RO)");
    }

    /* 2. MemoryPropertyStore + all tear-offs + multi-out non-clobber */
    if (pCreateMem) {
        CHECK(pCreateMem(&kIID_IPropertyStore_t, NULL) == E_POINTER, "PSCreateMemoryPropertyStore(NULL)");
        CHECK(pCreateMem(&kIID_IPropertyStore_t, (void **)g_ro_page) == E_POINTER, "PSCreateMemoryPropertyStore(RO)");
        CHECK(pCreateMem(&kIID_IPropertyStore_t, (void **)g_na_page) == E_POINTER, "PSCreateMemoryPropertyStore(NA)");
        void *st = NULL;
        CHECK(pCreateMem(&kIID_IPropertyStoreCache_t, &st) == S_OK && st != NULL, "PSCreateMemoryPropertyStore(RW)");
        if (st) {
            check_qi_fault_safe("MemoryPropertyStore(Store)", (IUnknown *)st, &kIID_IPropertyStore_t);
            check_qi_fault_safe("MemoryPropertyStore(Cache)", (IUnknown *)st, &kIID_IPropertyStoreCache_t);
            check_qi_fault_safe("MemoryPropertyStore(Named)", (IUnknown *)st, &kIID_INamedPropertyStore_t);
            check_qi_fault_safe("MemoryPropertyStore(Ser2)", (IUnknown *)st, &kIID_IPersistSerializedPropStorage2_t);
            check_qi_fault_safe("MemoryPropertyStore(Stream)", (IUnknown *)st, &kIID_IPersistStream_t);

            PropStoreCacheVtbl *sv = *(PropStoreCacheVtbl **)st;
            PV_t val; memset(&val, 0, sizeof(val));
            val.vt = VT_LPWSTR;
            val.pwszVal = (WCHAR *)L"HelloStore";
            CHECK(sv->SetValue(st, &pkTitle, &val) == S_OK, "SetValue");

            CHECK(sv->GetCount(st, (DWORD *)g_ro_page) == E_POINTER, "GetCount(RO)");
            DWORD cnt = 0;
            CHECK(sv->GetCount(st, &cnt) == S_OK && cnt == 1, "GetCount(RW)");
            CHECK(sv->GetValue(st, &pkTitle, (PV_t *)g_ro_page) == E_POINTER, "GetValue(RO)");

            /* Multi-out non-clobber: GetValueAndState */
            PV_t spv; memset(&spv, 0, sizeof(spv)); spv.vt = 0x55AA;
            CHECK(sv->GetValueAndState(st, &pkTitle, &spv, (DWORD *)g_ro_page) == E_POINTER, "GetValueAndState(st=RO)");
            CHECK(spv.vt == 0x55AA, "GetValueAndState(st=RO) pv non-clobber");
            DWORD sdw = 0xCAFE1234u;
            CHECK(sv->GetValueAndState(st, &pkTitle, (PV_t *)g_ro_page, &sdw) == E_POINTER, "GetValueAndState(pv=RO)");
            CHECK(sdw == 0xCAFE1234u, "GetValueAndState(pv=RO) state non-clobber");

            /* IPersistSerializedPropStorage2 multi-out non-clobber */
            void *ser = NULL;
            if (SUCCEEDED(sv->QI(st, &kIID_IPersistSerializedPropStorage2_t, &ser)) && ser) {
                SerializedStore2Vtbl *erv = *(SerializedStore2Vtbl **)ser;
                void *sp = (void *)(uintptr_t)0xBAD0F00Du;
                CHECK(erv->GetPropertyStorage(ser, &sp, (DWORD *)g_ro_page) == E_POINTER, "GetPropertyStorage(cb=RO)");
                CHECK(sp == (void *)(uintptr_t)0xBAD0F00Du, "GetPropertyStorage non-clobber");
                DWORD wr = 0x99887766u;
                CHECK(erv->GetPropertyStorageBuffer(ser, g_ro_page, 256, &wr) == E_POINTER, "GetPropertyStorageBuffer(buf=RO)");
                CHECK(wr == 0x99887766u, "GetPropertyStorageBuffer non-clobber");
                erv->Release(ser);
            }

            /* INamedPropertyStore fault-safe */
            void *ns = NULL;
            if (SUCCEEDED(sv->QI(st, &kIID_INamedPropertyStore_t, &ns)) && ns) {
                NamedPropStoreVtbl *nv = *(NamedPropStoreVtbl **)ns;
                CHECK(nv->GetNameCount(ns, (DWORD *)g_ro_page) == E_POINTER, "GetNameCount(RO)");
                CHECK(nv->GetNamedValue(ns, L"k", (PV_t *)g_ro_page) == E_POINTER, "GetNamedValue(RO)");
                nv->Release(ns);
            }

            sv->Release(st);
        }
    }

    /* 3. PropertySystem / PropertyDescription2 / EnumTypeList / Condition2 */
    if (pGetSys) {
        CHECK(pGetSys(&kIID_IPropertySystem_t, (void **)g_ro_page) == E_POINTER, "PSGetPropertySystem(RO)");
        void *ps = NULL;
        CHECK(pGetSys(&kIID_IPropertySystem_t, &ps) == S_OK && ps != NULL, "PSGetPropertySystem(RW)");
        if (ps) {
            check_qi_fault_safe("PropertySystem", (IUnknown *)ps, &kIID_IPropertySystem_t);
            ((IUnknown *)ps)->lpVtbl->Release((IUnknown *)ps);
        }
    }
    if (pDescByName) {
        CHECK(pDescByName(L"System.Title", &kIID_IPropertyDescription2_t, (void **)g_ro_page) == E_POINTER, "PSGetPropDescByName(RO)");
        void *pd = NULL;
        CHECK(pDescByName(L"System.Rating", &kIID_IPropertyDescription2_t, &pd) == S_OK && pd != NULL, "PSGetPropDescByName(Rating)");
        if (pd) {
            check_qi_fault_safe("PropertyDescription", (IUnknown *)pd, &kIID_IPropertyDescription_t);
            PropDesc2Vtbl *pv = *(PropDesc2Vtbl **)pd;
            CHECK(pv->GetCanonicalName(pd, NULL) == E_POINTER, "GetCanonicalName(NULL)");
            CHECK(pv->GetCanonicalName(pd, (WCHAR **)g_ro_page) == E_POINTER, "GetCanonicalName(RO)");
            CHECK(pv->GetDisplayName(pd, (WCHAR **)g_ro_page) == E_POINTER, "GetDisplayName(RO)");
            CHECK(pv->GetSortDescriptionLabel(pd, FALSE, (WCHAR **)g_ro_page) == E_POINTER, "GetSortDescriptionLabel(RO)");

            /* Multi-out non-clobber: GetRelativeDescription & GetConditionType */
            PV_t p1, p2; memset(&p1, 0, sizeof(p1)); memset(&p2, 0, sizeof(p2));
            p1.vt = VT_UI4; p1.ulVal = 1; p2.vt = VT_UI4; p2.ulVal = 50;
            WCHAR *sd1 = (WCHAR *)(uintptr_t)0x12344321u;
            CHECK(pv->GetRelativeDescription(pd, &p1, &p2, &sd1, (WCHAR **)g_ro_page) == E_POINTER, "GetRelativeDescription(d2=RO)");
            CHECK(sd1 == (WCHAR *)(uintptr_t)0x12344321u, "GetRelativeDescription non-clobber");
            int sct = 0x13572468;
            CHECK(pv->GetConditionType(pd, &sct, (int *)g_ro_page) == E_POINTER, "GetConditionType(op=RO)");
            CHECK(sct == 0x13572468, "GetConditionType non-clobber");

            /* EnumTypeList -> EnumType2 + Condition2 multi-out non-clobber */
            void *etl = NULL;
            if (SUCCEEDED(pv->GetEnumTypeList(pd, &kIID_IPropertyEnumTypeList_t, &etl)) && etl) {
                EnumTypeListVtbl *ev = *(EnumTypeListVtbl **)etl;
                void *et = NULL;
                if (SUCCEEDED(ev->GetAt(etl, 0, &kIID_IPropertyEnumType2_t, &et)) && et) {
                    EnumType2Vtbl *etv = *(EnumType2Vtbl **)et;
                    CHECK(etv->GetImageReference(et, (WCHAR **)g_ro_page) == E_POINTER, "EnumType2::GetImageReference(RO)");
                    etv->Release(et);
                }
                void *cond = NULL;
                if (SUCCEEDED(ev->GetConditionAt(etl, 0, &kIID_ICondition2_t, &cond)) && cond) {
                    check_qi_fault_safe("LeafCondition", (IUnknown *)cond, &kIID_ICondition2_t);
                    Condition2Vtbl *cv = *(Condition2Vtbl **)cond;
                    WCHAR *spn = (WCHAR *)(uintptr_t)0xAAAABBBBu;
                    CHECK(cv->GetComparisonInfo(cond, &spn, (int *)g_ro_page, NULL) == E_POINTER, "GetComparisonInfo(op=RO)");
                    CHECK(spn == (WCHAR *)(uintptr_t)0xAAAABBBBu, "GetComparisonInfo non-clobber");
                    void *st1 = (void *)(uintptr_t)0xCCCCDDDDu;
                    CHECK(cv->GetInputTerms(cond, &st1, (void **)g_ro_page, NULL) == E_POINTER, "GetInputTerms(op=RO)");
                    CHECK(st1 == (void *)(uintptr_t)0xCCCCDDDDu, "GetInputTerms non-clobber");
                    CHECK(cv->Clone(cond, (void **)g_ro_page) == E_POINTER, "Condition::Clone(RO)");
                    cv->Release(cond);
                }
                ev->Release(etl);
            }
            pv->Release(pd);
        }
    }

    /* 4. PropertyChange / Multiplex / DllGetClassObject */
    if (pSimpleChg) {
        PV_t v; memset(&v, 0, sizeof(v)); v.vt = VT_UI4; v.ulVal = 7;
        CHECK(pSimpleChg(1, &pkTitle, &v, &kIID_IPropertyChange_t, (void **)g_ro_page) == E_POINTER, "PSCreateSimplePropertyChange(RO)");
        void *pc = NULL;
        CHECK(pSimpleChg(1, &pkTitle, &v, &kIID_IPropertyChange_t, &pc) == S_OK && pc != NULL, "PSCreateSimplePropertyChange(RW)");
        if (pc) { check_qi_fault_safe("SimplePropertyChange", (IUnknown *)pc, &kIID_IPropertyChange_t); ((IUnknown *)pc)->lpVtbl->Release((IUnknown *)pc); }
    }
    if (pChgArr) {
        CHECK(pChgArr(NULL, NULL, NULL, 0, &kIID_IPropertyChangeArray_t, (void **)g_ro_page) == E_POINTER, "PSCreatePropertyChangeArray(RO)");
        void *pa = NULL;
        CHECK(pChgArr(NULL, NULL, NULL, 0, &kIID_IPropertyChangeArray_t, &pa) == S_OK && pa != NULL, "PSCreatePropertyChangeArray(RW)");
        if (pa) { check_qi_fault_safe("PropertyChangeArray", (IUnknown *)pa, &kIID_IPropertyChangeArray_t); ((IUnknown *)pa)->lpVtbl->Release((IUnknown *)pa); }
    }
    if (pCreateMux) {
        CHECK(pCreateMux(NULL, 0, &kIID_IPropertyStore_t, (void **)g_ro_page) == E_POINTER, "PSCreateMultiplexPropertyStore(RO)");
        void *mx = NULL;
        CHECK(pCreateMux(NULL, 0, &kIID_IPropertyStore_t, &mx) == S_OK && mx != NULL, "PSCreateMultiplexPropertyStore(RW)");
        if (mx) ((IUnknown *)mx)->lpVtbl->Release((IUnknown *)mx);
    }
    if (pDllGco) {
        CHECK(pDllGco(&kCLSID_InMemoryPropertyStore_t, &kIID_IClassFactory_t, (void **)g_ro_page) == E_POINTER, "propsys DllGetClassObject(RO)");
        void *cf = NULL;
        CHECK(pDllGco(&kCLSID_InMemoryPropertyStore_t, &kIID_IClassFactory_t, &cf) == S_OK && cf != NULL, "propsys DllGetClassObject(RW)");
        if (cf) { check_qi_fault_safe("MemStoreFactory", (IUnknown *)cf, &kIID_IClassFactory_t); ((IUnknown *)cf)->lpVtbl->Release((IUnknown *)cf); }
    }

    /* 5. PropVariant/Variant converters, StrRet, VectorAlloc, StgSerialize/Deserialize */
    PV_t pvStr; memset(&pvStr, 0, sizeof(pvStr)); pvStr.vt = VT_LPWSTR; pvStr.pwszVal = (WCHAR *)L"abc";
    if (pPvToVar) CHECK(pPvToVar(&pvStr, (VARIANT *)g_ro_page) == E_INVALIDARG, "PropVariantToVariant(RO)");
    if (pVarToPv) {
        VARIANT vs; VariantInit(&vs); vs.vt = VT_BSTR; vs.bstrVal = SysAllocString(L"xyz");
        CHECK(pVarToPv(&vs, (PV_t *)g_ro_page) == E_INVALIDARG, "VariantToPropVariant(RO)");
        VariantClear(&vs);
    }
    if (pPvToStrRet) {
        XMM_BEGIN();
        CHECK(pPvToStrRet(&pvStr, g_ro_page) == E_POINTER, "PropVariantToStrRet(RO)");
        XMM_END("PropVariantToStrRet");
    }
    if (pPvToStrVecAlloc) {
        WCHAR **sp = (WCHAR **)(uintptr_t)0xFEEDFACEu;
        CHECK(pPvToStrVecAlloc(&pvStr, &sp, (ULONG *)g_ro_page) == E_POINTER, "PropVariantToStringVectorAlloc(pc=RO)");
        CHECK(sp == (WCHAR **)(uintptr_t)0xFEEDFACEu, "PropVariantToStringVectorAlloc non-clobber");
    }
    if (pPvToU32VecAlloc) {
        PV_t pvU; memset(&pvU, 0, sizeof(pvU)); pvU.vt = VT_UI4; pvU.ulVal = 42;
        ULONG *sp = (ULONG *)(uintptr_t)0xFEED1234u;
        CHECK(pPvToU32VecAlloc(&pvU, &sp, (ULONG *)g_ro_page) == E_POINTER, "PropVariantToUInt32VectorAlloc(pc=RO)");
        CHECK(sp == (ULONG *)(uintptr_t)0xFEED1234u, "PropVariantToUInt32VectorAlloc non-clobber");
    }
    if (pStgSer && pStgDeser) {
        void *sp = (void *)(uintptr_t)0xCAFE0001u;
        CHECK(pStgSer(&pvStr, &sp, (ULONG *)g_ro_page) == E_POINTER, "StgSerializePropVariant(pcb=RO)");
        CHECK(sp == (void *)(uintptr_t)0xCAFE0001u, "StgSerializePropVariant non-clobber");
        void *blob = NULL; ULONG cb = 0;
        CHECK(pStgSer(&pvStr, &blob, &cb) == S_OK && blob && cb >= 8, "StgSerializePropVariant(RW)");
        if (blob) {
            CHECK(pStgDeser(blob, cb, (PV_t *)g_ro_page) == E_POINTER, "StgDeserializePropVariant(RO)");
            PV_t out; memset(&out, 0, sizeof(out));
            CHECK(pStgDeser(blob, cb, &out) == S_OK && out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"abc") == 0,
                  "StgDeserializePropVariant(RW)");
            if (out.pwszVal) CoTaskMemFree(out.pwszVal);
            CoTaskMemFree(blob);
        }
    }
    if (pInitPvBool && pInitVarBool && pInitVarStr) {
        BOOL bv[2] = { TRUE, FALSE };
        const WCHAR *sv[2] = { L"a", L"b" };
        CHECK(pInitPvBool(bv, 2, (PV_t *)g_ro_page) == E_POINTER, "InitPropVariantFromBooleanVector(RO)");
        CHECK(pInitVarBool(bv, 2, (VARIANT *)g_ro_page) == E_POINTER, "InitVariantFromBooleanArray(RO)");
        CHECK(pInitVarStr(sv, 2, (VARIANT *)g_ro_page) == E_POINTER, "InitVariantFromStringArray(RO)");
    }

    /* 6. PSPropertyBag_Read* fault-safe out-params */
    if (pPbDword && pPbBstr && pPbType && pPbUnk) {
        CHECK(pPbDword(NULL, L"x", (DWORD *)g_ro_page) == E_INVALIDARG, "PSPropertyBag_ReadDWORD(RO)");
        CHECK(pPbBstr(NULL, L"x", (BSTR *)g_ro_page) == E_INVALIDARG, "PSPropertyBag_ReadBSTR(RO)");
        CHECK(pPbType(NULL, L"x", (PV_t *)g_ro_page, VT_UI4) == E_INVALIDARG, "PSPropertyBag_ReadType(RO)");
        CHECK(pPbUnk(NULL, L"x", &kIID_IUnknown_t, (void **)g_ro_page) == E_POINTER, "PSPropertyBag_ReadUnknown(RO)");
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc RO/NA pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xAA, 4096);
    DWORD old = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old), "VirtualProtect RO");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    test_shell_ext();
    test_propsys();
    check_ro_untouched();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H86_P3_COM11_1440 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("TEST_H86_P3_COM11_1440 OK\n");
    return 0;
}
