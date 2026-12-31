/* Bug Hunt 68 H68-PRF-08 (propsys.cpp) + mfplat.cpp cxa_guard + H65 P3-2 (Attributes::lock_ CallMutex). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <propsys.h>
#include <propvarutil.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); g_fail++; } } while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm_val_t;
static const xmm_val_t g_xmm_sent[10] = {
    { 0x1122334455667706ull, 0xAABBCCDDEEFF065Aull },
    { 0x1122334455667707ull, 0xAABBCCDDEEFF075Aull },
    { 0x1122334455667708ull, 0xAABBCCDDEEFF085Aull },
    { 0x1122334455667709ull, 0xAABBCCDDEEFF095Aull },
    { 0x112233445566770Aull, 0xAABBCCDDEEFF0A5Aull },
    { 0x112233445566770Bull, 0xAABBCCDDEEFF0B5Aull },
    { 0x112233445566770Cull, 0xAABBCCDDEEFF0C5Aull },
    { 0x112233445566770Dull, 0xAABBCCDDEEFF0D5Aull },
    { 0x112233445566770Eull, 0xAABBCCDDEEFF0E5Aull },
    { 0x112233445566770Full, 0xAABBCCDDEEFF0F5Aull },
};
static __attribute__((noinline)) uintptr_t call_xmm_check(void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, int *xmm_ok)
{
    xmm_val_t got[10];
    uintptr_t ret;
    __asm__ volatile(
        "movdqu   0(%[s]), %%xmm6\n\t"
        "movdqu  16(%[s]), %%xmm7\n\t"
        "movdqu  32(%[s]), %%xmm8\n\t"
        "movdqu  48(%[s]), %%xmm9\n\t"
        "movdqu  64(%[s]), %%xmm10\n\t"
        "movdqu  80(%[s]), %%xmm11\n\t"
        "movdqu  96(%[s]), %%xmm12\n\t"
        "movdqu 112(%[s]), %%xmm13\n\t"
        "movdqu 128(%[s]), %%xmm14\n\t"
        "movdqu 144(%[s]), %%xmm15\n\t"
        "movq %[a1], %%rcx\n\t"
        "movq %[a2], %%rdx\n\t"
        "movq %[a3], %%r8\n\t"
        "subq $32, %%rsp\n\t"
        "call *%[fn]\n\t"
        "addq $32, %%rsp\n\t"
        "movq %%rax, %[ret]\n\t"
        "movdqu %%xmm6,    0(%[g])\n\t"
        "movdqu %%xmm7,   16(%[g])\n\t"
        "movdqu %%xmm8,   32(%[g])\n\t"
        "movdqu %%xmm9,   48(%[g])\n\t"
        "movdqu %%xmm10,  64(%[g])\n\t"
        "movdqu %%xmm11,  80(%[g])\n\t"
        "movdqu %%xmm12,  96(%[g])\n\t"
        "movdqu %%xmm13, 112(%[g])\n\t"
        "movdqu %%xmm14, 128(%[g])\n\t"
        "movdqu %%xmm15, 144(%[g])\n\t"
        : [ret] "=&r"(ret)
        : [fn] "r"(fn), [a1] "m"(a1), [a2] "m"(a2), [a3] "m"(a3), [s] "r"(g_xmm_sent), [g] "r"(got)
        : "rax","rcx","rdx","r8","r9","r10","r11",
          "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5",
          "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory","cc"
    );
    *xmm_ok = (memcmp(got, g_xmm_sent, sizeof(got)) == 0);
    return ret;
}
#define CHECK_XMM_CALL(fn, a1, a2, a3, expect_expr) do { \
    int _xok = 0; \
    uintptr_t _xr = call_xmm_check((void *)(fn), (uintptr_t)(a1), (uintptr_t)(a2), (uintptr_t)(a3), &_xok); \
    CHECK(_xok); \
    CHECK((expect_expr)); \
} while (0)
#else
#define CHECK_XMM_CALL(fn, a1, a2, a3, expect_expr) do { (void)(fn); (void)(a1); (void)(a2); (void)(a3); } while (0)
#endif

static void test_propsys_cached_builtins(void)
{
    HMODULE hp = LoadLibraryW(L"propsys.dll");
    CHECK(hp != NULL);
    if (!hp) return;

    HRESULT (WINAPI *pInitVarBoolArr)(const BOOL *, ULONG, VARIANT *) = (void *)GetProcAddress(hp, "InitVariantFromBooleanArray");
    HRESULT (WINAPI *pInitVarI32Arr)(const LONG *, ULONG, VARIANT *) = (void *)GetProcAddress(hp, "InitVariantFromInt32Array");
    HRESULT (WINAPI *pInitVarU64Arr)(const ULONGLONG *, ULONG, VARIANT *) = (void *)GetProcAddress(hp, "InitVariantFromUInt64Array");
    HRESULT (WINAPI *pInitVarDblArr)(const double *, ULONG, VARIANT *) = (void *)GetProcAddress(hp, "InitVariantFromDoubleArray");
    HRESULT (WINAPI *pInitVarFtArr)(const FILETIME *, ULONG, VARIANT *) = (void *)GetProcAddress(hp, "InitVariantFromFileTimeArray");
    HRESULT (WINAPI *pInitVarStrArr)(const WCHAR *const *, ULONG, VARIANT *) = (void *)GetProcAddress(hp, "InitVariantFromStringArray");
    HRESULT (WINAPI *pInitVarBuf)(const void *, UINT, VARIANT *) = (void *)GetProcAddress(hp, "InitVariantFromBuffer");
    HRESULT (WINAPI *pVarGetI32Elem)(const VARIANT *, ULONG, LONG *) = (void *)GetProcAddress(hp, "VariantGetInt32Elem");
    HRESULT (WINAPI *pVarGetU64Elem)(const VARIANT *, ULONG, ULONGLONG *) = (void *)GetProcAddress(hp, "VariantGetUInt64Elem");
    HRESULT (WINAPI *pVarGetDblElem)(const VARIANT *, ULONG, double *) = (void *)GetProcAddress(hp, "VariantGetDoubleElem");
    HRESULT (WINAPI *pVarGetBoolElem)(const VARIANT *, ULONG, BOOL *) = (void *)GetProcAddress(hp, "VariantGetBooleanElem");
    HRESULT (WINAPI *pVarToI32)(const VARIANT *, LONG *) = (void *)GetProcAddress(hp, "VariantToInt32");
    LONG    (WINAPI *pVarToI32Def)(const VARIANT *, LONG) = (void *)GetProcAddress(hp, "VariantToInt32WithDefault");
    BOOL    (WINAPI *pVarToBoolDef)(const VARIANT *, BOOL) = (void *)GetProcAddress(hp, "VariantToBooleanWithDefault");
    ULONGLONG (WINAPI *pVarToU64Def)(const VARIANT *, ULONGLONG) = (void *)GetProcAddress(hp, "VariantToUInt64WithDefault");
    double  (WINAPI *pVarToDblDef)(const VARIANT *, double) = (void *)GetProcAddress(hp, "VariantToDoubleWithDefault");
    HRESULT (WINAPI *pVarToDosDT)(const VARIANT *, WORD *, WORD *) = (void *)GetProcAddress(hp, "VariantToDosDateTime");
    HRESULT (WINAPI *pPvToI16)(const PROPVARIANT *, SHORT *) = (void *)GetProcAddress(hp, "PropVariantToInt16");
    HRESULT (WINAPI *pPvToU16)(const PROPVARIANT *, USHORT *) = (void *)GetProcAddress(hp, "PropVariantToUInt16");
    ULONG   (WINAPI *pPvToU32Def)(const PROPVARIANT *, ULONG) = (void *)GetProcAddress(hp, "PropVariantToUInt32WithDefault");
    LONG    (WINAPI *pPvToI32Def)(const PROPVARIANT *, LONG) = (void *)GetProcAddress(hp, "PropVariantToInt32WithDefault");
    BOOL    (WINAPI *pPvToBoolDef)(const PROPVARIANT *, BOOL) = (void *)GetProcAddress(hp, "PropVariantToBooleanWithDefault");
    LONGLONG (WINAPI *pPvToI64Def)(const PROPVARIANT *, LONGLONG) = (void *)GetProcAddress(hp, "PropVariantToInt64WithDefault");
    ULONGLONG (WINAPI *pPvToU64Def)(const PROPVARIANT *, ULONGLONG) = (void *)GetProcAddress(hp, "PropVariantToUInt64WithDefault");
    double  (WINAPI *pPvToDblDef)(const PROPVARIANT *, double) = (void *)GetProcAddress(hp, "PropVariantToDoubleWithDefault");
    HRESULT (WINAPI *pPvToFt)(const PROPVARIANT *, DWORD, FILETIME *) = (void *)GetProcAddress(hp, "PropVariantToFileTime");
    HRESULT (WINAPI *pPvChangeType)(PROPVARIANT *, const PROPVARIANT *, INT, VARTYPE) = (void *)GetProcAddress(hp, "PropVariantChangeType");
    HRESULT (WINAPI *pPvGetI32Elem)(const PROPVARIANT *, ULONG, LONG *) = (void *)GetProcAddress(hp, "PropVariantGetInt32Elem");
    INT     (WINAPI *pPvCmpEx)(const PROPVARIANT *, const PROPVARIANT *, INT, INT) = (void *)GetProcAddress(hp, "PropVariantCompareEx");
    HRESULT (WINAPI *pPSRefresh)(void) = (void *)GetProcAddress(hp, "PSRefreshPropertySchema");
    HRESULT (WINAPI *pInitPvRes)(HINSTANCE, UINT, PROPVARIANT *) = (void *)GetProcAddress(hp, "InitPropVariantFromResource");

    CHECK(pInitVarBoolArr && pInitVarI32Arr && pInitVarU64Arr && pInitVarDblArr && pInitVarFtArr && pInitVarStrArr && pInitVarBuf);
    CHECK(pVarGetI32Elem && pVarGetU64Elem && pVarGetDblElem && pVarGetBoolElem && pVarToI32);
    CHECK(pVarToI32Def && pVarToBoolDef && pVarToU64Def && pVarToDblDef && pVarToDosDT);
    CHECK(pPvToI16 && pPvToU16 && pPvToU32Def && pPvToI32Def && pPvToBoolDef && pPvToI64Def && pPvToU64Def && pPvToDblDef);
    CHECK(pPvToFt && pPvChangeType && pPvGetI32Elem && pPvCmpEx && pPSRefresh && pInitPvRes);

    /* Cold + warm calls with XMM6-15 preservation check */
    for (int iter = 0; iter < 3; iter++) {
        VARIANT v;
        VariantInit(&v);

        BOOL ba[2] = { TRUE, FALSE };
        CHECK(pInitVarBoolArr(ba, 2, &v) == S_OK);
        BOOL b1 = TRUE;
        CHECK(pVarGetBoolElem(&v, 1, &b1) == S_OK && b1 == FALSE);
        VariantClear(&v);

        LONG ia[3] = { -10, 42, 999 };
        CHECK(pInitVarI32Arr(ia, 3, &v) == S_OK);
        LONG got_i = 0;
        CHECK_XMM_CALL(pVarGetI32Elem, &v, 1, &got_i, (HRESULT)_xr == S_OK && got_i == 42);
        CHECK(pVarGetI32Elem(&v, 1, &got_i) == S_OK && got_i == 42);
        VariantClear(&v);

        ULONGLONG ua[2] = { 1ull, 0x1122334455667788ull };
        CHECK(pInitVarU64Arr(ua, 2, &v) == S_OK);
        ULONGLONG got_u = 0;
        CHECK(pVarGetU64Elem(&v, 1, &got_u) == S_OK && got_u == 0x1122334455667788ull);
        VariantClear(&v);

        double da[2] = { 1.5, 3.25 };
        CHECK(pInitVarDblArr(da, 2, &v) == S_OK);
        double got_d = 0.0;
        CHECK(pVarGetDblElem(&v, 1, &got_d) == S_OK && got_d == 3.25);
        VariantClear(&v);

        SYSTEMTIME st = { 2025, 6, 0, 15, 12, 30, 0, 0 };
        FILETIME ft = { 0, 0 };
        CHECK(SystemTimeToFileTime(&st, &ft));
        CHECK_XMM_CALL(pInitVarFtArr, &ft, 1, &v, (HRESULT)_xr == S_OK);
        if (v.vt == VT_EMPTY) CHECK(pInitVarFtArr(&ft, 1, &v) == S_OK);
        VariantClear(&v);

        const WCHAR *sa[2] = { L"alpha", L"beta" };
        CHECK(pInitVarStrArr(sa, 2, &v) == S_OK);
        VariantClear(&v);

        BYTE raw[4] = { 1, 2, 3, 4 };
        CHECK(pInitVarBuf(raw, 4, &v) == S_OK);
        VariantClear(&v);

        /* Scalar VariantTo* & WithDefault */
        VARIANT sv;
        VariantInit(&sv);
        CHECK_XMM_CALL(pVarToI32Def, &sv, (uintptr_t)(LONG)-77, 0, (LONG)_xr == -77);
        CHECK(pVarToI32Def(&sv, -77) == -77);
        CHECK(pVarToBoolDef(&sv, TRUE) == TRUE);
        CHECK(pVarToU64Def(&sv, 12345ull) == 12345ull);
        CHECK(pVarToDblDef(&sv, 2.5) == 2.5);
        sv.vt = VT_I4; sv.lVal = 321;
        LONG out32 = 0;
        CHECK_XMM_CALL(pVarToI32, &sv, &out32, 0, (HRESULT)_xr == S_OK && out32 == 321);
        CHECK(pVarToI32(&sv, &out32) == S_OK && out32 == 321);
        CHECK(pVarToI32Def(&sv, -1) == 321);

        /* VariantToDosDateTime */
        double vdate = 0.0;
        CHECK(SystemTimeToVariantTime(&st, &vdate));
        VARIANT dv;
        VariantInit(&dv);
        dv.vt = VT_DATE;
        dv.date = vdate;
        WORD dos_d = 0, dos_t = 0;
        CHECK_XMM_CALL(pVarToDosDT, &dv, &dos_d, &dos_t, (HRESULT)_xr == S_OK && dos_d != 0);
        CHECK(pVarToDosDT(&dv, &dos_d, &dos_t) == S_OK && dos_d != 0);

        /* PropVariantTo* / WithDefault / ChangeType / GetElem */
        PROPVARIANT pv, dst;
        PropVariantInit(&pv);
        PropVariantInit(&dst);
        pv.vt = VT_I4; pv.lVal = -1234;
        SHORT s16 = 0; USHORT u16 = 0;
        CHECK_XMM_CALL(pPvToI16, &pv, &s16, 0, (HRESULT)_xr == S_OK && s16 == -1234);
        CHECK(pPvToI16(&pv, &s16) == S_OK && s16 == -1234);
        pv.lVal = 50000;
        CHECK_XMM_CALL(pPvToU16, &pv, &u16, 0, (HRESULT)_xr == S_OK && u16 == 50000);
        CHECK(pPvToU16(&pv, &u16) == S_OK && u16 == 50000);
        CHECK_XMM_CALL(pPvToU32Def, &pv, 9u, 0, (ULONG)_xr == 50000u);
        CHECK(pPvToU32Def(&pv, 9u) == 50000u);
        CHECK(pPvToI32Def(&pv, 9) == 50000);
        CHECK(pPvToBoolDef(&pv, FALSE) == TRUE);
        CHECK(pPvToI64Def(&pv, 9) == 50000);
        CHECK(pPvToU64Def(&pv, 9) == 50000);
        CHECK(pPvToDblDef(&pv, 1.0) == 50000.0);
        LONG elem32 = 0;
        CHECK_XMM_CALL(pPvGetI32Elem, &pv, 0, &elem32, (HRESULT)_xr == S_OK && elem32 == 50000);
        CHECK(pPvGetI32Elem(&pv, 0, &elem32) == S_OK && elem32 == 50000);

        /* PropVariantToFileTime from VT_DATE + PropVariantChangeType */
        PROPVARIANT pd;
        PropVariantInit(&pd);
        pd.vt = VT_DATE; pd.date = vdate;
        FILETIME ft2 = { 0, 0 };
        CHECK_XMM_CALL(pPvToFt, &pd, 0, &ft2, (HRESULT)_xr == S_OK && (ft2.dwLowDateTime != 0 || ft2.dwHighDateTime != 0));
        CHECK(pPvToFt(&pd, 0, &ft2) == S_OK && (ft2.dwLowDateTime != 0 || ft2.dwHighDateTime != 0));

        CHECK(pPvChangeType(&dst, &pv, 0, VT_BOOL) == S_OK && dst.vt == VT_BOOL && dst.boolVal == VARIANT_TRUE);
        PropVariantClear(&dst);
        CHECK(pPvChangeType(&dst, &pv, 0, VT_I8) == S_OK && dst.vt == VT_I8 && dst.hVal.QuadPart == 50000);
        PropVariantClear(&dst);
        CHECK(pPvChangeType(&dst, &pv, 0, VT_UI8) == S_OK && dst.vt == VT_UI8 && dst.uhVal.QuadPart == 50000);
        PropVariantClear(&dst);
        CHECK(pPvChangeType(&dst, &pv, 0, VT_R8) == S_OK && dst.vt == VT_R8 && dst.dblVal == 50000.0);
        PropVariantClear(&dst);

        /* PropVariantCompareEx with PVCF_USESTRCMP (0x00000002) */
        PROPVARIANT s1, s2;
        PropVariantInit(&s1); PropVariantInit(&s2);
        s1.vt = VT_LPWSTR; s1.pwszVal = L"abc";
        s2.vt = VT_LPWSTR; s2.pwszVal = L"abd";
        CHECK(pPvCmpEx(&s1, &s2, 0, 0x00000002) < 0);

        /* PSRefreshPropertySchema & InitPropVariantFromResource */
        CHECK_XMM_CALL(pPSRefresh, 0, 0, 0, (HRESULT)_xr == S_OK);
        CHECK(pPSRefresh() == S_OK);
        PROPVARIANT res_pv;
        PropVariantInit(&res_pv);
        CHECK(FAILED(pInitPvRes(GetModuleHandleW(NULL), 65534, &res_pv)));
    }
}

static const GUID kAttrU32  = { 0x68010001, 0x1440, 0x4000, { 1, 0, 0, 0, 0, 0, 0, 1 } };
static const GUID kAttrU64  = { 0x68010002, 0x1440, 0x4000, { 1, 0, 0, 0, 0, 0, 0, 2 } };
static const GUID kAttrStr  = { 0x68010003, 0x1440, 0x4000, { 1, 0, 0, 0, 0, 0, 0, 3 } };
static const GUID kAttrBlob = { 0x68010004, 0x1440, 0x4000, { 1, 0, 0, 0, 0, 0, 0, 4 } };
static const GUID kAttrUnk  = { 0x68010005, 0x1440, 0x4000, { 1, 0, 0, 0, 0, 0, 0, 5 } };

typedef struct {
    IMFAttributes *attr;
    HANDLE started;
    HANDLE done;
    volatile LONG acquired_before_release;
    volatile LONG saw_updated;
    volatile LONG release_flag;
} lock_ctx_t;

static DWORD WINAPI contender_thread(void *arg)
{
    lock_ctx_t *c = (lock_ctx_t *)arg;
    SetEvent(c->started);
    IMFAttributes_LockStore(c->attr);
    if (!InterlockedCompareExchange(&c->release_flag, 0, 0))
        InterlockedExchange(&c->acquired_before_release, 1);
    UINT32 v = 0;
    if (IMFAttributes_GetUINT32(c->attr, &kAttrU32, &v) == S_OK && v == 0xCAFEBABEu)
        InterlockedExchange(&c->saw_updated, 1);
    IMFAttributes_SetUINT32(c->attr, &kAttrU32, 0x13572468u);
    IMFAttributes_UnlockStore(c->attr);
    SetEvent(c->done);
    return 0;
}

static DWORD WINAPI foreign_unlock_thread(void *arg)
{
    IMFAttributes *attr = (IMFAttributes *)arg;
    /* Must NOT steal/release lock held by main thread! */
    HRESULT hr = IMFAttributes_UnlockStore(attr);
    return hr == S_OK ? 0 : 1;
}

static void test_mfplat_and_callmutex(void)
{
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK);

    HMODULE hmf = LoadLibraryW(L"mfplat.dll");
    CHECK(hmf != NULL);
    HRESULT (WINAPI *pPathFromUrl)(LPCWSTR, LPWSTR *) = (void *)GetProcAddress(hmf, "MFCreatePathFromURL");
    HRESULT (WINAPI *pSerAttr)(IMFAttributes *, DWORD, IStream *) = (void *)GetProcAddress(hmf, "MFSerializeAttributesToStream");
    HRESULT (WINAPI *pDeserAttr)(IMFAttributes *, DWORD, IStream *) = (void *)GetProcAddress(hmf, "MFDeserializeAttributesFromStream");
    CHECK(pPathFromUrl && pSerAttr && pDeserAttr);

    /* 1. MFCreatePathFromURL cold + warm + invalid */
    for (int i = 0; i < 3; i++) {
        LPWSTR path = NULL;
        CHECK(pPathFromUrl(L"file:///C:/foo/bar%20baz.mp4", &path) == S_OK && path != NULL);
        if (path) {
            CHECK(wcsstr(path, L"bar baz.mp4") != NULL);
            CoTaskMemFree(path);
        }
    }
    CHECK(pPathFromUrl(NULL, NULL) == E_POINTER);

    /* 2. Attributes::lock_ CallMutex: recursive LockStore/UnlockStore, XMM preservation, unbalanced UnlockStore */
    IMFAttributes *a = NULL, *b = NULL, *child = NULL;
    CHECK(MFCreateAttributes(&a, 4) == S_OK && a);
    CHECK(MFCreateAttributes(&b, 4) == S_OK && b);
    CHECK(MFCreateAttributes(&child, 2) == S_OK && child);
    CHECK(IMFAttributes_SetUINT32(child, &kAttrU32, 777u) == S_OK);

    /* Unbalanced UnlockStore before any LockStore must be a safe no-op */
    CHECK_XMM_CALL(a->lpVtbl->UnlockStore, a, 0, 0, (HRESULT)_xr == S_OK);
    CHECK(IMFAttributes_UnlockStore(a) == S_OK);
    CHECK_XMM_CALL(a->lpVtbl->LockStore, a, 0, 0, (HRESULT)_xr == S_OK);
    CHECK(IMFAttributes_LockStore(a) == S_OK);
    CHECK(IMFAttributes_SetUINT32(a, &kAttrU32, 42u) == S_OK);
    UINT32 v32 = 0;
    CHECK(IMFAttributes_GetUINT32(a, &kAttrU32, &v32) == S_OK && v32 == 42u);
    CHECK_XMM_CALL(a->lpVtbl->UnlockStore, a, 0, 0, (HRESULT)_xr == S_OK);
    CHECK(IMFAttributes_UnlockStore(a) == S_OK);
    CHECK(IMFAttributes_UnlockStore(a) == S_OK); /* extra unbalanced unlock */

    /* Cross-thread foreign UnlockStore must NOT release holder's lock, and contender must block until holder unlocks */
    CHECK(IMFAttributes_LockStore(a) == S_OK);
    HANDLE hForeign = CreateThread(NULL, 0, foreign_unlock_thread, a, 0, NULL);
    CHECK(hForeign != NULL);
    CHECK(WaitForSingleObject(hForeign, 5000) == WAIT_OBJECT_0);
    DWORD exitCode = 99;
    CHECK(GetExitCodeThread(hForeign, &exitCode) && exitCode == 0);
    CloseHandle(hForeign);

    lock_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.attr = a;
    ctx.started = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hCont = CreateThread(NULL, 0, contender_thread, &ctx, 0, NULL);
    CHECK(hCont != NULL);
    CHECK(WaitForSingleObject(ctx.started, 5000) == WAIT_OBJECT_0);
    Sleep(30);
    CHECK(WaitForSingleObject(ctx.done, 0) == WAIT_TIMEOUT);
    CHECK(IMFAttributes_SetUINT32(a, &kAttrU32, 0xCAFEBABEu) == S_OK);
    InterlockedExchange(&ctx.release_flag, 1);
    CHECK(IMFAttributes_UnlockStore(a) == S_OK);
    CHECK(WaitForSingleObject(ctx.done, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(hCont, 5000) == WAIT_OBJECT_0);
    CHECK(ctx.acquired_before_release == 0);
    CHECK(ctx.saw_updated == 1);
    CHECK(IMFAttributes_GetUINT32(a, &kAttrU32, &v32) == S_OK && v32 == 0x13572468u);
    CloseHandle(hCont);
    CloseHandle(ctx.started);
    CloseHandle(ctx.done);

    /* 3. CopyAllItems + MFSerializeAttributesToStream / MFDeserializeAttributesFromStream (with VT_UNKNOWN BYREF) */
    CHECK(IMFAttributes_SetUINT64(a, &kAttrU64, 0x0102030405060708ull) == S_OK);
    CHECK(IMFAttributes_SetString(a, &kAttrStr, L"titania-h68") == S_OK);
    BYTE blob[5] = { 9, 8, 7, 6, 5 };
    CHECK(IMFAttributes_SetBlob(a, &kAttrBlob, blob, 5) == S_OK);
    CHECK(IMFAttributes_SetUnknown(a, &kAttrUnk, (IUnknown *)child) == S_OK);

    CHECK(IMFAttributes_CopyAllItems(a, b) == S_OK);
    UINT64 v64 = 0;
    CHECK(IMFAttributes_GetUINT64(b, &kAttrU64, &v64) == S_OK && v64 == 0x0102030405060708ull);
    WCHAR sbuf[32] = { 0 };
    CHECK(IMFAttributes_GetString(b, &kAttrStr, sbuf, 32, NULL) == S_OK && wcscmp(sbuf, L"titania-h68") == 0);

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
    CHECK(pSerAttr(a, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, stm) == S_OK);
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK);

    IMFAttributes *c = NULL;
    CHECK(MFCreateAttributes(&c, 4) == S_OK && c);
    CHECK(pDeserAttr(c, MF_ATTRIBUTE_SERIALIZE_UNKNOWN_BYREF, stm) == S_OK);
    UINT32 c32 = 0;
    CHECK(IMFAttributes_GetUINT32(c, &kAttrU32, &c32) == S_OK && c32 == 0x13572468u);
    IMFAttributes *c_child = NULL;
    CHECK(IMFAttributes_GetUnknown(c, &kAttrUnk, &IID_IMFAttributes, (void **)&c_child) == S_OK && c_child);
    if (c_child) {
        UINT32 cv = 0;
        CHECK(IMFAttributes_GetUINT32(c_child, &kAttrU32, &cv) == S_OK && cv == 777u);
        IMFAttributes_Release(c_child);
    }
    IStream_Release(stm);

    /* 4. Derived Attributes classes (IMFSample, IMFTopology, IMFTopologyNode) LockStore/UnlockStore */
    IMFSample *samp = NULL;
    CHECK(MFCreateSample(&samp) == S_OK && samp);
    if (samp) {
        CHECK(IMFSample_LockStore(samp) == S_OK);
        CHECK(IMFSample_SetUINT32(samp, &kAttrU32, 99u) == S_OK);
        CHECK(IMFSample_UnlockStore(samp) == S_OK);
        IMFSample_Release(samp);
    }
    IMFTopology *topo = NULL;
    IMFTopologyNode *node = NULL;
    CHECK(MFCreateTopology(&topo) == S_OK && topo);
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &node) == S_OK && node);
    if (topo && node) {
        CHECK(IMFTopology_LockStore(topo) == S_OK);
        CHECK(IMFTopology_AddNode(topo, node) == S_OK);
        CHECK(IMFTopology_UnlockStore(topo) == S_OK);
    }
    if (node) IMFTopologyNode_Release(node);
    if (topo) IMFTopology_Release(topo);

    IMFAttributes_Release(c);
    IMFAttributes_Release(b);
    IMFAttributes_Release(a);
    IMFAttributes_Release(child);
    CHECK(MFShutdown() == S_OK);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    test_propsys_cached_builtins();
    test_mfplat_and_callmutex();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H68_PROPSYS_MF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H68_PROPSYS_MF_1440 OK\n");
    return 0;
}
