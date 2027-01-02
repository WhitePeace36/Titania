/* Regression test for Bug Hunt 89 P3 COM41 (H84-AV-12 + H87-PRF-06 Wave 41):
 * Fault-safe COM/export out-parameter clears & publishes, multi-out non-clobber,
 * rollback on fault, zero COM/CoTaskMem leaks, struct padding zeroing,
 * SysvScopedLock sweep, happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/mfplat.cpp
 *   2. src/dstorage.cpp
 *   3. src/explorer.cpp
 *   4. src/xps.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(void *u)
{
    IUnknown *unk = (IUnknown *)u;
    IUnknown_AddRef(unk);
    return IUnknown_Release(unk);
}

/* ================================================================== 1. mfplat.cpp */

static const GUID kIID_IMFAttributes = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID kIID_IMFMediaType  = { 0x44ae0fa8, 0xea31, 0x4109, { 0x8d, 0x2e, 0x4c, 0xae, 0x49, 0x97, 0xc5, 0x55 } };
static const GUID kIID_IMFMediaBuffer = { 0x045fa593, 0x8799, 0x42b8, { 0xbc, 0x8d, 0x89, 0x68, 0xc6, 0x45, 0x35, 0x07 } };
static const GUID kIID_IMFSample     = { 0xc40a00f2, 0xb93a, 0x4d80, { 0xae, 0x8c, 0x5a, 0x1c, 0x63, 0x4f, 0x58, 0xe4 } };
static const GUID kIID_IMFCollection = { 0x5bc8a76b, 0x869a, 0x46a3, { 0x9b, 0x03, 0xfa, 0x21, 0x8a, 0x66, 0xdb, 0xbe } };
static const GUID kIID_IMFPluginControl = { 0x5c6c44bf, 0x1db6, 0x435b, { 0x92, 0x49, 0xe8, 0xcd, 0x10, 0xfd, 0xec, 0x96 } };
static const GUID kIID_IPropertyStore = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID kMF_MT_MAJOR_TYPE  = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID kMF_MT_SUBTYPE     = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID kMFMediaType_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFAudioFormat_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kAM_MEDIA_TYPE_REP = { 0xe2e42ad2, 0x132c, 0x491e, { 0xa2, 0x68, 0x3c, 0x7c, 0x2d, 0xca, 0x18, 0x1f } };

typedef struct {
    void *slots[33];
    HRESULT (WINAPI *GetMajorType)(void *, GUID *);
    HRESULT (WINAPI *IsCompressedFormat)(void *, BOOL *);
    HRESULT (WINAPI *IsEqual)(void *, void *, DWORD *);
    HRESULT (WINAPI *GetRepresentation)(void *, GUID, void **);
    HRESULT (WINAPI *FreeRepresentation)(void *, GUID, void *);
} IMFMediaType_vtbl_;
typedef struct { const IMFMediaType_vtbl_ *vt; } IMFMediaType_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock)(void *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(void *);
    HRESULT (WINAPI *GetCurrentLength)(void *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
} IMFMediaBuffer_vtbl_;
typedef struct { const IMFMediaBuffer_vtbl_ *vt; } IMFMediaBuffer_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetEvent)(void *, DWORD, void **);
    HRESULT (WINAPI *BeginGetEvent)(void *, void *, IUnknown *);
    HRESULT (WINAPI *EndGetEvent)(void *, void *, void **);
    HRESULT (WINAPI *QueueEvent)(void *, void *);
    HRESULT (WINAPI *QueueEventParamVar)(void *, DWORD, const GUID *, HRESULT, const PROPVARIANT *);
    HRESULT (WINAPI *QueueEventParamUnk)(void *, DWORD, const GUID *, HRESULT, IUnknown *);
    HRESULT (WINAPI *Shutdown)(void *);
} IMFMediaEventQueue_vtbl_;
typedef struct { const IMFMediaEventQueue_vtbl_ *vt; } IMFMediaEventQueue_t;

static void test_mfplat(void)
{
    HMODULE hm = LoadLibraryA("mfplat.dll");
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hm != NULL, "LoadLibrary(mfplat.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreateMediaType)(void **);
    typedef HRESULT (WINAPI *fn_MFCreateMemoryBuffer)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_MFCreateEventQueue)(void **);
    typedef HRESULT (WINAPI *fn_CreatePropertyStore)(void **);
    typedef HRESULT (WINAPI *fn_MFGetPluginControl)(void **);
    typedef HRESULT (WINAPI *fn_MFCreatePathFromURL)(const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *fn_MFCreateWaveFormatExFromMFMediaType)(void *, void **, UINT *, UINT);
    typedef HRESULT (WINAPI *fn_PVI64)(const PROPVARIANT *, LONGLONG *);
    typedef HRESULT (WINAPI *fn_PVU64)(const PROPVARIANT *, ULONGLONG *);
    typedef HRESULT (WINAPI *fn_PVI32)(const PROPVARIANT *, LONG *);
    typedef HRESULT (WINAPI *fn_PVU32)(const PROPVARIANT *, ULONG *);
    typedef HRESULT (WINAPI *fn_PVDbl)(const PROPVARIANT *, double *);
    typedef HRESULT (WINAPI *fn_PVBool)(const PROPVARIANT *, BOOL *);

    fn_MFStartup pStartup = (fn_MFStartup)(void *)GetProcAddress(hm, "MFStartup");
    fn_MFShutdown pShutdown = (fn_MFShutdown)(void *)GetProcAddress(hm, "MFShutdown");
    fn_MFCreateMediaType pCreateMT = (fn_MFCreateMediaType)(void *)GetProcAddress(hm, "MFCreateMediaType");
    fn_MFCreateMemoryBuffer pCreateMB = (fn_MFCreateMemoryBuffer)(void *)GetProcAddress(hm, "MFCreateMemoryBuffer");
    fn_MFCreateEventQueue pCreateEQ = (fn_MFCreateEventQueue)(void *)GetProcAddress(hm, "MFCreateEventQueue");
    fn_CreatePropertyStore pCreatePS = (fn_CreatePropertyStore)(void *)GetProcAddress(hm, "CreatePropertyStore");
    fn_MFGetPluginControl pGetPC = (fn_MFGetPluginControl)(void *)GetProcAddress(hm, "MFGetPluginControl");
    fn_MFCreatePathFromURL pPathFromURL = (fn_MFCreatePathFromURL)(void *)GetProcAddress(hm, "MFCreatePathFromURL");
    fn_MFCreateWaveFormatExFromMFMediaType pWfx = (fn_MFCreateWaveFormatExFromMFMediaType)(void *)GetProcAddress(hm, "MFCreateWaveFormatExFromMFMediaType");

    CHECK(pStartup && pShutdown && pCreateMT && pCreateMB && pCreateEQ && pCreatePS && pGetPC, "mfplat exports");
    if (!pStartup || !pShutdown || !pCreateMT || !pCreateMB || !pCreateEQ || !pCreatePS || !pGetPC) return;

    CHECK(pStartup(0x00020070, 0) == S_OK, "MFStartup");

    /* Factories with RO/NA out-params must return E_POINTER/E_INVALIDARG without faulting */
    XMM_BEGIN();
    CHECK(pCreateMT((void **)g_ro_page) == E_POINTER, "MFCreateMediaType(RO)");
    CHECK(pCreateMB(64, (void **)g_ro_page) == E_POINTER, "MFCreateMemoryBuffer(RO)");
    CHECK(pCreateEQ((void **)g_ro_page) == E_POINTER, "MFCreateEventQueue(RO)");
    CHECK(pCreatePS(NULL) == E_INVALIDARG, "CreatePropertyStore(NULL)");
    CHECK(pCreatePS((void **)g_ro_page) == E_INVALIDARG, "CreatePropertyStore(RO)");
    CHECK(pGetPC((void **)g_ro_page) == E_POINTER, "MFGetPluginControl(RO)");
    if (pPathFromURL) {
        CHECK(pPathFromURL(L"file:///C:/test.txt", (WCHAR **)g_ro_page) == E_POINTER, "MFCreatePathFromURL(RO out)");
        WCHAR *pout = (WCHAR *)(uintptr_t)0xdeadbeef;
        CHECK(pPathFromURL((const WCHAR *)g_na_page, &pout) == E_POINTER && pout == NULL, "MFCreatePathFromURL(NA url)");
    }
    XMM_CHECK("mfplat factories");
    check_ro_untouched("mfplat factories");

    /* MediaType fault-safety: IsCompressedFormat, IsEqual, GetRepresentation, FreeRepresentation */
    IMFMediaType_t *mt = NULL;
    CHECK(pCreateMT((void **)&mt) == S_OK && mt, "MFCreateMediaType happy");
    if (mt) {
        ULONG r0 = com_refcount(mt);
        CHECK(((IUnknown *)mt)->lpVtbl->QueryInterface((IUnknown *)mt, &kIID_IMFMediaType, (void **)g_ro_page) == E_POINTER, "MT::QI(RO)");
        CHECK(com_refcount(mt) == r0, "MT::QI(RO) ref leak");
        XMM_BEGIN();
        CHECK(mt->vt->IsCompressedFormat(mt, (BOOL *)g_ro_page) == E_POINTER, "MT::IsCompressedFormat(RO)");
        CHECK(mt->vt->IsEqual(mt, mt, (DWORD *)g_ro_page) == E_POINTER, "MT::IsEqual(RO flags)");
        CHECK(mt->vt->GetRepresentation(mt, kAM_MEDIA_TYPE_REP, (void **)g_ro_page) == E_POINTER, "MT::GetRepresentation(RO)");
        CHECK(mt->vt->FreeRepresentation(mt, kAM_MEDIA_TYPE_REP, g_na_page) == E_POINTER, "MT::FreeRepresentation(NA)");
        XMM_CHECK("MediaType fault-safety");

        /* Happy path: SetGUID major+subtype, IsEqual, GetRepresentation, FreeRepresentation, WaveFormatEx */
        typedef HRESULT (WINAPI *fn_SetGUID)(void *, const GUID *, const GUID *);
        fn_SetGUID set_guid = (fn_SetGUID)mt->vt->slots[24];
        CHECK(set_guid(mt, &kMF_MT_MAJOR_TYPE, &kMFMediaType_Audio) == S_OK, "MT::SetGUID(major)");
        CHECK(set_guid(mt, &kMF_MT_SUBTYPE, &kMFAudioFormat_PCM) == S_OK, "MT::SetGUID(sub)");
        DWORD eq_flags = 0;
        CHECK(mt->vt->IsEqual(mt, mt, &eq_flags) == S_OK && eq_flags == 15, "MT::IsEqual happy flags=%lu", (unsigned long)eq_flags);
        void *rep = NULL;
        CHECK(mt->vt->GetRepresentation(mt, kAM_MEDIA_TYPE_REP, &rep) == S_OK && rep != NULL, "MT::GetRepresentation happy");
        if (rep) CHECK(mt->vt->FreeRepresentation(mt, kAM_MEDIA_TYPE_REP, rep) == S_OK, "MT::FreeRepresentation happy");
        if (pWfx) {
            void *wfx_sentinel = (void *)(uintptr_t)0x12345678;
            CHECK(pWfx(mt, &wfx_sentinel, (UINT *)g_ro_page, 0) == E_POINTER && wfx_sentinel == (void *)(uintptr_t)0x12345678,
                  "MFCreateWaveFormatExFromMFMediaType(RO size) must not clobber out");
            void *wfx = NULL; UINT wfx_sz = 0;
            CHECK(pWfx(mt, &wfx, &wfx_sz, 0) == S_OK && wfx && wfx_sz >= 18, "MFCreateWaveFormatEx happy");
            if (wfx) CoTaskMemFree(wfx);
        }
        IUnknown_Release((IUnknown *)mt);
    }

    /* MemoryBuffer multi-out non-clobber & fault-safety */
    IMFMediaBuffer_t *mb = NULL;
    CHECK(pCreateMB(128, (void **)&mb) == S_OK && mb, "MFCreateMemoryBuffer happy");
    if (mb) {
        BYTE *bp = (BYTE *)(uintptr_t)0x11112222;
        DWORD mx = 0x33334444;
        CHECK(mb->vt->Lock(mb, &bp, &mx, (DWORD *)g_ro_page) == E_POINTER, "MB::Lock(RO cur)");
        CHECK(bp == (BYTE *)(uintptr_t)0x11112222 && mx == 0x33334444, "MB::Lock(RO cur) non-clobber");
        CHECK(mb->vt->GetCurrentLength(mb, (DWORD *)g_ro_page) == E_POINTER, "MB::GetCurrentLength(RO)");
        CHECK(mb->vt->GetMaxLength(mb, (DWORD *)g_ro_page) == E_POINTER, "MB::GetMaxLength(RO)");
        DWORD cur = 99;
        CHECK(mb->vt->Lock(mb, &bp, &mx, &cur) == S_OK && bp && mx == 128 && cur == 0, "MB::Lock happy");
        CHECK(mb->vt->Unlock(mb) == S_OK, "MB::Unlock happy");
        IUnknown_Release((IUnknown *)mb);
    }

    /* EventQueue fault-safety */
    IMFMediaEventQueue_t *eq = NULL;
    CHECK(pCreateEQ((void **)&eq) == S_OK && eq, "MFCreateEventQueue happy");
    if (eq) {
        CHECK(eq->vt->GetEvent(eq, 1, (void **)g_ro_page) == E_POINTER, "EQ::GetEvent(RO)");
        CHECK(eq->vt->EndGetEvent(eq, (void *)eq, (void **)g_ro_page) == E_POINTER, "EQ::EndGetEvent(RO)");
        CHECK(eq->vt->Shutdown(eq) == S_OK, "EQ::Shutdown");
        IUnknown_Release((IUnknown *)eq);
    }

    /* CreatePropertyStore + MFGetPluginControl happy paths */
    IUnknown *ps = NULL, *pc = NULL;
    CHECK(pCreatePS((void **)&ps) == S_OK && ps, "CreatePropertyStore happy");
    if (ps) {
        ULONG r0 = com_refcount(ps);
        CHECK(IUnknown_QueryInterface(ps, &kIID_IPropertyStore, (void **)g_ro_page) == E_POINTER, "PS::QI(RO)");
        CHECK(com_refcount(ps) == r0, "PS::QI(RO) ref leak");
        IUnknown_Release(ps);
    }
    CHECK(pGetPC((void **)&pc) == S_OK && pc, "MFGetPluginControl happy");
    if (pc) {
        ULONG r0 = com_refcount(pc);
        CHECK(IUnknown_QueryInterface(pc, &kIID_IMFPluginControl, (void **)g_ro_page) == E_POINTER, "PC::QI(RO)");
        CHECK(com_refcount(pc) == r0, "PC::QI(RO) ref leak");
        IUnknown_Release(pc);
    }

    /* PropVariantTo* fault-safety + happy path */
    if (hp) {
        fn_PVI64 pI64 = (fn_PVI64)(void *)GetProcAddress(hp, "PropVariantToInt64");
        fn_PVU64 pU64 = (fn_PVU64)(void *)GetProcAddress(hp, "PropVariantToUInt64");
        fn_PVI32 pI32 = (fn_PVI32)(void *)GetProcAddress(hp, "PropVariantToInt32");
        fn_PVU32 pU32 = (fn_PVU32)(void *)GetProcAddress(hp, "PropVariantToUInt32");
        fn_PVDbl pDbl = (fn_PVDbl)(void *)GetProcAddress(hp, "PropVariantToDouble");
        fn_PVBool pBool = (fn_PVBool)(void *)GetProcAddress(hp, "PropVariantToBoolean");
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_I4;
        pv.lVal = 42;
        XMM_BEGIN();
        if (pI64) {
            LONGLONG v = 0;
            CHECK(pI64((const PROPVARIANT *)g_na_page, &v) == E_INVALIDARG, "PVToI64(NA src)");
            CHECK(pI64(&pv, (LONGLONG *)g_ro_page) == E_INVALIDARG, "PVToI64(RO out)");
            CHECK(pI64(&pv, &v) == S_OK && v == 42, "PVToI64 happy");
        }
        if (pU64) {
            ULONGLONG v = 0;
            CHECK(pU64((const PROPVARIANT *)g_na_page, &v) == E_INVALIDARG, "PVToU64(NA src)");
            CHECK(pU64(&pv, (ULONGLONG *)g_ro_page) == E_INVALIDARG, "PVToU64(RO out)");
            CHECK(pU64(&pv, &v) == S_OK && v == 42, "PVToU64 happy");
        }
        if (pI32) {
            LONG v = 0;
            CHECK(pI32((const PROPVARIANT *)g_na_page, &v) == E_INVALIDARG, "PVToI32(NA src)");
            CHECK(pI32(&pv, (LONG *)g_ro_page) == E_INVALIDARG, "PVToI32(RO out)");
            CHECK(pI32(&pv, &v) == S_OK && v == 42, "PVToI32 happy");
        }
        if (pU32) {
            ULONG v = 0;
            CHECK(pU32((const PROPVARIANT *)g_na_page, &v) == E_INVALIDARG, "PVToU32(NA src)");
            CHECK(pU32(&pv, (ULONG *)g_ro_page) == E_INVALIDARG, "PVToU32(RO out)");
            CHECK(pU32(&pv, &v) == S_OK && v == 42, "PVToU32 happy");
        }
        if (pDbl) {
            double v = 0;
            CHECK(pDbl((const PROPVARIANT *)g_na_page, &v) == E_INVALIDARG, "PVToDbl(NA src)");
            CHECK(pDbl(&pv, (double *)g_ro_page) == E_INVALIDARG, "PVToDbl(RO out)");
            CHECK(pDbl(&pv, &v) == S_OK && v == 42.0, "PVToDbl happy");
        }
        if (pBool) {
            BOOL v = FALSE;
            CHECK(pBool((const PROPVARIANT *)g_na_page, &v) == E_INVALIDARG, "PVToBool(NA src)");
            CHECK(pBool(&pv, (BOOL *)g_ro_page) == E_INVALIDARG, "PVToBool(RO out)");
            CHECK(pBool(&pv, &v) == S_OK && v == TRUE, "PVToBool happy");
        }
        XMM_CHECK("PropVariantTo*");
    }

    CHECK(pShutdown() == S_OK, "MFShutdown");
    check_ro_untouched("mfplat end");
}

/* ================================================================== 2. dstorage.cpp */

static const GUID kIID_IDStorageFactory = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kIID_IDStorageQueue2  = { 0xb1c9d643, 0x3a49, 0x44a2, { 0xb4, 0x6f, 0x65, 0x36, 0x49, 0x47, 0x0d, 0x18 } };
static const GUID kIID_IDStorageStatusArray = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const GUID kIID_IDStorageCompressionCodec = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };
static const GUID kIID_IDStorageCustomDecompressionQueue1 = { 0x0d47c6c9, 0xe61a, 0x4706, { 0x93, 0xb4, 0x68, 0xbf, 0xe3, 0xf4, 0xaa, 0x4a } };

typedef struct {
    uint64_t SourceType;
    uint16_t Capacity;
    int8_t   Priority;
    const char *Name;
    IUnknown *Device;
} DS_QUEUE_DESC;

typedef struct {
    DS_QUEUE_DESC Desc;
    uint16_t EmptySlotCount;
    uint16_t RequestCountUntilAutoSubmit;
} DS_QUEUE_INFO;

typedef struct {
    uint8_t CompressionFormat;
    uint8_t GaclTransformType;
    uint8_t Reserved1[6];
    uint64_t Types;
} DS_REQ_OPTS;

typedef struct {
    DS_REQ_OPTS Options;
    union {
        struct { const void *Source; uint32_t Size; } Memory;
        uint8_t pad_src[24];
    } Source;
    union {
        struct { void *Buffer; uint32_t Size; } Memory;
        uint8_t pad_dst[40];
    } Destination;
    uint32_t UncompressedSize;
    uint64_t CancellationTag;
    const char *Name;
} DS_REQ;

typedef struct {
    uint64_t Id;
    uint8_t  CompressionFormat;
    uint8_t  Reserved[3];
    uint32_t Flags;
    uint64_t SrcSize;
    const void *SrcBuffer;
    uint64_t DstSize;
    void *DstBuffer;
} DS_CUSTOM_REQ;

typedef struct {
    uint64_t Id;
    HRESULT  Result;
} DS_CUSTOM_RES;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateQueue)(void *, const DS_QUEUE_DESC *, const GUID *, void **);
    HRESULT (WINAPI *OpenFile)(void *, const WCHAR *, const GUID *, void **);
    HRESULT (WINAPI *CreateStatusArray)(void *, uint32_t, const char *, const GUID *, void **);
    void    (WINAPI *SetDebugFlags)(void *, uint32_t);
    HRESULT (WINAPI *SetStagingBufferSize)(void *, uint32_t);
} IDStorageFactory_vtbl_;
typedef struct { const IDStorageFactory_vtbl_ *vt; } IDStorageFactory_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *EnqueueRequest)(void *, const DS_REQ *);
    void    (WINAPI *EnqueueStatus)(void *, void *, uint32_t);
    void    (WINAPI *EnqueueSignal)(void *, void *, uint64_t);
    void    (WINAPI *Submit)(void *);
    void    (WINAPI *CancelRequestsWithTag)(void *, uint64_t, uint64_t);
    void    (WINAPI *Close)(void *);
    HANDLE  (WINAPI *GetErrorEvent)(void *);
    void    (WINAPI *RetrieveErrorRecord)(void *, void *);
    void    (WINAPI *Query)(void *, DS_QUEUE_INFO *);
    void    (WINAPI *EnqueueSetEvent)(void *, HANDLE);
    uint32_t (WINAPI *GetCompressionSupport)(void *, uint8_t);
} IDStorageQueue2_vtbl_;
typedef struct { const IDStorageQueue2_vtbl_ *vt; } IDStorageQueue2_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HANDLE  (WINAPI *GetEvent)(void *);
    HRESULT (WINAPI *GetRequests)(void *, uint32_t, DS_CUSTOM_REQ *, uint32_t *);
    HRESULT (WINAPI *SetRequestResults)(void *, uint32_t, const DS_CUSTOM_RES *);
    HRESULT (WINAPI *GetRequests1)(void *, uint32_t, uint32_t, DS_CUSTOM_REQ *, uint32_t *);
} IDStorageCustomDecompQueue1_vtbl_;
typedef struct { const IDStorageCustomDecompQueue1_vtbl_ *vt; } IDStorageCustomDecompQueue1_t;

static void test_dstorage(void)
{
    HMODULE hd = LoadLibraryA("dstorage.dll");
    CHECK(hd != NULL, "LoadLibrary(dstorage.dll)");
    if (!hd) return;

    typedef HRESULT (WINAPI *fn_GetFactory)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CreateCodec)(uint8_t, uint32_t, const GUID *, void **);
    fn_GetFactory pGetFactory = (fn_GetFactory)(void *)GetProcAddress(hd, "DStorageGetFactory");
    fn_CreateCodec pCreateCodec = (fn_CreateCodec)(void *)GetProcAddress(hd, "DStorageCreateCompressionCodec");
    CHECK(pGetFactory && pCreateCodec, "dstorage exports");
    if (!pGetFactory || !pCreateCodec) return;

    XMM_BEGIN();
    CHECK(pGetFactory(&kIID_IDStorageFactory, (void **)g_ro_page) == E_POINTER, "DStorageGetFactory(RO ppv)");
    void *outp = (void *)(uintptr_t)0xdead;
    CHECK(pGetFactory((const GUID *)g_na_page, &outp) == E_POINTER && outp == NULL, "DStorageGetFactory(NA riid)");
    CHECK(pCreateCodec(1, 1, &kIID_IDStorageCompressionCodec, (void **)g_ro_page) == E_POINTER, "DStorageCreateCompressionCodec(RO ppv)");
    outp = (void *)(uintptr_t)0xdead;
    CHECK(pCreateCodec(1, 1, (const GUID *)g_na_page, &outp) == E_POINTER && outp == NULL, "DStorageCreateCompressionCodec(NA riid)");
    XMM_CHECK("dstorage exports");

    IDStorageFactory_t *fac = NULL;
    CHECK(pGetFactory(&kIID_IDStorageFactory, (void **)&fac) == S_OK && fac, "DStorageGetFactory happy");
    if (!fac) return;

    ULONG fr0 = com_refcount(fac);
    CHECK(fac->vt->QueryInterface(fac, &kIID_IDStorageFactory, (void **)g_ro_page) == E_POINTER, "DsFactory::QI(RO)");
    CHECK(fac->vt->QueryInterface(fac, &kIID_IDStorageCustomDecompressionQueue1, (void **)g_ro_page) == E_POINTER, "DsFactory::QI(CustomQ, RO)");
    CHECK(com_refcount(fac) == fr0, "DsFactory::QI(RO) ref leak");

    /* StatusArray QI fault-safety */
    IUnknown *sa = NULL;
    CHECK(fac->vt->CreateStatusArray(fac, 4, "test", &kIID_IDStorageStatusArray, (void **)&sa) == S_OK && sa, "CreateStatusArray happy");
    if (sa) {
        ULONG sr0 = com_refcount(sa);
        CHECK(IUnknown_QueryInterface(sa, &kIID_IDStorageStatusArray, (void **)g_ro_page) == E_POINTER, "DsStatusArray::QI(RO)");
        CHECK(com_refcount(sa) == sr0, "DsStatusArray::QI(RO) ref leak");
        IUnknown_Release(sa);
    }

    /* Codec QI fault-safety */
    IUnknown *codec = NULL;
    CHECK(pCreateCodec(1, 1, &kIID_IDStorageCompressionCodec, (void **)&codec) == S_OK && codec, "CreateCompressionCodec happy");
    if (codec) {
        ULONG cr0 = com_refcount(codec);
        CHECK(IUnknown_QueryInterface(codec, &kIID_IDStorageCompressionCodec, (void **)g_ro_page) == E_POINTER, "DsGDeflateCodec::QI(RO)");
        CHECK(com_refcount(codec) == cr0, "DsGDeflateCodec::QI(RO) ref leak");
        IUnknown_Release(codec);
    }

    /* Queue QI + Query padding zeroing + CustomDecompQueue fault rollback */
    DS_QUEUE_DESC qd;
    memset(&qd, 0, sizeof(qd));
    qd.SourceType = 1; /* MEMORY */
    qd.Capacity = 128;
    qd.Priority = 0;
    qd.Name = "h89_com41_q";
    IDStorageQueue2_t *q = NULL;
    CHECK(fac->vt->CreateQueue(fac, &qd, &kIID_IDStorageQueue2, (void **)&q) == S_OK && q, "CreateQueue happy");
    if (q) {
        ULONG qr0 = com_refcount(q);
        CHECK(q->vt->QueryInterface(q, &kIID_IDStorageQueue2, (void **)g_ro_page) == E_POINTER, "DsQueue::QI(RO)");
        CHECK(com_refcount(q) == qr0, "DsQueue::QI(RO) ref leak");

        /* Verify Query zeroes padding bytes */
        DS_QUEUE_INFO qi;
        memset(&qi, 0xCC, sizeof(qi));
        XMM_BEGIN();
        q->vt->Query(q, &qi);
        XMM_CHECK("DsQueue::Query");
        CHECK(qi.Desc.Capacity == 128 && qi.Desc.SourceType == 1, "DsQueue::Query values");
        /* Check trailing padding byte in DS_QUEUE_INFO is zeroed */
        const uint8_t *qbytes = (const uint8_t *)&qi;
        CHECK(qbytes[sizeof(DS_QUEUE_INFO) - 1] == 0, "DsQueue::Query trailing padding zeroed");

        /* Custom decompression queue fault-rollback test:
         * enqueue a custom-compressed MEMORY->MEMORY request, wait for event,
         * call GetRequests with RO requests buffer (must fail E_POINTER and NOT orphan the job!),
         * then call GetRequests with valid buffer and verify we still get the request and complete it! */
        IDStorageCustomDecompQueue1_t *cq = NULL;
        CHECK(fac->vt->QueryInterface(fac, &kIID_IDStorageCustomDecompressionQueue1, (void **)&cq) == S_OK && cq, "QI CustomDecompQueue1");
        if (cq) {
            uint8_t src_data[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            uint8_t dst_data[16] = { 0 };
            HANDLE done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE cq_ev = cq->vt->GetEvent(cq);
            CHECK(done_ev && cq_ev, "custom decomp events");
            if (done_ev && cq_ev) {
                DS_REQ req;
                memset(&req, 0, sizeof(req));
                req.Options.CompressionFormat = 0x80; /* CUSTOM_0 */
                req.Options.Types = 1; /* MEMORY -> MEMORY */
                req.Source.Memory.Source = src_data;
                req.Source.Memory.Size = sizeof(src_data);
                req.Destination.Memory.Buffer = dst_data;
                req.Destination.Memory.Size = sizeof(dst_data);
                req.UncompressedSize = sizeof(dst_data);
                q->vt->EnqueueRequest(q, &req);
                q->vt->EnqueueSetEvent(q, done_ev);
                q->vt->Submit(q);

                CHECK(WaitForSingleObject(cq_ev, 5000) == WAIT_OBJECT_0, "custom decomp event signaled");
                uint32_t nreq = 99;
                /* Fault on RO requests array: must return E_POINTER, not clobber nreq, and keep job queued! */
                CHECK(cq->vt->GetRequests(cq, 1, (DS_CUSTOM_REQ *)g_ro_page, &nreq) == E_POINTER, "CustomQ::GetRequests(RO reqs)");
                CHECK(nreq == 99, "CustomQ::GetRequests(RO reqs) non-clobber nreq=%u", nreq);
                /* Now retrieve cleanly! */
                DS_CUSTOM_REQ creq;
                memset(&creq, 0xAA, sizeof(creq));
                nreq = 0;
                CHECK(cq->vt->GetRequests(cq, 1, &creq, &nreq) == S_OK && nreq == 1,
                      "CustomQ::GetRequests after fault nreq=%u", nreq);
                if (nreq == 1) {
                    CHECK(creq.SrcSize == 16 && creq.DstSize == 16 && creq.SrcBuffer && creq.DstBuffer, "CustomQ req fields");
                    memcpy(creq.DstBuffer, creq.SrcBuffer, 16);
                    DS_CUSTOM_RES cres = { creq.Id, S_OK };
                    CHECK(cq->vt->SetRequestResults(cq, 1, &cres) == S_OK, "CustomQ::SetRequestResults");
                    CHECK(WaitForSingleObject(done_ev, 5000) == WAIT_OBJECT_0, "DsQueue done_ev signaled");
                    CHECK(memcmp(dst_data, src_data, 16) == 0, "custom decomp payload matches");
                }
            }
            if (cq_ev) CloseHandle(cq_ev);
            if (done_ev) CloseHandle(done_ev);
            cq->vt->Release(cq);
        }

        q->vt->Close(q);
        q->vt->Release(q);
    }

    fac->vt->Release(fac);
    check_ro_untouched("dstorage end");
}

/* ================================================================== 3. xps.cpp */

static const GUID kIID_IXpsPrintJob       = { 0x5ab89b06, 0x8194, 0x425f, { 0xab, 0x3b, 0xd7, 0xa9, 0x6e, 0x35, 0x01, 0x61 } };
static const GUID kIID_IXpsPrintJobStream = { 0x7a77dc5f, 0x45d6, 0x4dff, { 0x93, 0x07, 0xd8, 0xcb, 0x84, 0x63, 0x47, 0xca } };
static const GUID kIID_IXpsOMPackageTarget = { 0x219a9db0, 0x4959, 0x47d0, { 0x80, 0x34, 0xb1, 0xce, 0x84, 0xf4, 0x1a, 0x4d } };
static const GUID kIID_IXpsOMPackageWriter = { 0x4e2aa182, 0xa443, 0x42c6, { 0xb4, 0x1b, 0x4f, 0x8e, 0x9d, 0xe7, 0x3f, 0xf9 } };
static const GUID kCLSID_XpsOMObjectFactory = { 0xe974d26d, 0x3d9b, 0x4d47, { 0x88, 0xcc, 0x38, 0x72, 0xf2, 0xdc, 0x35, 0x85 } };
static const GUID kIID_IXpsOMObjectFactory1 = { 0x0a91b617, 0xd612, 0x4181, { 0xbf, 0x7c, 0xbe, 0x58, 0x24, 0xe9, 0xcc, 0x8f } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *GetJobStatus)(void *, void *);
} IXpsPrintJob_vtbl_;
typedef struct { const IXpsPrintJob_vtbl_ *vt; } IXpsPrintJob_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Close)(void *);
} IXpsPrintJobStream_vtbl_;
typedef struct { const IXpsPrintJobStream_vtbl_ *vt; } IXpsPrintJobStream_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateXpsOMPackageWriter)(void *, void *, void *, void *, void **);
} IXpsOMPackageTarget_vtbl_;
typedef struct { const IXpsOMPackageTarget_vtbl_ *vt; } IXpsOMPackageTarget_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *StartNewDocument)(void *, void *, void *, void *, void *, void *);
    HRESULT (WINAPI *AddPage)(void *, void *, const void *, void *, void *, void *, void *);
    HRESULT (WINAPI *AddResource)(void *, void *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *IsClosed)(void *, BOOL *);
} IXpsOMPackageWriter_vtbl_;
typedef struct { const IXpsOMPackageWriter_vtbl_ *vt; } IXpsOMPackageWriter_t;

static void test_xps(void)
{
    HMODULE hxp = LoadLibraryA("xpsprint.dll");
    HMODULE hxs = LoadLibraryA("xpssvcs.dll");
    CHECK(hxp && hxs, "LoadLibrary(xpsprint/xpssvcs)");
    if (!hxp || !hxs) return;

    typedef HRESULT (WINAPI *fn_StartJob)(const WCHAR *, const WCHAR *, const WCHAR *, HANDLE, HANDLE, BYTE *, UINT32, void **, void **, void **);
    typedef HRESULT (WINAPI *fn_StartJob1)(const WCHAR *, const WCHAR *, const WCHAR *, HANDLE, HANDLE, void **, void **);
    typedef HRESULT (WINAPI *fn_CreateSeekBuf)(IUnknown *, void **);
    typedef HRESULT (WINAPI *fn_CreateOnFh)(HANDLE, void **);
    typedef HRESULT (WINAPI *fn_CreateOnIStm)(IUnknown *, void **);

    fn_StartJob pStart = (fn_StartJob)(void *)GetProcAddress(hxp, "StartXpsPrintJob");
    fn_StartJob1 pStart1 = (fn_StartJob1)(void *)GetProcAddress(hxp, "StartXpsPrintJob1");
    fn_CreateSeekBuf pSeekBuf = (fn_CreateSeekBuf)(void *)GetProcAddress(hxs, "CreateSeekableBuffer");
    fn_CreateOnFh pRecvFh = (fn_CreateOnFh)(void *)GetProcAddress(hxs, "CreateStreamReceiverOnFileHandle");
    fn_CreateOnFh pSendFh = (fn_CreateOnFh)(void *)GetProcAddress(hxs, "CreateStreamSenderOnFileHandle");
    fn_CreateOnIStm pSendIStm = (fn_CreateOnIStm)(void *)GetProcAddress(hxs, "CreateStreamSenderOnIStream");
    CHECK(pStart && pStart1 && pSeekBuf && pRecvFh && pSendFh && pSendIStm, "xps exports");
    if (!pStart || !pStart1 || !pSeekBuf || !pRecvFh || !pSendFh || !pSendIStm) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"xps", 0, tmp_file);

    /* Multi-out non-clobber on StartXpsPrintJob & StartXpsPrintJob1 */
    void *sentinel = (void *)(uintptr_t)0x55556666;
    void *j_out = sentinel, *d_out = sentinel;
    XMM_BEGIN();
    CHECK(pStart(L"P", L"J", tmp_file, NULL, NULL, NULL, 0, &j_out, (void **)g_ro_page, NULL) == E_POINTER && j_out == sentinel,
          "StartXpsPrintJob(RO doc) must not clobber job");
    CHECK(pStart(L"P", L"J", tmp_file, NULL, NULL, NULL, 0, &j_out, &d_out, (void **)g_ro_page) == E_POINTER && j_out == sentinel && d_out == sentinel,
          "StartXpsPrintJob(RO ticket) must not clobber job/doc");
    CHECK(pStart1(L"P", L"J", tmp_file, NULL, NULL, &j_out, (void **)g_ro_page) == E_POINTER && j_out == sentinel,
          "StartXpsPrintJob1(RO recv) must not clobber job");
    XMM_CHECK("xps multi-out non-clobber");

    /* StartXpsPrintJob happy path + COM fault-safety */
    IXpsPrintJob_t *job = NULL;
    IXpsPrintJobStream_t *doc = NULL, *ticket = NULL;
    CHECK(pStart(L"P", L"J", tmp_file, NULL, NULL, NULL, 0, (void **)&job, (void **)&doc, (void **)&ticket) == S_OK && job && doc && ticket,
          "StartXpsPrintJob happy");
    if (job && doc && ticket) {
        ULONG jr0 = com_refcount(job);
        CHECK(job->vt->QueryInterface(job, &kIID_IXpsPrintJob, (void **)g_ro_page) == E_POINTER, "XpsJob::QI(RO)");
        CHECK(job->vt->QueryInterface(job, (const GUID *)g_na_page, &d_out) == E_INVALIDARG && d_out == NULL, "XpsJob::QI(NA iid)");
        CHECK(com_refcount(job) == jr0, "XpsJob::QI ref leak");
        CHECK(job->vt->GetJobStatus(job, g_ro_page) == E_POINTER, "XpsJob::GetJobStatus(RO)");

        ULONG dr0 = com_refcount(doc);
        CHECK(doc->vt->QueryInterface(doc, &kIID_IXpsPrintJobStream, (void **)g_ro_page) == E_POINTER, "XpsStream::QI(RO)");
        CHECK(com_refcount(doc) == dr0, "XpsStream::QI ref leak");
        CHECK(doc->vt->Read(doc, NULL, 0, (ULONG *)g_ro_page) == E_POINTER, "XpsStream::Read(RO)");
        CHECK(doc->vt->Write(doc, "abc", 3, (ULONG *)g_ro_page) == E_POINTER, "XpsStream::Write(RO pcb)");
        ULONG wr = 99;
        CHECK(doc->vt->Write(doc, g_na_page, 16, &wr) == STG_E_INVALIDPOINTER && wr == 0, "XpsStream::Write(NA buf)");
        CHECK(doc->vt->Write(doc, "hello-xps", 9, &wr) == S_OK && wr == 9, "XpsStream::Write happy");
        CHECK(ticket->vt->Write(ticket, "tkt", 3, &wr) == S_OK && wr == 3, "XpsTicket::Write happy");
        CHECK(ticket->vt->Close(ticket) == S_OK, "XpsTicket::Close");
        CHECK(doc->vt->Close(doc) == S_OK, "XpsStream::Close");
        ticket->vt->Release(ticket);
        doc->vt->Release(doc);
        job->vt->Release(job);
    }

    /* StartXpsPrintJob1 + PackageTarget/Writer fault-safety */
    IXpsPrintJob_t *job1 = NULL;
    IXpsOMPackageTarget_t *tgt = NULL;
    CHECK(pStart1(L"P", L"J1", tmp_file, NULL, NULL, (void **)&job1, (void **)&tgt) == S_OK && job1 && tgt, "StartXpsPrintJob1 happy");
    if (job1 && tgt) {
        ULONG tr0 = com_refcount(tgt);
        CHECK(tgt->vt->QueryInterface(tgt, &kIID_IXpsOMPackageTarget, (void **)g_ro_page) == E_POINTER, "XpsTarget::QI(RO)");
        CHECK(com_refcount(tgt) == tr0, "XpsTarget::QI ref leak");
        int dummy_uri = 1;
        CHECK(tgt->vt->CreateXpsOMPackageWriter(tgt, &dummy_uri, NULL, NULL, (void **)g_ro_page) == E_POINTER, "XpsTarget::CreateWriter(RO)");
        IXpsOMPackageWriter_t *w = NULL;
        CHECK(tgt->vt->CreateXpsOMPackageWriter(tgt, &dummy_uri, NULL, NULL, (void **)&w) == S_OK && w, "XpsTarget::CreateWriter happy");
        if (w) {
            ULONG wr0 = com_refcount(w);
            CHECK(w->vt->QueryInterface(w, &kIID_IXpsOMPackageWriter, (void **)g_ro_page) == E_POINTER, "XpsWriter::QI(RO)");
            CHECK(com_refcount(w) == wr0, "XpsWriter::QI ref leak");
            CHECK(w->vt->IsClosed(w, (BOOL *)g_ro_page) == E_POINTER, "XpsWriter::IsClosed(RO)");
            BOOL cl = TRUE;
            CHECK(w->vt->IsClosed(w, &cl) == S_OK && cl == FALSE, "XpsWriter::IsClosed false");
            CHECK(w->vt->Close(w) == S_OK, "XpsWriter::Close");
            CHECK(w->vt->IsClosed(w, &cl) == S_OK && cl == TRUE, "XpsWriter::IsClosed true");
            w->vt->Release(w);
        }
        tgt->vt->Release(tgt);
        job1->vt->Release(job1);
    }

    /* SeekableBufferStream fault-safety + CopyTo non-clobber + Stat padding zeroing */
    CHECK(pSeekBuf(NULL, (void **)g_ro_page) == E_POINTER, "CreateSeekableBuffer(RO)");
    IStream *s1 = NULL, *s2 = NULL;
    CHECK(pSeekBuf(NULL, (void **)&s1) == S_OK && s1, "CreateSeekableBuffer happy");
    CHECK(pSeekBuf(NULL, (void **)&s2) == S_OK && s2, "CreateSeekableBuffer s2");
    if (s1 && s2) {
        ULONG r0 = com_refcount(s1);
        CHECK(IStream_QueryInterface(s1, &IID_IStream, (void **)g_ro_page) == E_POINTER, "SeekBuf::QI(RO)");
        CHECK(com_refcount(s1) == r0, "SeekBuf::QI ref leak");
        ULONG nw = 0, nr = 0;
        CHECK(IStream_Write(s1, "ABCDEFGH", 8, &nw) == S_OK && nw == 8, "SeekBuf::Write happy");
        LARGE_INTEGER z = { { 0, 0 } };
        CHECK(IStream_Seek(s1, z, STREAM_SEEK_SET, (ULARGE_INTEGER *)g_ro_page) == STG_E_INVALIDPOINTER, "SeekBuf::Seek(RO)");
        ULARGE_INTEGER pos;
        CHECK(IStream_Seek(s1, z, STREAM_SEEK_SET, &pos) == S_OK && pos.QuadPart == 0, "SeekBuf::Seek(0)");

        /* CopyTo multi-out non-clobber */
        ULARGE_INTEGER cr = { { 0x77777777, 0x88888888 } };
        ULARGE_INTEGER cb8 = { { 8, 0 } };
        CHECK(IStream_CopyTo(s1, s2, cb8, &cr, (ULARGE_INTEGER *)g_ro_page) == STG_E_INVALIDPOINTER, "SeekBuf::CopyTo(RO pcbWritten)");
        CHECK(cr.LowPart == 0x77777777 && cr.HighPart == 0x88888888, "SeekBuf::CopyTo must not clobber pcbRead");

        /* Stat padding zeroing + fault-safety */
        CHECK(IStream_Stat(s1, (STATSTG *)g_ro_page, STATFLAG_NONAME) == STG_E_INVALIDPOINTER, "SeekBuf::Stat(RO)");
        STATSTG st;
        memset(&st, 0xCC, sizeof(st));
        CHECK(IStream_Stat(s1, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 8, "SeekBuf::Stat happy");
#ifdef __x86_64__
        /* Bytes 12..15 are padding between type (offset 8) and cbSize (offset 16) on x64 */
        CHECK(((const uint32_t *)&st)[3] == 0, "SeekBuf::Stat x64 padding zeroed");
#endif
        CHECK(IStream_Clone(s1, (IStream **)g_ro_page) == STG_E_INVALIDPOINTER, "SeekBuf::Clone(RO)");
        IStream *cl = NULL;
        CHECK(IStream_Clone(s1, &cl) == S_OK && cl, "SeekBuf::Clone happy");
        if (cl) {
            char buf[8] = { 0 };
            CHECK(IStream_Read(cl, buf, 8, &nr) == S_OK && nr == 8 && memcmp(buf, "ABCDEFGH", 8) == 0, "SeekBuf::Clone Read");
            IStream_Release(cl);
        }

        /* StreamSenderAdapter */
        IUnknown *ad = NULL;
        CHECK(pSendIStm((IUnknown *)s1, (void **)g_ro_page) == E_POINTER, "CreateStreamSenderOnIStream(RO)");
        CHECK(pSendIStm((IUnknown *)s1, (void **)&ad) == S_OK && ad, "CreateStreamSenderOnIStream happy");
        if (ad) {
            ULONG ar0 = com_refcount(ad);
            CHECK(IUnknown_QueryInterface(ad, &IID_ISequentialStream, (void **)g_ro_page) == E_POINTER, "StreamSenderAdapter::QI(RO)");
            CHECK(com_refcount(ad) == ar0, "StreamSenderAdapter::QI ref leak");
            IUnknown_Release(ad);
        }
    }
    if (s1) IStream_Release(s1);
    if (s2) IStream_Release(s2);

    /* FileHandleStream fault-safety */
    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW tmp_file");
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(pSendFh(hf, (void **)g_ro_page) == E_POINTER, "CreateStreamSenderOnFileHandle(RO)");
        CHECK(pRecvFh(hf, (void **)g_ro_page) == E_POINTER, "CreateStreamReceiverOnFileHandle(RO)");
        IStream *ws = NULL, *rs = NULL;
        CHECK(pSendFh(hf, (void **)&ws) == S_OK && ws, "CreateStreamSenderOnFileHandle happy");
        if (ws) {
            ULONG nw = 0;
            CHECK(IStream_Write(ws, "01234567", 8, &nw) == S_OK && nw == 8, "FileHandleStream::Write");
            CHECK(IStream_Stat(ws, (STATSTG *)g_ro_page, STATFLAG_NONAME) == STG_E_INVALIDPOINTER, "FileHandleStream::Stat(RO)");
            CHECK(IStream_Clone(ws, (IStream **)g_ro_page) == STG_E_INVALIDPOINTER, "FileHandleStream::Clone(RO)");
            IStream_Release(ws);
        }
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        CHECK(pRecvFh(hf, (void **)&rs) == S_OK && rs, "CreateStreamReceiverOnFileHandle happy");
        if (rs) {
            ULARGE_INTEGER cr = { { 0x11111111, 0x22222222 } }, cb4 = { { 4, 0 } };
            IStream *dst = NULL;
            pSeekBuf(NULL, (void **)&dst);
            if (dst) {
                CHECK(IStream_CopyTo(rs, dst, cb4, &cr, (ULARGE_INTEGER *)g_ro_page) == STG_E_INVALIDPOINTER, "FileHandleStream::CopyTo(RO pcbWritten)");
                CHECK(cr.LowPart == 0x11111111 && cr.HighPart == 0x22222222, "FileHandleStream::CopyTo non-clobber");
                IStream_Release(dst);
            }
            IStream_Release(rs);
        }
        CloseHandle(hf);
    }

    /* XpsOMObjectFactory fault-safety */
    IUnknown *omf = NULL;
    CHECK(CoCreateInstance(&kCLSID_XpsOMObjectFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IXpsOMObjectFactory1, (void **)&omf) == S_OK && omf,
          "CoCreateInstance(XpsOMObjectFactory)");
    if (omf) {
        ULONG or0 = com_refcount(omf);
        CHECK(IUnknown_QueryInterface(omf, &kIID_IXpsOMObjectFactory1, (void **)g_ro_page) == E_POINTER, "XpsOMFactory::QI(RO)");
        CHECK(com_refcount(omf) == or0, "XpsOMFactory::QI ref leak");
        typedef struct {
            void *slots[38];
            HRESULT (WINAPI *CreatePartUri)(void *, const WCHAR *, void **);
            HRESULT (WINAPI *CreateReadOnlyStreamOnFile)(void *, const WCHAR *, IStream **);
            HRESULT (WINAPI *GetDocumentTypeFromFile)(void *, const WCHAR *, int *);
            HRESULT (WINAPI *GetDocumentTypeFromStream)(void *, IStream *, int *);
        } OMF_vtbl_;
        const OMF_vtbl_ *ovt = *(const OMF_vtbl_ **)omf;
        CHECK(ovt->CreatePartUri(omf, L"/FixedDocSeq.fdseq", (void **)g_ro_page) == E_POINTER, "XpsOMFactory::CreatePartUri(RO)");
        CHECK(ovt->CreateReadOnlyStreamOnFile(omf, tmp_file, (IStream **)g_ro_page) == E_POINTER, "XpsOMFactory::CreateReadOnlyStreamOnFile(RO)");
        CHECK(ovt->GetDocumentTypeFromFile(omf, tmp_file, (int *)g_ro_page) == E_POINTER, "XpsOMFactory::GetDocumentTypeFromFile(RO)");
        CHECK(ovt->GetDocumentTypeFromStream(omf, NULL, (int *)g_ro_page) == E_POINTER, "XpsOMFactory::GetDocumentTypeFromStream(RO)");
        IStream *ros = NULL;
        CHECK(ovt->CreateReadOnlyStreamOnFile(omf, tmp_file, &ros) == S_OK && ros, "XpsOMFactory::CreateReadOnlyStreamOnFile happy");
        if (ros) IStream_Release(ros);
        IUnknown_Release(omf);
    }

    DeleteFileW(tmp_file);
    check_ro_untouched("xps end");
}

/* ================================================================== 4. explorer.cpp */

static const GUID kCLSID_ShellWindows  = { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39 } };
static const GUID kIID_IShellWindows   = { 0x85CB6900, 0x4D95, 0x11CF, { 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85 } };
static const GUID kIID_IWebBrowser2    = { 0xD30C1661, 0xCDAF, 0x11D0, { 0x8A, 0x3E, 0x00, 0xC0, 0x4F, 0xC9, 0xE2, 0x6E } };
static const GUID kIID_IServiceProvider = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA } };
static const GUID kSID_STopLevelBrowser = { 0x4C96BE40, 0x915C, 0x11CF, { 0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37 } };
static const GUID kIID_IShellBrowser   = { 0x000214E2, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IShellFolderViewDual3 = { 0x29EC8E6C, 0x46D3, 0x411F, { 0xBA, 0xAA, 0x61, 0x1A, 0x6C, 0x9C, 0xAC, 0x66 } };
static const GUID kIID_IShellDispatch2 = { 0xA4C6892C, 0x3BA9, 0x11D2, { 0x9D, 0xEA, 0x00, 0xC0, 0x4F, 0xB1, 0x61, 0x62 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, DWORD, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Item)(void *, VARIANT, void **);
    HRESULT (WINAPI *_NewEnum)(void *, void **);
    HRESULT (WINAPI *Register)(void *, void *, LONG, int, LONG *);
    HRESULT (WINAPI *RegisterPending)(void *, LONG, VARIANT *, VARIANT *, int, LONG *);
    HRESULT (WINAPI *Revoke)(void *, LONG);
    HRESULT (WINAPI *OnNavigate)(void *, LONG, VARIANT *);
    HRESULT (WINAPI *OnActivated)(void *, LONG, short);
    HRESULT (WINAPI *FindWindowSW)(void *, VARIANT *, VARIANT *, int, LONG *, int, void **);
} IShellWindows_vtbl_;
typedef struct { const IShellWindows_vtbl_ *vt; } IShellWindows_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryService)(void *, const GUID *, const GUID *, void **);
} IServiceProvider_vtbl_;
typedef struct { const IServiceProvider_vtbl_ *vt; } IServiceProvider_t;

typedef struct {
    void *slots[15];
    HRESULT (WINAPI *QueryActiveShellView)(void *, void **);
} IShellBrowser_vtbl_;
typedef struct { const IShellBrowser_vtbl_ *vt; } IShellBrowser_t;

typedef struct {
    void *slots[15];
    HRESULT (WINAPI *GetItemObject)(void *, UINT, const GUID *, void **);
} IShellView_vtbl_;
typedef struct { const IShellView_vtbl_ *vt; } IShellView_t;

typedef struct {
    void *slots[7];
    HRESULT (WINAPI *get_Application)(void *, void **);
    HRESULT (WINAPI *get_Parent)(void *, void **);
} IShellFolderViewDual_vtbl_;
typedef struct { const IShellFolderViewDual_vtbl_ *vt; } IShellFolderViewDual_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, DWORD, WORD, void *, VARIANT *, void *, UINT *);
    HRESULT (WINAPI *get_Application)(void *, void **);
    HRESULT (WINAPI *get_Parent)(void *, void **);
} IShellDispatch2_vtbl_;
typedef struct { const IShellDispatch2_vtbl_ *vt; } IShellDispatch2_t;

static void test_explorer(void)
{
    IShellWindows_t *sw = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &kIID_IShellWindows, (void **)&sw);
    CHECK(hr == S_OK && sw != NULL, "CoCreateInstance(CLSID_ShellWindows) hr=0x%08lx", (unsigned long)hr);
    if (!sw) return;

    LONG cnt = -1;
    CHECK(sw->vt->get_Count(sw, &cnt) == S_OK && cnt >= 0, "SW::get_Count happy cnt=%ld", (long)cnt);

    /* RegisterPending + Revoke (exercises SysvScopedLock in ShellWindows::Revoke!) */
    VARIANT vempty;
    VariantInit(&vempty);
    LONG cookie = 0;
    CHECK(sw->vt->RegisterPending(sw, (LONG)GetCurrentThreadId(), &vempty, &vempty, 0, &cookie) == S_OK && cookie > 0,
          "SW::RegisterPending");
    if (cookie > 0) {
        CHECK(sw->vt->Revoke(sw, cookie) == S_OK, "SW::Revoke(cookie)");
        CHECK(sw->vt->Revoke(sw, cookie) == S_FALSE, "SW::Revoke(duplicate)");
        CHECK(sw->vt->Revoke(sw, 0) == S_FALSE, "SW::Revoke(0)");
    }

    /* Full Explorer chain: FindWindowSW(DESKTOP) -> IServiceProvider -> IShellBrowser -> IShellView -> FolderView -> ShellDispatch2 */
    VARIANT vloc;
    VariantInit(&vloc);
    vloc.vt = VT_I4;
    LONG dhwnd = 0;
    IUnknown *desk = NULL;
    hr = sw->vt->FindWindowSW(sw, &vloc, &vempty, 8 /* SWC_DESKTOP */, &dhwnd, 1 /* SWFO_NEEDDISPATCH */, (void **)&desk);
    CHECK(hr == S_OK && desk != NULL && dhwnd != 0, "SW::FindWindowSW(DESKTOP) hr=0x%08lx", (unsigned long)hr);
    if (desk) {
        IServiceProvider_t *sp = NULL;
        CHECK(IUnknown_QueryInterface(desk, &kIID_IServiceProvider, (void **)&sp) == S_OK && sp, "Desktop::QI(IServiceProvider)");
        if (sp) {
            IShellBrowser_t *sb = NULL;
            CHECK(sp->vt->QueryService(sp, &kSID_STopLevelBrowser, &kIID_IShellBrowser, (void **)&sb) == S_OK && sb, "SP::QueryService(IShellBrowser)");
            if (sb) {
                IShellView_t *sv = NULL;
                CHECK(sb->vt->QueryActiveShellView(sb, (void **)&sv) == S_OK && sv, "SB::QueryActiveShellView");
                if (sv) {
                    IShellFolderViewDual_t *fv = NULL;
                    CHECK(sv->vt->GetItemObject(sv, 0 /* SVGIO_BACKGROUND */, &kIID_IShellFolderViewDual3, (void **)&fv) == S_OK && fv,
                          "SV::GetItemObject(FolderView)");
                    if (fv) {
                        IUnknown *app = NULL;
                        CHECK(fv->vt->get_Application(fv, (void **)&app) == S_OK && app, "FV::get_Application");
                        if (app) {
                            IShellDispatch2_t *sd2 = NULL;
                            CHECK(IUnknown_QueryInterface(app, &kIID_IShellDispatch2, (void **)&sd2) == S_OK && sd2, "QI(IShellDispatch2)");
                            if (sd2) {
                                IUnknown *sd_app = NULL, *sd_par = NULL;
                                CHECK(sd2->vt->get_Application(sd2, (void **)&sd_app) == S_OK && sd_app, "SD2::get_Application");
                                CHECK(sd2->vt->get_Parent(sd2, (void **)&sd_par) == S_OK && sd_par, "SD2::get_Parent");
                                if (sd_app) IUnknown_Release(sd_app);
                                if (sd_par) IUnknown_Release(sd_par);
                                IUnknown_Release((IUnknown *)sd2);
                            }
                            IUnknown_Release(app);
                        }
                        IUnknown_Release((IUnknown *)fv);
                    }
                    IUnknown_Release((IUnknown *)sv);
                }
                IUnknown_Release((IUnknown *)sb);
            }
            IUnknown_Release((IUnknown *)sp);
        }
        IUnknown_Release(desk);
    }

    sw->vt->Release(sw);
    check_ro_untouched("explorer end");
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0x5A, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    test_mfplat();
    test_dstorage();
    test_xps();
    test_explorer();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H89_P3_COM41_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H89_P3_COM41_1440 OK\n");
    return 0;
}
