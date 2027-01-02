/* Regression test for Bug Hunt 88 P3 COM25 (H84-AV-12 Part 25 + H87-PRF-06):
 * Fault-safe COM/export out-parameters, multi-out non-clobber, zero refcount &
 * heap leaks, guest input probing, SysvScopedLock sweep, happy-path round-trips,
 * and x64 XMM6-15 preservation across:
 *   1. src/ole32_storage.cpp
 *   2. src/ole32_propset.cpp
 *   3. src/ole32_moniker.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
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
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro;
static uint8_t *g_na;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(void *u)
{
    IUnknown_AddRef((IUnknown *)u);
    return IUnknown_Release((IUnknown *)u);
}

static const GUID kDummyIID = { 0xdeadbeef, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };
static const GUID kTestFmtId = { 0x55443322, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc } };
static const GUID kTestFmtId2 = { 0x66554433, 0x2233, 0x4455, { 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd } };
static const GUID kTestClsId = { 0xabcdef01, 0x2345, 0x6789, { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };

/* Minimal IMallocSpy to confirm zero CoTaskMem leaks on fault-safe rollback paths */
static LONG g_spy_live = 0;
typedef struct SpyImpl {
    IMallocSpyVtbl *lpVtbl;
    LONG refs;
} SpyImpl;
static HRESULT WINAPI spy_qi(IMallocSpy *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        *ppv = This;
        InterlockedIncrement(&((SpyImpl *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *This) { return (ULONG)InterlockedIncrement(&((SpyImpl *)This)->refs); }
static ULONG WINAPI spy_release(IMallocSpy *This) { return (ULONG)InterlockedDecrement(&((SpyImpl *)This)->refs); }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *This, SIZE_T cb) { (void)This; return cb; }
static void *WINAPI spy_post_alloc(IMallocSpy *This, void *p) { (void)This; if (p) InterlockedIncrement(&g_spy_live); return p; }
static void *WINAPI spy_pre_free(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; if (p) InterlockedDecrement(&g_spy_live); return p; }
static void WINAPI spy_post_free(IMallocSpy *This, BOOL f) { (void)This; (void)f; }
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *This, void *p, SIZE_T cb, void **pp, BOOL f) { (void)This; (void)f; *pp = p; return cb; }
static void *WINAPI spy_post_realloc(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static void *WINAPI spy_pre_getsize(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *This, SIZE_T cb, BOOL f) { (void)This; (void)f; return cb; }
static void *WINAPI spy_pre_didalloc(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static int WINAPI spy_post_didalloc(IMallocSpy *This, void *p, BOOL f, int r) { (void)This; (void)p; (void)f; return r; }
static void WINAPI spy_pre_heapmin(IMallocSpy *This) { (void)This; }
static void WINAPI spy_post_heapmin(IMallocSpy *This) { (void)This; }
static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc,
    spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc,
    spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc,
    spy_pre_heapmin, spy_post_heapmin
};
static SpyImpl g_spy = { &g_spy_vtbl, 1 };

/* ================================================================== 1. ole32_storage */

static void test_ole32_storage(void)
{
    WCHAR tmpdir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path, L"%sh88_com25_stg_%lu.stg", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    XMM_BEGIN();
    /* Exports: bad out-ptrs & bad inputs */
    CHECK(StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, NULL) == STG_E_INVALIDPOINTER,
          "StgCreateDocfile NULL out");
    CHECK(StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, (IStorage **)g_ro) == STG_E_INVALIDPOINTER,
          "StgCreateDocfile RO out");
    CHECK(StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, (IStorage **)g_na) == STG_E_INVALIDPOINTER,
          "StgCreateDocfile NA out");
    CHECK(StgCreateDocfile((const WCHAR *)g_na, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, (IStorage **)g_ro) == STG_E_INVALIDPOINTER,
          "StgCreateDocfile NA name + RO out");
    CHECK(StgIsStorageFile((const WCHAR *)g_na) == STG_E_INVALIDPOINTER, "StgIsStorageFile NA");
    CHECK(StgIsStorageILockBytes((ILockBytes *)g_na) == STG_E_INVALIDPOINTER, "StgIsStorageILockBytes NA");
    CHECK(StgSetTimes((const WCHAR *)g_na, NULL, NULL, NULL) == STG_E_INVALIDPOINTER, "StgSetTimes NA name");

    IStorage *root = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &root);
    CHECK(hr == S_OK && root != NULL, "StgCreateDocfile ok hr=0x%08lx", (unsigned long)hr);
    if (!root) return;

    /* Storage QI fault-safety & refcount */
    ULONG r0 = com_refcount(root);
    void *qi_sent = (void *)(uintptr_t)0x12345678;
    CHECK(IStorage_QueryInterface(root, &kDummyIID, &qi_sent) == E_NOINTERFACE && qi_sent == NULL,
          "Storage::QI E_NOINTERFACE clears out");
    CHECK(IStorage_QueryInterface(root, &IID_IStorage, (void **)g_ro) == E_POINTER, "Storage::QI RO out");
    CHECK(IStorage_QueryInterface(root, &IID_IStorage, (void **)g_na) == E_POINTER, "Storage::QI NA out");
    CHECK(IStorage_QueryInterface(root, (REFIID)g_na, &qi_sent) == E_POINTER, "Storage::QI NA iid");
    CHECK(com_refcount(root) == r0, "Storage::QI refcount leak");

    /* SetElementTimes bad patime/pctime/pmtime */
    FILETIME ft = { 100, 200 };
    CHECK(IStorage_SetElementTimes(root, NULL, (const FILETIME *)g_na, NULL, NULL) == STG_E_INVALIDPOINTER, "SetElementTimes NA ctime");
    CHECK(IStorage_SetElementTimes(root, NULL, NULL, (const FILETIME *)g_na, NULL) == STG_E_INVALIDPOINTER, "SetElementTimes NA atime");
    CHECK(IStorage_SetElementTimes(root, NULL, NULL, NULL, (const FILETIME *)g_na) == STG_E_INVALIDPOINTER, "SetElementTimes NA mtime");
    CHECK(IStorage_SetElementTimes(root, NULL, &ft, &ft, &ft) == S_OK, "SetElementTimes valid");

    /* CreateStream / CreateStorage / Stat bad out-ptrs */
    CHECK(IStorage_CreateStream(root, L"s1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, (IStream **)g_ro) == STG_E_INVALIDPOINTER,
          "CreateStream RO out");
    CHECK(IStorage_CreateStorage(root, L"sub1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, (IStorage **)g_ro) == STG_E_INVALIDPOINTER,
          "CreateStorage RO out");
    CHECK(IStorage_EnumElements(root, 0, NULL, 0, (IEnumSTATSTG **)g_ro) == STG_E_INVALIDPOINTER, "EnumElements RO out");
    CHECK(IStorage_Stat(root, (STATSTG *)g_ro, STATFLAG_DEFAULT) == STG_E_INVALIDPOINTER, "Storage::Stat RO");

    /* Create stream & substorage for happy-path + Stream/StatEnum tests */
    IStream *stm = NULL;
    hr = IStorage_CreateStream(root, L"alpha", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStream alpha");
    IStorage *sub = NULL;
    hr = IStorage_CreateStorage(root, L"beta", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub);
    CHECK(hr == S_OK && sub != NULL, "CreateStorage beta");

    if (stm) {
        const char msg[] = "HelloTitaniaStorage";
        ULONG cb = 0;
        /* Stream::Write / Read / Seek / CopyTo / Stat / Clone fault safety */
        CHECK(IStream_Write(stm, msg, 0, (ULONG *)g_ro) == STG_E_INVALIDPOINTER, "Stream::Write 0 RO put");
        CHECK(IStream_Write(stm, msg, sizeof(msg), (ULONG *)g_ro) == STG_E_INVALIDPOINTER, "Stream::Write RO put");
        CHECK(IStream_Write(stm, g_na, 16, &cb) == STG_E_INVALIDPOINTER, "Stream::Write NA buf");
        CHECK(IStream_Write(stm, msg, (ULONG)sizeof(msg), &cb) == S_OK && cb == sizeof(msg), "Stream::Write ok");

        LARGE_INTEGER z = {{ 0, 0 }};
        ULARGE_INTEGER np = {{ 0, 0 }};
        CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, (ULARGE_INTEGER *)g_ro) == STG_E_INVALIDPOINTER, "Stream::Seek RO");
        CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "Stream::Seek 0");

        char rbuf[64] = {0};
        CHECK(IStream_Read(stm, rbuf, 0, (ULONG *)g_ro) == STG_E_INVALIDPOINTER, "Stream::Read 0 RO got");
        CHECK(IStream_Read(stm, rbuf, 16, (ULONG *)g_ro) == STG_E_INVALIDPOINTER, "Stream::Read RO got");
        CHECK(IStream_Read(stm, g_ro, 16, &cb) == STG_E_INVALIDPOINTER, "Stream::Read RO buf");
        CHECK(IStream_Read(stm, rbuf, (ULONG)sizeof(msg), &cb) == S_OK && cb == sizeof(msg) &&
              memcmp(rbuf, msg, sizeof(msg)) == 0, "Stream::Read round-trip");

        /* Stream::CopyTo multi-out non-clobber */
        ULARGE_INTEGER rd_sent = {{ 0x11223344, 0x55667788 }};
        ULARGE_INTEGER lim = {{ 4, 0 }};
        CHECK(IStream_CopyTo(stm, stm, lim, &rd_sent, (ULARGE_INTEGER *)g_ro) == STG_E_INVALIDPOINTER &&
              rd_sent.LowPart == 0x11223344 && rd_sent.HighPart == 0x55667788,
              "Stream::CopyTo non-clobber rd on RO wr");

        /* Stream::Stat & Clone */
        ULONG sr0 = com_refcount(stm);
        CHECK(IStream_Stat(stm, (STATSTG *)g_ro, STATFLAG_DEFAULT) == STG_E_INVALIDPOINTER, "Stream::Stat RO");
        CHECK(IStream_Clone(stm, (IStream **)g_ro) == STG_E_INVALIDPOINTER, "Stream::Clone RO");
        CHECK(IStream_Clone(stm, (IStream **)g_na) == STG_E_INVALIDPOINTER, "Stream::Clone NA");
        CHECK(com_refcount(stm) == sr0, "Stream refcount leak");

        IStream *cl = NULL;
        CHECK(IStream_Clone(stm, &cl) == S_OK && cl != NULL, "Stream::Clone ok");
        if (cl) IStream_Release(cl);
        IStream_Release(stm);
    }
    if (sub) IStorage_Release(sub);

    /* StatEnum::Next multi-out non-clobber + Clone + round-trip */
    IEnumSTATSTG *en = NULL;
    hr = IStorage_EnumElements(root, 0, NULL, 0, &en);
    CHECK(hr == S_OK && en != NULL, "EnumElements ok");
    if (en) {
        ULONG fetched_sent = 0xDEADBEEFu;
        CHECK(IEnumSTATSTG_Next(en, 1, NULL, &fetched_sent) == STG_E_INVALIDPOINTER &&
              fetched_sent == 0xDEADBEEFu, "StatEnum::Next non-clobber fetched on NULL out");
        CHECK(IEnumSTATSTG_Next(en, 1, (STATSTG *)g_ro, &fetched_sent) == STG_E_INVALIDPOINTER &&
              fetched_sent == 0xDEADBEEFu, "StatEnum::Next non-clobber fetched on RO out");
        CHECK(IEnumSTATSTG_Next(en, 1, (STATSTG *)g_na, &fetched_sent) == STG_E_INVALIDPOINTER &&
              fetched_sent == 0xDEADBEEFu, "StatEnum::Next non-clobber fetched on NA out");
        STATSTG st_arr[2];
        memset(st_arr, 0, sizeof(st_arr));
        CHECK(IEnumSTATSTG_Next(en, 2, st_arr, (ULONG *)g_ro) == STG_E_INVALIDPOINTER, "StatEnum::Next RO fetched");
        CHECK(IEnumSTATSTG_Clone(en, (IEnumSTATSTG **)g_ro) == STG_E_INVALIDPOINTER, "StatEnum::Clone RO");
        CHECK(IEnumSTATSTG_Clone(en, (IEnumSTATSTG **)g_na) == STG_E_INVALIDPOINTER, "StatEnum::Clone NA");

        /* Happy-path enumeration still sees both elements because failed Next calls didn't advance cursor */
        ULONG got = 0;
        CHECK(IEnumSTATSTG_Next(en, 2, st_arr, &got) == S_OK && got == 2, "StatEnum::Next round-trip got=%lu", got);
        for (ULONG i = 0; i < got; i++) if (st_arr[i].pwcsName) CoTaskMemFree(st_arr[i].pwcsName);
        IEnumSTATSTG *en2 = NULL;
        CHECK(IEnumSTATSTG_Clone(en, &en2) == S_OK && en2 != NULL, "StatEnum::Clone ok");
        if (en2) IEnumSTATSTG_Release(en2);
        IEnumSTATSTG_Release(en);
    }

    IStorage_Commit(root, STGC_DEFAULT);
    IStorage_Release(root);
    DeleteFileW(path);
    XMM_CHECK("ole32_storage");
    check_ro_untouched("ole32_storage");
}

/* ================================================================== 2. ole32_propset */

static void test_ole32_propset(void)
{
    XMM_BEGIN();

    /* PropVariantCopy / PropVariantClear / FreePropVariantArray fault-safety & zero-leak */
    LONG live_before = g_spy_live;
    PROPVARIANT src = {0}, dst = {0};
    src.vt = VT_LPWSTR;
    src.pwszVal = (LPWSTR)L"HelloPropVariant";
    CHECK(PropVariantCopy((PROPVARIANT *)g_ro, &src) == E_POINTER, "PropVariantCopy RO dst");
    CHECK(PropVariantCopy((PROPVARIANT *)g_na, &src) == E_POINTER, "PropVariantCopy NA dst");
    CHECK(PropVariantCopy(&dst, (const PROPVARIANT *)g_na) == E_POINTER, "PropVariantCopy NA src");
    CHECK(PropVariantClear((PROPVARIANT *)g_ro) == E_POINTER, "PropVariantClear RO");
    CHECK(PropVariantClear((PROPVARIANT *)g_na) == E_POINTER, "PropVariantClear NA");
    CHECK(FreePropVariantArray(1, (PROPVARIANT *)g_ro) == E_POINTER, "FreePropVariantArray RO");
    CHECK(g_spy_live == live_before, "PropVariantCopy RO dst leaked CoTaskMem (%ld != %ld)", g_spy_live, live_before);

    /* VT_BSTR happy-path & bad-ptr PropVariantCopy */
    BSTR b = SysAllocString(L"BstrVal");
    PROPVARIANT bsrc = {0}, bdst = {0};
    bsrc.vt = VT_BSTR;
    bsrc.bstrVal = b;
    CHECK(PropVariantCopy(&bdst, &bsrc) == S_OK && bdst.vt == VT_BSTR && bdst.bstrVal && wcscmp(bdst.bstrVal, L"BstrVal") == 0,
          "PropVariantCopy VT_BSTR ok");
    CHECK(PropVariantClear(&bdst) == S_OK && bdst.vt == VT_EMPTY, "PropVariantClear VT_BSTR ok");
    bsrc.bstrVal = (BSTR)g_na;
    CHECK(PropVariantCopy(&bdst, &bsrc) == E_INVALIDARG, "PropVariantCopy VT_BSTR NA");
    SysFreeString(b);

    /* FmtIdToPropStgName / PropStgNameToFmtId bad pointers */
    WCHAR sname[64] = {0};
    GUID fg = {0};
    CHECK(FmtIdToPropStgName(&kTestFmtId, (LPOLESTR)g_ro) == E_POINTER, "FmtIdToPropStgName RO");
    CHECK(FmtIdToPropStgName((const FMTID *)g_na, sname) == E_POINTER, "FmtIdToPropStgName NA");
    CHECK(PropStgNameToFmtId(L"\x05SummaryInformation", (FMTID *)g_ro) == E_POINTER, "PropStgNameToFmtId RO");
    CHECK(PropStgNameToFmtId((LPOLESTR)g_na, &fg) == STG_E_INVALIDNAME, "PropStgNameToFmtId NA");

    /* IPropertySetStorage / IPropertyStorage / IEnumSTATPROPSTG / IEnumSTATPROPSETSTG */
    ILockBytes *lb = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &lb) == S_OK && lb != NULL, "CreateILockBytesOnHGlobal");
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfileOnILockBytes");
    if (!stg) { if (lb) ILockBytes_Release(lb); return; }

    IPropertySetStorage *pss = NULL;
    CHECK(StgCreatePropSetStg(stg, 0, (IPropertySetStorage **)g_ro) == E_POINTER, "StgCreatePropSetStg RO");
    CHECK(StgCreatePropSetStg(stg, 0, &pss) == S_OK && pss != NULL, "StgCreatePropSetStg ok");
    if (pss) {
        CHECK(IPropertySetStorage_Create(pss, &kTestFmtId, NULL, PROPSETFLAG_DEFAULT,
              STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, (IPropertyStorage **)g_ro) == E_POINTER,
              "PropSetStg::Create RO out");
        CHECK(IPropertySetStorage_Create(pss, (REFFMTID)g_na, NULL, PROPSETFLAG_DEFAULT,
              STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, (IPropertyStorage **)g_ro) == E_POINTER,
              "PropSetStg::Create NA fmtid");
        CHECK(IPropertySetStorage_Enum(pss, (IEnumSTATPROPSETSTG **)g_ro) == E_POINTER, "PropSetStg::Enum RO");

        /* Non-simple property set tests holder->SetElementTimes / holder->Stat off-lock + round-trip */
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &kTestFmtId, &kTestClsId, PROPSETFLAG_NONSIMPLE,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(hr == S_OK && ps != NULL, "PropSetStg::Create nonsimple hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            PROPSPEC sp[2];
            PROPVARIANT pv[2];
            sp[0].ulKind = PRSPEC_PROPID; sp[0].propid = 2;
            pv[0].vt = VT_UI4; pv[0].ulVal = 0x4242u;
            sp[1].ulKind = PRSPEC_LPWSTR; sp[1].lpwstr = (LPOLESTR)L"MyProp";
            pv[1].vt = VT_LPWSTR; pv[1].pwszVal = (LPWSTR)L"ValTwo";

            /* WriteMultiple with bad inputs */
            CHECK(IPropertyStorage_WriteMultiple(ps, 1, (const PROPSPEC *)g_na, pv, 2) == E_POINTER, "WriteMultiple NA spec");
            CHECK(IPropertyStorage_WriteMultiple(ps, 1, sp, (const PROPVARIANT *)g_na, 2) == E_POINTER, "WriteMultiple NA pv");
            /* Vector of LPWSTR with bad inner pointer */
            PROPVARIANT badvec = {0};
            LPWSTR badptrs[1] = { (LPWSTR)g_na };
            badvec.vt = VT_VECTOR | VT_LPWSTR;
            badvec.calpwstr.cElems = 1;
            badvec.calpwstr.pElems = badptrs;
            CHECK(IPropertyStorage_WriteMultiple(ps, 1, &sp[0], &badvec, 2) == E_POINTER, "WriteMultiple bad vec inner ptr");

            /* Happy-path WriteMultiple + ReadMultiple */
            CHECK(IPropertyStorage_WriteMultiple(ps, 2, sp, pv, 10) == S_OK, "WriteMultiple ok");
            CHECK(IPropertyStorage_ReadMultiple(ps, 2, sp, (PROPVARIANT *)g_ro) == E_POINTER, "ReadMultiple RO out");
            PROPVARIANT rd[2];
            memset(rd, 0, sizeof(rd));
            CHECK(IPropertyStorage_ReadMultiple(ps, 2, sp, rd) == S_OK &&
                  rd[0].vt == VT_UI4 && rd[0].ulVal == 0x4242u &&
                  rd[1].vt == VT_LPWSTR && rd[1].pwszVal && wcscmp(rd[1].pwszVal, L"ValTwo") == 0,
                  "ReadMultiple round-trip");
            FreePropVariantArray(2, rd);

            /* SetClass / SetTimes / Stat fault-safety + happy-path */
            CHECK(IPropertyStorage_SetClass(ps, (REFCLSID)g_na) == E_POINTER, "PropStg::SetClass NA");
            CHECK(IPropertyStorage_SetClass(ps, &kTestClsId) == S_OK, "PropStg::SetClass ok");
            FILETIME ft1 = { 0x1000, 0x01D00000 };
            CHECK(IPropertyStorage_SetTimes(ps, (const FILETIME *)g_na, NULL, NULL) == E_POINTER, "PropStg::SetTimes NA");
            CHECK(IPropertyStorage_SetTimes(ps, &ft1, &ft1, &ft1) == S_OK, "PropStg::SetTimes ok");
            CHECK(IPropertyStorage_Stat(ps, (STATPROPSETSTG *)g_ro) == E_POINTER, "PropStg::Stat RO");
            STATPROPSETSTG sps = {0};
            CHECK(IPropertyStorage_Stat(ps, &sps) == S_OK &&
                  IsEqualGUID(&sps.fmtid, &kTestFmtId) &&
                  IsEqualGUID(&sps.clsid, &kTestClsId) &&
                  sps.ctime.dwLowDateTime == ft1.dwLowDateTime, "PropStg::Stat round-trip");

            /* PropEnum::Next multi-out non-clobber + Clone */
            CHECK(IPropertyStorage_Enum(ps, (IEnumSTATPROPSTG **)g_ro) == E_POINTER, "PropStg::Enum RO");
            IEnumSTATPROPSTG *pe = NULL;
            CHECK(IPropertyStorage_Enum(ps, &pe) == S_OK && pe != NULL, "PropStg::Enum ok");
            if (pe) {
                ULONG fsent = 0xCAFEBABEu;
                CHECK(IEnumSTATPROPSTG_Next(pe, 1, NULL, &fsent) == E_INVALIDARG && fsent == 0xCAFEBABEu,
                      "PropEnum::Next non-clobber fetched on NULL out");
                CHECK(IEnumSTATPROPSTG_Next(pe, 1, (STATPROPSTG *)g_ro, &fsent) == E_POINTER && fsent == 0xCAFEBABEu,
                      "PropEnum::Next non-clobber fetched on RO out");
                CHECK(IEnumSTATPROPSTG_Next(pe, 1, (STATPROPSTG *)g_na, &fsent) == E_POINTER && fsent == 0xCAFEBABEu,
                      "PropEnum::Next non-clobber fetched on NA out");
                CHECK(IEnumSTATPROPSTG_Clone(pe, (IEnumSTATPROPSTG **)g_ro) == E_POINTER, "PropEnum::Clone RO");
                STATPROPSTG pitems[2];
                memset(pitems, 0, sizeof(pitems));
                ULONG pgot = 0;
                CHECK(IEnumSTATPROPSTG_Next(pe, 2, pitems, &pgot) == S_OK && pgot == 2, "PropEnum::Next round-trip pgot=%lu", pgot);
                for (ULONG i = 0; i < pgot; i++) if (pitems[i].lpwstrName) CoTaskMemFree(pitems[i].lpwstrName);
                IEnumSTATPROPSTG *pe2 = NULL;
                CHECK(IEnumSTATPROPSTG_Clone(pe, &pe2) == S_OK && pe2 != NULL, "PropEnum::Clone ok");
                if (pe2) IEnumSTATPROPSTG_Release(pe2);
                IEnumSTATPROPSTG_Release(pe);
            }
            IPropertyStorage_Commit(ps, STGC_DEFAULT);
            IPropertyStorage_Release(ps);
        }

        /* Also create a second simple set & test SetEnum::Next multi-out non-clobber */
        IPropertyStorage *ps2 = NULL;
        hr = IPropertySetStorage_Create(pss, &kTestFmtId2, NULL, PROPSETFLAG_DEFAULT,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps2);
        CHECK(hr == S_OK && ps2 != NULL, "PropSetStg::Create simple");
        if (ps2) { IPropertyStorage_Commit(ps2, STGC_DEFAULT); IPropertyStorage_Release(ps2); }

        IEnumSTATPROPSETSTG *se = NULL;
        CHECK(IPropertySetStorage_Enum(pss, &se) == S_OK && se != NULL, "PropSetStg::Enum ok");
        if (se) {
            ULONG fsent = 0xBEEFCAFEu;
            CHECK(IEnumSTATPROPSETSTG_Next(se, 1, NULL, &fsent) == E_INVALIDARG && fsent == 0xBEEFCAFEu,
                  "SetEnum::Next non-clobber fetched on NULL out");
            CHECK(IEnumSTATPROPSETSTG_Next(se, 1, (STATPROPSETSTG *)g_ro, &fsent) == E_POINTER && fsent == 0xBEEFCAFEu,
                  "SetEnum::Next non-clobber fetched on RO out");
            CHECK(IEnumSTATPROPSETSTG_Next(se, 1, (STATPROPSETSTG *)g_na, &fsent) == E_POINTER && fsent == 0xBEEFCAFEu,
                  "SetEnum::Next non-clobber fetched on NA out");
            CHECK(IEnumSTATPROPSETSTG_Clone(se, (IEnumSTATPROPSETSTG **)g_ro) == E_POINTER, "SetEnum::Clone RO");
            STATPROPSETSTG sitems[2];
            memset(sitems, 0, sizeof(sitems));
            ULONG sgot = 0;
            CHECK(IEnumSTATPROPSETSTG_Next(se, 2, sitems, &sgot) == S_OK && sgot == 2, "SetEnum::Next round-trip sgot=%lu", sgot);
            IEnumSTATPROPSETSTG *se2 = NULL;
            CHECK(IEnumSTATPROPSETSTG_Clone(se, &se2) == S_OK && se2 != NULL, "SetEnum::Clone ok");
            if (se2) IEnumSTATPROPSETSTG_Release(se2);
            IEnumSTATPROPSETSTG_Release(se);
        }
        IPropertySetStorage_Release(pss);
    }

    IStorage_Release(stg);
    ILockBytes_Release(lb);
    XMM_CHECK("ole32_propset");
    check_ro_untouched("ole32_propset");
}

/* ================================================================== 3. ole32_moniker */

static void test_moniker_common_faults(const char *tag, IMoniker *mk, IBindCtx *bc, DWORD want_sys)
{
    ULONG r0 = com_refcount(mk);
    void *qi_sent = (void *)(uintptr_t)0x55AA55AA;
    CHECK(IMoniker_QueryInterface(mk, &kDummyIID, &qi_sent) == E_NOINTERFACE && qi_sent == NULL,
          "%s::QI E_NOINTERFACE clears out", tag);
    CHECK(IMoniker_QueryInterface(mk, &IID_IMoniker, (void **)g_ro) == E_POINTER, "%s::QI RO out", tag);
    CHECK(IMoniker_QueryInterface(mk, &IID_IMoniker, (void **)g_na) == E_POINTER, "%s::QI NA out", tag);
    CHECK(IMoniker_QueryInterface(mk, (REFIID)g_na, &qi_sent) == E_POINTER, "%s::QI NA iid", tag);
    CHECK(IMoniker_GetClassID(mk, (CLSID *)g_ro) == E_POINTER, "%s::GetClassID RO", tag);
    CHECK(IMoniker_GetClassID(mk, (CLSID *)g_na) == E_POINTER, "%s::GetClassID NA", tag);
    if (want_sys != MKSYS_POINTERMONIKER) {
        CHECK(IMoniker_GetSizeMax(mk, (ULARGE_INTEGER *)g_ro) == E_POINTER, "%s::GetSizeMax RO", tag);
        CHECK(IMoniker_GetSizeMax(mk, (ULARGE_INTEGER *)g_na) == E_POINTER, "%s::GetSizeMax NA", tag);
    }
    CHECK(IMoniker_Reduce(mk, bc, MKRREDUCE_ALL, NULL, (IMoniker **)g_ro) == E_POINTER, "%s::Reduce RO", tag);
    CHECK(IMoniker_Reduce(mk, bc, MKRREDUCE_ALL, NULL, (IMoniker **)g_na) == E_POINTER, "%s::Reduce NA", tag);
    CHECK(IMoniker_Enum(mk, TRUE, (IEnumMoniker **)g_ro) == E_POINTER, "%s::Enum RO", tag);
    CHECK(IMoniker_Enum(mk, TRUE, (IEnumMoniker **)g_na) == E_POINTER, "%s::Enum NA", tag);
    CHECK(IMoniker_Hash(mk, (DWORD *)g_ro) == E_POINTER, "%s::Hash RO", tag);
    CHECK(IMoniker_Hash(mk, (DWORD *)g_na) == E_POINTER, "%s::Hash NA", tag);
    CHECK(IMoniker_IsSystemMoniker(mk, (DWORD *)g_ro) == E_POINTER, "%s::IsSystemMoniker RO", tag);
    CHECK(IMoniker_IsSystemMoniker(mk, (DWORD *)g_na) == E_POINTER, "%s::IsSystemMoniker NA", tag);
    DWORD sys = 0;
    CHECK(IMoniker_IsSystemMoniker(mk, &sys) == S_OK && sys == want_sys, "%s::IsSystemMoniker=%lu", tag, sys);
    CHECK(IMoniker_CommonPrefixWith(mk, mk, (IMoniker **)g_ro) == E_POINTER, "%s::CommonPrefixWith RO", tag);
    CHECK(IMoniker_CommonPrefixWith(mk, mk, (IMoniker **)g_na) == E_POINTER, "%s::CommonPrefixWith NA", tag);
    CHECK(IMoniker_RelativePathTo(mk, mk, (IMoniker **)g_ro) == E_POINTER, "%s::RelativePathTo RO", tag);
    CHECK(IMoniker_Inverse(mk, (IMoniker **)g_ro) == E_POINTER, "%s::Inverse RO", tag);
    CHECK(IMoniker_GetDisplayName(mk, bc, NULL, (LPOLESTR *)g_ro) == E_POINTER, "%s::GetDisplayName RO", tag);
    if (want_sys != MKSYS_ANTIMONIKER && want_sys != MKSYS_POINTERMONIKER) {
        CHECK(IMoniker_GetTimeOfLastChange(mk, bc, NULL, (FILETIME *)g_ro) == E_POINTER, "%s::GetTimeOfLastChange RO", tag);
        CHECK(IMoniker_GetTimeOfLastChange(mk, bc, NULL, (FILETIME *)g_na) == E_POINTER, "%s::GetTimeOfLastChange NA", tag);
    }

    /* Multi-out non-clobber on ParseDisplayName */
    IMoniker *msent = (IMoniker *)(uintptr_t)0x11223344;
    ULONG esent = 0x55667788u;
    CHECK(IMoniker_ParseDisplayName(mk, bc, NULL, (LPOLESTR)L"!item", (ULONG *)g_ro, &msent) == E_POINTER &&
          msent == (IMoniker *)(uintptr_t)0x11223344, "%s::ParseDisplayName non-clobber out on RO eaten", tag);
    CHECK(IMoniker_ParseDisplayName(mk, bc, NULL, (LPOLESTR)L"!item", &esent, (IMoniker **)g_ro) == E_POINTER &&
          esent == 0x55667788u, "%s::ParseDisplayName non-clobber eaten on RO out", tag);

    /* IMarshal fault safety */
    IMarshal *im = NULL;
    if (IMoniker_QueryInterface(mk, &IID_IMarshal, (void **)&im) == S_OK && im) {
        CHECK(IMarshal_GetUnmarshalClass(im, &IID_IMoniker, mk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)g_ro) == E_POINTER,
              "%s::IMarshal::GetUnmarshalClass RO", tag);
        CHECK(IMarshal_GetMarshalSizeMax(im, &IID_IMoniker, mk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (DWORD *)g_ro) == E_POINTER,
              "%s::IMarshal::GetMarshalSizeMax RO", tag);
        CHECK(IMarshal_UnmarshalInterface(im, NULL, &IID_IMoniker, (void **)g_ro) == E_POINTER ||
              IMarshal_UnmarshalInterface(im, NULL, &IID_IMoniker, (void **)g_ro) == E_INVALIDARG,
              "%s::IMarshal::UnmarshalInterface RO", tag);
        IMarshal_Release(im);
    }

    /* IROTData::GetComparisonData fault safety + multi-out non-clobber + happy-path */
    IROTData *rd = NULL;
    if (IMoniker_QueryInterface(mk, &IID_IROTData, (void **)&rd) == S_OK && rd) {
        ULONG gsent = 0x77665544u;
        BYTE buf[256] = {0};
        CHECK(IROTData_GetComparisonData(rd, buf, sizeof(buf), (ULONG *)g_ro) == E_POINTER, "%s::GetComparisonData RO got", tag);
        CHECK(IROTData_GetComparisonData(rd, g_ro, sizeof(buf), &gsent) == E_POINTER && gsent == 0x77665544u,
              "%s::GetComparisonData non-clobber got on RO data", tag);
        CHECK(IROTData_GetComparisonData(rd, g_na, sizeof(buf), &gsent) == E_POINTER && gsent == 0x77665544u,
              "%s::GetComparisonData non-clobber got on NA data", tag);
        ULONG need = 0;
        CHECK(IROTData_GetComparisonData(rd, buf, 4, &need) == E_OUTOFMEMORY && need >= 16,
              "%s::GetComparisonData small buf need=%lu", tag, need);
        ULONG got = 0;
        CHECK(IROTData_GetComparisonData(rd, buf, sizeof(buf), &got) == S_OK && got >= 16,
              "%s::GetComparisonData ok got=%lu", tag, got);
        IROTData_Release(rd);
    }

    CHECK(com_refcount(mk) == r0, "%s refcount leak before=%lu after=%lu", tag, r0, com_refcount(mk));
}

static void test_ole32_moniker(void)
{
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx");
    if (!bc) return;

    XMM_BEGIN();
    /* Exports: Create* / CreateGenericComposite / BindMoniker / GetClassFile / MkParseDisplayName */
    CHECK(CreateFileMoniker(L"C:\\test\\a.txt", (IMoniker **)g_ro) == E_POINTER, "CreateFileMoniker RO");
    CHECK(CreateFileMoniker((LPCOLESTR)g_na, (IMoniker **)g_ro) == E_POINTER, "CreateFileMoniker NA path + RO");
    CHECK(CreateItemMoniker(L"!", L"itm", (IMoniker **)g_ro) == E_POINTER, "CreateItemMoniker RO");
    CHECK(CreateAntiMoniker((IMoniker **)g_ro) == E_POINTER, "CreateAntiMoniker RO");
    CHECK(CreatePointerMoniker(NULL, (IMoniker **)g_ro) == E_POINTER, "CreatePointerMoniker RO");
    CHECK(CreateGenericComposite(NULL, NULL, (IMoniker **)g_ro) == E_POINTER, "CreateGenericComposite RO");
    CHECK(BindMoniker((IMoniker *)g_na, 0, &IID_IUnknown, (void **)g_ro) == E_POINTER, "BindMoniker RO");
    CHECK(GetClassFile(L"C:\\nonexistent.xyz", (CLSID *)g_ro) == E_POINTER, "GetClassFile RO");
    CHECK(GetClassFile((LPCOLESTR)g_na, (CLSID *)g_ro) == E_POINTER, "GetClassFile NA+RO");

    IMoniker *fm = NULL, *fm2 = NULL, *im = NULL, *am = NULL, *pm = NULL, *cm = NULL;
    CHECK(CreateFileMoniker(L"C:\\dir\\sub\\file.txt", &fm) == S_OK && fm != NULL, "CreateFileMoniker");
    CHECK(CreateFileMoniker(L"C:\\dir\\sub\\other.txt", &fm2) == S_OK && fm2 != NULL, "CreateFileMoniker #2");
    CHECK(CreateItemMoniker(L"!", L"Sheet1", &im) == S_OK && im != NULL, "CreateItemMoniker");
    CHECK(CreateAntiMoniker(&am) == S_OK && am != NULL, "CreateAntiMoniker");
    CHECK(CreatePointerMoniker((IUnknown *)bc, &pm) == S_OK && pm != NULL, "CreatePointerMoniker");
    CHECK(CreateGenericComposite(fm, im, &cm) == S_OK && cm != NULL, "CreateGenericComposite");

    if (fm) {
        ULONG r0 = com_refcount(fm);
        CHECK(CreateGenericComposite(fm, NULL, (IMoniker **)g_ro) == E_POINTER, "CreateGenericComposite single RO");
        CHECK(com_refcount(fm) == r0, "CreateGenericComposite single RO refcount leak");
        void *bout = NULL;
        CHECK(BindMoniker(fm, 0, (const IID *)g_na, &bout) == E_POINTER, "BindMoniker NA iid");
        test_moniker_common_faults("FileMoniker", fm, bc, MKSYS_FILEMONIKER);
        /* FileMoniker::ParseDisplayName happy-path */
        IMoniker *parsed = NULL;
        ULONG eaten = 0;
        CHECK(IMoniker_ParseDisplayName(fm, bc, NULL, (LPOLESTR)L"!CellA1!Extra", &eaten, &parsed) == S_OK &&
              eaten == 7 && parsed != NULL, "FileMoniker::ParseDisplayName ok eaten=%lu", eaten);
        if (parsed) IMoniker_Release(parsed);
        /* CommonPrefixWith & IsEqual exercising SysvScopedLock MonikerLiveMap */
        IMoniker *cp = NULL;
        CHECK(IMoniker_CommonPrefixWith(fm, fm2, &cp) == S_OK && cp != NULL, "FileMoniker::CommonPrefixWith ok");
        if (cp) IMoniker_Release(cp);
        CHECK(IMoniker_IsEqual(fm, fm) == S_OK && IMoniker_IsEqual(fm, fm2) == S_FALSE, "FileMoniker::IsEqual");
    }
    if (im) {
        LONG spy0 = g_spy_live;
        CHECK(IMoniker_GetDisplayName(im, bc, NULL, (LPOLESTR *)g_ro) == E_POINTER, "ItemMoniker::GetDisplayName RO");
        CHECK(g_spy_live == spy0, "ItemMoniker::GetDisplayName RO leaked CoTaskMem");
        test_moniker_common_faults("ItemMoniker", im, bc, MKSYS_ITEMMONIKER);
        CHECK(IMoniker_IsEqual(im, im) == S_OK && IMoniker_IsEqual(im, fm) == S_FALSE, "ItemMoniker::IsEqual");
    }
    if (am) {
        test_moniker_common_faults("AntiMoniker", am, bc, MKSYS_ANTIMONIKER);
        CHECK(IMoniker_IsEqual(am, am) == S_OK && IMoniker_IsEqual(am, fm) == S_FALSE, "AntiMoniker::IsEqual");
    }
    if (pm) {
        test_moniker_common_faults("PointerMoniker", pm, bc, MKSYS_POINTERMONIKER);
        CHECK(IMoniker_IsEqual(pm, pm) == S_OK && IMoniker_IsEqual(pm, fm) == S_FALSE, "PointerMoniker::IsEqual");
    }
    if (cm) {
        test_moniker_common_faults("CompositeMoniker", cm, bc, MKSYS_GENERICCOMPOSITE);
        void *bout = NULL;
        CHECK(IMoniker_BindToObject(cm, bc, NULL, (REFIID)g_na, &bout) == E_POINTER, "Composite::BindToObject NA iid");
        CHECK(IMoniker_BindToStorage(cm, bc, NULL, (REFIID)g_na, &bout) == E_POINTER, "Composite::BindToStorage NA iid");
        CHECK(IMoniker_IsEqual(cm, cm) == S_OK && IMoniker_IsEqual(cm, fm) == S_FALSE, "Composite::IsEqual");

        /* MonikerEnum::Next & Clone fault-safety + round-trip */
        IEnumMoniker *em = NULL;
        CHECK(IMoniker_Enum(cm, TRUE, &em) == S_OK && em != NULL, "Composite::Enum ok");
        if (em) {
            CHECK(IEnumMoniker_Next(em, 0, (IMoniker **)g_ro, NULL) == E_POINTER, "MonikerEnum::Next(0) RO out");
            IMoniker *out0 = (IMoniker *)(uintptr_t)0x1234;
            CHECK(IEnumMoniker_Next(em, 0, &out0, (ULONG *)g_ro) == E_POINTER && out0 == (IMoniker *)(uintptr_t)0x1234,
                  "MonikerEnum::Next(0) non-clobber out on RO fetched");
            CHECK(IEnumMoniker_Clone(em, (IEnumMoniker **)g_ro) == E_POINTER, "MonikerEnum::Clone RO");
            IEnumMoniker *cl_sent = (IEnumMoniker *)(uintptr_t)0x5678;
            CHECK(IEnumMoniker_Clone(em, &cl_sent) == E_NOTIMPL && cl_sent == NULL, "MonikerEnum::Clone clears out + E_NOTIMPL");
            IMoniker *parts[2] = { NULL, NULL };
            ULONG got = 0;
            CHECK(IEnumMoniker_Next(em, 2, parts, &got) == S_OK && got == 2 && parts[0] && parts[1],
                  "MonikerEnum::Next round-trip got=%lu", got);
            if (parts[0]) IMoniker_Release(parts[0]);
            if (parts[1]) IMoniker_Release(parts[1]);
            IEnumMoniker_Release(em);
        }
    }

    /* MkParseDisplayName multi-out non-clobber + happy-path on temp file with !item */
    WCHAR tmpdir[MAX_PATH] = {0}, fpath[MAX_PATH] = {0}, dname[MAX_PATH + 32] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(fpath, L"%sh88_com25_mk_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        wsprintfW(dname, L"%s!ItemOne", fpath);
        IMoniker *msent = (IMoniker *)(uintptr_t)0x99887766;
        ULONG esent = 0x11223344u;
        CHECK(MkParseDisplayName(bc, dname, &esent, (IMoniker **)g_ro) == E_POINTER && esent == 0x11223344u,
              "MkParseDisplayName non-clobber eaten on RO out");
        CHECK(MkParseDisplayName(bc, dname, (ULONG *)g_ro, &msent) == E_POINTER && msent == (IMoniker *)(uintptr_t)0x99887766,
              "MkParseDisplayName non-clobber out on RO eaten");
        IMoniker *pmk = NULL;
        ULONG peaten = 0;
        CHECK(MkParseDisplayName(bc, dname, &peaten, &pmk) == S_OK && peaten == (ULONG)wcslen(dname) && pmk != NULL,
              "MkParseDisplayName happy-path eaten=%lu", peaten);
        if (pmk) {
            DWORD psys = 0;
            CHECK(IMoniker_IsSystemMoniker(pmk, &psys) == S_OK && psys == MKSYS_GENERICCOMPOSITE,
                  "MkParseDisplayName composite sys=%lu", psys);
            IMoniker_Release(pmk);
        }
        DeleteFileW(fpath);
    }

    if (cm) IMoniker_Release(cm);
    if (pm) IMoniker_Release(pm);
    if (am) IMoniker_Release(am);
    if (im) IMoniker_Release(im);
    if (fm2) IMoniker_Release(fm2);
    if (fm) IMoniker_Release(fm);
    IBindCtx_Release(bc);
    XMM_CHECK("ole32_moniker");
    check_ro_untouched("ole32_moniker");
}

int main(void)
{
    g_ro = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro && g_na, "VirtualAlloc guard pages");
    if (!g_ro || !g_na) return 1;
    memset(g_ro, 0xA5, 4096);
    memcpy(g_ro_ref, g_ro, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");
    CoRegisterMallocSpy((IMallocSpy *)&g_spy);

    test_ole32_storage();
    test_ole32_propset();
    test_ole32_moniker();

    CoRevokeMallocSpy();
    CoUninitialize();
    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM25_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM25_1440 OK\n");
    return 0;
}
