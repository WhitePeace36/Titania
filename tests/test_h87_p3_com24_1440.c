/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 COM24 (H84-AV-12 Part 24 + H87-PRF-06):
 * Fault-safe COM/WinRT/export out-parameter clears & publishes, multi-out non-clobber,
 * zero refcount/object leaks, SysvScopedLock sweep, and x64 XMM6-15 preservation across
 * src/wmvcore.cpp, src/quartz.cpp, and src/coremessaging.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

#define VTBL_CALL(obj, idx, fn_t, ...) (((fn_t)(*(void ***)(obj))[(idx)])((obj), ##__VA_ARGS__))
#define VTBL_CALL0(obj, idx, fn_t)     (((fn_t)(*(void ***)(obj))[(idx)])((obj)))

static const GUID kIID_Fake = { 0xdeadbeef, 0x1234, 0x5678, { 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

/* ================================================================ 1. wmvcore.dll */

static const GUID kIID_IWMProfile3            = { 0x00ef96cc, 0xa461, 0x4546, { 0x8b, 0xcd, 0xc9, 0xa2, 0x8f, 0x0e, 0x06, 0xf5 } };
static const GUID kIID_IWMProfileManager2     = { 0x7a924e51, 0x73c1, 0x494d, { 0x80, 0x19, 0x23, 0xd3, 0x7e, 0xd9, 0xb8, 0x9a } };
static const GUID kIID_IWMMediaProps          = { 0x96406bce, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kIID_IWMHeaderInfo3         = { 0x15cc68e3, 0x27cc, 0x4ecd, { 0xb2, 0x22, 0x3f, 0x5d, 0x02, 0xd8, 0x0b, 0xd5 } };
static const GUID kIID_IWMReaderAdvanced6     = { 0x18a2e7f8, 0x428f, 0x4acd, { 0x8a, 0x00, 0xe6, 0x46, 0x39, 0xbc, 0x93, 0xde } };
static const GUID kIID_IWMReaderNetworkConfig2= { 0xd979a853, 0x042b, 0x4050, { 0x83, 0x87, 0xc9, 0x39, 0xdb, 0x22, 0x01, 0x3f } };
static const GUID kIID_IWMWriterAdvanced3     = { 0x2cd6492d, 0x7c37, 0x4e76, { 0x9d, 0x3b, 0x59, 0x26, 0x11, 0x83, 0xa2, 0x2e } };
static const GUID kIID_IWMWriterPreprocess    = { 0xfc54a285, 0x38c4, 0x45b5, { 0xaa, 0x23, 0x85, 0xb9, 0xf7, 0xcb, 0x42, 0x4b } };
static const GUID kMFMediaType_Audio          = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} WM_MEDIA_TYPE_T;

typedef struct {
    DWORD cbSize, dwBandwidth, cPacketsReceived, cPacketsRecovered, cPacketsLost;
    WORD wQuality;
} WM_READER_STATS_T;

static void test_wmvcore(void)
{
    HMODULE mod = LoadLibraryA("wmvcore.dll");
    CHECK(mod != NULL, "LoadLibrary(wmvcore.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_create_reader)(IUnknown *, DWORD, IUnknown **);
    typedef HRESULT (WINAPI *fn_create_1)(IUnknown **);
    typedef HRESULT (WINAPI *fn_create_writer)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *fn_is_prot)(const WCHAR *, BOOL *);
    typedef HRESULT (WINAPI *fn_is_off)(const WCHAR *, const WCHAR *, BOOL *);
    typedef HRESULT (WINAPI *fn_validate)(BYTE *, DWORD *);

    fn_create_reader pCreateReader = (fn_create_reader)GetProcAddress(mod, "WMCreateReader");
    fn_create_1 pCreatePM = (fn_create_1)GetProcAddress(mod, "WMCreateProfileManager");
    fn_create_1 pCreateEd = (fn_create_1)GetProcAddress(mod, "WMCreateEditor");
    fn_create_writer pCreateWr = (fn_create_writer)GetProcAddress(mod, "WMCreateWriter");
    fn_create_1 pCreateIdx = (fn_create_1)GetProcAddress(mod, "WMCreateIndexer");
    fn_create_1 pCreateFSink = (fn_create_1)GetProcAddress(mod, "WMCreateWriterFileSink");
    fn_create_1 pCreateNSink = (fn_create_1)GetProcAddress(mod, "WMCreateWriterNetworkSink");
    fn_create_1 pCreatePSink = (fn_create_1)GetProcAddress(mod, "WMCreateWriterPushSink");
    fn_is_prot pIsProt = (fn_is_prot)GetProcAddress(mod, "WMIsContentProtected");
    fn_is_off pIsOff = (fn_is_off)GetProcAddress(mod, "WMIsAvailableOffline");
    fn_validate pValidate = (fn_validate)GetProcAddress(mod, "WMValidateData");

    CHECK(pCreateReader && pCreatePM && pCreateEd && pCreateWr && pCreateIdx &&
          pCreateFSink && pCreateNSink && pCreatePSink && pIsProt && pIsOff && pValidate,
          "wmvcore exports resolved");

    /* Export fault-safety: RO & NA out pointers */
    XMM_GUARD_BEGIN();
    CHECK(pCreateReader(NULL, 0, (IUnknown **)g_ro_page) == E_POINTER, "WMCreateReader RO");
    CHECK(pCreateReader(NULL, 0, (IUnknown **)g_na_page) == E_POINTER, "WMCreateReader NA");
    CHECK(pCreatePM(NULL) == E_INVALIDARG, "WMCreateProfileManager NULL");
    CHECK(pCreatePM((IUnknown **)g_ro_page) == E_POINTER, "WMCreateProfileManager RO");
    CHECK(pCreateEd((IUnknown **)g_ro_page) == E_POINTER, "WMCreateEditor RO");
    CHECK(pCreateIdx((IUnknown **)g_ro_page) == E_INVALIDARG, "WMCreateIndexer RO");
    CHECK(pCreateFSink((IUnknown **)g_ro_page) == (HRESULT)0x8000FFFFu, "WMCreateWriterFileSink RO");
    CHECK(pCreateNSink((IUnknown **)g_ro_page) == E_POINTER, "WMCreateWriterNetworkSink RO");
    CHECK(pCreatePSink((IUnknown **)g_ro_page) == E_POINTER, "WMCreateWriterPushSink RO");
    XMM_GUARD_END("wmvcore exports bad out-ptrs");

    /* WMIsContentProtected / WMIsAvailableOffline / WMValidateData */
    XMM_GUARD_BEGIN();
    CHECK(pIsProt(L"test.wma", (BOOL *)g_ro_page) == E_INVALIDARG, "WMIsContentProtected RO");
    CHECK(pIsProt(L"test.wma", (BOOL *)g_na_page) == E_INVALIDARG, "WMIsContentProtected NA");
    BOOL prot = TRUE;
    CHECK(pIsProt(L"test.wma", &prot) == S_FALSE && prot == FALSE, "WMIsContentProtected valid");
    CHECK(pIsOff(L"file://c:/a.wma", NULL, (BOOL *)g_ro_page) == E_INVALIDARG, "WMIsAvailableOffline RO");
    BOOL off = FALSE;
    CHECK(pIsOff(L"file://c:/a.wma", NULL, &off) == S_OK && off == TRUE, "WMIsAvailableOffline valid");
    CHECK(pValidate(NULL, (DWORD *)g_ro_page) == E_INVALIDARG, "WMValidateData NULL/RO");
    CHECK(pValidate(NULL, (DWORD *)g_na_page) == E_INVALIDARG, "WMValidateData NULL/NA");
    DWORD vsz = 0;
    CHECK(pValidate(NULL, &vsz) == S_OK && vsz == 512, "WMValidateData size query");
    vsz = 16;
    CHECK(pValidate((BYTE *)g_na_page, &vsz) == E_INVALIDARG, "WMValidateData NA data");
    BYTE asf[32] = { 0x30,0x26,0xB2,0x75,0x8E,0x66,0xCF,0x11,0xA6,0xD9,0x00,0xAA,0x00,0x62,0xCE,0x6C, 30,0,0,0,0,0,0,0 };
    vsz = 32;
    CHECK(pValidate(asf, &vsz) == S_OK, "WMValidateData valid ASF");
    vsz = 16;
    CHECK(pValidate(asf, &vsz) == (HRESULT)0xC00D07D1u && vsz == 512, "WMValidateData short ASF");
    XMM_GUARD_END("wmvcore validate/protected/offline");

    /* ProfileManager + StandaloneProfile + StreamConfig + IWMMediaProps::GetMediaType */
    IUnknown *pm_u = NULL;
    CHECK(pCreatePM(&pm_u) == S_OK && pm_u != NULL, "WMCreateProfileManager valid");
    if (pm_u) {
        IUnknown *pm2 = NULL;
        CHECK(pm_u->lpVtbl->QueryInterface(pm_u, &kIID_IWMProfileManager2, (void **)&pm2) == S_OK && pm2, "QI IWMProfileManager2");
        if (pm2) {
            typedef HRESULT (WINAPI *fn_create_empty)(void *, int, IUnknown **);
            typedef HRESULT (WINAPI *fn_load_id)(void *, const GUID *, IUnknown **);
            typedef HRESULT (WINAPI *fn_load_data)(void *, const WCHAR *, IUnknown **);
            typedef HRESULT (WINAPI *fn_get_u32)(void *, DWORD *);
            typedef HRESULT (WINAPI *fn_load_sys)(void *, DWORD, IUnknown **);

            /* IWMProfileManager: 3=CreateEmptyProfile, 4=LoadProfileByID, 5=LoadProfileByData, 7=GetSystemProfileCount, 8=LoadSystemProfile, 9=GetSystemProfileVersion */
            XMM_GUARD_BEGIN();
            CHECK(VTBL_CALL(pm2, 3, fn_create_empty, 0x90000, (IUnknown **)g_ro_page) == E_POINTER, "CreateEmptyProfile RO");
            CHECK(VTBL_CALL(pm2, 3, fn_create_empty, 0x90000, (IUnknown **)g_na_page) == E_POINTER, "CreateEmptyProfile NA");
            CHECK(VTBL_CALL(pm2, 4, fn_load_id, (const GUID *)g_na_page, (IUnknown **)g_ro_page) == E_POINTER, "LoadProfileByID RO");
            CHECK(VTBL_CALL(pm2, 5, fn_load_data, L"<profile version=\"589824\"></profile>", (IUnknown **)g_ro_page) == E_POINTER, "LoadProfileByData RO");
            CHECK(VTBL_CALL(pm2, 7, fn_get_u32, (DWORD *)g_ro_page) == E_INVALIDARG, "GetSystemProfileCount RO");
            CHECK(VTBL_CALL(pm2, 8, fn_load_sys, 0, (IUnknown **)g_ro_page) == E_POINTER, "LoadSystemProfile RO");
            CHECK(VTBL_CALL(pm2, 9, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "GetSystemProfileVersion RO");

            DWORD cnt = 99, ver = 0;
            CHECK(VTBL_CALL(pm2, 7, fn_get_u32, &cnt) == S_OK && cnt == 0, "GetSystemProfileCount valid");
            CHECK(VTBL_CALL(pm2, 9, fn_get_u32, &ver) == S_OK && ver == 0x80000, "GetSystemProfileVersion valid");
            XMM_GUARD_END("ProfileManager");

            IUnknown *prof = NULL;
            CHECK(VTBL_CALL(pm2, 3, fn_create_empty, 0x90000, &prof) == S_OK && prof, "CreateEmptyProfile valid");
            if (prof) {
                IUnknown *p3 = NULL;
                CHECK(prof->lpVtbl->QueryInterface(prof, &kIID_IWMProfile3, (void **)&p3) == S_OK && p3, "QI IWMProfile3");
                if (p3) {
                    typedef HRESULT (WINAPI *fn_get_guid)(void *, GUID *);
                    typedef HRESULT (WINAPI *fn_create_stream)(void *, const GUID *, IUnknown **);
                    typedef HRESULT (WINAPI *fn_out_unk)(void *, IUnknown **);
                    typedef HRESULT (WINAPI *fn_add_unk)(void *, IUnknown *);
                    typedef HRESULT (WINAPI *fn_rem_unk)(void *, IUnknown *);
                    /* IWMProfile3 slots: 3=GetVersion, 15=CreateNewStream, 18=RemoveMutualExclusion, 19=AddMutualExclusion, 20=CreateNewMutualExclusion, 21=GetProfileID, 22=GetStorageFormat, 26=RemoveBandwidthSharing, 27=AddBandwidthSharing, 28=CreateNewBandwidthSharing, 32=CreateNewStreamPrioritization */
                    XMM_GUARD_BEGIN();
                    CHECK(VTBL_CALL(p3, 3, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Profile::GetVersion RO");
                    CHECK(VTBL_CALL(p3, 21, fn_get_guid, (GUID *)g_ro_page) == E_INVALIDARG, "Profile::GetProfileID RO");
                    CHECK(VTBL_CALL(p3, 15, fn_create_stream, &kMFMediaType_Audio, (IUnknown **)g_ro_page) == E_POINTER, "CreateNewStream RO");
                    CHECK(VTBL_CALL(p3, 20, fn_out_unk, (IUnknown **)g_ro_page) == E_POINTER, "CreateNewMutualExclusion RO");
                    CHECK(VTBL_CALL(p3, 28, fn_out_unk, (IUnknown **)g_ro_page) == E_POINTER, "CreateNewBandwidthSharing RO");
                    CHECK(VTBL_CALL(p3, 32, fn_out_unk, (IUnknown **)g_ro_page) == E_POINTER, "CreateNewStreamPrioritization RO");
                    GUID pid = {0};
                    CHECK(VTBL_CALL(p3, 21, fn_get_guid, &pid) == S_OK, "Profile::GetProfileID valid");

                    /* SysvScopedLock sites: AddMutualExclusion / RemoveMutualExclusion + MutualExclusionObj::GetType */
                    IUnknown *me = NULL;
                    CHECK(VTBL_CALL(p3, 20, fn_out_unk, &me) == S_OK && me, "CreateNewMutualExclusion valid");
                    if (me) {
                        /* IWMMutualExclusion: 6=GetType */
                        CHECK(VTBL_CALL(me, 6, fn_get_guid, (GUID *)g_ro_page) == E_POINTER, "MutualExclusion::GetType RO");
                        GUID mt = {0};
                        CHECK(VTBL_CALL(me, 6, fn_get_guid, &mt) == S_OK, "MutualExclusion::GetType valid");
                        CHECK(VTBL_CALL(p3, 19, fn_add_unk, me) == S_OK, "AddMutualExclusion");
                        CHECK(VTBL_CALL(p3, 18, fn_rem_unk, me) == S_OK, "RemoveMutualExclusion");
                        me->lpVtbl->Release(me);
                    }
                    IUnknown *bs = NULL;
                    CHECK(VTBL_CALL(p3, 28, fn_out_unk, &bs) == S_OK && bs, "CreateNewBandwidthSharing valid");
                    if (bs) {
                        CHECK(VTBL_CALL(p3, 27, fn_add_unk, bs) == S_OK, "AddBandwidthSharing");
                        CHECK(VTBL_CALL(p3, 26, fn_rem_unk, bs) == S_OK, "RemoveBandwidthSharing");
                        bs->lpVtbl->Release(bs);
                    }

                    /* StreamConfig + IWMMediaProps::GetMediaType (was completely unprobed!) */
                    IUnknown *sc = NULL;
                    CHECK(VTBL_CALL(p3, 15, fn_create_stream, &kMFMediaType_Audio, &sc) == S_OK && sc, "CreateNewStream valid");
                    if (sc) {
                        ULONG r0 = peek_refcount(sc);
                        CHECK(sc->lpVtbl->QueryInterface(sc, &kIID_IWMMediaProps, (void **)g_ro_page) == E_POINTER, "StreamConfig::QI RO");
                        CHECK(peek_refcount(sc) == r0, "StreamConfig::QI RO zero ref leak");
                        IUnknown *mp = NULL;
                        CHECK(sc->lpVtbl->QueryInterface(sc, &kIID_IWMMediaProps, (void **)&mp) == S_OK && mp, "StreamConfig::QI IWMMediaProps");
                        if (mp) {
                            typedef HRESULT (WINAPI *fn_get_mt)(void *, WM_MEDIA_TYPE_T *, DWORD *);
                            CHECK(VTBL_CALL(mp, 4, fn_get_mt, NULL, (DWORD *)g_ro_page) == E_POINTER, "GetMediaType size RO");
                            CHECK(VTBL_CALL(mp, 4, fn_get_mt, NULL, (DWORD *)g_na_page) == E_POINTER, "GetMediaType size NA");
                            DWORD msz = 0;
                            CHECK(VTBL_CALL(mp, 4, fn_get_mt, NULL, &msz) == S_OK && msz >= sizeof(WM_MEDIA_TYPE_T), "GetMediaType size query");
                            DWORD msz2 = msz;
                            CHECK(VTBL_CALL(mp, 4, fn_get_mt, (WM_MEDIA_TYPE_T *)g_ro_page, &msz2) == E_POINTER, "GetMediaType buf RO");
                            WM_MEDIA_TYPE_T *mtbuf = (WM_MEDIA_TYPE_T *)calloc(1, msz);
                            msz2 = msz;
                            CHECK(VTBL_CALL(mp, 4, fn_get_mt, mtbuf, &msz2) == S_OK &&
                                  memcmp(&mtbuf->majortype, &kMFMediaType_Audio, sizeof(GUID)) == 0, "GetMediaType valid");
                            free(mtbuf);
                            mp->lpVtbl->Release(mp);
                        }
                        sc->lpVtbl->Release(sc);
                    }
                    XMM_GUARD_END("Profile3 & MediaProps");
                    p3->lpVtbl->Release(p3);
                }
                prof->lpVtbl->Release(prof);
            }
            pm2->lpVtbl->Release(pm2);
        }
        pm_u->lpVtbl->Release(pm_u);
    }

    /* AsyncReader + IWMReaderAdvanced6 + IWMReaderNetworkConfig2 + IWMHeaderInfo3 */
    IUnknown *rdr = NULL;
    CHECK(pCreateReader(NULL, 0, &rdr) == S_OK && rdr, "WMCreateReader valid");
    if (rdr) {
        XMM_GUARD_BEGIN();
        ULONG r0 = peek_refcount(rdr);
        CHECK(rdr->lpVtbl->QueryInterface(rdr, &kIID_IWMReaderAdvanced6, (void **)g_ro_page) == E_POINTER, "AsyncReader::QI RO");
        CHECK(rdr->lpVtbl->QueryInterface(rdr, &kIID_IWMReaderAdvanced6, (void **)g_na_page) == E_POINTER, "AsyncReader::QI NA");
        CHECK(rdr->lpVtbl->QueryInterface(rdr, (const GUID *)g_na_page, (void **)&pm_u) == E_POINTER, "AsyncReader::QI bad GUID");
        CHECK(peek_refcount(rdr) == r0, "AsyncReader::QI bad ptr zero ref leak");
        XMM_GUARD_END("AsyncReader QI");

        IUnknown *adv = NULL;
        CHECK(rdr->lpVtbl->QueryInterface(rdr, &kIID_IWMReaderAdvanced6, (void **)&adv) == S_OK && adv, "QI IWMReaderAdvanced6");
        if (adv) {
            typedef HRESULT (WINAPI *fn_get_u32)(void *, DWORD *);
            typedef HRESULT (WINAPI *fn_get_stats)(void *, void *);
            typedef HRESULT (WINAPI *fn_buf_prog)(void *, DWORD *, uint64_t *);
            typedef HRESULT (WINAPI *fn_dl_prog)(void *, DWORD *, uint64_t *, uint64_t *);
            typedef HRESULT (WINAPI *fn_get_u16)(void *, DWORD, WORD *);
            typedef HRESULT (WINAPI *fn_get_dbl)(void *, double *);
            /* IWMReaderAdvanced slots: 4=GetUserProvidedClock, 7=GetManualStreamSelection, 11=GetReceiveSelectionCallbacks,
               18=GetStatistics, 24=GetPlayMode, 25=GetBufferProgress, 26=GetDownloadProgress, 27=GetSaveAsProgress,
               35=GetLogClientID, 40=GetLanguageCount, 42=GetMaxSpeedFactor, 43=IsUsingFastCache, 46=CanSaveFileAs */
            XMM_GUARD_BEGIN();
            CHECK(VTBL_CALL(adv, 4, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Adv::GetUserProvidedClock RO");
            CHECK(VTBL_CALL(adv, 7, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Adv::GetManualStreamSelection RO");
            CHECK(VTBL_CALL(adv, 11, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Adv::GetReceiveSelectionCallbacks RO");
            CHECK(VTBL_CALL(adv, 24, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Adv::GetPlayMode RO");
            CHECK(VTBL_CALL(adv, 35, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Adv::GetLogClientID RO");
            CHECK(VTBL_CALL(adv, 18, fn_get_stats, g_na_page) == E_POINTER, "Adv::GetStatistics NA");
            WM_READER_STATS_T st = { sizeof(WM_READER_STATS_T), 0, 0, 0, 0, 0 };
            CHECK(VTBL_CALL(adv, 18, fn_get_stats, &st) == S_OK && st.wQuality == 100, "Adv::GetStatistics valid");

            /* Multi-out partial bad pointer non-clobber on GetBufferProgress & GetDownloadProgress */
            DWORD pct = 0x55AA1234u;
            uint64_t q1 = 0x1122334455667788ULL;
            CHECK(VTBL_CALL(adv, 25, fn_buf_prog, &pct, (uint64_t *)g_ro_page) == E_POINTER, "Adv::GetBufferProgress RO 2nd");
            CHECK(pct == 0x55AA1234u, "Adv::GetBufferProgress did not clobber 1st out");
            CHECK(VTBL_CALL(adv, 25, fn_buf_prog, &pct, &q1) == S_OK && pct == 100 && q1 == 0, "Adv::GetBufferProgress valid");

            pct = 0x55AA5678u; q1 = 0x9988776655443322ULL;
            CHECK(VTBL_CALL(adv, 26, fn_dl_prog, &pct, &q1, (uint64_t *)g_ro_page) == E_POINTER, "Adv::GetDownloadProgress RO 3rd");
            CHECK(pct == 0x55AA5678u && q1 == 0x9988776655443322ULL, "Adv::GetDownloadProgress did not clobber 1st/2nd");
            uint64_t q2 = 77;
            CHECK(VTBL_CALL(adv, 26, fn_dl_prog, &pct, &q1, &q2) == S_OK && pct == 100 && q1 == 0 && q2 == 0, "Adv::GetDownloadProgress valid");

            CHECK(VTBL_CALL(adv, 40, fn_get_u16, 0, (WORD *)g_ro_page) == E_POINTER, "Adv::GetLanguageCount RO");
            CHECK(VTBL_CALL(adv, 42, fn_get_dbl, (double *)g_ro_page) == E_POINTER, "Adv::GetMaxSpeedFactor RO");
            CHECK(VTBL_CALL(adv, 43, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Adv::IsUsingFastCache RO");
            CHECK(VTBL_CALL(adv, 46, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "Adv::CanSaveFileAs RO");
            double spd = 0.0;
            CHECK(VTBL_CALL(adv, 42, fn_get_dbl, &spd) == S_OK && spd == 1.0, "Adv::GetMaxSpeedFactor valid");
            XMM_GUARD_END("IWMReaderAdvanced6");
            adv->lpVtbl->Release(adv);
        }

        IUnknown *ncfg = NULL;
        CHECK(rdr->lpVtbl->QueryInterface(rdr, &kIID_IWMReaderNetworkConfig2, (void **)&ncfg) == S_OK && ncfg, "QI IWMReaderNetworkConfig2");
        if (ncfg) {
            typedef HRESULT (WINAPI *fn_get_udp)(void *, void *, DWORD *);
            XMM_GUARD_BEGIN();
            CHECK(VTBL_CALL(ncfg, 5, fn_get_udp, NULL, (DWORD *)g_ro_page) == E_POINTER, "NetConfig::GetUDPPortRanges RO");
            DWORD rcnt = 99;
            CHECK(VTBL_CALL(ncfg, 5, fn_get_udp, NULL, &rcnt) == S_OK && rcnt == 0, "NetConfig::GetUDPPortRanges valid");
            XMM_GUARD_END("IWMReaderNetworkConfig2");
            ncfg->lpVtbl->Release(ncfg);
        }
        rdr->lpVtbl->Release(rdr);
    }

    /* Writer + INSSBuffer multi-out non-clobber + WriterNetworkSink */
    IUnknown *wr = NULL;
    CHECK(pCreateWr(NULL, &wr) == S_OK && wr, "WMCreateWriter valid");
    if (wr) {
        typedef HRESULT (WINAPI *fn_alloc_smp)(void *, DWORD, IUnknown **);
        typedef HRESULT (WINAPI *fn_get_buf_len)(void *, BYTE **, DWORD *);
        typedef HRESULT (WINAPI *fn_get_u32)(void *, DWORD *);
        /* IWMWriter: 13=AllocateSample */
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(wr, 13, fn_alloc_smp, 64, (IUnknown **)g_ro_page) == E_POINTER, "Writer::AllocateSample RO");
        IUnknown *buf = NULL;
        CHECK(VTBL_CALL(wr, 13, fn_alloc_smp, 64, &buf) == S_OK && buf, "Writer::AllocateSample valid");
        if (buf) {
            /* INSSBuffer: 3=GetLength, 5=GetMaxLength, 6=GetBuffer, 7=GetBufferAndLength */
            BYTE *p_sent = (BYTE *)(uintptr_t)0x12345678u;
            DWORD l_sent = 0xCAFEBABEu;
            CHECK(VTBL_CALL(buf, 7, fn_get_buf_len, &p_sent, (DWORD *)g_ro_page) == E_POINTER, "INSSBuffer::GetBufferAndLength RO len");
            CHECK(p_sent == (BYTE *)(uintptr_t)0x12345678u, "INSSBuffer::GetBufferAndLength did not clobber buf");
            CHECK(VTBL_CALL(buf, 7, fn_get_buf_len, (BYTE **)g_ro_page, &l_sent) == E_POINTER, "INSSBuffer::GetBufferAndLength RO buf");
            CHECK(l_sent == 0xCAFEBABEu, "INSSBuffer::GetBufferAndLength did not clobber len");
            CHECK(VTBL_CALL(buf, 7, fn_get_buf_len, &p_sent, &l_sent) == S_OK && p_sent != NULL && l_sent == 64, "INSSBuffer::GetBufferAndLength valid");
            buf->lpVtbl->Release(buf);
        }
        IUnknown *wadv = NULL;
        CHECK(wr->lpVtbl->QueryInterface(wr, &kIID_IWMWriterAdvanced3, (void **)&wadv) == S_OK && wadv, "QI IWMWriterAdvanced3");
        if (wadv) {
            /* IWMWriterAdvanced: 3=GetSinkCount, 9=IsRealTime, 10=GetWriterTime, 11=GetStatistics, 13=GetSyncTolerance */
            CHECK(VTBL_CALL(wadv, 3, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "WriterAdv::GetSinkCount RO");
            CHECK(VTBL_CALL(wadv, 9, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "WriterAdv::IsRealTime RO");
            CHECK(VTBL_CALL(wadv, 13, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "WriterAdv::GetSyncTolerance RO");
            DWORD tol = 0;
            CHECK(VTBL_CALL(wadv, 13, fn_get_u32, &tol) == S_OK && tol == 3000, "WriterAdv::GetSyncTolerance valid");
            wadv->lpVtbl->Release(wadv);
        }
        IUnknown *hi = NULL;
        CHECK(wr->lpVtbl->QueryInterface(wr, &kIID_IWMHeaderInfo3, (void **)&hi) == S_OK && hi, "QI Writer IWMHeaderInfo3");
        if (hi) {
            typedef HRESULT (WINAPI *fn_attr_cnt)(void *, WORD, WORD *);
            typedef HRESULT (WINAPI *fn_w_cnt)(void *, WORD *);
            CHECK(VTBL_CALL(hi, 3, fn_attr_cnt, 0, (WORD *)g_ro_page) == E_POINTER, "HeaderInfo::GetAttributeCount RO");
            CHECK(VTBL_CALL(hi, 7, fn_w_cnt, (WORD *)g_ro_page) == E_POINTER, "HeaderInfo::GetMarkerCount RO");
            CHECK(VTBL_CALL(hi, 11, fn_w_cnt, (WORD *)g_ro_page) == E_POINTER, "HeaderInfo::GetScriptCount RO");
            WORD wc = 99;
            CHECK(VTBL_CALL(hi, 3, fn_attr_cnt, 0, &wc) == S_OK && wc == 0, "HeaderInfo::GetAttributeCount valid");
            CHECK(VTBL_CALL(hi, 7, fn_w_cnt, &wc) == S_OK && wc == 0, "HeaderInfo::GetMarkerCount valid");
            CHECK(VTBL_CALL(hi, 11, fn_w_cnt, &wc) == S_OK && wc == 0, "HeaderInfo::GetScriptCount valid");
            hi->lpVtbl->Release(hi);
        }
        XMM_GUARD_END("Writer & Buffer & HeaderInfo");
        wr->lpVtbl->Release(wr);
    }

    IUnknown *nsink = NULL;
    CHECK(pCreateNSink(&nsink) == S_OK && nsink, "WMCreateWriterNetworkSink valid");
    if (nsink) {
        typedef HRESULT (WINAPI *fn_get_u32)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_alloc_du)(void *, DWORD, IUnknown **);
        /* IWMWriterNetworkSink: 4=IsRealTime, 5=AllocateDataUnit, 9=GetMaximumClients, 11=GetNetworkProtocol, 13=Open */
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(nsink, 4, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "NetSink::IsRealTime RO");
        CHECK(VTBL_CALL(nsink, 5, fn_alloc_du, 32, (IUnknown **)g_ro_page) == E_POINTER, "NetSink::AllocateDataUnit RO");
        CHECK(VTBL_CALL(nsink, 9, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "NetSink::GetMaximumClients RO");
        CHECK(VTBL_CALL(nsink, 13, fn_get_u32, (DWORD *)g_ro_page) == E_POINTER, "NetSink::Open RO");
        DWORD port = 0;
        CHECK(VTBL_CALL(nsink, 13, fn_get_u32, &port) == S_OK && port == 8080, "NetSink::Open 0->8080");
        XMM_GUARD_END("WriterNetworkSink");
        nsink->lpVtbl->Release(nsink);
    }
}

/* ================================================================ 2. quartz.dll */

static const GUID kCLSID_FilterGraph        = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_FilterGraphNoThread= { 0xe436ebb8, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFilterGraph2        = { 0x36b73882, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const GUID kIID_IMediaControl        = { 0x56a868b1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaEventEx        = { 0x56a868c0, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaSeeking        = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const GUID kIID_IMediaPosition       = { 0x56a868b2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaFilter         = { 0x56a86899, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IObjectWithSite_q    = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };
static const GUID kIID_IGraphVersion        = { 0x56a868ab, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IGraphConfig         = { 0x03a1eb8e, 0x32bf, 0x4245, { 0x85, 0x02, 0x11, 0x4d, 0x08, 0xa9, 0xcb, 0x88 } };
static const GUID kTIME_FORMAT_MEDIA_TIME   = { 0x7b785574, 0x8c82, 0x11cf, { 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6 } };

static void test_quartz(void)
{
    HMODULE mod = LoadLibraryA("quartz.dll");
    CHECK(mod != NULL, "LoadLibrary(quartz.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_dgco)(const GUID *, const GUID *, void **);
    typedef DWORD (WINAPI *fn_err_a)(HRESULT, char *, DWORD);
    typedef DWORD (WINAPI *fn_err_w)(HRESULT, WCHAR *, DWORD);
    fn_dgco pDGCO = (fn_dgco)GetProcAddress(mod, "DllGetClassObject");
    fn_err_a pErrA = (fn_err_a)GetProcAddress(mod, "AMGetErrorTextA");
    fn_err_w pErrW = (fn_err_w)GetProcAddress(mod, "AMGetErrorTextW");
    CHECK(pDGCO && pErrA && pErrW, "quartz exports resolved");

    typedef HRESULT (WINAPI *fn_out_ptr)(void *, void **);
    void *cf_tmp = NULL;
    char ea[128] = {0};
    WCHAR ew[128] = {0};
    XMM_GUARD_BEGIN();
    CHECK(pDGCO(&kCLSID_FilterGraph, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "quartz DGCO RO");
    CHECK(pDGCO(&kCLSID_FilterGraph, &IID_IClassFactory, (void **)g_na_page) == E_POINTER, "quartz DGCO NA");
    cf_tmp = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(pDGCO((const GUID *)g_na_page, &IID_IClassFactory, &cf_tmp) == E_POINTER && cf_tmp == NULL, "quartz DGCO bad CLSID clears out");
    CHECK(pErrA(S_OK, (char *)g_ro_page, 128) == 0, "AMGetErrorTextA RO");
    CHECK(pErrW(S_OK, (WCHAR *)g_ro_page, 128) == 0, "AMGetErrorTextW RO");
    CHECK(pErrA(S_OK, ea, 128) > 0 && ea[0] != 0, "AMGetErrorTextA valid");
    CHECK(pErrW(S_OK, ew, 128) > 0 && ew[0] != 0, "AMGetErrorTextW valid");
    XMM_GUARD_END("quartz exports");

    IUnknown *fg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraphNoThread, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, (void **)&fg);
    CHECK(hr == S_OK && fg != NULL, "CoCreateInstance FilterGraphNoThread hr=0x%08lx", (unsigned long)hr);
    if (!fg) return;

    XMM_GUARD_BEGIN();
    ULONG r0 = peek_refcount(fg);
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaControl, (void **)g_ro_page) == E_POINTER, "Graph::QI RO");
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaControl, (void **)g_na_page) == E_POINTER, "Graph::QI NA");
    void *noif = (void *)(uintptr_t)0x12345678u;
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_Fake, &noif) == E_NOINTERFACE && noif == NULL, "Graph::QI E_NOINTERFACE clears out");
    CHECK(peek_refcount(fg) == r0, "Graph::QI bad ptr zero ref leak");

    /* IFilterGraph: 5=EnumFilters */
    CHECK(VTBL_CALL(fg, 5, fn_out_ptr, (void **)g_ro_page) == E_POINTER, "Graph::EnumFilters RO");
    IUnknown *ef = NULL;
    CHECK(VTBL_CALL(fg, 5, fn_out_ptr, (void **)&ef) == S_OK && ef, "Graph::EnumFilters valid");
    if (ef) {
        typedef HRESULT (WINAPI *fn_enum_next)(void *, ULONG, IUnknown **, ULONG *);
        ULONG fetched = 0x7777u;
        CHECK(VTBL_CALL(ef, 3, fn_enum_next, 1, (IUnknown **)g_ro_page, &fetched) == E_POINTER, "EnumFilters::Next RO arr");
        CHECK(VTBL_CALL(ef, 6, fn_out_ptr, (void **)g_ro_page) == E_POINTER, "EnumFilters::Clone RO");
        ef->lpVtbl->Release(ef);
    }
    XMM_GUARD_END("Graph & EnumFilters");

    /* IMediaControl: IDispatch + GetState + get_FilterCollection + get_RegFilterCollection */
    IUnknown *mc = NULL;
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaControl, (void **)&mc) == S_OK && mc, "QI IMediaControl");
    if (mc) {
        typedef HRESULT (WINAPI *fn_tic)(void *, UINT *);
        typedef HRESULT (WINAPI *fn_ti)(void *, UINT, LCID, ITypeInfo **);
        typedef HRESULT (WINAPI *fn_get_state)(void *, LONG, LONG *);
        /* IDispatch: 3=GetTypeInfoCount, 4=GetTypeInfo; IMediaControl: 10=GetState, 13=get_FilterCollection, 14=get_RegFilterCollection */
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(mc, 3, fn_tic, (UINT *)g_ro_page) == E_POINTER, "MC::GetTypeInfoCount RO");
        CHECK(VTBL_CALL(mc, 4, fn_ti, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "MC::GetTypeInfo RO");
        CHECK(VTBL_CALL(mc, 10, fn_get_state, 0, (LONG *)g_ro_page) == E_POINTER, "MC::GetState RO");
        CHECK(VTBL_CALL(mc, 10, fn_get_state, 0, (LONG *)g_na_page) == E_POINTER, "MC::GetState NA");
        LONG st = -1;
        CHECK(VTBL_CALL(mc, 10, fn_get_state, 0, &st) == S_OK && st == 0, "MC::GetState valid");
        CHECK(VTBL_CALL(mc, 13, fn_out_ptr, (void **)g_ro_page) == E_POINTER, "MC::get_FilterCollection RO");
        CHECK(VTBL_CALL(mc, 14, fn_out_ptr, (void **)g_ro_page) == E_POINTER, "MC::get_RegFilterCollection RO");
        IUnknown *col = NULL;
        CHECK(VTBL_CALL(mc, 14, fn_out_ptr, (void **)&col) == S_OK && col, "MC::get_RegFilterCollection valid");
        if (col) {
            typedef HRESULT (WINAPI *fn_get_cnt)(void *, LONG *);
            CHECK(VTBL_CALL(col, 7, fn_get_cnt, (LONG *)g_ro_page) == E_POINTER, "AMCollection::get_Count RO");
            LONG cnt = -1;
            CHECK(VTBL_CALL(col, 7, fn_get_cnt, &cnt) == S_OK && cnt == 0, "AMCollection::get_Count valid");
            col->lpVtbl->Release(col);
        }
        XMM_GUARD_END("IMediaControl");
        mc->lpVtbl->Release(mc);
    }

    /* IMediaFilter: 3=GetClassID, 9=GetSyncSource */
    IUnknown *mf = NULL;
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaFilter, (void **)&mf) == S_OK && mf, "QI IMediaFilter");
    if (mf) {
        typedef HRESULT (WINAPI *fn_clsid)(void *, GUID *);
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(mf, 3, fn_clsid, (GUID *)g_ro_page) == E_POINTER, "MediaFilter::GetClassID RO");
        CHECK(VTBL_CALL(mf, 9, fn_out_ptr, (void **)g_ro_page) == E_POINTER, "MediaFilter::GetSyncSource RO");
        GUID cid = {0};
        CHECK(VTBL_CALL(mf, 3, fn_clsid, &cid) == S_OK && memcmp(&cid, &kCLSID_FilterGraph, sizeof(GUID)) == 0, "MediaFilter::GetClassID valid");
        XMM_GUARD_END("IMediaFilter");
        mf->lpVtbl->Release(mf);
    }

    /* IMediaEventEx: 7=GetEventHandle, 8=GetEvent, 9=WaitForCompletion, 14=SetNotifyFlags (SysvScopedLock!), 15=GetNotifyFlags */
    IUnknown *me = NULL;
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaEventEx, (void **)&me) == S_OK && me, "QI IMediaEventEx");
    if (me) {
        typedef HRESULT (WINAPI *fn_get_eh)(void *, LONG_PTR *);
        typedef HRESULT (WINAPI *fn_get_ev)(void *, LONG *, LONG_PTR *, LONG_PTR *, LONG);
        typedef HRESULT (WINAPI *fn_wait)(void *, LONG, LONG *);
        typedef HRESULT (WINAPI *fn_set_nf)(void *, LONG);
        typedef HRESULT (WINAPI *fn_get_nf)(void *, LONG *);
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(me, 7, fn_get_eh, (LONG_PTR *)g_ro_page) == E_POINTER, "ME::GetEventHandle RO");
        LONG ev = 0x11223344;
        CHECK(VTBL_CALL(me, 8, fn_get_ev, &ev, (LONG_PTR *)g_ro_page, (LONG_PTR *)g_ro_page, 0) == E_POINTER, "ME::GetEvent RO p1/p2");
        CHECK(ev == 0x11223344, "ME::GetEvent did not clobber ev");
        CHECK(VTBL_CALL(me, 9, fn_wait, 0, (LONG *)g_ro_page) == E_POINTER, "ME::WaitForCompletion RO");
        CHECK(VTBL_CALL(me, 15, fn_get_nf, (LONG *)g_ro_page) == E_POINTER, "ME::GetNotifyFlags RO");
        CHECK(VTBL_CALL(me, 14, fn_set_nf, 1) == S_OK, "ME::SetNotifyFlags 1 (SysvScopedLock)");
        LONG nf = 0;
        CHECK(VTBL_CALL(me, 15, fn_get_nf, &nf) == S_OK && nf == 1, "ME::GetNotifyFlags valid");
        CHECK(VTBL_CALL(me, 14, fn_set_nf, 0) == S_OK, "ME::SetNotifyFlags 0");
        XMM_GUARD_END("IMediaEventEx");
        me->lpVtbl->Release(me);
    }

    /* IMediaSeeking: 3=GetCapabilities, 4=CheckCapabilities, 6=QueryPreferredFormat, 7=GetTimeFormat, 8=IsUsingTimeFormat,
       9=SetTimeFormat, 13=ConvertTimeFormat, 15=GetPositions, 18=GetRate */
    IUnknown *ms = NULL;
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaSeeking, (void **)&ms) == S_OK && ms, "QI IMediaSeeking");
    if (ms) {
        typedef HRESULT (WINAPI *fn_caps)(void *, DWORD *);
        typedef HRESULT (WINAPI *fn_guid)(void *, GUID *);
        typedef HRESULT (WINAPI *fn_cguid)(void *, const GUID *);
        typedef HRESULT (WINAPI *fn_conv)(void *, int64_t *, const GUID *, int64_t, const GUID *);
        typedef HRESULT (WINAPI *fn_gpos)(void *, int64_t *, int64_t *);
        typedef HRESULT (WINAPI *fn_rate)(void *, double *);
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(ms, 3, fn_caps, (DWORD *)g_ro_page) == E_POINTER, "MS::GetCapabilities RO");
        CHECK(VTBL_CALL(ms, 4, fn_caps, (DWORD *)g_ro_page) == E_POINTER, "MS::CheckCapabilities RO");
        CHECK(VTBL_CALL(ms, 6, fn_guid, (GUID *)g_ro_page) == E_POINTER, "MS::QueryPreferredFormat RO");
        CHECK(VTBL_CALL(ms, 7, fn_guid, (GUID *)g_ro_page) == E_POINTER, "MS::GetTimeFormat RO");
        CHECK(VTBL_CALL(ms, 8, fn_cguid, (const GUID *)g_na_page) == E_POINTER, "MS::IsUsingTimeFormat NA");
        CHECK(VTBL_CALL(ms, 9, fn_cguid, (const GUID *)g_na_page) == E_POINTER, "MS::SetTimeFormat NA");
        CHECK(VTBL_CALL(ms, 13, fn_conv, (int64_t *)g_ro_page, NULL, 42, NULL) == E_POINTER, "MS::ConvertTimeFormat RO");
        int64_t cpos = 0x123456789ABCDEF0LL;
        CHECK(VTBL_CALL(ms, 15, fn_gpos, &cpos, (int64_t *)g_ro_page) == E_POINTER, "MS::GetPositions RO 2nd");
        CHECK(cpos == 0x123456789ABCDEF0LL, "MS::GetPositions did not clobber 1st out");
        CHECK(VTBL_CALL(ms, 18, fn_rate, (double *)g_ro_page) == E_POINTER, "MS::GetRate RO");
        GUID tf = {0}; double rt = 0.0; int64_t cv = 0;
        CHECK(VTBL_CALL(ms, 7, fn_guid, &tf) == S_OK && memcmp(&tf, &kTIME_FORMAT_MEDIA_TIME, sizeof(GUID)) == 0, "MS::GetTimeFormat valid");
        CHECK(VTBL_CALL(ms, 13, fn_conv, &cv, NULL, 12345, NULL) == S_OK && cv == 12345, "MS::ConvertTimeFormat valid");
        CHECK(VTBL_CALL(ms, 18, fn_rate, &rt) == S_OK && rt == 1.0, "MS::GetRate valid");
        XMM_GUARD_END("IMediaSeeking");
        ms->lpVtbl->Release(ms);
    }

    /* IMediaPosition: 7=get_Duration, 9=get_CurrentPosition, 10=get_StopTime, 12=get_PrerollTime, 16=CanSeekForward, 17=CanSeekBackward */
    IUnknown *mp = NULL;
    CHECK(fg->lpVtbl->QueryInterface(fg, &kIID_IMediaPosition, (void **)&mp) == S_OK && mp, "QI IMediaPosition");
    if (mp) {
        typedef HRESULT (WINAPI *fn_dbl)(void *, double *);
        typedef HRESULT (WINAPI *fn_lng)(void *, LONG *);
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(mp, 12, fn_dbl, (double *)g_ro_page) == E_POINTER, "MP::get_PrerollTime RO");
        CHECK(VTBL_CALL(mp, 16, fn_lng, (LONG *)g_ro_page) == E_POINTER, "MP::CanSeekForward RO");
        CHECK(VTBL_CALL(mp, 17, fn_lng, (LONG *)g_ro_page) == E_POINTER, "MP::CanSeekBackward RO");
        double pr = -1.0; LONG can = 0;
        CHECK(VTBL_CALL(mp, 12, fn_dbl, &pr) == S_OK && pr == 0.0, "MP::get_PrerollTime valid");
        CHECK(VTBL_CALL(mp, 16, fn_lng, &can) == S_OK, "MP::CanSeekForward valid");
        XMM_GUARD_END("IMediaPosition");
        mp->lpVtbl->Release(mp);
    }

    /* IObjectWithSite, IGraphVersion, IGraphConfig */
    IUnknown *ows = NULL;
    if (fg->lpVtbl->QueryInterface(fg, &kIID_IObjectWithSite_q, (void **)&ows) == S_OK && ows) {
        typedef HRESULT (WINAPI *fn_get_site)(void *, const GUID *, void **);
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(ows, 4, fn_get_site, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "Ows::GetSite RO");
        CHECK(VTBL_CALL(ows, 4, fn_get_site, (const GUID *)g_na_page, &cf_tmp) == E_POINTER, "Ows::GetSite NA iid");
        XMM_GUARD_END("IObjectWithSite");
        ows->lpVtbl->Release(ows);
    }
    IUnknown *gv = NULL;
    if (fg->lpVtbl->QueryInterface(fg, &kIID_IGraphVersion, (void **)&gv) == S_OK && gv) {
        typedef HRESULT (WINAPI *fn_qv)(void *, LONG *);
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(gv, 3, fn_qv, (LONG *)g_ro_page) == E_POINTER, "GraphVersion::QueryVersion RO");
        LONG ver = -1;
        CHECK(VTBL_CALL(gv, 3, fn_qv, &ver) == S_OK, "GraphVersion::QueryVersion valid");
        XMM_GUARD_END("IGraphVersion");
        gv->lpVtbl->Release(gv);
    }
    IUnknown *gc = NULL;
    if (fg->lpVtbl->QueryInterface(fg, &kIID_IGraphConfig, (void **)&gc) == S_OK && gc) {
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(gc, 6, fn_out_ptr, (void **)g_ro_page) == E_POINTER, "GraphConfig::EnumCacheFilter RO");
        IUnknown *ce = NULL;
        CHECK(VTBL_CALL(gc, 6, fn_out_ptr, (void **)&ce) == S_OK && ce, "GraphConfig::EnumCacheFilter valid");
        if (ce) ce->lpVtbl->Release(ce);
        XMM_GUARD_END("IGraphConfig");
        gc->lpVtbl->Release(gc);
    }

    fg->lpVtbl->Release(fg);
}

/* ================================================================ 3. coremessaging.dll & twinapi.appcore.dll */

typedef struct {
    DWORD dwSize;
    int32_t threadType;
    int32_t apartmentType;
} DQ_OPTIONS_T;

static const GUID kIID_IDispatcherQueue2 = { 0xC822C647, 0x30EF, 0x506E, { 0xBD, 0x1E, 0xA6, 0x47, 0xAE, 0x66, 0x75, 0xFF } };
static const GUID kIID_IAsyncInfo        = { 0x00000036, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_coremessaging(void)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    HMODULE ta = LoadLibraryA("twinapi.appcore.dll");
    CHECK(cm != NULL && ta != NULL, "LoadLibrary(coremessaging & twinapi.appcore)");
    if (!cm || !ta) return;

    typedef HRESULT (WINAPI *fn_create_dqc)(DQ_OPTIONS_T, IUnknown **);
    typedef HRESULT (WINAPI *fn_get_dq)(IUnknown **);
    typedef HRESULT (WINAPI *fn_cui_1)(void **);
    typedef HRESULT (WINAPI *fn_msg_blob_s)(const void *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_msg_blob_st)(void *, DWORD, const void *, DWORD);
    typedef HRESULT (WINAPI *fn_msg_share)(void *, void **);
    typedef HRESULT (WINAPI *fn_msg_rel)(void *);
    typedef HRESULT (WINAPI *fn_msg_str_st)(WCHAR *, DWORD, const WCHAR *, DWORD);

    fn_create_dqc pCreateDQC = (fn_create_dqc)GetProcAddress(cm, "CreateDispatcherQueueController");
    fn_get_dq pGetDQ = (fn_get_dq)GetProcAddress(cm, "GetDispatcherQueueForCurrentThread");
    fn_cui_1 pCuiCreate = (fn_cui_1)GetProcAddress(cm, "CoreUICreate");
    fn_cui_1 pCuiOpen = (fn_cui_1)GetProcAddress(cm, "CoreUIOpenExisting");
    fn_cui_1 pCuiAnon = (fn_cui_1)GetProcAddress(cm, "CoreUICreateAnonymousStream");
    fn_msg_blob_s pMsgBlobS = (fn_msg_blob_s)GetProcAddress(cm, "MsgBlobCreateShared");
    fn_msg_blob_st pMsgBlobSt = (fn_msg_blob_st)GetProcAddress(cm, "MsgBlobCreateStack");
    fn_msg_share pMsgShare = (fn_msg_share)GetProcAddress(cm, "MsgBufferShare");
    fn_msg_rel pMsgRel = (fn_msg_rel)GetProcAddress(cm, "MsgRelease");
    fn_msg_str_st pMsgStrSt = (fn_msg_str_st)GetProcAddress(cm, "MsgStringCreateStack");

    CHECK(pCreateDQC && pGetDQ && pCuiCreate && pCuiOpen && pCuiAnon &&
          pMsgBlobS && pMsgBlobSt && pMsgShare && pMsgRel && pMsgStrSt, "coremessaging exports resolved");

    /* DispatcherQueueController + Queue + Timer + ShutdownQueueAsync */
    DQ_OPTIONS_T opts = { sizeof(DQ_OPTIONS_T), 1 /* DEDICATED */, 2 /* STA */ };
    XMM_GUARD_BEGIN();
    CHECK(pCreateDQC(opts, (IUnknown **)g_ro_page) == E_POINTER, "CreateDispatcherQueueController RO");
    CHECK(pCreateDQC(opts, (IUnknown **)g_na_page) == E_POINTER, "CreateDispatcherQueueController NA");
    CHECK(pGetDQ((IUnknown **)g_ro_page) == E_POINTER, "GetDispatcherQueueForCurrentThread RO");
    XMM_GUARD_END("DQ exports bad out-ptrs");

    IUnknown *ctrl = NULL;
    CHECK(pCreateDQC(opts, &ctrl) == S_OK && ctrl != NULL, "CreateDispatcherQueueController valid");
    if (ctrl) {
        typedef HRESULT (WINAPI *fn_trust)(void *, int *);
        typedef HRESULT (WINAPI *fn_out_unk)(void *, IUnknown **);
        typedef HRESULT (WINAPI *fn_byte)(void *, BYTE *);
        typedef HRESULT (WINAPI *fn_i64)(void *, int64_t *);
        typedef HRESULT (WINAPI *fn_u32)(void *, UINT32 *);
        /* IDispatcherQueueController: 5=GetTrustLevel, 6=get_DispatcherQueue, 7=ShutdownQueueAsync */
        XMM_GUARD_BEGIN();
        ULONG r0 = peek_refcount(ctrl);
        CHECK(VTBL_CALL(ctrl, 5, fn_trust, (int *)g_ro_page) == E_POINTER, "DQC::GetTrustLevel RO");
        CHECK(VTBL_CALL(ctrl, 6, fn_out_unk, (IUnknown **)g_ro_page) == E_POINTER, "DQC::get_DispatcherQueue RO");
        CHECK(peek_refcount(ctrl) == r0, "DQC::get_DispatcherQueue RO zero ref leak");
        IUnknown *dq = NULL;
        CHECK(VTBL_CALL(ctrl, 6, fn_out_unk, &dq) == S_OK && dq, "DQC::get_DispatcherQueue valid");
        if (dq) {
            /* IDispatcherQueue: 6=CreateTimer; IDispatcherQueue2: 6=get_HasThreadAccess */
            CHECK(VTBL_CALL(dq, 6, fn_out_unk, (IUnknown **)g_ro_page) == E_POINTER, "DQ::CreateTimer RO");
            IUnknown *tmr = NULL;
            CHECK(VTBL_CALL(dq, 6, fn_out_unk, &tmr) == S_OK && tmr, "DQ::CreateTimer valid");
            if (tmr) {
                /* IDispatcherQueueTimer: 6=get_Interval, 8=get_IsRunning, 9=get_IsRepeating */
                CHECK(VTBL_CALL(tmr, 6, fn_i64, (int64_t *)g_ro_page) == E_POINTER, "Timer::get_Interval RO");
                CHECK(VTBL_CALL(tmr, 8, fn_byte, (BYTE *)g_ro_page) == E_POINTER, "Timer::get_IsRunning RO");
                CHECK(VTBL_CALL(tmr, 9, fn_byte, (BYTE *)g_ro_page) == E_POINTER, "Timer::get_IsRepeating RO");
                BYTE rep = 0, run = 1;
                CHECK(VTBL_CALL(tmr, 8, fn_byte, &run) == S_OK && run == 0, "Timer::get_IsRunning valid");
                CHECK(VTBL_CALL(tmr, 9, fn_byte, &rep) == S_OK && rep == 1, "Timer::get_IsRepeating valid");
                tmr->lpVtbl->Release(tmr);
            }
            IUnknown *dq2 = NULL;
            if (dq->lpVtbl->QueryInterface(dq, &kIID_IDispatcherQueue2, (void **)&dq2) == S_OK && dq2) {
                CHECK(VTBL_CALL(dq2, 6, fn_byte, (BYTE *)g_ro_page) == E_POINTER, "DQ2::get_HasThreadAccess RO");
                BYTE has = 1;
                CHECK(VTBL_CALL(dq2, 6, fn_byte, &has) == S_OK && has == 0, "DQ2::get_HasThreadAccess valid");
                dq2->lpVtbl->Release(dq2);
            }
            dq->lpVtbl->Release(dq);
        }
        CHECK(VTBL_CALL(ctrl, 7, fn_out_unk, (IUnknown **)g_ro_page) == E_POINTER, "DQC::ShutdownQueueAsync RO");
        IUnknown *act = NULL;
        CHECK(VTBL_CALL(ctrl, 7, fn_out_unk, &act) == S_OK && act, "DQC::ShutdownQueueAsync valid");
        if (act) {
            CHECK(VTBL_CALL(act, 7, fn_out_unk, (IUnknown **)g_ro_page) == E_POINTER, "AsyncAction::get_Completed RO");
            IUnknown *ai = NULL;
            if (act->lpVtbl->QueryInterface(act, &kIID_IAsyncInfo, (void **)&ai) == S_OK && ai) {
                CHECK(VTBL_CALL(ai, 6, fn_u32, (UINT32 *)g_ro_page) == E_POINTER, "AsyncInfo::get_Id RO");
                CHECK(VTBL_CALL(ai, 7, fn_u32, (UINT32 *)g_ro_page) == E_POINTER, "AsyncInfo::get_Status RO");
                CHECK(VTBL_CALL(ai, 8, fn_u32, (UINT32 *)g_ro_page) == E_POINTER, "AsyncInfo::get_ErrorCode RO");
                UINT32 id = 0;
                CHECK(VTBL_CALL(ai, 6, fn_u32, &id) == S_OK && id != 0, "AsyncInfo::get_Id valid");
                ai->lpVtbl->Release(ai);
            }
            act->lpVtbl->Release(act);
        }
        XMM_GUARD_END("DispatcherQueueController");
        ctrl->lpVtbl->Release(ctrl);
    }

    /* CoreUI* & Msg* */
    XMM_GUARD_BEGIN();
    CHECK(pCuiCreate((void **)g_ro_page) == E_POINTER, "CoreUICreate RO");
    CHECK(pCuiOpen((void **)g_ro_page) == E_POINTER, "CoreUIOpenExisting RO");
    CHECK(pCuiAnon((void **)g_ro_page) == E_POINTER, "CoreUICreateAnonymousStream RO");
    void *stm = NULL;
    CHECK(pCuiAnon(&stm) == S_OK && stm != NULL, "CoreUICreateAnonymousStream valid");
    if (stm) ((IUnknown *)stm)->lpVtbl->Release((IUnknown *)stm);

    void *cui = NULL;
    CHECK(pCuiOpen(&cui) == S_OK && cui != NULL, "CoreUIOpenExisting valid (SysvScopedLock)");
    if (cui) ((IUnknown *)cui)->lpVtbl->Release((IUnknown *)cui);

    const char blob_in[4] = { 'A', 'B', 'C', 'D' };
    CHECK(pMsgBlobS(blob_in, 4, (void **)g_ro_page) == E_POINTER, "MsgBlobCreateShared RO");
    void *mb = NULL, *mb2 = NULL;
    CHECK(pMsgBlobS(blob_in, 4, &mb) == S_OK && mb != NULL, "MsgBlobCreateShared valid");
    if (mb) {
        CHECK(pMsgShare(mb, (void **)g_ro_page) == E_POINTER, "MsgBufferShare RO");
        CHECK(pMsgShare(mb, &mb2) == S_OK && mb2 == mb, "MsgBufferShare valid");
        CHECK(pMsgRel(mb2) == S_OK, "MsgRelease 1");
        CHECK(pMsgRel(mb) == S_OK, "MsgRelease 2");
    }
    char stk[8] = {0};
    CHECK(pMsgBlobSt(g_ro_page, 4, blob_in, 4) == E_POINTER, "MsgBlobCreateStack RO");
    CHECK(pMsgBlobSt(stk, 8, blob_in, 4) == S_OK && memcmp(stk, blob_in, 4) == 0, "MsgBlobCreateStack valid");
    WCHAR wstk[8] = {0};
    CHECK(pMsgStrSt((WCHAR *)g_ro_page, 8, L"hi", 2) == E_POINTER, "MsgStringCreateStack RO");
    CHECK(pMsgStrSt(wstk, 8, L"hi", 2) == S_OK && wstk[0] == L'h' && wstk[1] == L'i' && wstk[2] == 0, "MsgStringCreateStack valid");
    XMM_GUARD_END("CoreUI & Msg");

    /* twinapi.appcore.dll: RegisterApp*ChangeNotification (SysvScopedLock!), Bi*, Psm* */
    typedef ULONG (WINAPI *fn_reg_app)(void *, void *, void **);
    typedef void  (WINAPI *fn_unreg_app)(void *);
    typedef LONG  (WINAPI *fn_bi_sens)(const WCHAR *, BYTE *);
    typedef LONG  (WINAPI *fn_bi_sens_u)(void *, const WCHAR *, BYTE *);
    typedef LONG  (WINAPI *fn_bi_enum)(void *, const WCHAR *, DWORD, DWORD *, void **);
    typedef LONG  (WINAPI *fn_bi_pt_create)(const GUID *, DWORD, GUID *);
    typedef LONG  (WINAPI *fn_bi_pt_del)(const GUID *);
    typedef LONG  (WINAPI *fn_bi_pt_enum)(DWORD *, GUID **);
    typedef void  (WINAPI *fn_bi_free)(void *);
    typedef LONG  (WINAPI *fn_psm_state)(void *, DWORD *);
    typedef LONG  (WINAPI *fn_psm_timer)(void **);

    fn_reg_app pRegState = (fn_reg_app)GetProcAddress(ta, "RegisterAppStateChangeNotification");
    fn_unreg_app pUnregState = (fn_unreg_app)GetProcAddress(ta, "UnregisterAppStateChangeNotification");
    fn_reg_app pRegCons = (fn_reg_app)GetProcAddress(ta, "RegisterAppConstrainedChangeNotification");
    fn_unreg_app pUnregCons = (fn_unreg_app)GetProcAddress(ta, "UnregisterAppConstrainedChangeNotification");
    fn_bi_sens pBiSens = (fn_bi_sens)GetProcAddress(ta, "BiIsApplicationTerminateSensitive");
    fn_bi_sens_u pBiSensU = (fn_bi_sens_u)GetProcAddress(ta, "BiIsApplicationTerminateSensitiveForUser");
    fn_bi_enum pBiEnum = (fn_bi_enum)GetProcAddress(ta, "BiEnumerateWorkItemsForPackageNameAndUser");
    fn_bi_pt_create pBiPtCreate = (fn_bi_pt_create)GetProcAddress(ta, "BiPtCreateEvent");
    fn_bi_pt_del pBiPtDel = (fn_bi_pt_del)GetProcAddress(ta, "BiPtDeleteEvent");
    fn_bi_pt_enum pBiPtEnum = (fn_bi_pt_enum)GetProcAddress(ta, "BiPtEnumerateBrokeredEvents");
    fn_bi_free pBiPtFree = (fn_bi_free)GetProcAddress(ta, "BiPtFreeMemory");
    fn_psm_state pPsmState = (fn_psm_state)GetProcAddress(ta, "PsmQueryCurrentAppState");
    fn_psm_timer pPsmTimer = (fn_psm_timer)GetProcAddress(ta, "PsmTimerInitialize");

    CHECK(pRegState && pUnregState && pRegCons && pUnregCons && pBiSens && pBiSensU &&
          pBiEnum && pBiPtCreate && pBiPtDel && pBiPtEnum && pBiPtFree && pPsmState && pPsmTimer,
          "twinapi.appcore exports resolved");

    XMM_GUARD_BEGIN();
    CHECK(pRegState((void *)(uintptr_t)0x1000, NULL, (void **)g_ro_page) == 87, "RegisterAppState RO");
    CHECK(pRegCons((void *)(uintptr_t)0x1000, NULL, (void **)g_ro_page) == 87, "RegisterAppConstrained RO");
    void *reg1 = NULL, *reg2 = NULL;
    CHECK(pRegState((void *)(uintptr_t)0x1000, NULL, &reg1) == 0 && reg1 != NULL, "RegisterAppState valid");
    pUnregState(reg1);
    CHECK(pRegCons((void *)(uintptr_t)0x1000, NULL, &reg2) == 0 && reg2 != NULL, "RegisterAppConstrained valid");
    pUnregCons(reg2);

    CHECK(pBiSens(L"pkg", (BYTE *)g_ro_page) == (LONG)0xC000000Du, "BiIsAppTermSensitive RO");
    CHECK(pBiSensU(NULL, L"pkg", (BYTE *)g_ro_page) == (LONG)0xC000000Du, "BiIsAppTermSensitiveForUser RO");
    BYTE sens = 1;
    CHECK(pBiSensU(NULL, L"pkg", &sens) == (LONG)0xC000000Du && sens == 0, "BiIsAppTermSensitiveForUser clears byte");

    /* Multi-out non-clobber on BiEnumerateWorkItemsForPackageNameAndUser & BiPtEnumerateBrokeredEvents */
    DWORD bcnt = 0x55AA1122u;
    CHECK(pBiEnum(NULL, L"pkg", 0, &bcnt, (void **)g_ro_page) == (LONG)0xC000000Du, "BiEnumerate RO items");
    CHECK(bcnt == 0x55AA1122u, "BiEnumerate did not clobber count");
    CHECK(pBiPtEnum(&bcnt, (GUID **)g_ro_page) == (LONG)0xC000000Du, "BiPtEnumerate RO out");
    CHECK(bcnt == 0x55AA1122u, "BiPtEnumerate did not clobber count");

    /* BiPtCreateEvent / BiPtDeleteEvent round-trip + bad GUID ptr */
    GUID ev_id = {0};
    CHECK(pBiPtCreate(&kIID_Fake, 0, (GUID *)g_ro_page) == (LONG)0xC000000Du, "BiPtCreateEvent RO");
    CHECK(pBiPtCreate(&kIID_Fake, 0, &ev_id) == 0, "BiPtCreateEvent valid");
    CHECK(pBiPtDel((const GUID *)g_na_page) == (LONG)0xC000000Du, "BiPtDeleteEvent NA");
    GUID *ev_list = (GUID *)(uintptr_t)0xdeadbeefu;
    CHECK(pBiPtEnum(&bcnt, &ev_list) == 0 && bcnt == 0 && ev_list == NULL, "BiPtEnumerate valid");
    CHECK(pBiPtDel(&ev_id) == 0, "BiPtDeleteEvent valid");

    CHECK(pPsmState(NULL, (DWORD *)g_ro_page) == (LONG)0xC000000Du, "PsmQueryCurrentAppState RO");
    CHECK(pPsmTimer((void **)g_ro_page) == (LONG)0xC000000Du, "PsmTimerInitialize RO");
    DWORD psm_st = 99;
    CHECK(pPsmState(NULL, &psm_st) == 0 && psm_st == 0, "PsmQueryCurrentAppState valid");
    XMM_GUARD_END("twinapi.appcore");
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;
    DWORD old_prot = 0;
    memset(g_ro_page, 0xCC, 4096);
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=0x%08lx", (unsigned long)co);

    test_wmvcore();
    test_quartz();
    test_coremessaging();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H87_P3_COM24_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H87_P3_COM24_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
