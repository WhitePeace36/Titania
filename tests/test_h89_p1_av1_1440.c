/*
 * Bug Hunt 89 P1 AV/Memory-Safety/TOCTOU Batch 1 regression test:
 *   - P1 #3 (src/qmgr.cpp): EnumBackgroundCopyJobsImpl::Next & EnumBackgroundCopyFilesImpl::Next
 *     host-staged pointers, tt_poke_copy, *pceltFetched zeroing on E_POINTER, pos_ rollback.
 *   - P1 #4 (src/p2_launcher_ui_classes.cpp): ObjectCollectionImpl::EnumTearOff::Next &
 *     EnumObjectsTearOff::Next host-staged BoxVec, no guest rgelt read-back for refs.give,
 *     dynamic VirtualProtect(RO) poke-fault cleanup + pos_ rollback, SEH unwind zero-leak + rollback.
 *   - P1 #5 (src/crypto_ncrypt.inc): BCryptRegisterProvider snapshot TOCTOU fix + >256 aliases (300).
 *   - P2 #8 (src/wgi.cpp): wgi::Iterator mutex-guarded i_ MT stress (GetMany/MoveNext/get_Current/HasCurrent) + RO/NULL.
 *   - P2 #9 (src/cryptdlg.cpp): CertViewPropertiesW/A & CertTrustFinalPolicy tt_peek_copy snapshot + TOCTOU race pin.
 */
#define INITGUID
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE089A101u

static jmp_buf g_jmp;
static volatile LONG g_catch_armed = 0;
static volatile DWORD g_catch_tid = 0;
static volatile DWORD g_caught_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        GetCurrentThreadId() == g_catch_tid &&
        ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE &&
        InterlockedExchange(&g_catch_armed, 0)) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    volatile int caught_ = 1; \
    g_caught_code = 0; \
    g_catch_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_catch_armed, 1); \
    if (!setjmp(g_jmp)) { stmt; caught_ = 0; InterlockedExchange(&g_catch_armed, 0); } \
    caught_; \
})

typedef HRESULT (WINAPI *pCoInitializeEx_t)(void *, DWORD);
typedef void    (WINAPI *pCoUninitialize_t)(void);
typedef HRESULT (WINAPI *pCoCreateInstance_t)(const GUID *, void *, DWORD, const GUID *, void **);

static pCoInitializeEx_t   pCoInitializeEx;
static pCoUninitialize_t   pCoUninitialize;
static pCoCreateInstance_t pCoCreateInstance;

static void *vslot(void *obj, int idx) { return (*(void ***)obj)[idx]; }
static ULONG com_release(void *obj) { return ((ULONG (WINAPI *)(void *))vslot(obj, 2))(obj); }
static HRESULT com_qi(void *obj, const GUID *iid, void **out)
{
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vslot(obj, 0))(obj, iid, out);
}

/* ============================================================================
 * 1. P1 #3: qmgr.cpp BITS EnumBackgroundCopyJobs::Next & EnumBackgroundCopyFiles::Next
 * ============================================================================ */
static const GUID kCLSID_BackgroundCopyManager = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID kIID_IBackgroundCopyManager  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };

static void test_qmgr_enum_next(void *ro_page)
{
    void *mgr = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_BackgroundCopyManager, NULL, 4 /* CLSCTX_LOCAL_SERVER */,
                                   &kIID_IBackgroundCopyManager, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "BITS CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    typedef HRESULT (WINAPI *CreateJob_t)(void *, LPCWSTR, DWORD, GUID *, void **);
    typedef HRESULT (WINAPI *EnumJobs_t)(void *, DWORD, void **);
    typedef HRESULT (WINAPI *AddFile_t)(void *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *EnumFiles_t)(void *, void **);
    typedef HRESULT (WINAPI *Cancel_t)(void *);
    typedef HRESULT (WINAPI *EnumNext_t)(void *, ULONG, void **, ULONG *);

    GUID id1 = {0}, id2 = {0};
    void *j1 = NULL, *j2 = NULL;
    CHECK(((CreateJob_t)vslot(mgr, 3))(mgr, L"h89_job1", 0, &id1, &j1) == S_OK && j1, "BITS CreateJob 1");
    CHECK(((CreateJob_t)vslot(mgr, 3))(mgr, L"h89_job2", 0, &id2, &j2) == S_OK && j2, "BITS CreateJob 2");
    if (j1) {
        CHECK(((AddFile_t)vslot(j1, 4))(j1, L"http://example.invalid/a", L"C:\\h89_a.tmp") == S_OK, "BITS AddFile 1");
        CHECK(((AddFile_t)vslot(j1, 4))(j1, L"http://example.invalid/b", L"C:\\h89_b.tmp") == S_OK, "BITS AddFile 2");
    }

    /* EnumBackgroundCopyJobsImpl::Next */
    void *ej = NULL;
    CHECK(((EnumJobs_t)vslot(mgr, 5))(mgr, 0, &ej) == S_OK && ej, "BITS EnumJobs");
    if (ej) {
        EnumNext_t next = (EnumNext_t)vslot(ej, 3);
        ULONG fetched = 0xdeadbeefu;
        CHECK(next(ej, 2, NULL, &fetched) == E_POINTER && fetched == 0,
              "BITS EnumJobs Next(NULL) E_POINTER + zeroed fetched=%lu", (unsigned long)fetched);
        fetched = 0xdeadbeefu;
        CHECK(next(ej, 1, (void **)ro_page, &fetched) == E_POINTER && fetched == 0,
              "BITS EnumJobs Next(RO rgelt) E_POINTER + zeroed fetched=%lu", (unsigned long)fetched);
        void *tmp[2] = { NULL, NULL };
        CHECK(next(ej, 1, tmp, (ULONG *)ro_page) == E_POINTER,
              "BITS EnumJobs Next(RO fetched) E_POINTER");
        CHECK(next(ej, 2, tmp, NULL) == E_INVALIDARG, "BITS EnumJobs Next(celt=2, NULL fetched) E_INVALIDARG");
        /* Cursor must still be at 0: fetch 2 jobs */
        fetched = 0;
        hr = next(ej, 2, tmp, &fetched);
        CHECK(hr == S_OK && fetched == 2 && tmp[0] && tmp[1],
              "BITS EnumJobs Next(2) after faults hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        if (tmp[0]) com_release(tmp[0]);
        if (tmp[1]) com_release(tmp[1]);
        com_release(ej);
    }

    /* EnumBackgroundCopyFilesImpl::Next */
    if (j1) {
        void *ef = NULL;
        CHECK(((EnumFiles_t)vslot(j1, 5))(j1, &ef) == S_OK && ef, "BITS EnumFiles");
        if (ef) {
            EnumNext_t next = (EnumNext_t)vslot(ef, 3);
            ULONG fetched = 0xdeadbeefu;
            CHECK(next(ef, 2, NULL, &fetched) == E_POINTER && fetched == 0,
                  "BITS EnumFiles Next(NULL) E_POINTER + zeroed fetched=%lu", (unsigned long)fetched);
            fetched = 0xdeadbeefu;
            CHECK(next(ef, 1, (void **)ro_page, &fetched) == E_POINTER && fetched == 0,
                  "BITS EnumFiles Next(RO rgelt) E_POINTER + zeroed fetched=%lu", (unsigned long)fetched);
            void *tmp[2] = { NULL, NULL };
            CHECK(next(ef, 1, tmp, (ULONG *)ro_page) == E_POINTER,
                  "BITS EnumFiles Next(RO fetched) E_POINTER");
            fetched = 0;
            hr = next(ef, 2, tmp, &fetched);
            CHECK(hr == S_OK && fetched == 2 && tmp[0] && tmp[1],
                  "BITS EnumFiles Next(2) after faults hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
            if (tmp[0]) com_release(tmp[0]);
            if (tmp[1]) com_release(tmp[1]);
            fetched = 0xdeadbeefu;
            hr = next(ef, 1, tmp, &fetched);
            CHECK(hr == S_FALSE && fetched == 0, "BITS EnumFiles Next at end S_FALSE fetched=%lu", (unsigned long)fetched);
            com_release(ef);
        }
    }

    if (j1) { ((Cancel_t)vslot(j1, 8))(j1); com_release(j1); }
    if (j2) { ((Cancel_t)vslot(j2, 8))(j2); com_release(j2); }
    com_release(mgr);
}

/* ============================================================================
 * 2. P1 #4: p2_launcher_ui_classes.cpp ObjectCollectionImpl::EnumTearOff & EnumObjectsTearOff
 * ============================================================================ */
static const GUID kCLSID_EnumerableObjectCollection = { 0x2d3468c1, 0x36a7, 0x43b6, { 0xac, 0x24, 0xd3, 0xf0, 0x2f, 0xd9, 0x60, 0x7a } };
static const GUID kIID_IObjectCollection            = { 0x5632b1a4, 0xe38a, 0x400a, { 0x92, 0x8a, 0xd4, 0xcd, 0x63, 0x23, 0x02, 0x95 } };
static const GUID kIID_IEnumUnknown                 = { 0x00000100, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IEnumObjects                 = { 0x2c1c7e2e, 0x2d0e, 0x4059, { 0x83, 0x1e, 0x1e, 0x6f, 0x82, 0x33, 0x5c, 0x2e } };
static const GUID kIID_IUnknown_                    = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct EvilObj {
    void **vt;
    volatile LONG refs;
    int mode; /* 0=normal, 1=clobber rgelt[0], 2=protect page RO, 3=raise SEH */
    void **target_rgelt;
    void *target_page;
} EvilObj;

static HRESULT WINAPI evil_qi(EvilObj *self, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (memcmp(iid, &kIID_IUnknown_, sizeof(GUID)) != 0) return E_NOINTERFACE;
    if (self->mode == 1 && self->target_rgelt) {
        self->target_rgelt[0] = (void *)(uintptr_t)0x12345678u;
    } else if (self->mode == 2 && self->target_page) {
        DWORD old = 0;
        VirtualProtect(self->target_page, 4096, PAGE_READONLY, &old);
    } else if (self->mode == 3) {
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    InterlockedIncrement(&self->refs);
    *out = self;
    return S_OK;
}

static ULONG WINAPI evil_addref(EvilObj *self)
{
    if (self->mode == 1 && self->target_rgelt) {
        self->target_rgelt[0] = (void *)(uintptr_t)0x87654321u;
    } else if (self->mode == 2 && self->target_page) {
        DWORD old = 0;
        VirtualProtect(self->target_page, 4096, PAGE_READONLY, &old);
    } else if (self->mode == 3) {
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG WINAPI evil_release(EvilObj *self)
{
    return (ULONG)InterlockedDecrement(&self->refs);
}

static void *g_evil_vt[3] = { (void *)evil_qi, (void *)evil_addref, (void *)evil_release };

static void test_object_collection_next(void *ro_page)
{
    void *col = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_EnumerableObjectCollection, NULL, 1,
                                   &kIID_IObjectCollection, &col);
    CHECK(hr == S_OK && col != NULL, "ObjectCollection CoCreate hr=0x%08lx", (unsigned long)hr);
    if (!col) return;

    /* IObjectCollection: 0..2 IUnknown, 3 GetCount, 4 GetAt, 5 AddObject */
    typedef HRESULT (WINAPI *AddObject_t)(void *, void *);
    typedef HRESULT (WINAPI *EnumUnkNext_t)(void *, ULONG, void **, ULONG *);
    typedef HRESULT (WINAPI *EnumUnkReset_t)(void *);
    typedef HRESULT (WINAPI *EnumObjNext_t)(void *, ULONG, const GUID *, void **, ULONG *);

    EvilObj o1 = { g_evil_vt, 1, 0, NULL, NULL };
    EvilObj o2 = { g_evil_vt, 1, 0, NULL, NULL };
    CHECK(((AddObject_t)vslot(col, 5))(col, &o1) == S_OK && o1.refs == 2, "OC AddObject o1");
    CHECK(((AddObject_t)vslot(col, 5))(col, &o2) == S_OK && o2.refs == 2, "OC AddObject o2");

    void *eu = NULL, *eo = NULL;
    CHECK(com_qi(col, &kIID_IEnumUnknown, &eu) == S_OK && eu, "OC QI IEnumUnknown");
    CHECK(com_qi(col, &kIID_IEnumObjects, &eo) == S_OK && eo, "OC QI IEnumObjects");

    void **dyn_rgelt = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(dyn_rgelt != NULL, "VirtualAlloc dyn_rgelt");

    if (eu && dyn_rgelt) {
        EnumUnkNext_t next = (EnumUnkNext_t)vslot(eu, 3);
        EnumUnkReset_t reset = (EnumUnkReset_t)vslot(eu, 5);
        ULONG fetched = 0xdeadbeefu;

        /* A: NULL / RO + zeroing *pceltFetched */
        CHECK(next(eu, 2, NULL, &fetched) == E_POINTER && fetched == 0,
              "IEnumUnknown::Next(NULL) E_POINTER + zero fetched=%lu", (unsigned long)fetched);
        fetched = 0xdeadbeefu;
        CHECK(next(eu, 1, (void **)ro_page, &fetched) == E_POINTER && fetched == 0,
              "IEnumUnknown::Next(RO) E_POINTER + zero fetched=%lu", (unsigned long)fetched);
        CHECK(next(eu, 1, dyn_rgelt, (ULONG *)ro_page) == E_POINTER,
              "IEnumUnknown::Next(RO fetched) E_POINTER");

        /* B: Guest AddRef clobbers rgelt[0] -> host staged refs.give still preserves o1 ref! */
        o2.mode = 1; o2.target_rgelt = dyn_rgelt;
        dyn_rgelt[0] = dyn_rgelt[1] = NULL;
        fetched = 0;
        hr = next(eu, 2, dyn_rgelt, &fetched);
        o2.mode = 0;
        CHECK(hr == S_OK && fetched == 2 && dyn_rgelt[0] == &o1 && dyn_rgelt[1] == &o2,
              "IEnumUnknown::Next clobber-safe hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        CHECK(o1.refs == 3 && o2.refs == 3,
              "IEnumUnknown::Next refs intact after rgelt clobber o1=%ld o2=%ld", (long)o1.refs, (long)o2.refs);
        evil_release(&o1); evil_release(&o2);
        reset(eu);

        /* C: Guest AddRef flips dyn_rgelt to PAGE_READONLY -> E_POINTER, zero ref leak, pos_ rolled back! */
        o2.mode = 2; o2.target_page = dyn_rgelt;
        fetched = 0xdeadbeefu;
        hr = next(eu, 2, dyn_rgelt, &fetched);
        o2.mode = 0;
        DWORD old = 0;
        VirtualProtect(dyn_rgelt, 4096, PAGE_READWRITE, &old);
        CHECK(hr == E_POINTER && fetched == 0,
              "IEnumUnknown::Next dynamic RO -> E_POINTER hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        CHECK(o1.refs == 2 && o2.refs == 2,
              "IEnumUnknown::Next dynamic RO zero ref leak o1=%ld o2=%ld", (long)o1.refs, (long)o2.refs);
        /* Verify pos_ rolled back to 0 */
        fetched = 0;
        hr = next(eu, 2, dyn_rgelt, &fetched);
        CHECK(hr == S_OK && fetched == 2 && dyn_rgelt[0] == &o1 && dyn_rgelt[1] == &o2,
              "IEnumUnknown::Next pos_ rolled back after RO fault hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        if (hr == S_OK) { evil_release(&o1); evil_release(&o2); }
        reset(eu);

        /* D: Guest AddRef raises SEH -> zero ref leak + pos_ rolled back! */
        o2.mode = 3;
        int caught = CATCH_EXC(next(eu, 2, dyn_rgelt, &fetched));
        o2.mode = 0;
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "IEnumUnknown::Next SEH caught");
        CHECK(o1.refs == 2 && o2.refs == 2,
              "IEnumUnknown::Next SEH zero ref leak o1=%ld o2=%ld", (long)o1.refs, (long)o2.refs);
        fetched = 0;
        hr = next(eu, 2, dyn_rgelt, &fetched);
        CHECK(hr == S_OK && fetched == 2 && dyn_rgelt[0] == &o1 && dyn_rgelt[1] == &o2,
              "IEnumUnknown::Next pos_ rolled back after SEH hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        if (hr == S_OK) { evil_release(&o1); evil_release(&o2); }
    }

    if (eo && dyn_rgelt) {
        EnumObjNext_t next = (EnumObjNext_t)vslot(eo, 3);
        EnumUnkReset_t reset = (EnumUnkReset_t)vslot(eo, 5);
        ULONG fetched = 0xdeadbeefu;

        /* A: NULL / RO + zeroing *pceltFetched */
        CHECK(next(eo, 2, &kIID_IUnknown_, NULL, &fetched) == E_POINTER && fetched == 0,
              "IEnumObjects::Next(NULL) E_POINTER + zero fetched=%lu", (unsigned long)fetched);
        fetched = 0xdeadbeefu;
        CHECK(next(eo, 1, &kIID_IUnknown_, (void **)ro_page, &fetched) == E_POINTER && fetched == 0,
              "IEnumObjects::Next(RO) E_POINTER + zero fetched=%lu", (unsigned long)fetched);

        /* B: Guest QI clobbers rgelt[0] -> host staged refs.give still preserves o1 ref! */
        o2.mode = 1; o2.target_rgelt = dyn_rgelt;
        dyn_rgelt[0] = dyn_rgelt[1] = NULL;
        fetched = 0;
        hr = next(eo, 2, &kIID_IUnknown_, dyn_rgelt, &fetched);
        o2.mode = 0;
        CHECK(hr == S_OK && fetched == 2 && dyn_rgelt[0] == &o1 && dyn_rgelt[1] == &o2,
              "IEnumObjects::Next clobber-safe hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        CHECK(o1.refs == 3 && o2.refs == 3,
              "IEnumObjects::Next refs intact after rgelt clobber o1=%ld o2=%ld", (long)o1.refs, (long)o2.refs);
        evil_release(&o1); evil_release(&o2);
        reset(eo);

        /* C: Guest QI flips dyn_rgelt to PAGE_READONLY -> E_POINTER, zero ref leak, pos_ rolled back! */
        o2.mode = 2; o2.target_page = dyn_rgelt;
        fetched = 0xdeadbeefu;
        hr = next(eo, 2, &kIID_IUnknown_, dyn_rgelt, &fetched);
        o2.mode = 0;
        DWORD old = 0;
        VirtualProtect(dyn_rgelt, 4096, PAGE_READWRITE, &old);
        CHECK(hr == E_POINTER && fetched == 0,
              "IEnumObjects::Next dynamic RO -> E_POINTER hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        CHECK(o1.refs == 2 && o2.refs == 2,
              "IEnumObjects::Next dynamic RO zero ref leak o1=%ld o2=%ld", (long)o1.refs, (long)o2.refs);
        fetched = 0;
        hr = next(eo, 2, &kIID_IUnknown_, dyn_rgelt, &fetched);
        CHECK(hr == S_OK && fetched == 2 && dyn_rgelt[0] == &o1 && dyn_rgelt[1] == &o2,
              "IEnumObjects::Next pos_ rolled back after RO fault hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        if (hr == S_OK) { evil_release(&o1); evil_release(&o2); }
        reset(eo);

        /* D: Guest QI raises SEH -> zero ref leak + pos_ rolled back! */
        o2.mode = 3;
        int caught = CATCH_EXC(next(eo, 2, &kIID_IUnknown_, dyn_rgelt, &fetched));
        o2.mode = 0;
        CHECK(caught && g_caught_code == TEST_EXC_CODE, "IEnumObjects::Next SEH caught");
        CHECK(o1.refs == 2 && o2.refs == 2,
              "IEnumObjects::Next SEH zero ref leak o1=%ld o2=%ld", (long)o1.refs, (long)o2.refs);
        fetched = 0;
        hr = next(eo, 2, &kIID_IUnknown_, dyn_rgelt, &fetched);
        CHECK(hr == S_OK && fetched == 2 && dyn_rgelt[0] == &o1 && dyn_rgelt[1] == &o2,
              "IEnumObjects::Next pos_ rolled back after SEH hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        if (hr == S_OK) { evil_release(&o1); evil_release(&o2); }
    }

    if (dyn_rgelt) VirtualFree(dyn_rgelt, 0, MEM_RELEASE);
    if (eu) com_release(eu);
    if (eo) com_release(eo);
    com_release(col);
    CHECK(o1.refs == 1 && o2.refs == 1, "ObjectCollection final cleanup refs o1=%ld o2=%ld", (long)o1.refs, (long)o2.refs);
}

/* ============================================================================
 * 3. P1 #5: crypto_ncrypt.inc BCryptRegisterProvider (>256 aliases + TOCTOU/fault)
 * ============================================================================ */
typedef struct {
    WCHAR *pszImage;
    ULONG  cInterfaces;
    void **rgpInterfaces;
} T_CRYPT_IMAGE_REG;

typedef struct {
    ULONG              cAliases;
    WCHAR            **rgpszAliases;
    T_CRYPT_IMAGE_REG *pUM;
    T_CRYPT_IMAGE_REG *pKM;
} T_CRYPT_PROVIDER_REG;

static void test_bcrypt_register_provider(void *noacc_page)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibraryA(bcrypt.dll)");
    if (!bc) return;

    typedef LONG (WINAPI *RegProv_t)(LPCWSTR, ULONG, T_CRYPT_PROVIDER_REG *);
    typedef LONG (WINAPI *UnregProv_t)(LPCWSTR);
    typedef LONG (WINAPI *QueryProv_t)(LPCWSTR, ULONG, ULONG, ULONG *, T_CRYPT_PROVIDER_REG **);
    typedef void (WINAPI *FreeBuf_t)(void *);

    RegProv_t   pReg   = (RegProv_t)(void *)GetProcAddress(bc, "BCryptRegisterProvider");
    UnregProv_t pUnreg = (UnregProv_t)(void *)GetProcAddress(bc, "BCryptUnregisterProvider");
    QueryProv_t pQuery = (QueryProv_t)(void *)GetProcAddress(bc, "BCryptQueryProviderRegistration");
    FreeBuf_t   pFree  = (FreeBuf_t)(void *)GetProcAddress(bc, "BCryptFreeBuffer");
    CHECK(pReg && pUnreg && pQuery && pFree, "BCrypt config exports");
    if (!pReg || !pUnreg || !pQuery || !pFree) return;

    const LONG ST_INVALID = (LONG)0xC000000Du;
    const WCHAR *prov_name = L"TitaniaH89TestProvider";
    pUnreg(prov_name);

    /* Fault & invalid parameter checks */
    CHECK(pReg(prov_name, 0, NULL) == ST_INVALID, "BCryptRegisterProvider NULL reg");
    CHECK(pReg(prov_name, 0, (T_CRYPT_PROVIDER_REG *)noacc_page) == ST_INVALID, "BCryptRegisterProvider noacc reg");
    T_CRYPT_PROVIDER_REG bad_reg = { 1, NULL, NULL, NULL };
    CHECK(pReg(prov_name, 0, &bad_reg) == ST_INVALID, "BCryptRegisterProvider NULL rgpszAliases");
    bad_reg.rgpszAliases = (WCHAR **)noacc_page;
    CHECK(pReg(prov_name, 0, &bad_reg) == ST_INVALID, "BCryptRegisterProvider noacc rgpszAliases");
    bad_reg.cAliases = 0xFFFFFFFFu;
    CHECK(pReg(prov_name, 0, &bad_reg) == ST_INVALID, "BCryptRegisterProvider huge cAliases");

    /* >256 aliases (300 aliases) must succeed and round-trip via BCryptQueryProviderRegistration */
    enum { N_ALIASES = 300 };
    static WCHAR alias_bufs[N_ALIASES][32];
    static WCHAR *alias_ptrs[N_ALIASES];
    for (int i = 0; i < N_ALIASES; i++) {
        swprintf(alias_bufs[i], 32, L"H89Alias_%03d", i);
        alias_ptrs[i] = alias_bufs[i];
    }
    T_CRYPT_IMAGE_REG um = { (WCHAR *)L"h89_custom_prov.dll", 0, NULL };
    T_CRYPT_PROVIDER_REG reg = { N_ALIASES, alias_ptrs, &um, NULL };
    LONG st = pReg(prov_name, 1 /* CRYPT_OVERWRITE */, &reg);
    CHECK(st == 0, "BCryptRegisterProvider 300 aliases st=0x%08lx", (unsigned long)st);

    if (st == 0) {
        ULONG cb = 0;
        T_CRYPT_PROVIDER_REG *q = NULL;
        st = pQuery(prov_name, 1 /* CRYPT_UM */, 0, &cb, &q);
        CHECK(st == 0 && q != NULL, "BCryptQueryProviderRegistration st=0x%08lx", (unsigned long)st);
        if (st == 0 && q) {
            CHECK(q->cAliases == N_ALIASES, "Query cAliases=%lu (expected %d)", (unsigned long)q->cAliases, N_ALIASES);
            if (q->cAliases == N_ALIASES && q->rgpszAliases) {
                CHECK(wcscmp(q->rgpszAliases[0], L"H89Alias_000") == 0, "Alias[0] match");
                CHECK(wcscmp(q->rgpszAliases[299], L"H89Alias_299") == 0, "Alias[299] match");
            }
            CHECK(q->pUM && q->pUM->pszImage && wcscmp(q->pUM->pszImage, L"h89_custom_prov.dll") == 0,
                  "Query pUM->pszImage match");
            pFree(q);
        }
        CHECK(pUnreg(prov_name) == 0, "BCryptUnregisterProvider cleanup");
    }
}

/* ============================================================================
 * 4. P2 #8: wgi.cpp Iterator mutex-guarded i_ MT stress + RO/NULL
 * ============================================================================ */
static const GUID kIID_IGamepadStatics = { 0x8BBCE529, 0xD49C, 0x39E9, { 0x95, 0x60, 0xE4, 0x7D, 0xDE, 0x96, 0xB7, 0xC8 } };
static const GUID kIID_IT_Gamepad      = { 0x47132BA0, 0x6B17, 0x5CD2, { 0xA8, 0xBD, 0xB5, 0xD3, 0x44, 0x3C, 0xCB, 0x13 } };

typedef struct {
    void *it;
    volatile LONG *errs;
} WgiIterArg;

static DWORD WINAPI wgi_iter_worker(void *param)
{
    WgiIterArg *a = (WgiIterArg *)param;
    typedef HRESULT (WINAPI *get_Current_t)(void *, void **);
    typedef HRESULT (WINAPI *get_HasCurrent_t)(void *, BYTE *);
    typedef HRESULT (WINAPI *MoveNext_t)(void *, BYTE *);
    typedef HRESULT (WINAPI *GetMany_t)(void *, UINT32, void **, UINT32 *);

    get_Current_t    pCur  = (get_Current_t)vslot(a->it, 6);
    get_HasCurrent_t pHas  = (get_HasCurrent_t)vslot(a->it, 7);
    MoveNext_t       pNext = (MoveNext_t)vslot(a->it, 8);
    GetMany_t        pMany = (GetMany_t)vslot(a->it, 9);

    for (int i = 0; i < 1500; i++) {
        BYTE has = 0;
        if (pHas(a->it, &has) != S_OK) InterlockedIncrement(a->errs);
        void *cur = NULL;
        HRESULT hr = pCur(a->it, &cur);
        if (hr == S_OK && cur) com_release(cur);
        else if (hr != (HRESULT)0x8000000Bu /* E_BOUNDS */) InterlockedIncrement(a->errs);
        if (pNext(a->it, &has) != S_OK) InterlockedIncrement(a->errs);
        void *buf[4] = { NULL, NULL, NULL, NULL };
        UINT32 got = 0;
        if (pMany(a->it, 4, buf, &got) != S_OK) InterlockedIncrement(a->errs);
        for (UINT32 k = 0; k < got && k < 4; k++) if (buf[k]) com_release(buf[k]);
    }
    return 0;
}

static void test_wgi_iterator(void *ro_page)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll)");
    if (!cb) return;

    typedef HRESULT (WINAPI *RoInit_t)(int);
    typedef HRESULT (WINAPI *RoGetAF_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *WinCreateStr_t)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *WinDelStr_t)(void *);

    RoInit_t       pRoInit  = (RoInit_t)(void *)GetProcAddress(cb, "RoInitialize");
    RoGetAF_t      pRoGetAF = (RoGetAF_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    WinCreateStr_t pCreateS = (WinCreateStr_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    WinDelStr_t    pDelS    = (WinDelStr_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pRoInit && pRoGetAF && pCreateS && pDelS, "combase WinRT exports");
    if (!pRoInit || !pRoGetAF || !pCreateS || !pDelS) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);
    void *hs = NULL;
    CHECK(pCreateS(L"Windows.Gaming.Input.Gamepad", 28, &hs) == S_OK && hs, "WindowsCreateString Gamepad");
    void *st = NULL;
    HRESULT hr = pRoGetAF(hs, &kIID_IGamepadStatics, &st);
    pDelS(hs);
    CHECK(hr == S_OK && st != NULL, "RoGetActivationFactory(Gamepad) hr=0x%08lx", (unsigned long)hr);
    if (!st) return;

    typedef HRESULT (WINAPI *get_List_t)(void *, void **);
    typedef HRESULT (WINAPI *First_t)(void *, void **);
    typedef HRESULT (WINAPI *get_Current_t)(void *, void **);
    typedef HRESULT (WINAPI *get_HasCurrent_t)(void *, BYTE *);
    typedef HRESULT (WINAPI *MoveNext_t)(void *, BYTE *);
    typedef HRESULT (WINAPI *GetMany_t)(void *, UINT32, void **, UINT32 *);

    void *vv = NULL;
    CHECK(((get_List_t)vslot(st, 10))(st, &vv) == S_OK && vv, "GamepadStatics::get_Gamepads");
    void *ir = NULL, *it = NULL;
    if (vv) {
        CHECK(com_qi(vv, &kIID_IT_Gamepad, &ir) == S_OK && ir, "View QI IIterable");
        if (ir) CHECK(((First_t)vslot(ir, 6))(ir, &it) == S_OK && it, "IIterable::First");
    }

    if (it) {
        get_Current_t    pCur  = (get_Current_t)vslot(it, 6);
        get_HasCurrent_t pHas  = (get_HasCurrent_t)vslot(it, 7);
        MoveNext_t       pNext = (MoveNext_t)vslot(it, 8);
        GetMany_t        pMany = (GetMany_t)vslot(it, 9);

        /* Fault / RO checks */
        UINT32 got = 0xdeadbeefu;
        CHECK(pMany(it, 1, NULL, &got) == E_POINTER && got == 0, "wgi::Iterator::GetMany(NULL) E_POINTER + zero got");
        got = 0xdeadbeefu;
        CHECK(pMany(it, 1, (void **)ro_page, &got) == E_POINTER && got == 0, "wgi::Iterator::GetMany(RO) E_POINTER + zero got");
        void *tmp[1] = { NULL };
        CHECK(pMany(it, 1, tmp, (UINT32 *)ro_page) == E_POINTER, "wgi::Iterator::GetMany(RO n) E_POINTER");
        CHECK(pNext(it, NULL) == E_POINTER && pNext(it, (BYTE *)ro_page) == E_POINTER, "wgi::Iterator::MoveNext NULL/RO");
        CHECK(pHas(it, NULL) == E_POINTER && pHas(it, (BYTE *)ro_page) == E_POINTER, "wgi::Iterator::get_HasCurrent NULL/RO");
        CHECK(pCur(it, NULL) == E_POINTER && pCur(it, (void **)ro_page) == E_POINTER, "wgi::Iterator::get_Current NULL/RO");

        /* Multi-threaded concurrent stress on shared wgi::Iterator */
        volatile LONG errs = 0;
        WgiIterArg arg = { it, &errs };
        HANDLE th[4];
        for (int t = 0; t < 4; t++) th[t] = CreateThread(NULL, 0, wgi_iter_worker, &arg, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 15000);
        for (int t = 0; t < 4; t++) CloseHandle(th[t]);
        CHECK(errs == 0, "wgi::Iterator MT stress errs=%ld", (long)errs);
        com_release(it);
    }

    if (ir) com_release(ir);
    if (vv) com_release(vv);
    com_release(st);
}

/* ============================================================================
 * 5. P2 #9: cryptdlg.cpp CertViewPropertiesW/A & CertTrustFinalPolicy TOCTOU
 * ============================================================================ */
typedef struct {
    DWORD dwSize;
    HWND hwndParent;
    HANDLE hInstance;
    DWORD dwFlags;
    const void *szTitle;
    const void *pCertContext;
    char **arrayPurposes;
    DWORD cArrayPurposes;
    DWORD cRootStores;
    void **rghstoreRoots;
    DWORD cStores;
    void **rghstoreCAs;
    DWORD cTrustStores;
    void **rghstoreTrust;
    ULONG_PTR hprov;
    LONG_PTR lCustData;
    DWORD dwPad;
    const void *szHelpFileName;
    DWORD dwHelpId;
    DWORD nStartPage;
    DWORD cArrayPropSheetPages;
    void *arrayPropSheetPages;
} T_CERT_VIEWPROPERTIES_STRUCT;

#pragma pack(push, 8)
typedef struct {
    DWORD cbStruct; void *pWintrustData; BOOL fOpenedFile; HWND hWndParent; void *pgActionID;
    ULONG_PTR hProv; DWORD dwError, dwRegSecuritySettings, dwRegPolicySettings; void *psPfns;
    DWORD cdwTrustStepErrors; DWORD *padwTrustStepErrors; DWORD chStores; void **pahStores;
    DWORD dwEncoding; void *hMsg; DWORD csSigners; void *pasSigners;
    DWORD csProvPrivData; void *pasProvPrivData; DWORD dwSubjectChoice; void *pPDSip;
    char *pszUsageOID; BOOL fRecallWithState; FILETIME sftSystemTime; char *pszCTLSignerUsageOID;
    DWORD dwProvFlags, dwFinalError; void *pRequestUsage; DWORD dwTrustPubSettings, dwUIStateFlags;
} T_PROV_DATA;
#pragma pack(pop)

typedef struct {
    volatile T_PROV_DATA *pd;
    volatile LONG stop;
} ToctouArg;

static DWORD WINAPI toctou_flipper(void *param)
{
    ToctouArg *a = (ToctouArg *)param;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->pd->dwFinalError = 0x800B0109u; /* CERT_E_UNTRUSTEDROOT */
        a->pd->dwFinalError = 0u;
    }
    return 0;
}

static void test_cryptdlg_toctou(void *noacc_page)
{
    HMODULE cd = LoadLibraryA("cryptdlg.dll");
    CHECK(cd != NULL, "LoadLibraryA(cryptdlg.dll)");
    if (!cd) return;

    typedef BOOL (WINAPI *CertViewW_t)(T_CERT_VIEWPROPERTIES_STRUCT *);
    typedef BOOL (WINAPI *CertViewA_t)(T_CERT_VIEWPROPERTIES_STRUCT *);
    typedef LONG (WINAPI *FinalPolicy_t)(T_PROV_DATA *);

    CertViewW_t   pViewW = (CertViewW_t)(void *)GetProcAddress(cd, "CertViewPropertiesW");
    CertViewA_t   pViewA = (CertViewA_t)(void *)GetProcAddress(cd, "CertViewPropertiesA");
    FinalPolicy_t pFinal = (FinalPolicy_t)(void *)GetProcAddress(cd, "CertTrustFinalPolicy");
    CHECK(pViewW && pViewA && pFinal, "cryptdlg exports");
    if (!pViewW || !pViewA || !pFinal) return;

    /* CertViewPropertiesW / A */
    SetLastError(0);
    CHECK(!pViewW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CertViewPropertiesW(NULL)");
    SetLastError(0);
    CHECK(!pViewW((T_CERT_VIEWPROPERTIES_STRUCT *)noacc_page) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CertViewPropertiesW(noacc)");
    SetLastError(0);
    CHECK(!pViewA(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CertViewPropertiesA(NULL)");
    SetLastError(0);
    CHECK(!pViewA((T_CERT_VIEWPROPERTIES_STRUCT *)noacc_page) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CertViewPropertiesA(noacc)");

    T_CERT_VIEWPROPERTIES_STRUCT cv;
    memset(&cv, 0, sizeof(cv));
    cv.dwSize = sizeof(cv);
    cv.pCertContext = (const void *)(uintptr_t)0x1000;
    SetLastError(0);
    CHECK(!pViewW(&cv) && GetLastError() == ERROR_CANCELLED, "CertViewPropertiesW(valid) -> ERROR_CANCELLED");
    SetLastError(0);
    CHECK(!pViewA(&cv) && GetLastError() == ERROR_CANCELLED, "CertViewPropertiesA(valid) -> ERROR_CANCELLED");
    cv.pCertContext = NULL;
    SetLastError(0);
    CHECK(!pViewW(&cv) && GetLastError() == ERROR_INVALID_PARAMETER, "CertViewPropertiesW(NULL cert)");

    /* CertTrustFinalPolicy basic + TOCTOU double-read race pin */
    CHECK(pFinal(NULL) == E_INVALIDARG, "CertTrustFinalPolicy(NULL)");
    CHECK(pFinal((T_PROV_DATA *)noacc_page) == E_INVALIDARG, "CertTrustFinalPolicy(noacc)");

    T_PROV_DATA pd;
    memset(&pd, 0, sizeof(pd));
    pd.cbStruct = sizeof(pd);
    pd.dwFinalError = 0x800B0109u;
    CHECK((DWORD)pFinal(&pd) == 0x800B0109u, "CertTrustFinalPolicy dwFinalError");
    pd.dwFinalError = 0;
    CHECK((DWORD)pFinal(&pd) == 0x800B0100u /* TRUST_E_NOSIGNATURE */, "CertTrustFinalPolicy no signers");
    pd.csSigners = 1;
    pd.pasSigners = (void *)(uintptr_t)0x2000;
    CHECK(pFinal(&pd) == 0, "CertTrustFinalPolicy valid signer -> S_OK");

    /* TOCTOU race pin: csSigners == 0, flipper toggles dwFinalError between 0x800B0109 and 0.
     * With tt_peek_copy snapshot, CertTrustFinalPolicy must NEVER observe != 0 then return 0 (S_OK)! */
    pd.csSigners = 0;
    pd.pasSigners = NULL;
    ToctouArg ta = { &pd, 0 };
    HANDLE th = CreateThread(NULL, 0, toctou_flipper, &ta, 0, NULL);
    int bogus_ok = 0;
    for (int i = 0; i < 40000; i++) {
        LONG r = pFinal(&pd);
        if (r == 0) { bogus_ok++; break; }
    }
    InterlockedExchange(&ta.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(bogus_ok == 0, "CertTrustFinalPolicy TOCTOU race produced S_OK (%d times)", bogus_ok);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "LoadLibraryA(ole32.dll)");
    if (!ole32) return 1;
    pCoInitializeEx   = (pCoInitializeEx_t)(void *)GetProcAddress(ole32, "CoInitializeEx");
    pCoUninitialize   = (pCoUninitialize_t)(void *)GetProcAddress(ole32, "CoUninitialize");
    pCoCreateInstance = (pCoCreateInstance_t)(void *)GetProcAddress(ole32, "CoCreateInstance");
    CHECK(pCoInitializeEx && pCoUninitialize && pCoCreateInstance, "ole32 exports");
    if (!pCoInitializeEx || !pCoUninitialize || !pCoCreateInstance) return 1;

    pCoInitializeEx(NULL, 0 /* COINIT_MULTITHREADED */);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc_page != NULL, "VirtualAlloc RO + NOACCESS pages");

    if (ro_page && noacc_page) {
        test_qmgr_enum_next(ro_page);
        test_object_collection_next(ro_page);
        test_bcrypt_register_provider(noacc_page);
        test_wgi_iterator(ro_page);
        test_cryptdlg_toctou(noacc_page);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (noacc_page) VirtualFree(noacc_page, 0, MEM_RELEASE);
    pCoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_H89_P1_AV1_1440 OK\n");
    return g_fails ? 1 : 0;
}
