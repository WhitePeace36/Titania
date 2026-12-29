/*
 * Regression tests for Hunt-41 P0/P1 fixes in dbgeng, winrt_net, and dcomp_clock:
 *  - H41-MEM-03 (dbgeng.cpp): dc_set_cb SelfPin across re-entrant Release in AddRef
 *    for all 5 Set*Callbacks, SEH unwind cleanup, invalid/non-callable callback rejection,
 *    dc_get_cb rollback, GetOtherOutputMask/SetOtherOutputMask slot callable check.
 *  - H41-MEM-02 (winrt_net.cpp): StrView::GetMany & StrIterator::GetMany host staging,
 *    zero RW->RO partial clobbers, iterator index preservation on failure,
 *    ObjView/ObjIterator::GetMany concurrent RO protection rollback & index preservation.
 *  - H41-RND-04 (dcomp_clock.cpp): DCompositionGetFrameId/GetStatistics/GetTargetStatistics
 *    RW->RO zero partial clobbers, RW->NOACCESS input, and concurrent VirtualProtect TOCTOU.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static int mem_is_byte(const void *p, size_t n, unsigned char b)
{
    const unsigned char *s = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (s[i] != b) return 0;
    return 1;
}

static BYTE *alloc_split_pages(DWORD prot2)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, prot2, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* =========================================================================
 * 1. H41-MEM-03: dbgeng.cpp Set*Callbacks SelfPin + slot validation
 * ========================================================================= */
static const GUID kIID_IDebugClient7 = { 0x13586be3, 0x542e, 0x481e, { 0xb1,0xf2,0x84,0x97,0xba,0x74,0xf9,0xa9 } };

typedef HRESULT (WINAPI *fn_DebugCreate)(const GUID *, void **);
typedef ULONG   (WINAPI *fn_Release)(void *);
typedef HRESULT (WINAPI *fn_GetCb)(void *, void **);
typedef HRESULT (WINAPI *fn_SetCb)(void *, void *);
typedef HRESULT (WINAPI *fn_GetOtherMask)(void *, void *, ULONG *);
typedef HRESULT (WINAPI *fn_SetOtherMask)(void *, void *, ULONG);

typedef struct ReentCb {
    void **vtbl;
    LONG ref;
    void *drop_client;
    int throw_in_addref;
    int throw_in_release;
    LONG addref_hits;
    LONG release_zero_hits;
} ReentCb;

static HRESULT WINAPI rcb_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&((ReentCb *)s)->ref);
    return S_OK;
}
static ULONG WINAPI rcb_addref(void *s)
{
    ReentCb *c = (ReentCb *)s;
    InterlockedIncrement(&c->addref_hits);
    LONG r = InterlockedIncrement(&c->ref);
    if (c->drop_client) {
        void *cli = c->drop_client;
        c->drop_client = NULL;
        void **cv = *(void ***)cli;
        ((fn_Release)cv[2])(cli);
    }
    if (c->throw_in_addref)
        RaiseException(0xE0004103u, 0, 0, NULL);
    return (ULONG)r;
}
static ULONG WINAPI rcb_release(void *s)
{
    ReentCb *c = (ReentCb *)s;
    LONG r = InterlockedDecrement(&c->ref);
    if (r == 0) {
        InterlockedIncrement(&c->release_zero_hits);
        if (c->throw_in_release)
            RaiseException(0xE0004104u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI rcb_nop(void *s) { (void)s; return S_OK; }

static void *g_rcb_vtbl[8] = {
    (void *)rcb_qi, (void *)rcb_addref, (void *)rcb_release,
    (void *)rcb_nop, (void *)rcb_nop, (void *)rcb_nop, (void *)rcb_nop, (void *)rcb_nop
};

static jmp_buf g_dbg_jmp;
static volatile DWORD g_dbg_exc = 0;
static LONG WINAPI dbg_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xE0004103u || code == 0xE0004104u) {
        g_dbg_exc = code;
        longjmp(g_dbg_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_dbgeng_h41_mem_03(void)
{
    HMODULE de = LoadLibraryA("dbgeng.dll");
    CHECK(de != NULL, "LoadLibrary(dbgeng.dll)");
    if (!de) return;
    fn_DebugCreate pDC = (fn_DebugCreate)(void *)GetProcAddress(de, "DebugCreate");
    CHECK(pDC != NULL, "GetProcAddress(DebugCreate)");
    if (!pDC) { FreeLibrary(de); return; }

    /* All 5 Set*Callbacks vtbl indices on IDebugClient7:
     * 32=SetInputCallbacks, 34=SetOutputCallbacks, 46=SetEventCallbacks,
     * 74=SetOutputCallbacksWide, 80=SetEventCallbacksWide */
    static const int set_slots[5] = { 32, 34, 46, 74, 80 };
    static const int get_slots[5] = { 31, 33, 45, 73, 79 };

    for (int i = 0; i < 5; i++) {
        void *cli = NULL;
        HRESULT hr = pDC(&kIID_IDebugClient7, &cli);
        CHECK(hr == S_OK && cli != NULL, "DebugCreate[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (!cli) continue;
        void **cv = *(void ***)cli;

        /* Pre-install an old callback so we verify old is also released cleanly */
        ReentCb old_cb = { g_rcb_vtbl, 0, NULL, 0, 0, 0, 0 };
        CHECK(((fn_SetCb)cv[set_slots[i]])(cli, &old_cb) == S_OK && old_cb.ref == 1,
              "SetCb[%d] initial", i);

        /* New callback drops caller's LAST reference on cli inside AddRef() */
        ReentCb new_cb = { g_rcb_vtbl, 0, cli, 0, 0, 0, 0 };
        hr = ((fn_SetCb)cv[set_slots[i]])(cli, &new_cb);
        CHECK(hr == S_OK, "SetCb[%d] reentrant Release hr=0x%08lx", i, (unsigned long)hr);
        CHECK(old_cb.ref == 0 && old_cb.release_zero_hits == 1,
              "SetCb[%d] old_cb released (ref=%ld hits=%ld)", i, (long)old_cb.ref, (long)old_cb.release_zero_hits);
        CHECK(new_cb.addref_hits == 1 && new_cb.ref == 0 && new_cb.release_zero_hits == 1,
              "SetCb[%d] new_cb finalized by SelfPin (ar=%ld ref=%ld rel0=%ld)",
              i, (long)new_cb.addref_hits, (long)new_cb.ref, (long)new_cb.release_zero_hits);
    }

    /* Re-entrant Release + SEH throw inside AddRef() must cleanly destroy client & old_cb */
    {
        void *cli = NULL;
        CHECK(pDC(&kIID_IDebugClient7, &cli) == S_OK && cli != NULL, "DebugCreate SEH");
        if (cli) {
            void **cv = *(void ***)cli;
            ReentCb old_cb = { g_rcb_vtbl, 0, NULL, 0, 0, 0, 0 };
            CHECK(((fn_SetCb)cv[32])(cli, &old_cb) == S_OK && old_cb.ref == 1, "SEH old_cb set");
            ReentCb boom_cb = { g_rcb_vtbl, 0, cli, 1, 0, 0, 0 };
            g_dbg_exc = 0;
            PVOID vh = AddVectoredExceptionHandler(1, dbg_veh);
            if (setjmp(g_dbg_jmp) == 0) {
                ((fn_SetCb)cv[32])(cli, &boom_cb);
            }
            RemoveVectoredExceptionHandler(vh);
            CHECK(g_dbg_exc == 0xE0004103u, "SEH caught code=0x%08lx", (unsigned long)g_dbg_exc);
            CHECK(old_cb.ref == 0 && old_cb.release_zero_hits == 1,
                  "SEH SelfPin unwind released old_cb (ref=%ld hits=%ld)", (long)old_cb.ref, (long)old_cb.release_zero_hits);
        }
    }

    /* Invalid / non-callable callback pointers must return E_INVALIDARG without clobbering existing slot */
    {
        void *cli = NULL;
        CHECK(pDC(&kIID_IDebugClient7, &cli) == S_OK && cli != NULL, "DebugCreate invalid cb");
        if (cli) {
            void **cv = *(void ***)cli;
            ReentCb good = { g_rcb_vtbl, 0, NULL, 0, 0, 0, 0 };
            CHECK(((fn_SetCb)cv[34])(cli, &good) == S_OK && good.ref == 1, "SetOutputCallbacks good");

            /* Bad pointer */
            CHECK(((fn_SetCb)cv[34])(cli, (void *)(uintptr_t)0x1234) == E_INVALIDARG,
                  "SetOutputCallbacks bogus ptr -> E_INVALIDARG");
            /* NULL vtbl */
            void *null_vtbl_obj = NULL;
            CHECK(((fn_SetCb)cv[34])(cli, &null_vtbl_obj) == E_INVALIDARG,
                  "SetOutputCallbacks NULL vtbl -> E_INVALIDARG");
            /* Non-executable data page as vtbl slot */
            BYTE *data_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (data_pg) {
                void *bad_vtbl[3] = { data_pg, data_pg + 16, data_pg + 32 };
                void *bad_obj = bad_vtbl;
                CHECK(((fn_SetCb)cv[34])(cli, &bad_obj) == E_INVALIDARG,
                      "SetOutputCallbacks non-exec slots -> E_INVALIDARG");

                /* GetOtherOutputMask / SetOtherOutputMask non-exec slot 35/36 -> E_INVALIDARG */
                void *fake_cli_vtbl[40];
                fake_cli_vtbl[0] = (void *)rcb_qi;
                fake_cli_vtbl[1] = (void *)rcb_addref;
                fake_cli_vtbl[2] = (void *)rcb_release;
                for (int k = 3; k < 40; k++) fake_cli_vtbl[k] = data_pg;
                void *fake_cli = fake_cli_vtbl;
                ULONG m = 0;
                CHECK(((fn_GetOtherMask)cv[37])(cli, &fake_cli, &m) == E_INVALIDARG,
                      "GetOtherOutputMask non-exec slot35 -> E_INVALIDARG");
                CHECK(((fn_SetOtherMask)cv[38])(cli, &fake_cli, 0x7) == E_INVALIDARG,
                      "SetOtherOutputMask non-exec slot36 -> E_INVALIDARG");
                VirtualFree(data_pg, 0, MEM_RELEASE);
            }

            /* Existing valid callback must still be installed and intact */
            void *got_cb = NULL;
            CHECK(((fn_GetCb)cv[get_slots[1]])(cli, &got_cb) == S_OK && got_cb == &good && good.ref == 2,
                  "GetOutputCallbacks intact after invalid Set");
            if (got_cb) rcb_release(got_cb);

            /* GetOutputCallbacks with RO out ptr must return E_POINTER without leaking ref */
            BYTE *ro = alloc_split_pages(PAGE_READONLY);
            if (ro) {
                CHECK(((fn_GetCb)cv[get_slots[1]])(cli, (void **)(ro + 4096)) == E_POINTER,
                      "GetOutputCallbacks RO out -> E_POINTER");
                CHECK(good.ref == 1, "GetOutputCallbacks RO out ref intact=%ld", (long)good.ref);
                VirtualFree(ro, 0, MEM_RELEASE);
            }

            ((fn_Release)cv[2])(cli);
            CHECK(good.ref == 0 && good.release_zero_hits == 1, "client release freed good cb");
        }
    }

    FreeLibrary(de);
}

/* =========================================================================
 * 2. H41-MEM-02: winrt_net.cpp GetMany staging, RW->RO zero clobber, rollback
 * ========================================================================= */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *fn_WinCreateStr)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *fn_WinDeleteStr)(HSTRING_);
typedef const WCHAR *(WINAPI *fn_WinGetBuf)(HSTRING_, UINT32 *);
typedef HRESULT (WINAPI *fn_DllGetActFactory)(HSTRING_, void **);
typedef HRESULT (WINAPI *fn_GetAllHostNames)(void **);
typedef HRESULT (WINAPI *fn_GetSortedEp)(void *, uint32_t, void **);
typedef HRESULT (WINAPI *fn_CreateHNFromSA)(const void *, void **);

static const GUID kIID_IUnknown_ = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_INetInfoStatics = { 0x5074f851, 0x950d, 0x4165, { 0x9c,0x15,0x36,0x56,0x19,0x48,0x1e,0xea } };
static const GUID kIID_IT_HSTR = { 0xe2fcc7c1, 0x3bfc, 0x5a0b, { 0xb2,0xb0,0x72,0xe7,0x69,0xd1,0xcb,0x7e } };
static const GUID kIID_IT_EP   = { 0xd7ec83c4, 0xa17b, 0x51bf, { 0x89,0x97,0xaa,0x33,0xb9,0x10,0x2d,0xc9 } };

/* Mock guest COM item & IIterable/IIterator for deterministic ObjView/ObjIterator GetMany tests */
typedef struct MockItem {
    void **vtbl;
    LONG ref;
    void *protect_page;
    DWORD protect_mode;
    int trigger_on_addref;
} MockItem;

static HRESULT WINAPI mi_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (riid && memcmp(riid, &kIID_IUnknown_, sizeof(GUID)) == 0) {
        *out = s;
        InterlockedIncrement(&((MockItem *)s)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mi_addref(void *s)
{
    MockItem *m = (MockItem *)s;
    LONG r = InterlockedIncrement(&m->ref);
    if (m->trigger_on_addref && m->protect_page) {
        DWORD old = 0;
        m->trigger_on_addref = 0;
        VirtualProtect(m->protect_page, 4096, m->protect_mode, &old);
    }
    return (ULONG)r;
}
static ULONG WINAPI mi_release(void *s) { return (ULONG)InterlockedDecrement(&((MockItem *)s)->ref); }
static HRESULT WINAPI mi_getiids(void *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mi_getrcn(void *s, HSTRING_ *h) { (void)s; if (h) *h = NULL; return S_OK; }
static HRESULT WINAPI mi_gettl(void *s, int *t) { (void)s; if (t) *t = 0; return S_OK; }
static void *g_mi_vtbl[6] = {
    (void *)mi_qi, (void *)mi_addref, (void *)mi_release,
    (void *)mi_getiids, (void *)mi_getrcn, (void *)mi_gettl
};

typedef struct MockIter {
    void **vtbl;
    LONG ref;
    MockItem **items;
    UINT32 count;
    UINT32 idx;
} MockIter;

static HRESULT WINAPI it_qi(void *s, const GUID *riid, void **out) { (void)riid; if (!out) return E_POINTER; *out = s; InterlockedIncrement(&((MockIter *)s)->ref); return S_OK; }
static ULONG WINAPI it_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockIter *)s)->ref); }
static ULONG WINAPI it_release(void *s) { return (ULONG)InterlockedDecrement(&((MockIter *)s)->ref); }
static HRESULT WINAPI it_cur(void *s, void **v)
{
    MockIter *it = (MockIter *)s;
    if (it->idx >= it->count) return (HRESULT)0x8000000Bu;
    MockItem *m = it->items[it->idx];
    InterlockedIncrement(&m->ref);
    *v = m;
    return S_OK;
}
static HRESULT WINAPI it_has(void *s, BYTE *v) { MockIter *it = (MockIter *)s; *v = it->idx < it->count ? 1 : 0; return S_OK; }
static HRESULT WINAPI it_next(void *s, BYTE *v) { MockIter *it = (MockIter *)s; if (it->idx < it->count) it->idx++; *v = it->idx < it->count ? 1 : 0; return S_OK; }
static HRESULT WINAPI it_many(void *s, UINT32 cap, void **out, UINT32 *n) { (void)s; (void)cap; (void)out; if (n) *n = 0; return E_NOTIMPL; }
static void *g_it_vtbl[10] = {
    (void *)it_qi, (void *)it_addref, (void *)it_release,
    (void *)mi_getiids, (void *)mi_getrcn, (void *)mi_gettl,
    (void *)it_cur, (void *)it_has, (void *)it_next, (void *)it_many
};

typedef struct MockIterable {
    void **vtbl;
    LONG ref;
    MockIter *iter;
} MockIterable;

static HRESULT WINAPI ib_qi(void *s, const GUID *riid, void **out) { (void)riid; if (!out) return E_POINTER; *out = s; InterlockedIncrement(&((MockIterable *)s)->ref); return S_OK; }
static ULONG WINAPI ib_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockIterable *)s)->ref); }
static ULONG WINAPI ib_release(void *s) { return (ULONG)InterlockedDecrement(&((MockIterable *)s)->ref); }
static HRESULT WINAPI ib_first(void *s, void **out)
{
    MockIterable *ib = (MockIterable *)s;
    ib->iter->idx = 0;
    InterlockedIncrement(&ib->iter->ref);
    *out = ib->iter;
    return S_OK;
}
static void *g_ib_vtbl[7] = {
    (void *)ib_qi, (void *)ib_addref, (void *)ib_release,
    (void *)mi_getiids, (void *)mi_getrcn, (void *)mi_gettl,
    (void *)ib_first
};

static void test_winrt_net_h41_mem_02(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    HMODULE wnc = LoadLibraryA("windows.networking.connectivity.dll");
    HMODULE wnh = LoadLibraryA("windows.networking.hostname.dll");
    CHECK(combase && wnc && wnh, "LoadLibrary combase/winrt_net");
    if (!combase || !wnc || !wnh) return;

    fn_WinCreateStr pCreateStr = (fn_WinCreateStr)(void *)GetProcAddress(combase, "WindowsCreateString");
    fn_WinDeleteStr pDeleteStr = (fn_WinDeleteStr)(void *)GetProcAddress(combase, "WindowsDeleteString");
    fn_WinGetBuf pGetBuf = (fn_WinGetBuf)(void *)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    fn_DllGetActFactory pGetFact = (fn_DllGetActFactory)(void *)GetProcAddress(wnc, "DllGetActivationFactory");
    fn_GetSortedEp pGetSorted = (fn_GetSortedEp)(void *)GetProcAddress(wnh, "GetSortedEndpointPairs");
    fn_CreateHNFromSA pFromSA = (fn_CreateHNFromSA)(void *)GetProcAddress(wnh, "CreateHostNameFromSockAddr");
    CHECK(pCreateStr && pDeleteStr && pGetBuf && pGetFact && pGetSorted && pFromSA, "winrt_net exports");
    if (!pCreateStr || !pDeleteStr || !pGetBuf || !pGetFact || !pGetSorted || !pFromSA) return;

    BYTE *rw_ro = alloc_split_pages(PAGE_READONLY);
    BYTE *rw_na = alloc_split_pages(PAGE_NOACCESS);
    CHECK(rw_ro && rw_na, "alloc_split_pages");
    if (!rw_ro || !rw_na) return;

    /* 2a. StrView::GetMany & StrIterator::GetMany via NetworkInformation::GetInternetConnectionProfile */
    {
        HSTRING_ cls = NULL;
        static const WCHAR kNetInfo[] = L"Windows.Networking.Connectivity.NetworkInformation";
        CHECK(pCreateStr(kNetInfo, (UINT32)(sizeof(kNetInfo)/sizeof(WCHAR) - 1), &cls) == S_OK, "CreateString NetInfo");
        void *fact = NULL;
        if (cls && pGetFact(cls, &fact) == S_OK && fact) {
            void **fv = *(void ***)fact;
            void *ni = NULL;
            typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
            if (((qi_t)fv[0])(fact, &kIID_INetInfoStatics, &ni) == S_OK && ni) {
                void **nv = *(void ***)ni;
                /* INetworkInformationStatics: slot 6=GetConnectionProfiles, 7=GetInternetConnectionProfile */
                typedef HRESULT (WINAPI *get_prof_t)(void *, void **);
                void *prof = NULL;
                CHECK(((get_prof_t)nv[7])(ni, &prof) == S_OK, "GetInternetConnectionProfile");
                if (prof) {
                    void **pv = *(void ***)prof;
                    /* IConnectionProfile: 6=get_ProfileName, 7=GetNetworkConnectivityLevel, 8=GetNetworkNames */
                    void *sv = NULL;
                    CHECK(((get_prof_t)pv[8])(prof, &sv) == S_OK && sv != NULL, "GetNetworkNames");
                    if (sv) {
                        void **svv = *(void ***)sv;
                        /* IVectorView<HSTRING>: 6=GetAt, 7=get_Size, 8=IndexOf, 9=GetMany */
                        typedef HRESULT (WINAPI *vv_many_t)(void *, UINT32, UINT32, HSTRING_ *, UINT32 *);
                        vv_many_t pMany = (vv_many_t)svv[9];

                        /* RW->RO straddling out: must fail E_POINTER with ZERO partial clobbers on RW page */
                        memset(rw_ro, 0xA5, 4096);
                        HSTRING_ *straddle = (HSTRING_ *)(rw_ro + 4096 - sizeof(HSTRING_));
                        UINT32 got = 0xdeadbeef;
                        CHECK(pMany(sv, 0, 2, straddle, &got) == E_POINTER && got == 0,
                              "StrView::GetMany RW->RO -> E_POINTER");
                        CHECK(mem_is_byte(rw_ro, 4096, 0xA5), "StrView::GetMany RW->RO zero partial clobber");

                        /* RO *n: must fail E_POINTER without touching valid out */
                        HSTRING_ valid_out[2] = { (HSTRING_)(uintptr_t)0x1111, (HSTRING_)(uintptr_t)0x2222 };
                        CHECK(pMany(sv, 0, 2, valid_out, (UINT32 *)(rw_ro + 4096)) == E_POINTER,
                              "StrView::GetMany RO n -> E_POINTER");
                        CHECK(valid_out[0] == (HSTRING_)(uintptr_t)0x1111, "StrView::GetMany RO n untouched out");

                        /* Normal StrView::GetMany */
                        got = 99;
                        CHECK(pMany(sv, 0, 2, valid_out, &got) == S_OK && got == 1 &&
                              valid_out[0] != NULL && valid_out[1] == NULL,
                              "StrView::GetMany normal got=%u", got);
                        if (valid_out[0]) pDeleteStr(valid_out[0]);

                        /* StrIterator::GetMany */
                        void *sib = NULL;
                        if (((qi_t)svv[0])(sv, &kIID_IT_HSTR, &sib) == S_OK && sib) {
                            void **sibv = *(void ***)sib;
                            void *sit = NULL;
                            if (((get_prof_t)sibv[6])(sib, &sit) == S_OK && sit) {
                                void **sitv = *(void ***)sit;
                                /* IIterator<HSTRING>: 6=get_Current, 7=get_HasCurrent, 8=MoveNext, 9=GetMany */
                                typedef HRESULT (WINAPI *it_has_t)(void *, BYTE *);
                                typedef HRESULT (WINAPI *it_many_t)(void *, UINT32, HSTRING_ *, UINT32 *);
                                memset(rw_ro, 0xA5, 4096);
                                got = 0xdeadbeef;
                                CHECK(((it_many_t)sitv[9])(sit, 2, straddle, &got) == E_POINTER && got == 0,
                                      "StrIterator::GetMany RW->RO -> E_POINTER");
                                CHECK(mem_is_byte(rw_ro, 4096, 0xA5),
                                      "StrIterator::GetMany RW->RO zero partial clobber");
                                BYTE has = 0;
                                CHECK(((it_has_t)sitv[7])(sit, &has) == S_OK && has == 1,
                                      "StrIterator::GetMany failure preserved idx (has=%u)", has);

                                valid_out[0] = (HSTRING_)(uintptr_t)0x3333;
                                valid_out[1] = (HSTRING_)(uintptr_t)0x4444;
                                CHECK(((it_many_t)sitv[9])(sit, 2, valid_out, &got) == S_OK &&
                                      got == 1 && valid_out[0] != NULL && valid_out[1] == NULL,
                                      "StrIterator::GetMany normal got=%u", got);
                                if (valid_out[0]) pDeleteStr(valid_out[0]);
                                CHECK(((it_has_t)sitv[7])(sit, &has) == S_OK && has == 0,
                                      "StrIterator::GetMany advanced after success");
                                ((fn_Release)sitv[2])(sit);
                            }
                            ((fn_Release)sibv[2])(sib);
                        }
                        ((fn_Release)svv[2])(sv);
                    }
                    ((fn_Release)pv[2])(prof);
                }
                ((fn_Release)nv[2])(ni);
            }
            ((fn_Release)fv[2])(fact);
        }
        if (cls) pDeleteStr(cls);
    }

    /* 2b. ObjView::GetMany & ObjIterator::GetMany: always runs (offline-safe) via GetSortedEndpointPairs */
    {
        BYTE *dyn_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(dyn_pg != NULL, "VirtualAlloc dyn_pg");
        if (dyn_pg) {
            MockItem m0 = { g_mi_vtbl, 1, NULL, 0, 0 };
            MockItem m1 = { g_mi_vtbl, 1, dyn_pg, PAGE_READONLY, 0 };
            MockItem m2 = { g_mi_vtbl, 1, NULL, 0, 0 };
            MockItem *arr[3] = { &m0, &m1, &m2 };
            MockIter it = { g_it_vtbl, 1, arr, 3, 0 };
            MockIterable ib = { g_ib_vtbl, 1, &it };

            void *view = NULL;
            CHECK(pGetSorted(&ib, 0, &view) == S_OK && view != NULL, "GetSortedEndpointPairs");
            if (view) {
                void **vv = *(void ***)view;
                typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
                typedef HRESULT (WINAPI *vv_many_t)(void *, UINT32, UINT32, void **, UINT32 *);
                typedef HRESULT (WINAPI *first_t)(void *, void **);

                /* RW->RO straddling out -> E_POINTER, zero partial clobbers, refcounts unchanged */
                memset(rw_ro, 0x5C, 4096);
                void **straddle = (void **)(rw_ro + 4096 - sizeof(void *));
                UINT32 got = 77;
                CHECK(((vv_many_t)vv[9])(view, 0, 3, straddle, &got) == E_POINTER && got == 0,
                      "ObjView::GetMany RW->RO -> E_POINTER");
                CHECK(mem_is_byte(rw_ro, 4096, 0x5C), "ObjView::GetMany RW->RO zero partial clobber");
                CHECK(m0.ref == 2 && m1.ref == 2 && m2.ref == 2,
                      "ObjView::GetMany RW->RO refs intact (%ld,%ld,%ld)", (long)m0.ref, (long)m1.ref, (long)m2.ref);

                /* Mid-AddRef VirtualProtect(PAGE_READONLY) on out page -> rollback all refs cleanly */
                DWORD old = 0;
                m1.trigger_on_addref = 1;
                got = 77;
                CHECK(((vv_many_t)vv[9])(view, 0, 3, (void **)dyn_pg, &got) == E_POINTER && got == 0,
                      "ObjView::GetMany mid-AddRef RO -> E_POINTER");
                CHECK(m0.ref == 2 && m1.ref == 2 && m2.ref == 2,
                      "ObjView::GetMany mid-AddRef RO rolled back refs (%ld,%ld,%ld)",
                      (long)m0.ref, (long)m1.ref, (long)m2.ref);
                VirtualProtect(dyn_pg, 4096, PAGE_READWRITE, &old);

                /* ObjIterator::GetMany mid-AddRef RO -> rollback refs AND preserve iterator index */
                void *oib = NULL;
                if (((qi_t)vv[0])(view, &kIID_IT_EP, &oib) == S_OK && oib) {
                    void **oibv = *(void ***)oib;
                    void *oit = NULL;
                    if (((first_t)oibv[6])(oib, &oit) == S_OK && oit) {
                        void **oitv = *(void ***)oit;
                        typedef HRESULT (WINAPI *oit_has_t)(void *, BYTE *);
                        typedef HRESULT (WINAPI *oit_many_t)(void *, UINT32, void **, UINT32 *);
                        m1.trigger_on_addref = 1;
                        got = 77;
                        CHECK(((oit_many_t)oitv[9])(oit, 3, (void **)dyn_pg, &got) == E_POINTER && got == 0,
                              "ObjIterator::GetMany mid-AddRef RO -> E_POINTER");
                        CHECK(m0.ref == 2 && m1.ref == 2 && m2.ref == 2,
                              "ObjIterator::GetMany mid-AddRef RO rolled back refs (%ld,%ld,%ld)",
                              (long)m0.ref, (long)m1.ref, (long)m2.ref);
                        BYTE has = 0;
                        CHECK(((oit_has_t)oitv[7])(oit, &has) == S_OK && has == 1,
                              "ObjIterator::GetMany failure preserved idx (has=%u)", has);

                        VirtualProtect(dyn_pg, 4096, PAGE_READWRITE, &old);
                        void *out_items[4] = { (void *)1, (void *)2, (void *)3, (void *)4 };
                        CHECK(((oit_many_t)oitv[9])(oit, 4, out_items, &got) == S_OK && got == 3 && out_items[3] == NULL,
                              "ObjIterator::GetMany normal got=%u", got);
                        for (UINT32 k = 0; k < got; k++) if (out_items[k]) mi_release(out_items[k]);
                        CHECK(((oit_has_t)oitv[7])(oit, &has) == S_OK && has == 0,
                              "ObjIterator::GetMany exhausted after success");
                        ((fn_Release)oitv[2])(oit);
                    }
                    ((fn_Release)oibv[2])(oib);
                }
                ((fn_Release)vv[2])(view);
                CHECK(m0.ref == 1 && m1.ref == 1 && m2.ref == 1,
                      "ObjView release dropped all item refs (%ld,%ld,%ld)", (long)m0.ref, (long)m1.ref, (long)m2.ref);
            }
            VirtualFree(dyn_pg, 0, MEM_RELEASE);
        }
    }

    /* 2c. CreateHostNameFromSockAddr straddling RW->NOACCESS */
    {
        uint16_t fam = 2; /* AF_INET */
        memcpy(rw_na + 4096 - 4, &fam, 2);
        void *hn = (void *)(uintptr_t)0xdead;
        CHECK(pFromSA(rw_na + 4096 - 4, &hn) == E_INVALIDARG && hn == NULL,
              "CreateHostNameFromSockAddr RW->NOACCESS -> E_INVALIDARG");
    }

    VirtualFree(rw_ro, 0, MEM_RELEASE);
    VirtualFree(rw_na, 0, MEM_RELEASE);
    FreeLibrary(wnh);
    FreeLibrary(wnc);
    FreeLibrary(combase);
}

/* =========================================================================
 * 3. H41-RND-04: dcomp_clock.cpp zero RW->RO clobbers + TOCTOU stress
 * ========================================================================= */
typedef struct { UINT64 start, target, period; } FSTATS;
typedef struct { DWORD dl; LONG dh; DWORD rl; LONG rh; UINT source, target, unique; } TARGET;
typedef struct { UINT presents, refreshes, vrefreshes, pad; UINT64 time; } STATS;
typedef struct { UINT outstanding, pad; UINT64 present_time, vblank; STATS presented, completed; } TSTATS;

typedef HRESULT (WINAPI *fn_DCGetFrameId)(int, UINT64 *);
typedef HRESULT (WINAPI *fn_DCGetStats)(UINT64, FSTATS *, UINT, TARGET *, UINT *);
typedef HRESULT (WINAPI *fn_DCGetTargetStats)(UINT64, const TARGET *, TSTATS *);

typedef struct FlipCtx {
    BYTE *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_dcomp_clock_h41_rnd_04(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibrary(dcomp.dll)");
    if (!dc) return;
    fn_DCGetFrameId pId = (fn_DCGetFrameId)(void *)GetProcAddress(dc, "DCompositionGetFrameId");
    fn_DCGetStats pStat = (fn_DCGetStats)(void *)GetProcAddress(dc, "DCompositionGetStatistics");
    fn_DCGetTargetStats pTStat = (fn_DCGetTargetStats)(void *)GetProcAddress(dc, "DCompositionGetTargetStatistics");
    CHECK(pId && pStat && pTStat, "dcomp_clock exports");
    if (!pId || !pStat || !pTStat) { FreeLibrary(dc); return; }

    UINT64 f = 0;
    FSTATS fs = { 0 };
    TARGET tg[4];
    TSTATS ts = { 0 };
    UINT total = 0;
    memset(tg, 0, sizeof tg);
    CHECK(pId(0, &f) == S_OK && pStat(f, &fs, 4, tg, &total) == S_OK && total >= 1,
          "dcomp_clock baseline total=%u", total);

    BYTE *rw_ro = alloc_split_pages(PAGE_READONLY);
    BYTE *rw_na = alloc_split_pages(PAGE_NOACCESS);
    CHECK(rw_ro && rw_na, "dcomp_clock split pages");
    if (rw_ro && rw_na) {
        /* RW->RO straddling tests: zero partial clobbers */
        memset(rw_ro, 0x5A, 4096);
        CHECK(pId(0, (UINT64 *)(rw_ro + 4096 - 4)) == E_INVALIDARG, "GetFrameId RW->RO -> E_INVALIDARG");
        CHECK(mem_is_byte(rw_ro, 4096, 0x5A), "GetFrameId RW->RO zero partial clobber");

        CHECK(pStat(f, (FSTATS *)(rw_ro + 4096 - 8), 0, NULL, NULL) == E_INVALIDARG,
              "GetStatistics stats RW->RO -> E_INVALIDARG");
        CHECK(mem_is_byte(rw_ro, 4096, 0x5A), "GetStatistics stats RW->RO zero partial clobber");

        CHECK(pStat(f, &fs, 1, (TARGET *)(rw_ro + 4096 - 12), &total) == E_INVALIDARG,
              "GetStatistics targets RW->RO -> E_INVALIDARG");
        CHECK(mem_is_byte(rw_ro, 4096, 0x5A), "GetStatistics targets RW->RO zero partial clobber");

        CHECK(pStat(f, &fs, 0, NULL, (UINT *)(rw_ro + 4096 - 2)) == E_INVALIDARG,
              "GetStatistics total RW->RO -> E_INVALIDARG");
        CHECK(mem_is_byte(rw_ro, 4096, 0x5A), "GetStatistics total RW->RO zero partial clobber");

        /* TargetStatistics: straddling RW->NOACCESS input and RW->RO output */
        memcpy(rw_na + 4096 - 12, &tg[0], 12);
        CHECK(pTStat(f, (const TARGET *)(rw_na + 4096 - 12), &ts) == E_INVALIDARG,
              "GetTargetStatistics input RW->NOACCESS -> E_INVALIDARG");

        CHECK(pTStat(f, &tg[0], (TSTATS *)(rw_ro + 4096 - 16)) == E_INVALIDARG,
              "GetTargetStatistics output RW->RO -> E_INVALIDARG");
        CHECK(mem_is_byte(rw_ro, 4096, 0x5A), "GetTargetStatistics output RW->RO zero partial clobber");

        VirtualFree(rw_ro, 0, MEM_RELEASE);
        VirtualFree(rw_na, 0, MEM_RELEASE);
    }

    /* Concurrent VirtualProtect TOCTOU stress test */
    BYTE *race_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_pg != NULL, "VirtualAlloc race_pg");
    if (race_pg) {
        FlipCtx ctx = { race_pg, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread flip_prot");
        if (th) {
            int bad_hr = 0;
            DWORD t0 = GetTickCount();
            for (int iter = 0; iter < 4000 && (GetTickCount() - t0) < 150; iter++) {
                HRESULT h1 = pId(0, (UINT64 *)race_pg);
                if (h1 != S_OK && h1 != E_INVALIDARG) bad_hr++;
                HRESULT h2 = pStat(f, (FSTATS *)race_pg, 1, (TARGET *)(race_pg + 64), (UINT *)(race_pg + 128));
                if (h2 != S_OK && h2 != E_INVALIDARG) bad_hr++;
                HRESULT h3 = pTStat(f, (const TARGET *)(race_pg + 64), (TSTATS *)(race_pg + 256));
                if (h3 != S_OK && h3 != E_INVALIDARG) bad_hr++;
            }
            InterlockedExchange(&ctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(bad_hr == 0, "dcomp_clock TOCTOU stress bad_hr=%d", bad_hr);
        }
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }

    FreeLibrary(dc);
}

int main(void)
{
    test_dbgeng_h41_mem_03();
    test_winrt_net_h41_mem_02();
    test_dcomp_clock_h41_rnd_04();
    printf("test_h41_p0_dbg_wnet_dc_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        puts("TEST_H41_P0_DBG_WNET_DC_1440 OK");
        return 0;
    }
    return 1;
}
