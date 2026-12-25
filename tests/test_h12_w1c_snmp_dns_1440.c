/*
 * Regression test for Hunt-12 Wave 1C:
 *   - H12N-10: WsdDiscoveryPublisherImpl listener startup vs destructor UAF race
 *   - H12N-11: snmp_push_trap idLength OID cap (vb.name & ASN_OBJECTIDENTIFIER value)
 *   - H12N-14: pdh.cpp off-lock guest memory read/write across Pdh* exports
 *   - H12N-16: dnsapi.cpp AppCall + UnwindUndo on async callbacks & EINTR loops on DNS sockets
 *   - H12N-19: off-lock guest reads/writes in snmp_net_ext, fwpuclnt, iphlpapi
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ============================================================================
 * 1. H12N-10: WsdDiscoveryPublisherImpl listener startup vs destructor race
 * ============================================================================ */
typedef struct WsdPubVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAddressFamily)(void *, DWORD);
    HRESULT (WINAPI *RegisterNotificationSink)(void *, void *);
    HRESULT (WINAPI *UnRegisterNotificationSink)(void *, void *);
} WsdPubVtbl;

typedef struct WsdPub {
    const WsdPubVtbl *lpVtbl;
} WsdPub;

typedef struct WsdSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ProbeHandler)(void *, const void *, void *);
    HRESULT (WINAPI *ResolveHandler)(void *, const void *, void *);
} WsdSinkVtbl;

typedef struct WsdSink {
    const WsdSinkVtbl *lpVtbl;
    volatile LONG refs;
    WsdPub *release_pub_on_addref;
    volatile ULONG release_ret;
    HANDLE signal_on_addref;
    jmp_buf *longjmp_on_addref;
    HANDLE wait_on_addref;
    volatile DWORD release_tid;
} WsdSink;

static HRESULT WINAPI sink_qi(void *p, const GUID *riid, void **ppv)
{
    (void)p; (void)riid;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(void *p)
{
    WsdSink *s = (WsdSink *)p;
    ULONG r = (ULONG)InterlockedIncrement(&s->refs);
    WsdPub *pub = s->release_pub_on_addref;
    if (pub) {
        s->release_pub_on_addref = NULL;
        s->release_ret = pub->lpVtbl->Release(pub);
    }
    if (s->signal_on_addref) {
        SetEvent(s->signal_on_addref);
    }
    if (s->longjmp_on_addref) {
        jmp_buf *jb = s->longjmp_on_addref;
        s->longjmp_on_addref = NULL;
        longjmp(*jb, 99);
    }
    if (s->wait_on_addref) {
        WaitForSingleObject(s->wait_on_addref, 5000);
    }
    return r;
}
static ULONG WINAPI sink_release(void *p)
{
    WsdSink *s = (WsdSink *)p;
    InterlockedExchange((volatile LONG *)&s->release_tid, (LONG)GetCurrentThreadId());
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI sink_probe(void *p, const void *m, void *pr) { (void)p; (void)m; (void)pr; return S_OK; }
static HRESULT WINAPI sink_resolve(void *p, const void *m, void *pr) { (void)p; (void)m; (void)pr; return S_OK; }
static const WsdSinkVtbl g_sink_vtbl = { sink_qi, sink_addref, sink_release, sink_probe, sink_resolve };

typedef struct {
    WsdPub *pub;
    HANDLE ev;
    ULONG rel_ret;
} RaceReleaseCtx;

static DWORD WINAPI race_release_thread(void *arg)
{
    RaceReleaseCtx *c = (RaceReleaseCtx *)arg;
    WaitForSingleObject(c->ev, 5000);
    c->rel_ret = c->pub->lpVtbl->Release(c->pub);
    return 0;
}

typedef struct {
    WsdPub *pub;
    WsdSink *sink;
} ParkRegCtx;

static DWORD WINAPI park_reg_thread(void *arg)
{
    ParkRegCtx *c = (ParkRegCtx *)arg;
    c->pub->lpVtbl->RegisterNotificationSink(c->pub, c->sink);
    return 0;
}

static void test_h12n_10_wsd_publisher_teardown(void)
{
    HMODULE m = LoadLibraryA("wsdapi.dll");
    CHECK(m != NULL, "LoadLibrary(wsdapi.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *fn_pub_t)(void *, void **);
    fn_pub_t pCreatePub = (fn_pub_t)(void *)GetProcAddress(m, "WSDCreateDiscoveryPublisher");
    CHECK(pCreatePub != NULL, "GetProcAddress(WSDCreateDiscoveryPublisher)");
    if (!pCreatePub) { FreeLibrary(m); return; }

    /* Case 1: Re-entrant Release() from sink->AddRef() while RegisterNotificationSink is in flight. */
    WsdPub *pub = NULL;
    HRESULT hr = pCreatePub(NULL, (void **)&pub);
    CHECK(hr == S_OK && pub != NULL, "WSDCreateDiscoveryPublisher hr=%#lx", (unsigned long)hr);
    if (pub) {
        WsdSink sink = { &g_sink_vtbl, 1, pub, 0xFFFFFFFFu, NULL, NULL, NULL, 0 };
        hr = pub->lpVtbl->RegisterNotificationSink(pub, &sink);
        CHECK(hr == S_OK, "RegisterNotificationSink hr=%#lx", (unsigned long)hr);
        CHECK(sink.release_ret >= 1u, "re-entrant pub->Release returned %lu (expected >=1, self-ref held)",
              (unsigned long)sink.release_ret);
        CHECK(sink.refs == 1, "sink.refs=%ld after teardown (expected 1, no UAF/leak)", sink.refs);
    }

    /* Case 2: longjmp out of sink2->AddRef() after re-entrant pub->Release() must run UnwindUndo
     * cleanly off tt_nosuspend, destroying pub and releasing sink1. */
    pub = NULL;
    hr = pCreatePub(NULL, (void **)&pub);
    CHECK(hr == S_OK && pub != NULL, "longjmp case create hr=%#lx", (unsigned long)hr);
    if (pub) {
        jmp_buf jb;
        WsdSink sink1 = { &g_sink_vtbl, 1, NULL, 0, NULL, NULL, NULL, 0 };
        WsdSink sink2 = { &g_sink_vtbl, 1, pub, 0xFFFFFFFFu, NULL, &jb, NULL, 0 };
        hr = pub->lpVtbl->RegisterNotificationSink(pub, &sink1);
        CHECK(hr == S_OK && sink1.refs == 2, "register sink1 hr=%#lx refs=%ld", (unsigned long)hr, sink1.refs);
        if (setjmp(jb) == 0) {
            pub->lpVtbl->RegisterNotificationSink(pub, &sink2);
            CHECK(0, "sink2->AddRef should have longjmp'd");
        }
        CHECK(sink2.release_ret >= 1u, "longjmp case pub->Release returned %lu", (unsigned long)sink2.release_ret);
        CHECK(sink1.refs == 1, "longjmp unwind released sink1 (refs=%ld, expected 1)", sink1.refs);
    }

    /* Case 3: TerminateThread on a thread parked in sink2->AddRef() after pub->Release()
     * must NOT invoke guest sink1->Release() on the TerminateThread caller thread (at_end=false). */
    pub = NULL;
    hr = pCreatePub(NULL, (void **)&pub);
    CHECK(hr == S_OK && pub != NULL, "term case create hr=%#lx", (unsigned long)hr);
    if (pub) {
        WsdSink sink1 = { &g_sink_vtbl, 1, NULL, 0, NULL, NULL, NULL, 0 };
        hr = pub->lpVtbl->RegisterNotificationSink(pub, &sink1);
        CHECK(hr == S_OK && sink1.refs == 2, "term case register sink1 refs=%ld", sink1.refs);
        HANDLE ev_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_park = CreateEventA(NULL, TRUE, FALSE, NULL);
        WsdSink sink2 = { &g_sink_vtbl, 1, pub, 0xFFFFFFFFu, ev_entered, NULL, ev_park, 0 };
        ParkRegCtx pctx = { pub, &sink2 };
        HANDLE th = CreateThread(NULL, 0, park_reg_thread, &pctx, 0, NULL);
        CHECK(th != NULL, "CreateThread park_reg_thread");
        if (th) {
            CHECK(WaitForSingleObject(ev_entered, 5000) == WAIT_OBJECT_0, "park_reg_thread entered sink2->AddRef");
            Sleep(10);
            DWORD caller_tid = GetCurrentThreadId();
            CHECK(TerminateThread(th, 0) != 0, "TerminateThread park_reg_thread");
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(sink1.release_tid != caller_tid,
                  "TerminateThread must not run guest sink1->Release on caller tid=%lu", (unsigned long)caller_tid);
            CHECK(sink1.refs == 2, "TerminateThread skipped at_end destructor (sink1.refs=%ld)", sink1.refs);
            /* Release the orphaned self-ref so pub tears down and joins listener_entry before stack sink1 goes out of scope. */
            CHECK(pub->lpVtbl->Release(pub) == 0, "cleanup Release(pub) after TerminateThread");
            CHECK(sink1.refs == 1, "cleanup Release(pub) released sink1 (refs=%ld)", sink1.refs);
        }
        CloseHandle(ev_park);
        CloseHandle(ev_entered);
    }

    /* Case 4: Concurrent RegisterNotificationSink vs Release() race across 8 rounds */
    for (int i = 0; i < 8; i++) {
        pub = NULL;
        hr = pCreatePub(NULL, (void **)&pub);
        CHECK(hr == S_OK && pub != NULL, "race round %d create hr=%#lx", i, (unsigned long)hr);
        if (!pub) break;
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        WsdSink sink = { &g_sink_vtbl, 1, NULL, 0, ev, NULL, NULL, 0 };
        RaceReleaseCtx ctx = { pub, ev, 0xFFFFFFFFu };
        HANDLE th = CreateThread(NULL, 0, race_release_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread race_release_thread");
        hr = pub->lpVtbl->RegisterNotificationSink(pub, &sink);
        CHECK(hr == S_OK, "race round %d RegisterNotificationSink hr=%#lx", i, (unsigned long)hr);
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(ev);
        CHECK(sink.refs == 1, "race round %d sink.refs=%ld (expected 1)", i, sink.refs);
    }
    FreeLibrary(m);
}

/* ============================================================================
 * 2. H12N-11: snmp_push_trap idLength OID cap
 * ============================================================================ */
#pragma pack(push, 4)
typedef struct {
    BYTE *stream;
    UINT  length;
    BOOL  dynamic;
} AsnOctetString_T;

typedef struct {
    UINT  idLength;
    UINT *ids;
} AsnObjectIdentifier_T;

typedef struct {
    BYTE asnType;
    union {
        int32_t               number;
        uint32_t              unsigned32;
        uint64_t              counter64;
        AsnOctetString_T      string;
        AsnObjectIdentifier_T object;
    } asnValue;
} AsnAny_T;

typedef struct {
    AsnObjectIdentifier_T name;
    AsnAny_T              value;
} SnmpVarBind_T;

typedef struct {
    SnmpVarBind_T *list;
    UINT           len;
} SnmpVarBindList_T;
#pragma pack(pop)

#ifdef _WIN64
_Static_assert(sizeof(SnmpVarBind_T) == 32, "SnmpVarBind_T x64");
_Static_assert(sizeof(SnmpVarBindList_T) == 12, "SnmpVarBindList_T x64");
#else
_Static_assert(sizeof(SnmpVarBind_T) == 24, "SnmpVarBind_T i386");
_Static_assert(sizeof(SnmpVarBindList_T) == 8, "SnmpVarBindList_T i386");
#endif

static void test_h12n_11_snmp_push_trap_oid_cap(void)
{
    HMODULE hSnmp = LoadLibraryA("snmpapi.dll");
    HMODULE hMib  = LoadLibraryA("inetmib1.dll");
    CHECK(hSnmp != NULL && hMib != NULL, "LoadLibrary snmpapi/inetmib1");
    if (!hSnmp || !hMib) return;

    typedef BOOL (WINAPI *fn_gen_t)(AsnObjectIdentifier_T *, DWORD, DWORD, DWORD, SnmpVarBindList_T *);
    typedef BOOL (WINAPI *fn_ext_t)(AsnObjectIdentifier_T *, int32_t *, int32_t *, DWORD *, SnmpVarBindList_T *);
    typedef void (WINAPI *fn_oid_free_t)(AsnObjectIdentifier_T *);
    typedef void (WINAPI *fn_vbl_free_t)(SnmpVarBindList_T *);

    fn_gen_t pGen = (fn_gen_t)(void *)GetProcAddress(hSnmp, "SnmpSvcGenerateTrap");
    fn_ext_t pExt = (fn_ext_t)(void *)GetProcAddress(hMib, "SnmpExtensionTrap");
    fn_oid_free_t pOidFree = (fn_oid_free_t)(void *)GetProcAddress(hSnmp, "SnmpUtilOidFree");
    fn_vbl_free_t pVblFree = (fn_vbl_free_t)(void *)GetProcAddress(hSnmp, "SnmpUtilVarBindListFree");
    CHECK(pGen && pExt && pOidFree && pVblFree, "resolve snmp trap exports");
    if (!pGen || !pExt || !pOidFree || !pVblFree) return;

    /* Drain any prior traps */
    for (;;) {
        AsnObjectIdentifier_T ent = {0, NULL};
        int32_t gen = 0, spec = 0;
        DWORD ts = 0;
        SnmpVarBindList_T vbl = {NULL, 0};
        if (!pExt(&ent, &gen, &spec, &ts, &vbl)) break;
        pOidFree(&ent);
        pVblFree(&vbl);
    }

    UINT *big = (UINT *)calloc(20000, sizeof(UINT));
    CHECK(big != NULL, "calloc 20000 UINTs");
    if (!big) return;
    for (UINT i = 0; i < 20000; i++) big[i] = i + 1;

    UINT ok_oid[4] = { 1, 3, 6, 1 };
    SnmpVarBind_T vb;
    SnmpVarBindList_T vbl = { &vb, 1 };

    /* Oversized vb.name.idLength (20000 > 128 and > 64 KiB) must be rejected */
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 20000;
    vb.name.ids = big;
    vb.value.asnType = 0x02; /* ASN_INTEGER */
    vb.value.asnValue.number = 42;
    SetLastError(0);
    BOOL ok = pGen(NULL, 6, 1, 100, &vbl);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "vb.name.idLength=20000 rejected ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    /* Just over RFC 2578 MAXOBJIDSIZE (129) must be rejected */
    vb.name.idLength = 129;
    SetLastError(0);
    ok = pGen(NULL, 6, 2, 101, &vbl);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "vb.name.idLength=129 rejected ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    /* NULL ids with non-zero idLength must be rejected */
    vb.name.idLength = 4;
    vb.name.ids = NULL;
    SetLastError(0);
    ok = pGen(NULL, 6, 3, 102, &vbl);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "vb.name.ids=NULL rejected ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    /* Oversized ASN_OBJECTIDENTIFIER value (20000) must be rejected */
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 4;
    vb.name.ids = ok_oid;
    vb.value.asnType = 0x06; /* ASN_OBJECTIDENTIFIER */
    vb.value.asnValue.object.idLength = 20000;
    vb.value.asnValue.object.ids = big;
    SetLastError(0);
    ok = pGen(NULL, 6, 4, 103, &vbl);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "vb.val_oid.idLength=20000 rejected ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    /* Just over 128 on ASN_OBJECTIDENTIFIER value (129) must be rejected */
    vb.value.asnValue.object.idLength = 129;
    SetLastError(0);
    ok = pGen(NULL, 6, 5, 104, &vbl);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "vb.val_oid.idLength=129 rejected ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    /* Exact boundary 128 sub-identifiers on both name and value must succeed and round-trip */
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 128;
    vb.name.ids = big;
    vb.value.asnType = 0x06; /* ASN_OBJECTIDENTIFIER */
    vb.value.asnValue.object.idLength = 128;
    vb.value.asnValue.object.ids = big + 10;
    ok = pGen(NULL, 6, 77, 555, &vbl);
    CHECK(ok == TRUE, "idLength=128 boundary accepted ok=%d", ok);

    AsnObjectIdentifier_T out_ent = {0, NULL};
    int32_t out_gen = 0, out_spec = 0;
    DWORD out_ts = 0;
    SnmpVarBindList_T out_vbl = {NULL, 0};
    ok = pExt(&out_ent, &out_gen, &out_spec, &out_ts, &out_vbl);
    CHECK(ok == TRUE && out_spec == 77 && out_vbl.len == 1 &&
          out_vbl.list[0].name.idLength == 128 &&
          out_vbl.list[0].name.ids[0] == 1 && out_vbl.list[0].name.ids[127] == 128 &&
          out_vbl.list[0].value.asnType == 0x06 &&
          out_vbl.list[0].value.asnValue.object.idLength == 128 &&
          out_vbl.list[0].value.asnValue.object.ids[0] == 11 &&
          out_vbl.list[0].value.asnValue.object.ids[127] == 138,
          "idLength=128 trap round-trip ok=%d spec=%d len=%u", ok, out_spec, out_vbl.len);
    pOidFree(&out_ent);
    pVblFree(&out_vbl);
    free(big);
    FreeLibrary(hMib);
    FreeLibrary(hSnmp);
}

/* ============================================================================
 * 3. H12N-14: pdh.cpp off-lock guest memory read/write across Pdh* exports
 * ============================================================================ */
typedef struct {
    DWORD CStatus;
    FILETIME TimeStamp;
    LONGLONG FirstValue;
    LONGLONG SecondValue;
    DWORD MultiCount;
} PDH_RAW_COUNTER_T;
_Static_assert(sizeof(PDH_RAW_COUNTER_T) == 40, "PDH_RAW_COUNTER_T");

typedef struct {
    DWORD CStatus;
    union {
        LONG longValue;
        double doubleValue;
        LONGLONG largeValue;
    };
} PDH_FMT_COUNTERVALUE_T;
_Static_assert(sizeof(PDH_FMT_COUNTERVALUE_T) == 16, "PDH_FMT_COUNTERVALUE_T");

typedef struct {
    DWORD dwFormat;
    DWORD count;
    PDH_FMT_COUNTERVALUE_T min;
    PDH_FMT_COUNTERVALUE_T max;
    PDH_FMT_COUNTERVALUE_T mean;
} PDH_STATISTICS_T;
_Static_assert(sizeof(PDH_STATISTICS_T) == 56, "PDH_STATISTICS_T");

static BYTE *g_pdh_guard_page = NULL;
static volatile LONG g_pdh_veh_hits = 0;

static LONG CALLBACK pdh_offlock_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_pdh_guard_page) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_pdh_guard_page;
        if (addr >= base && addr < base + 4096u) {
            DWORD old = 0;
            VirtualProtect(g_pdh_guard_page, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_pdh_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    volatile LONG stop;
    BYTE *page;
} PdhFlipCtx;

static DWORD WINAPI pdh_flip_thread(void *arg)
{
    PdhFlipCtx *c = (PdhFlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        SwitchToThread();
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
        SwitchToThread();
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h12n_14_pdh_offlock(void)
{
    HMODULE hPdh = LoadLibraryA("pdh.dll");
    CHECK(hPdh != NULL, "LoadLibrary(pdh.dll)");
    if (!hPdh) return;

    typedef LONG (WINAPI *fn_openq_t)(const WCHAR *, DWORD_PTR, void **);
    typedef LONG (WINAPI *fn_addc_t)(void *, const WCHAR *, DWORD_PTR, void **);
    typedef LONG (WINAPI *fn_coll_t)(void *);
    typedef LONG (WINAPI *fn_collt_t)(void *, LONGLONG *);
    typedef LONG (WINAPI *fn_fmt_t)(void *, DWORD, DWORD *, PDH_FMT_COUNTERVALUE_T *);
    typedef LONG (WINAPI *fn_raw_t)(void *, DWORD *, PDH_RAW_COUNTER_T *);
    typedef LONG (WINAPI *fn_calc_t)(void *, DWORD, PDH_RAW_COUNTER_T *, PDH_RAW_COUNTER_T *, PDH_FMT_COUNTERVALUE_T *);
    typedef LONG (WINAPI *fn_stat_t)(void *, DWORD, DWORD, DWORD, PDH_RAW_COUNTER_T *, PDH_STATISTICS_T *);
    typedef LONG (WINAPI *fn_closeq_t)(void *);
    typedef LONG (WINAPI *fn_openlog_t)(const WCHAR *, DWORD, DWORD *, void *, DWORD, const WCHAR *, void **);
    typedef LONG (WINAPI *fn_logsz_t)(void *, LONGLONG *);
    typedef LONG (WINAPI *fn_logguid_t)(void *, void *, int *);
    typedef LONG (WINAPI *fn_closelog_t)(void *, DWORD);

    fn_openq_t pOpenQ = (fn_openq_t)(void *)GetProcAddress(hPdh, "PdhOpenQueryW");
    fn_addc_t pAddC = (fn_addc_t)(void *)GetProcAddress(hPdh, "PdhAddCounterW");
    fn_coll_t pColl = (fn_coll_t)(void *)GetProcAddress(hPdh, "PdhCollectQueryData");
    fn_collt_t pCollT = (fn_collt_t)(void *)GetProcAddress(hPdh, "PdhCollectQueryDataWithTime");
    fn_fmt_t pFmt = (fn_fmt_t)(void *)GetProcAddress(hPdh, "PdhGetFormattedCounterValue");
    fn_raw_t pRaw = (fn_raw_t)(void *)GetProcAddress(hPdh, "PdhGetRawCounterValue");
    fn_calc_t pCalc = (fn_calc_t)(void *)GetProcAddress(hPdh, "PdhCalculateCounterFromRawValue");
    fn_stat_t pStat = (fn_stat_t)(void *)GetProcAddress(hPdh, "PdhComputeCounterStatistics");
    fn_closeq_t pCloseQ = (fn_closeq_t)(void *)GetProcAddress(hPdh, "PdhCloseQuery");
    fn_openlog_t pOpenLog = (fn_openlog_t)(void *)GetProcAddress(hPdh, "PdhOpenLogW");
    fn_logsz_t pLogSz = (fn_logsz_t)(void *)GetProcAddress(hPdh, "PdhGetLogFileSize");
    fn_logguid_t pLogGuid = (fn_logguid_t)(void *)GetProcAddress(hPdh, "PdhGetLogSetGUID");
    fn_closelog_t pCloseLog = (fn_closelog_t)(void *)GetProcAddress(hPdh, "PdhCloseLog");
    CHECK(pOpenQ && pAddC && pColl && pCollT && pFmt && pRaw && pCalc && pStat && pCloseQ &&
          pOpenLog && pLogSz && pLogGuid && pCloseLog, "resolve pdh exports");
    if (!pOpenQ || !pAddC || !pColl || !pCollT || !pFmt || !pRaw || !pCalc || !pStat || !pCloseQ ||
        !pOpenLog || !pLogSz || !pLogGuid || !pCloseLog) return;

    void *hq = NULL, *hc = NULL;
    CHECK(pOpenQ(NULL, 0, &hq) == 0 && hq != NULL, "PdhOpenQueryW");
    CHECK(pAddC(hq, L"\\Memory\\Available Bytes", 0, &hc) == 0 && hc != NULL, "PdhAddCounterW");
    LONGLONG ts = 0;
    CHECK(pCollT(hq, &ts) == 0 && ts > 0, "PdhCollectQueryDataWithTime");

    DWORD ctype = 0;
    PDH_FMT_COUNTERVALUE_T fv = {0};
    CHECK(pFmt(hc, 0x0200 /* PDH_FMT_DOUBLE */, &ctype, &fv) == 0 && fv.CStatus == 0 && ctype != 0,
          "PdhGetFormattedCounterValue");

    PDH_RAW_COUNTER_T rv = {0};
    ctype = 0;
    CHECK(pRaw(hc, &ctype, &rv) == 0 && rv.CStatus == 0 && ctype != 0, "PdhGetRawCounterValue");

    PDH_FMT_COUNTERVALUE_T fv2 = {0};
    CHECK(pCalc(hc, 0x0200, &rv, NULL, &fv2) == 0 && fv2.CStatus == 0, "PdhCalculateCounterFromRawValue");

    /* Log exports functional check */
    DWORD ltype = 1; /* CSV */
    void *hlog = NULL;
    if (pOpenLog(L"C:\\pdh_h12_test.csv", 0x00020002u /* WRITE|CREATE_ALWAYS */, &ltype, hq, 0, NULL, &hlog) == 0 && hlog) {
        LONGLONG lsz = -1;
        BYTE guid[16] = {0};
        int run_id = -1;
        CHECK(pLogSz(hlog, &lsz) == 0 && lsz >= 0, "PdhGetLogFileSize");
        CHECK(pLogGuid(hlog, guid, &run_id) == 0, "PdhGetLogSetGUID");
        pCloseLog(hlog, 0);
    }

    /* Fault-off-lock proof: fault inside PdhComputeCounterStatistics loop must deliver guest VEH,
     * NOT tt_host_fault_fatal (which aborts the process when pdh_lock is held on golden). */
    const DWORD N = 65536;
    size_t bytes = (size_t)N * sizeof(PDH_RAW_COUNTER_T);
    PDH_RAW_COUNTER_T *arr = (PDH_RAW_COUNTER_T *)VirtualAlloc(NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(arr != NULL, "VirtualAlloc raw_arr");
    if (arr) {
        for (DWORD i = 0; i < N; i++) {
            arr[i].CStatus = 0;
            arr[i].FirstValue = (LONGLONG)(i + 1);
            arr[i].MultiCount = 1;
        }
        /* Pick a page deep inside arr so tt_mem_readable often passes before flipper trips it */
        uintptr_t tail_addr = ((uintptr_t)arr + bytes - 8192u) & ~(uintptr_t)4095u;
        g_pdh_guard_page = (BYTE *)tail_addr;
        g_pdh_veh_hits = 0;
        void *veh = AddVectoredExceptionHandler(1, pdh_offlock_veh);
        PdhFlipCtx fctx = { 0, g_pdh_guard_page };
        HANDLE fth = CreateThread(NULL, 0, pdh_flip_thread, &fctx, 0, NULL);
        PDH_STATISTICS_T st = {0};
        for (int iter = 0; iter < 500 && InterlockedCompareExchange(&g_pdh_veh_hits, 0, 0) == 0; iter++) {
            pStat(hc, 0x0200 /* PDH_FMT_DOUBLE */, 0, N, arr, &st);
        }
        InterlockedExchange(&fctx.stop, 1);
        if (fth) {
            WaitForSingleObject(fth, 5000);
            CloseHandle(fth);
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
        g_pdh_guard_page = NULL;
        CHECK(g_pdh_veh_hits >= 1, "PdhComputeCounterStatistics off-lock VEH hits=%ld (expected >=1)", g_pdh_veh_hits);
        /* Verify pdh_lock is still healthy & uncorrupted */
        CHECK(pColl(hq) == 0, "PdhCollectQueryData after off-lock fault");
        CHECK(pStat(hc, 0x0200, 0, 16, arr, &st) == 0 && st.count == 16 &&
              st.min.doubleValue == 1.0 && st.max.doubleValue == 16.0,
              "PdhComputeCounterStatistics clean result count=%lu", (unsigned long)st.count);
        VirtualFree(arr, 0, MEM_RELEASE);
    }

    pCloseQ(hq);
    FreeLibrary(hPdh);
}

/* ============================================================================
 * 4. H12N-16: dnsapi.cpp AppCall + UnwindUndo & EINTR loops on DNS sockets
 * ============================================================================ */
typedef void (WINAPI *dns_done_cb_t)(void *ctx, void *res);
typedef struct {
    ULONG Version;
    const WCHAR *QueryName;
    WORD QueryType;
    __attribute__((aligned(8))) ULONG64 QueryOptions;
    void *pDnsServerList;
    ULONG InterfaceIndex;
    dns_done_cb_t pQueryCompletionCallback;
    void *pQueryContext;
} DNS_QUERY_REQUEST_T;

typedef struct {
    ULONG Version;
    LONG QueryStatus;
    __attribute__((aligned(8))) ULONG64 QueryOptions;
    void *pQueryRecords;
    void *Reserved;
} DNS_QUERY_RESULT_T;

#ifdef _WIN64
_Static_assert(sizeof(DNS_QUERY_RESULT_T) == 32, "DNS_QUERY_RESULT_T x64");
#else
_Static_assert(sizeof(DNS_QUERY_RESULT_T) == 24, "DNS_QUERY_RESULT_T i386");
#endif

typedef struct {
    HANDLE done;
    LONG status;
    void *recs;
    int exit_thread;
} AsyncDnsCtx;

static void WINAPI async_dns_cb(void *ctx, void *res_p)
{
    AsyncDnsCtx *c = (AsyncDnsCtx *)ctx;
    DNS_QUERY_RESULT_T *r = (DNS_QUERY_RESULT_T *)res_p;
    c->status = r->QueryStatus;
    c->recs = r->pQueryRecords;
    SetEvent(c->done);
    if (c->exit_thread) ExitThread(0);
}

static jmp_buf g_tp_jmp;
static volatile LONG g_tp_entered = 0;

static void WINAPI tp_longjmp_cb(void *ctx)
{
    (void)ctx;
    InterlockedIncrement(&g_tp_entered);
    longjmp(g_tp_jmp, 42);
}

static void WINAPI tp_suspend_cb(void *ctx)
{
    HANDLE *evs = (HANDLE *)ctx;
    SetEvent(evs[0]);
    WaitForSingleObject(evs[1], 5000);
}

typedef struct {
    DWORD (WINAPI *pQueueWork)(void (WINAPI *)(void *), void *);
    HANDLE evs[2];
    DWORD ret;
} TpSuspendCtx;

static DWORD WINAPI tp_suspend_thread(void *arg)
{
    TpSuspendCtx *c = (TpSuspendCtx *)arg;
    c->ret = c->pQueueWork(tp_suspend_cb, c->evs);
    return 0;
}

typedef struct {
    int (WINAPI *pRecvFrom)(int, void *, int, void *, int *, void *, void *, void *, void *, void *);
    int sock;
    HANDLE started;
    int res;
} RecvEintrCtx;

static DWORD WINAPI recv_eintr_thread(void *arg)
{
    RecvEintrCtx *c = (RecvEintrCtx *)arg;
    BYTE buf[64];
    BYTE sa[32];
    int sl = sizeof(sa);
    SetEvent(c->started);
    c->res = c->pRecvFrom(c->sock, buf, sizeof(buf), sa, &sl, NULL, NULL, NULL, NULL, NULL);
    return 0;
}

static void test_h12n_16_dns_async_and_eintr(void)
{
    HMODULE hDns = LoadLibraryA("dnsapi.dll");
    CHECK(hDns != NULL, "LoadLibrary(dnsapi.dll)");
    if (!hDns) return;

    typedef LONG (WINAPI *fn_qex_t)(DNS_QUERY_REQUEST_T *, DNS_QUERY_RESULT_T *, void *);
    typedef void (WINAPI *fn_free_t)(void *, int);
    typedef DWORD (WINAPI *fn_qwork_t)(void (WINAPI *)(void *), void *);
    typedef int (WINAPI *fn_screate_t)(int, int, const void *, WORD, DWORD);
    typedef int (WINAPI *fn_srecv_t)(int, void *, int, void *, int *, void *, void *, void *, void *, void *);
    typedef void (WINAPI *fn_sclose_t)(int, BOOL);

    fn_qex_t pQex = (fn_qex_t)(void *)GetProcAddress(hDns, "DnsQueryEx");
    fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(hDns, "DnsRecordListFree");
    fn_qwork_t pQwork = (fn_qwork_t)(void *)GetProcAddress(hDns, "ThreadPool_QueueWork");
    fn_screate_t pSCreate = (fn_screate_t)(void *)GetProcAddress(hDns, "Socket_Create");
    fn_srecv_t pSRecv = (fn_srecv_t)(void *)GetProcAddress(hDns, "Socket_RecvFrom");
    fn_sclose_t pSClose = (fn_sclose_t)(void *)GetProcAddress(hDns, "Socket_CloseEx");
    CHECK(pQex && pFree && pQwork && pSCreate && pSRecv && pSClose, "resolve dnsapi exports");
    if (!pQex || !pFree || !pQwork || !pSCreate || !pSRecv || !pSClose) return;

    /* 1. Async DnsQueryEx normal completion + ExitThread inside callback (UnwindUndo at_end) */
    for (int mode = 0; mode < 2; mode++) {
        AsyncDnsCtx actx = { CreateEventA(NULL, TRUE, FALSE, NULL), -1, NULL, mode };
        DNS_QUERY_REQUEST_T req = {0};
        DNS_QUERY_RESULT_T res = {0};
        req.Version = 1;
        req.QueryName = L"localhost";
        req.QueryType = 1; /* DNS_TYPE_A */
        req.pQueryCompletionCallback = async_dns_cb;
        req.pQueryContext = &actx;
        res.Version = 1;
        LONG st = pQex(&req, &res, NULL);
        CHECK(st == 9506 /* DNS_REQUEST_PENDING */, "DnsQueryEx mode=%d st=%ld", mode, st);
        CHECK(WaitForSingleObject(actx.done, 5000) == WAIT_OBJECT_0, "DnsQueryEx callback fired mode=%d", mode);
        CHECK(actx.status == 0 && actx.recs != NULL, "DnsQueryEx status=%ld recs=%p", actx.status, actx.recs);
        if (actx.recs) pFree(actx.recs, 1);
        CloseHandle(actx.done);
    }

    /* 2. ThreadPool_QueueWork AppCall: longjmp unwind + SuspendThread/ResumeThread inside callback */
    g_tp_entered = 0;
    if (setjmp(g_tp_jmp) == 0) {
        pQwork(tp_longjmp_cb, NULL);
        CHECK(0, "tp_longjmp_cb should have longjmp'd");
    }
    CHECK(g_tp_entered == 1, "ThreadPool_QueueWork longjmp entered=%ld", g_tp_entered);

    TpSuspendCtx sctx;
    sctx.pQueueWork = pQwork;
    sctx.evs[0] = CreateEventA(NULL, TRUE, FALSE, NULL);
    sctx.evs[1] = CreateEventA(NULL, TRUE, FALSE, NULL);
    sctx.ret = 0xFFFFFFFFu;
    HANDLE tth = CreateThread(NULL, 0, tp_suspend_thread, &sctx, 0, NULL);
    CHECK(WaitForSingleObject(sctx.evs[0], 5000) == WAIT_OBJECT_0, "tp_suspend_cb entered");
    DWORD sc = SuspendThread(tth);
    CHECK(sc != (DWORD)-1, "SuspendThread inside ThreadPool_QueueWork sc=%lu", (unsigned long)sc);
    ResumeThread(tth);
    SetEvent(sctx.evs[1]);
    CHECK(WaitForSingleObject(tth, 5000) == WAIT_OBJECT_0 && sctx.ret == 0, "tp_suspend_thread exited cleanly");
    CloseHandle(tth);
    CloseHandle(sctx.evs[0]);
    CloseHandle(sctx.evs[1]);

    /* 3. Socket_RecvFrom EINTR retry on SuspendThread/ResumeThread signal!
     * Create an unbound UDP socket via Socket_Create and block in Socket_RecvFrom;
     * pulse SuspendThread/ResumeThread (delivers signal -> EINTR).
     * On golden (no EINTR loop): recvfrom returns -1 immediately after ResumeThread!
     * With fix: recvfrom loops on EINTR and stays blocked until we close/shutdown or terminate. */
    int s = pSCreate(2 /* AF_INET */, 2 /* SOCK_DGRAM */, NULL, 0, 0);
    CHECK(s >= 0, "Socket_Create s=%d", s);
    if (s >= 0) {
        RecvEintrCtx rctx = { pSRecv, s, CreateEventA(NULL, TRUE, FALSE, NULL), 12345 };
        HANDLE rth = CreateThread(NULL, 0, recv_eintr_thread, &rctx, 0, NULL);
        CHECK(rth != NULL, "CreateThread recv_eintr_thread");
        if (rth) {
            WaitForSingleObject(rctx.started, 5000);
            Sleep(30); /* ensure thread is blocked in recvfrom() */
            SuspendThread(rth);
            Sleep(15);
            ResumeThread(rth);
            /* If recvfrom returned -1 on EINTR (golden bug), thread exits immediately here! */
            DWORD w = WaitForSingleObject(rth, 80);
            CHECK(w == WAIT_TIMEOUT, "Socket_RecvFrom must retry on EINTR (wait=%lu, res=%d)",
                  (unsigned long)w, rctx.res);
            TerminateThread(rth, 0);
            WaitForSingleObject(rth, 5000);
            CloseHandle(rth);
        }
        CloseHandle(rctx.started);
        pSClose(s, FALSE);
    }

    FreeLibrary(hDns);
}

/* ============================================================================
 * 5. H12N-19: off-lock guest reads/writes in snmp_net_ext, fwpuclnt, iphlpapi
 * ============================================================================ */
typedef struct WsdUdpAddrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Serialize)(void *, WCHAR *, DWORD, BOOL);
    HRESULT (WINAPI *Deserialize)(void *, const WCHAR *);
    HRESULT (WINAPI *GetPort)(void *, WORD *);
    HRESULT (WINAPI *SetPort)(void *, WORD);
    HRESULT (WINAPI *GetTransportAddress)(void *, const WCHAR **);
    HRESULT (WINAPI *GetTransportAddressEx)(void *, BOOL, const WCHAR **);
    HRESULT (WINAPI *SetTransportAddress)(void *, const WCHAR *);
    HRESULT (WINAPI *SetSockaddr)(void *, const void *);
    HRESULT (WINAPI *GetSockaddr)(void *, void *);
    HRESULT (WINAPI *SetExclusive)(void *, BOOL);
    HRESULT (WINAPI *GetExclusive)(void *);
    HRESULT (WINAPI *SetMessageType)(void *, DWORD);
    HRESULT (WINAPI *GetMessageType)(void *, DWORD *);
    HRESULT (WINAPI *SetTTL)(void *, DWORD);
    HRESULT (WINAPI *GetTTL)(void *, DWORD *);
    HRESULT (WINAPI *SetAlias)(void *, const GUID *);
    HRESULT (WINAPI *GetAlias)(void *, GUID *);
} WsdUdpAddrVtbl;
typedef struct { const WsdUdpAddrVtbl *lpVtbl; } WsdUdpAddr;

static void test_h12n_19_offlock_wsd_fwp_iphlp(void)
{
    /* wsdapi WsdUdpAddressImpl */
    HMODULE hWsd = LoadLibraryA("wsdapi.dll");
    CHECK(hWsd != NULL, "LoadLibrary(wsdapi.dll)");
    if (hWsd) {
        typedef HRESULT (WINAPI *fn_ua_t)(void **);
        fn_ua_t pUA = (fn_ua_t)(void *)GetProcAddress(hWsd, "WSDCreateUdpAddress");
        WsdUdpAddr *ua = NULL;
        CHECK(pUA && pUA((void **)&ua) == S_OK && ua != NULL, "WSDCreateUdpAddress");
        if (ua) {
            BYTE sa_in[128] = {0}, sa_out[128] = {0};
            sa_in[0] = 2; /* AF_INET */
            sa_in[2] = 0x0E; sa_in[3] = 0x76; /* port 3702 */
            sa_in[4] = 127; sa_in[7] = 1;
            CHECK(ua->lpVtbl->SetSockaddr(ua, sa_in) == S_OK, "SetSockaddr");
            CHECK(ua->lpVtbl->GetSockaddr(ua, sa_out) == S_OK && memcmp(sa_in, sa_out, 128) == 0, "GetSockaddr");
            DWORD mt = 0, ttl = 0;
            CHECK(ua->lpVtbl->SetMessageType(ua, 7) == S_OK && ua->lpVtbl->GetMessageType(ua, &mt) == S_OK && mt == 7, "MessageType");
            CHECK(ua->lpVtbl->SetTTL(ua, 32) == S_OK && ua->lpVtbl->GetTTL(ua, &ttl) == S_OK && ttl == 32, "TTL");
            GUID g1 = { 0x11223344, 0x5566, 0x7788, {1,2,3,4,5,6,7,8} }, g2 = {0};
            CHECK(ua->lpVtbl->SetAlias(ua, &g1) == S_OK && ua->lpVtbl->GetAlias(ua, &g2) == S_OK &&
                  memcmp(&g1, &g2, sizeof(g1)) == 0, "Alias");
            ua->lpVtbl->Release(ua);
        }
        FreeLibrary(hWsd);
    }

    /* fwpuclnt FwpsClassifyUser0 & WfpFilterListIpsecTransportV4Create */
    HMODULE hFwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(hFwp != NULL, "LoadLibrary(fwpuclnt.dll)");
    if (hFwp) {
        typedef DWORD (WINAPI *fn_open_t)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *fn_close_t)(HANDLE);
        typedef DWORD (WINAPI *fn_cls_t)(HANDLE, UINT16, const void *, const void *, void *, const void *, void *);
        typedef DWORD (WINAPI *fn_flc_t)(void *, void *, void *, void *);
        typedef void  (WINAPI *fn_fld_t)(void *);

        fn_open_t pOpen = (fn_open_t)(void *)GetProcAddress(hFwp, "FwpmEngineOpen0");
        fn_close_t pClose = (fn_close_t)(void *)GetProcAddress(hFwp, "FwpmEngineClose0");
        fn_cls_t pCls = (fn_cls_t)(void *)GetProcAddress(hFwp, "FwpsClassifyUser0");
        fn_flc_t pFlc = (fn_flc_t)(void *)GetProcAddress(hFwp, "WfpFilterListIpsecTransportV4Create");
        fn_fld_t pFld = (fn_fld_t)(void *)GetProcAddress(hFwp, "WfpFilterListDestroy");
        CHECK(pOpen && pClose && pCls && pFlc && pFld, "resolve fwpuclnt exports");
        if (pOpen && pClose && pCls && pFlc && pFld) {
            HANDLE eng = NULL;
            CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng != NULL, "FwpmEngineOpen0");
            if (eng) {
                UINT32 in_val = 1;
                BYTE out_cls[32];
                memset(out_cls, 0xCC, sizeof(out_cls));
                CHECK(pCls(eng, 0, &in_val, NULL, NULL, NULL, out_cls) == 0, "FwpsClassifyUser0");
                UINT32 act = 0;
                memcpy(&act, out_cls, sizeof(act));
                CHECK(act == 0x00001002u, "FwpsClassifyUser0 action=%#x want 0x1002", act);
                pClose(eng);
            }
            UINT32 fl_flags = 1;
            void *fl = NULL;
            CHECK(pFlc(&fl_flags, NULL, NULL, &fl) == 0 && fl != NULL, "WfpFilterListIpsecTransportV4Create");
            if (fl) pFld(fl);
        }
        FreeLibrary(hFwp);
    }

    /* iphlpapi PfBindInterfaceToIPAddress */
    HMODULE hIp = LoadLibraryA("iphlpapi.dll");
    CHECK(hIp != NULL, "LoadLibrary(iphlpapi.dll)");
    if (hIp) {
        typedef DWORD (WINAPI *fn_pfbind_t)(HANDLE, int, BYTE *);
#ifdef _WIN64
        fn_pfbind_t pPfBind = (fn_pfbind_t)(void *)GetProcAddress(hIp, "PfBindInterfaceToIPAddress");
#else
        fn_pfbind_t pPfBind = (fn_pfbind_t)(void *)GetProcAddress(hIp, "_PfBindInterfaceToIPAddress@12");
#endif
        CHECK(pPfBind != NULL, "GetProcAddress(PfBindInterfaceToIPAddress)");
        if (pPfBind) {
            BYTE ip4[4] = { 127, 0, 0, 1 };
            CHECK(pPfBind((HANDLE)(uintptr_t)0x1234, 0, ip4) == ERROR_INVALID_HANDLE,
                  "PfBindInterfaceToIPAddress invalid handle");
            CHECK(pPfBind((HANDLE)(uintptr_t)0x1234, 0, NULL) == ERROR_INVALID_PARAMETER,
                  "PfBindInterfaceToIPAddress NULL addr");
        }
        FreeLibrary(hIp);
    }
}

int main(void)
{
    test_h12n_10_wsd_publisher_teardown();
    test_h12n_11_snmp_push_trap_oid_cap();
    test_h12n_14_pdh_offlock();
    test_h12n_16_dns_async_and_eintr();
    test_h12n_19_offlock_wsd_fwp_iphlp();
    if (g_fail) {
        fprintf(stderr, "TEST_H12_W1C_SNMP_DNS_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H12_W1C_SNMP_DNS_1440 OK\n");
    return 0;
}
