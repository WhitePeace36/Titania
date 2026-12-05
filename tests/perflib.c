/* Performance counter providers v2 (advapi32, perflib.h): PerfStartProviderEx/PerfStartProvider/PerfStopProvider,
 * PerfSetCounterSetInfo, PerfCreateInstance/PerfQueryInstance/PerfDeleteInstance, PerfSetCounterRefValue and the
 * value setters. Chromium-based programs (msedge.dll of WebView2) register theirs at start-up and stopped on the
 * missing exports (a delay-load breakpoint). Prints PERFLIB OK. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <perflib.h>
#ifndef PERF_COUNTERSET_SINGLE_INSTANCE   /* older mingw perflib.h */
#define PERF_COUNTERSET_SINGLE_INSTANCE 0
#define PERF_COUNTERSET_MULTI_INSTANCES 2
#endif
#ifndef PERF_ATTRIB_BY_REFERENCE
#define PERF_ATTRIB_BY_REFERENCE 1
#endif
#ifndef PERF_WILDCARD_COUNTER
#define PERF_WILDCARD_COUNTER 0xFFFFFFFFu
#endif
#ifndef ERROR_WMI_GUID_NOT_FOUND
#define ERROR_WMI_GUID_NOT_FOUND 4200
#endif

typedef struct {
    GUID CounterSetGuid;
    ULONG Status;
    ULONG Size;
    ULONG CounterId;
    ULONG InstanceId;
    ULONG Index;
    ULONG Reserved;
} PERF_COUNTER_IDENTIFIER_;

typedef struct {
    ULONG dwTotalSize;
    ULONG dwNumCounters;
    LONGLONG PerfTimeStamp;
    LONGLONG PerfTime100NSec;
    LONGLONG PerfFreq;
    SYSTEMTIME SystemTime;
} PERF_DATA_HEADER_;

typedef struct {
    ULONG dwStatus;
    ULONG dwType;
    ULONG dwSize;
    ULONG Reserved;
} PERF_COUNTER_HEADER_;

typedef struct {
    ULONG dwDataSize;
    ULONG dwSize;
} PERF_COUNTER_DATA_;

typedef struct {
    ULONG dwSize;
    ULONG dwCounters;
} PERF_MULTI_COUNTERS_;

typedef struct {
    ULONG dwTotalSize;
    ULONG dwInstances;
} PERF_MULTI_INSTANCES_;

typedef struct {
    ULONG Size;
    ULONG InstanceId;
} PERF_INSTANCE_HEADER_;

typedef struct {
    GUID CounterSetGuid;
    ULONG CounterSetType;
    ULONG DetailLevel;
    ULONG NumCounters;
    ULONG InstanceType;
} PERF_COUNTERSET_REG_INFO_;

typedef struct {
    ULONG CounterId;
    ULONG Type;
    ULONGLONG Attrib;
    ULONG Size;
    ULONG DetailLevel;
    LONG Scale;
    ULONG Offset;
    ULONG BaseCounterId;
    ULONG PerfTimeId;
    ULONG PerfFreqId;
    ULONG MultiId;
    ULONG AggregateFunc;
    ULONG Reserved;
} PERF_COUNTER_REG_INFO_;

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_ERR(call, want) do { ULONG r_ = (call); if (r_ != (ULONG)(want)) { printf("FAIL line %d: %s = %lu, want %lu\n", __LINE__, #call, r_, (ULONG)(want)); fails++; } } while (0)

static const GUID prov_guid = { 0x1a2b3c4d, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID set_guid = { 0x5e6f7a8b, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };
static const GUID single_guid = { 0x5e6f7a8c, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };
static const GUID unknown_guid = { 0x99999999, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };

struct set_template { PERF_COUNTERSET_INFO info; PERF_COUNTER_INFO counters[3]; };

int main(void)
{
    HANDLE prov = NULL, prov2 = NULL;
    PERF_PROVIDER_CONTEXT ctx = { sizeof ctx };
    /* PerfStartProviderEx: missing arguments, a context of the wrong size */
    CHECK_ERR(PerfStartProviderEx(NULL, &ctx, &prov), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfStartProviderEx((GUID *)&prov_guid, NULL, &prov), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfStartProviderEx((GUID *)&prov_guid, &ctx, NULL), ERROR_INVALID_PARAMETER);
    ctx.ContextSize = sizeof ctx - 1;
    CHECK_ERR(PerfStartProviderEx((GUID *)&prov_guid, &ctx, &prov), ERROR_INVALID_PARAMETER);
    CHECK(prov == NULL);
    ctx.ContextSize = sizeof ctx;
    CHECK_ERR(PerfStartProviderEx((GUID *)&prov_guid, &ctx, &prov), ERROR_SUCCESS);
    CHECK(prov != NULL);
    CHECK_ERR(PerfStartProvider((GUID *)&prov_guid, NULL, &prov2), ERROR_SUCCESS);   /* a second provider of the GUID: its own handle */
    CHECK(prov2 && prov2 != prov);

    /* PerfSetCounterSetInfo */
    struct set_template t;
    memset(&t, 0, sizeof t);
    t.info.CounterSetGuid = set_guid; t.info.ProviderGuid = prov_guid; t.info.NumCounters = 3; t.info.InstanceType = PERF_COUNTERSET_MULTI_INSTANCES;
    t.counters[0].CounterId = 1; t.counters[0].Type = PERF_COUNTER_COUNTER; t.counters[0].Attrib = PERF_ATTRIB_BY_REFERENCE; t.counters[0].Size = sizeof(void *); t.counters[0].Offset = 0;
    t.counters[1].CounterId = 2; t.counters[1].Type = PERF_COUNTER_RAWCOUNT; t.counters[1].Size = 4; t.counters[1].Offset = 8;
    t.counters[2].CounterId = 3; t.counters[2].Type = PERF_COUNTER_LARGE_RAWCOUNT; t.counters[2].Size = 8; t.counters[2].Offset = 16;
    CHECK_ERR(PerfSetCounterSetInfo(prov, NULL, sizeof t), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfSetCounterSetInfo(prov, &t.info, sizeof t.info - 1), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfSetCounterSetInfo(prov, &t.info, sizeof t - 1), ERROR_INVALID_PARAMETER);   /* the counters do not fit */
    t.info.NumCounters = 0x10000000;                                                          /* size overflow */
    CHECK_ERR(PerfSetCounterSetInfo(prov, &t.info, sizeof t), ERROR_INVALID_PARAMETER);
    t.info.NumCounters = 3;
    CHECK_ERR(PerfSetCounterSetInfo(NULL, &t.info, sizeof t), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfSetCounterSetInfo(prov, &t.info, sizeof t), ERROR_SUCCESS);
    CHECK_ERR(PerfSetCounterSetInfo(prov, &t.info, sizeof t), ERROR_ALREADY_EXISTS);
    CHECK_ERR(PerfSetCounterSetInfo(prov2, &t.info, sizeof t), ERROR_SUCCESS);   /* per provider */
    struct set_template s1 = t;
    s1.info.CounterSetGuid = single_guid; s1.info.InstanceType = PERF_COUNTERSET_SINGLE_INSTANCE;
    CHECK_ERR(PerfSetCounterSetInfo(prov, &s1.info, sizeof s1), ERROR_SUCCESS);

    /* PerfCreateInstance */
    SetLastError(0xdeadbeef);
    CHECK(!PerfCreateInstance(prov, &unknown_guid, L"a", 0) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!PerfCreateInstance(NULL, &set_guid, L"a", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!PerfCreateInstance(prov, NULL, L"a", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!PerfCreateInstance(prov, &set_guid, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    PERF_COUNTERSET_INSTANCE *a = PerfCreateInstance(prov, &set_guid, L"inst", 7);
    CHECK(a != NULL);
    if (!a) return 1;
    CHECK(!memcmp(&a->CounterSetGuid, &set_guid, sizeof set_guid) && a->InstanceId == 7);
    CHECK(a->InstanceNameSize == sizeof L"inst" && a->InstanceNameOffset >= sizeof *a + 24 && a->InstanceNameOffset + a->InstanceNameSize <= a->dwSize);
    CHECK(!wcscmp((WCHAR *)((BYTE *)a + a->InstanceNameOffset), L"inst"));
    SetLastError(0xdeadbeef);
    CHECK(!PerfCreateInstance(prov, &set_guid, L"inst", 7) && GetLastError() == ERROR_ALREADY_EXISTS);
    PERF_COUNTERSET_INSTANCE *b = PerfCreateInstance(prov, &set_guid, L"inst", 8);   /* another id: another instance */
    CHECK(b && b != a);
    PERF_COUNTERSET_INSTANCE *one = PerfCreateInstance(prov, &single_guid, L"x", 0);
    CHECK(one != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!PerfCreateInstance(prov, &single_guid, L"y", 1) && GetLastError() == ERROR_ALREADY_EXISTS);   /* single instance */
    CHECK(PerfQueryInstance(prov, &set_guid, L"inst", 8) == b);
    SetLastError(0xdeadbeef);
    CHECK(!PerfQueryInstance(prov, &set_guid, L"inst", 9) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!PerfQueryInstance(prov2, &set_guid, L"inst", 8) && GetLastError() == ERROR_NOT_FOUND);   /* another provider's */

    /* values: by reference, direct 32/64-bit, increments; the data block follows the header at the counters' offsets */
    LONGLONG value = 5;
    BYTE *data = (BYTE *)a + sizeof *a;
    CHECK_ERR(PerfSetCounterRefValue(prov, a, 1, &value), ERROR_SUCCESS);
    CHECK(*(void **)data == &value);
    CHECK_ERR(PerfSetCounterRefValue(prov, a, 42, &value), ERROR_NOT_FOUND);
    CHECK_ERR(PerfSetCounterRefValue(NULL, a, 1, &value), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfSetCounterRefValue(prov, NULL, 1, &value), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfSetCounterRefValue(prov2, a, 1, &value), ERROR_INVALID_PARAMETER);   /* not this provider's instance */
    /* review 79 F7: a counter smaller than a pointer cannot hold the address (64-bit: the 4-byte counter 2) */
    CHECK_ERR(PerfSetCounterRefValue(prov, a, 2, &value), sizeof(void *) > 4 ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS);
    CHECK_ERR(PerfSetULongCounterValue(prov, a, 2, 41), ERROR_SUCCESS);
    CHECK_ERR(PerfIncrementULongCounterValue(prov, a, 2, 2), ERROR_SUCCESS);
    CHECK_ERR(PerfDecrementULongCounterValue(prov, a, 2, 1), ERROR_SUCCESS);
    CHECK(*(ULONG *)(data + 8) == 42);
    CHECK_ERR(PerfSetULongLongCounterValue(prov, a, 3, 0x100000000ull), ERROR_SUCCESS);
    CHECK_ERR(PerfIncrementULongLongCounterValue(prov, a, 3, 1), ERROR_SUCCESS);
    CHECK(*(ULONGLONG *)(data + 16) == 0x100000001ull);
    CHECK_ERR(PerfSetULongCounterValue(prov, a, 3, 1), ERROR_INVALID_PARAMETER);         /* 64-bit counter */
    CHECK_ERR(PerfSetULongLongCounterValue(prov, a, 2, 1), ERROR_INVALID_PARAMETER);     /* 32-bit counter */
    CHECK(*(ULONG *)(data + 8) == 42);
    CHECK_ERR(PerfSetULongCounterValue(prov, a, 99, 1), ERROR_NOT_FOUND);

    /* PerfDeleteInstance: once */
    CHECK_ERR(PerfDeleteInstance(prov, b), ERROR_SUCCESS);
    CHECK_ERR(PerfDeleteInstance(prov, b), ERROR_NOT_FOUND);
    CHECK_ERR(PerfDeleteInstance(NULL, a), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfDeleteInstance(prov, NULL), ERROR_INVALID_PARAMETER);
    CHECK_ERR(PerfSetULongCounterValue(prov, b, 2, 1), ERROR_INVALID_PARAMETER);          /* a deleted instance */
    b = PerfCreateInstance(prov, &set_guid, L"inst", 8);                                   /* the name and id are free again */
    CHECK(b != NULL);

    /* PerfStopProvider: its instances go with it; the handle is dead afterwards */
    CHECK_ERR(PerfStopProvider(prov), ERROR_SUCCESS);
    CHECK_ERR(PerfStopProvider(prov), ERROR_INVALID_HANDLE);
    CHECK_ERR(PerfStopProvider(NULL), ERROR_INVALID_HANDLE);
    CHECK_ERR(PerfSetCounterSetInfo(prov, &t.info, sizeof t), ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!PerfCreateInstance(prov, &set_guid, L"z", 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    PERF_COUNTERSET_INSTANCE *c = PerfCreateInstance(prov2, &set_guid, L"inst", 7);        /* the other provider is untouched */
    CHECK(c != NULL);
    CHECK_ERR(PerfStopProvider(prov2), ERROR_SUCCESS);

    /* ---- PerfLib v2 Consumer / Query API end-to-end round-trip (advapi32 + kernelbase) ---- */
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(adv && kb);

    typedef ULONG (WINAPI *open_q_fn)(LPCWSTR, HANDLE *);
    typedef ULONG (WINAPI *close_q_fn)(HANDLE);
    typedef ULONG (WINAPI *add_c_fn)(HANDLE, PERF_COUNTER_IDENTIFIER_ *, DWORD);
    typedef ULONG (WINAPI *del_c_fn)(HANDLE, PERF_COUNTER_IDENTIFIER_ *, DWORD);
    typedef ULONG (WINAPI *q_info_fn)(HANDLE, PERF_COUNTER_IDENTIFIER_ *, DWORD, DWORD *);
    typedef ULONG (WINAPI *q_data_fn)(HANDLE, PERF_DATA_HEADER_ *, DWORD, DWORD *);
    typedef ULONG (WINAPI *enum_cs_fn)(LPCWSTR, GUID *, DWORD, DWORD *);
    typedef ULONG (WINAPI *enum_inst_fn)(LPCWSTR, const GUID *, PERF_INSTANCE_HEADER_ *, DWORD, DWORD *);
    typedef ULONG (WINAPI *q_reg_fn)(LPCWSTR, const GUID *, ULONG, DWORD, BYTE *, DWORD, DWORD *);

    open_q_fn pOpenQ = (open_q_fn)(void *)GetProcAddress(adv, "PerfOpenQueryHandle");
    close_q_fn pCloseQ = (close_q_fn)(void *)GetProcAddress(adv, "PerfCloseQueryHandle");
    add_c_fn pAddC = (add_c_fn)(void *)GetProcAddress(adv, "PerfAddCounters");
    del_c_fn pDelC = (del_c_fn)(void *)GetProcAddress(adv, "PerfDeleteCounters");
    q_info_fn pQInfo = (q_info_fn)(void *)GetProcAddress(adv, "PerfQueryCounterInfo");
    q_data_fn pQData = (q_data_fn)(void *)GetProcAddress(adv, "PerfQueryCounterData");
    enum_cs_fn pEnumCS = (enum_cs_fn)(void *)GetProcAddress(adv, "PerfEnumerateCounterSet");
    enum_inst_fn pEnumInst = (enum_inst_fn)(void *)GetProcAddress(adv, "PerfEnumerateCounterSetInstances");
    q_reg_fn pQReg = (q_reg_fn)(void *)GetProcAddress(adv, "PerfQueryCounterSetRegistrationInfo");

    CHECK(pOpenQ && pCloseQ && pAddC && pDelC && pQInfo && pQData && pEnumCS && pEnumInst && pQReg);
    /* Verify kernelbase also exports the consumer APIs */
    CHECK(GetProcAddress(kb, "PerfOpenQueryHandle") && GetProcAddress(kb, "PerfCloseQueryHandle") &&
          GetProcAddress(kb, "PerfAddCounters") && GetProcAddress(kb, "PerfDeleteCounters") &&
          GetProcAddress(kb, "PerfQueryCounterInfo") && GetProcAddress(kb, "PerfQueryCounterData") &&
          GetProcAddress(kb, "PerfEnumerateCounterSet") && GetProcAddress(kb, "PerfEnumerateCounterSetInstances") &&
          GetProcAddress(kb, "PerfQueryCounterSetRegistrationInfo"));

    /* Machine validation */
    HANDLE qh = NULL, qh2 = NULL;
    CHECK_ERR(pOpenQ(NULL, NULL), ERROR_INVALID_PARAMETER);
    ULONG r_rem = pOpenQ(L"\\\\no-such-remote-host-320", &qh);
    CHECK((r_rem == RPC_S_SERVER_UNAVAILABLE || r_rem == ERROR_INVALID_NAME) && qh == NULL);
    CHECK_ERR(pOpenQ(L"bad/host", &qh), ERROR_INVALID_NAME);
    WCHAR comp[64] = { 0 }; DWORD clen = 64;
    CHECK(GetComputerNameW(comp, &clen));
    CHECK_ERR(pOpenQ(comp, &qh2), ERROR_SUCCESS);
    CHECK(qh2 != NULL);
    CHECK_ERR(pCloseQ(qh2), ERROR_SUCCESS);
    CHECK_ERR(pCloseQ(qh2), ERROR_INVALID_HANDLE);
    CHECK_ERR(pOpenQ(L"", &qh), ERROR_SUCCESS);
    CHECK(qh != NULL);

    /* Start live provider + countersets + instances */
    HANDLE live_p = NULL;
    CHECK_ERR(PerfStartProvider((GUID *)&prov_guid, NULL, &live_p), ERROR_SUCCESS);
    CHECK_ERR(PerfSetCounterSetInfo(live_p, &t.info, sizeof t), ERROR_SUCCESS);
    CHECK_ERR(PerfSetCounterSetInfo(live_p, &s1.info, sizeof s1), ERROR_SUCCESS);

    PERF_COUNTERSET_INSTANCE *ia = PerfCreateInstance(live_p, &set_guid, L"alpha", 10);
    PERF_COUNTERSET_INSTANCE *ib = PerfCreateInstance(live_p, &set_guid, L"beta", 20);
    PERF_COUNTERSET_INSTANCE *isolo = PerfCreateInstance(live_p, &single_guid, L"solo", 0);
    CHECK(ia && ib && isolo);

    ULONG ref_a = 777, ref_b = 888;
    CHECK_ERR(PerfSetCounterRefValue(live_p, ia, 1, &ref_a), ERROR_SUCCESS);
    CHECK_ERR(PerfSetULongCounterValue(live_p, ia, 2, 42), ERROR_SUCCESS);
    CHECK_ERR(PerfSetULongLongCounterValue(live_p, ia, 3, 0x100000001ull), ERROR_SUCCESS);
    CHECK_ERR(PerfSetCounterRefValue(live_p, ib, 1, &ref_b), ERROR_SUCCESS);
    CHECK_ERR(PerfSetULongCounterValue(live_p, ib, 2, 99), ERROR_SUCCESS);
    CHECK_ERR(PerfSetULongLongCounterValue(live_p, ib, 3, 0x200000002ull), ERROR_SUCCESS);
    CHECK_ERR(PerfSetULongCounterValue(live_p, isolo, 2, 555), ERROR_SUCCESS);

    /* PerfEnumerateCounterSet */
    DWORD ncs = 0;
    CHECK_ERR(pEnumCS(NULL, NULL, 0, &ncs), ERROR_NOT_ENOUGH_MEMORY);
    CHECK(ncs == 2);
    GUID cs_list[2];
    CHECK_ERR(pEnumCS(NULL, cs_list, 2, &ncs), ERROR_SUCCESS);
    CHECK(ncs == 2);

    /* PerfEnumerateCounterSetInstances */
    DWORD inst_bytes = 0;
    CHECK_ERR(pEnumInst(NULL, &unknown_guid, NULL, 0, &inst_bytes), ERROR_WMI_GUID_NOT_FOUND);
    CHECK_ERR(pEnumInst(NULL, &set_guid, NULL, 0, &inst_bytes), ERROR_NOT_ENOUGH_MEMORY);
    CHECK(inst_bytes > 0 && (inst_bytes & 7) == 0);
    BYTE *inst_buf = (BYTE *)malloc(inst_bytes);
    CHECK(inst_buf != NULL);
    CHECK_ERR(pEnumInst(NULL, &set_guid, (PERF_INSTANCE_HEADER_ *)inst_buf, inst_bytes, &inst_bytes), ERROR_SUCCESS);
    {
        DWORD off = 0, seen = 0;
        while (off < inst_bytes) {
            PERF_INSTANCE_HEADER_ *ih = (PERF_INSTANCE_HEADER_ *)(inst_buf + off);
            const WCHAR *nm = (const WCHAR *)(ih + 1);
            CHECK((ih->Size & 7) == 0 && ih->Size >= sizeof *ih);
            if (ih->InstanceId == 10 && !wcscmp(nm, L"alpha")) seen |= 1;
            if (ih->InstanceId == 20 && !wcscmp(nm, L"beta")) seen |= 2;
            off += ih->Size;
        }
        CHECK(seen == 3);
    }
    free(inst_buf);

    /* PerfQueryCounterSetRegistrationInfo */
    DWORD reg_sz = 0;
    CHECK_ERR(pQReg(NULL, &set_guid, 1 /* PERF_REG_COUNTERSET_STRUCT */, 0, NULL, 0, &reg_sz), ERROR_NOT_ENOUGH_MEMORY);
    CHECK(reg_sz == sizeof(PERF_COUNTERSET_REG_INFO_) + 3 * sizeof(PERF_COUNTER_REG_INFO_));
    BYTE *reg_buf = (BYTE *)malloc(reg_sz);
    CHECK_ERR(pQReg(NULL, &set_guid, 1, 0, reg_buf, reg_sz, &reg_sz), ERROR_SUCCESS);
    CHECK(((PERF_COUNTERSET_REG_INFO_ *)reg_buf)->NumCounters == 3);
    free(reg_buf);
    PERF_COUNTER_REG_INFO_ cri = { 0 };
    reg_sz = sizeof cri;
    CHECK_ERR(pQReg(NULL, &set_guid, 2 /* PERF_REG_COUNTER_STRUCT */, 3, (BYTE *)&cri, sizeof cri, &reg_sz), ERROR_SUCCESS);
    CHECK(cri.CounterId == 3 && cri.Size == 8);
    GUID pguid_out = { 0 }; reg_sz = sizeof pguid_out;
    CHECK_ERR(pQReg(NULL, &set_guid, 8 /* PERF_REG_PROVIDER_GUID */, 0, (BYTE *)&pguid_out, sizeof pguid_out, &reg_sz), ERROR_SUCCESS);
    CHECK(!memcmp(&pguid_out, &prov_guid, sizeof prov_guid));

    /* PerfAddCounters: specific, BY_REFERENCE, wildcard counter, wildcard instance, full wildcard + unknown */
    struct { PERF_COUNTER_IDENTIFIER_ id; WCHAR name[8]; } ci_a2, ci_a1, ci_aw, ci_w3, ci_ww, ci_bad;
    memset(&ci_a2, 0, sizeof ci_a2);
    ci_a2.id.CounterSetGuid = set_guid; ci_a2.id.Size = sizeof ci_a2; ci_a2.id.CounterId = 2; ci_a2.id.InstanceId = 0xFFFFFFFFu;
    wcscpy(ci_a2.name, L"alpha");
    CHECK_ERR(pAddC(qh, &ci_a2.id, sizeof ci_a2), ERROR_SUCCESS);
    CHECK(ci_a2.id.Status == ERROR_SUCCESS && ci_a2.id.Index == 0);

    ci_a1 = ci_a2; ci_a1.id.CounterId = 1;
    CHECK_ERR(pAddC(qh, &ci_a1.id, sizeof ci_a1), ERROR_SUCCESS);
    CHECK(ci_a1.id.Status == ERROR_SUCCESS && ci_a1.id.Index == 1);

    ci_aw = ci_a2; ci_aw.id.CounterId = PERF_WILDCARD_COUNTER;
    CHECK_ERR(pAddC(qh, &ci_aw.id, sizeof ci_aw), ERROR_SUCCESS);
    CHECK(ci_aw.id.Status == ERROR_SUCCESS && ci_aw.id.Index == 2);

    memset(&ci_w3, 0, sizeof ci_w3);
    ci_w3.id.CounterSetGuid = set_guid; ci_w3.id.Size = sizeof ci_w3; ci_w3.id.CounterId = 3; ci_w3.id.InstanceId = 0xFFFFFFFFu;
    wcscpy(ci_w3.name, L"*");
    CHECK_ERR(pAddC(qh, &ci_w3.id, sizeof ci_w3), ERROR_SUCCESS);
    CHECK(ci_w3.id.Status == ERROR_SUCCESS && ci_w3.id.Index == 3);

    ci_ww = ci_w3; ci_ww.id.CounterId = PERF_WILDCARD_COUNTER;
    CHECK_ERR(pAddC(qh, &ci_ww.id, sizeof ci_ww), ERROR_SUCCESS);
    CHECK(ci_ww.id.Status == ERROR_SUCCESS && ci_ww.id.Index == 4);

    /* Unknown GUID sets per-item Status */
    ci_bad = ci_a2; ci_bad.id.CounterSetGuid = unknown_guid;
    CHECK_ERR(pAddC(qh, &ci_bad.id, sizeof ci_bad), ERROR_SUCCESS);
    CHECK(ci_bad.id.Status == ERROR_WMI_GUID_NOT_FOUND);
    /* Bad alignment rejected */
    ci_bad.id.Size = 42;
    CHECK_ERR(pAddC(qh, &ci_bad.id, sizeof ci_bad), ERROR_INVALID_PARAMETER);

    /* PerfQueryCounterInfo */
    DWORD info_sz = 0;
    CHECK_ERR(pQInfo(qh, NULL, 0, &info_sz), ERROR_NOT_ENOUGH_MEMORY);
    CHECK(info_sz > 0 && (info_sz & 7) == 0);
    BYTE *info_buf = (BYTE *)malloc(info_sz);
    CHECK_ERR(pQInfo(qh, (PERF_COUNTER_IDENTIFIER_ *)info_buf, info_sz, &info_sz), ERROR_SUCCESS);
    free(info_buf);

    /* PerfQueryCounterData: verify exact live values & 8-byte aligned block offsets */
    DWORD data_sz = 0;
    CHECK_ERR(pQData(qh, NULL, 0, &data_sz), ERROR_NOT_ENOUGH_MEMORY);
    CHECK(data_sz > sizeof(PERF_DATA_HEADER_) && (data_sz & 7) == 0);
    BYTE *dbuf = (BYTE *)malloc(data_sz);
    CHECK_ERR(pQData(qh, (PERF_DATA_HEADER_ *)dbuf, data_sz, &data_sz), ERROR_SUCCESS);
    {
        PERF_DATA_HEADER_ *dh = (PERF_DATA_HEADER_ *)dbuf;
        CHECK(dh->dwTotalSize == data_sz && dh->dwNumCounters == 5 && dh->PerfFreq == 10000000LL && dh->PerfTimeStamp > 0);
        BYTE *cur = dbuf + sizeof(PERF_DATA_HEADER_);

        /* 0: PERF_SINGLE_COUNTER (counter 2 of alpha = 42) */
        PERF_COUNTER_HEADER_ *ch0 = (PERF_COUNTER_HEADER_ *)cur;
        CHECK(ch0->dwStatus == ERROR_SUCCESS && ch0->dwType == 1 && (ch0->dwSize & 7) == 0);
        PERF_COUNTER_DATA_ *cd0 = (PERF_COUNTER_DATA_ *)(ch0 + 1);
        CHECK(cd0->dwDataSize == 4 && *(ULONG *)(cd0 + 1) == 42);
        cur += ch0->dwSize;

        /* 1: PERF_SINGLE_COUNTER BY_REFERENCE (counter 1 of alpha = 777) */
        PERF_COUNTER_HEADER_ *ch1 = (PERF_COUNTER_HEADER_ *)cur;
        CHECK(ch1->dwStatus == ERROR_SUCCESS && ch1->dwType == 1 && (ch1->dwSize & 7) == 0);
        PERF_COUNTER_DATA_ *cd1 = (PERF_COUNTER_DATA_ *)(ch1 + 1);
        CHECK(cd1->dwDataSize == 4 && *(ULONG *)(cd1 + 1) == 777);
        cur += ch1->dwSize;

        /* 2: PERF_MULTIPLE_COUNTERS (all 3 counters of alpha) */
        PERF_COUNTER_HEADER_ *ch2 = (PERF_COUNTER_HEADER_ *)cur;
        CHECK(ch2->dwStatus == ERROR_SUCCESS && ch2->dwType == 2 && (ch2->dwSize & 7) == 0);
        PERF_MULTI_COUNTERS_ *mc2 = (PERF_MULTI_COUNTERS_ *)(ch2 + 1);
        CHECK(mc2->dwCounters == 3 && (mc2->dwSize & 7) == 0);
        BYTE *d2 = (BYTE *)mc2 + mc2->dwSize;
        PERF_COUNTER_DATA_ *cd2_0 = (PERF_COUNTER_DATA_ *)d2;
        CHECK(cd2_0->dwDataSize == 4 && *(ULONG *)(cd2_0 + 1) == 777);
        PERF_COUNTER_DATA_ *cd2_1 = (PERF_COUNTER_DATA_ *)(d2 + cd2_0->dwSize);
        CHECK(cd2_1->dwDataSize == 4 && *(ULONG *)(cd2_1 + 1) == 42);
        PERF_COUNTER_DATA_ *cd2_2 = (PERF_COUNTER_DATA_ *)((BYTE *)cd2_1 + cd2_1->dwSize);
        CHECK(cd2_2->dwDataSize == 8 && *(ULONGLONG *)(cd2_2 + 1) == 0x100000001ull);
        cur += ch2->dwSize;

        /* 3: PERF_MULTIPLE_INSTANCES (counter 3 across alpha & beta) */
        PERF_COUNTER_HEADER_ *ch3 = (PERF_COUNTER_HEADER_ *)cur;
        CHECK(ch3->dwStatus == ERROR_SUCCESS && ch3->dwType == 4 && (ch3->dwSize & 7) == 0);
        PERF_MULTI_INSTANCES_ *mi3 = (PERF_MULTI_INSTANCES_ *)(ch3 + 1);
        CHECK(mi3->dwInstances == 2 && (mi3->dwTotalSize & 7) == 0);
        BYTE *ip = (BYTE *)(mi3 + 1);
        int seen_v = 0;
        for (ULONG k = 0; k < mi3->dwInstances; k++) {
            PERF_INSTANCE_HEADER_ *ih = (PERF_INSTANCE_HEADER_ *)ip;
            PERF_COUNTER_DATA_ *cd = (PERF_COUNTER_DATA_ *)(ip + ih->Size);
            if (ih->InstanceId == 10 && *(ULONGLONG *)(cd + 1) == 0x100000001ull) seen_v |= 1;
            if (ih->InstanceId == 20 && *(ULONGLONG *)(cd + 1) == 0x200000002ull) seen_v |= 2;
            ip += ih->Size + cd->dwSize;
        }
        CHECK(seen_v == 3);
        cur += ch3->dwSize;

        /* 4: PERF_COUNTERSET (all counters x all instances) */
        PERF_COUNTER_HEADER_ *ch4 = (PERF_COUNTER_HEADER_ *)cur;
        CHECK(ch4->dwStatus == ERROR_SUCCESS && ch4->dwType == 6 && (ch4->dwSize & 7) == 0);
        PERF_MULTI_COUNTERS_ *mc4 = (PERF_MULTI_COUNTERS_ *)(ch4 + 1);
        PERF_MULTI_INSTANCES_ *mi4 = (PERF_MULTI_INSTANCES_ *)((BYTE *)mc4 + mc4->dwSize);
        CHECK(mc4->dwCounters == 3 && mi4->dwInstances == 2);
        cur += ch4->dwSize;
        CHECK((DWORD)(cur - dbuf) == data_sz);
    }

    /* Mutate live BY_REFERENCE variable and verify PerfQueryCounterData sees the updated value */
    ref_a = 999;
    CHECK_ERR(pQData(qh, (PERF_DATA_HEADER_ *)dbuf, data_sz, &data_sz), ERROR_SUCCESS);
    {
        PERF_COUNTER_HEADER_ *ch0 = (PERF_COUNTER_HEADER_ *)(dbuf + sizeof(PERF_DATA_HEADER_));
        PERF_COUNTER_HEADER_ *ch1 = (PERF_COUNTER_HEADER_ *)((BYTE *)ch0 + ch0->dwSize);
        PERF_COUNTER_DATA_ *cd1 = (PERF_COUNTER_DATA_ *)(ch1 + 1);
        CHECK(*(ULONG *)(cd1 + 1) == 999);
    }
    free(dbuf);

    /* PerfDeleteCounters + PerfCloseQueryHandle */
    CHECK_ERR(pDelC(qh, &ci_a2.id, sizeof ci_a2), ERROR_SUCCESS);
    CHECK(ci_a2.id.Status == ERROR_SUCCESS);
    CHECK_ERR(pDelC(qh, &ci_a2.id, sizeof ci_a2), ERROR_SUCCESS);
    CHECK(ci_a2.id.Status == ERROR_NOT_FOUND);
    DWORD sz_after = 0;
    CHECK_ERR(pQInfo(qh, NULL, 0, &sz_after), ERROR_NOT_ENOUGH_MEMORY);
    CHECK(sz_after < info_sz);
    CHECK_ERR(pCloseQ(qh), ERROR_SUCCESS);
    CHECK_ERR(PerfStopProvider(live_p), ERROR_SUCCESS);
    FreeLibrary(kb);

    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("PERFLIB OK\n");
    return 0;
}
