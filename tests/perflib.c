/* Performance counter providers v2 (advapi32, perflib.h): PerfStartProviderEx/PerfStartProvider/PerfStopProvider,
 * PerfSetCounterSetInfo, PerfCreateInstance/PerfQueryInstance/PerfDeleteInstance, PerfSetCounterRefValue and the
 * value setters. Chromium-based programs (msedge.dll of WebView2) register theirs at start-up and stopped on the
 * missing exports (a delay-load breakpoint). Prints PERFLIB OK. */
#include <stdio.h>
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
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("PERFLIB OK\n");
    return 0;
}
