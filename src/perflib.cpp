/*
 * Performance counter providers, version 2 (advapi32 PerfStartProviderEx & co., perflib.h): a provider
 * declares counter sets (PerfSetCounterSetInfo: a PERF_COUNTERSET_INFO followed by its PERF_COUNTER_INFOs),
 * creates instances of them (PerfCreateInstance: a PERF_COUNTERSET_INSTANCE header, the counter data block
 * at the counters' offsets, then the instance name) and keeps the values in them, directly or by reference
 * (PerfSetCounterRefValue, PerfSet/Increment/DecrementULong(Long)CounterValue). Chromium-based programs
 * (msedge.dll, WebView2) publish theirs at start-up and stop on a missing export.
 *
 * Providers, counter sets and instances live in the process, with Windows' checks and error codes; nothing
 * reads them from outside yet (Windows' consumers query them through the performance counter service,
 * which Titania's pdh does not reach). One lock for all providers: these calls are rare (set-up and
 * teardown); the values themselves are written by the program without calls.
 */
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <vector>

namespace {
constexpr ULONG ERR_INVALID_PARAMETER = 87, ERR_NOT_FOUND = 1168, ERR_ALREADY_EXISTS = 183, ERR_OUTOFMEMORY = 14,
                ERR_INVALID_HANDLE = 6;
struct PerfProviderContext { DWORD ContextSize, Reserved; void *ControlCallback, *MemAllocRoutine, *MemFreeRoutine, *pMemContext; };
struct PerfCountersetInfo { GUID CounterSetGuid, ProviderGuid; ULONG NumCounters, InstanceType; };
struct PerfCounterInfo { ULONG CounterId, Type; ULONGLONG Attrib; ULONG Size, DetailLevel; LONG Scale; ULONG Offset; };
struct PerfCountersetInstance { GUID CounterSetGuid; ULONG dwSize, InstanceId, InstanceNameOffset, InstanceNameSize; };
static_assert(sizeof(PerfCountersetInfo) == 40 && sizeof(PerfCounterInfo) == 32 && sizeof(PerfCountersetInstance) == 32, "perflib.h");
constexpr ULONG PERF_COUNTERSET_SINGLE_INSTANCE = 0, PERF_COUNTERSET_SINGLE_AGGREGATE = 4;

struct Counterset { PerfCountersetInfo info; std::vector<PerfCounterInfo> counters; ULONG data_size; };
struct Provider {
    DWORD magic;
    GUID guid;
    std::vector<Counterset *> sets;
    std::vector<PerfCountersetInstance *> instances;
};
constexpr DWORD PROVIDER_MAGIC = 0x50524656;   /* "VFRP" */
pthread_mutex_t perf_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Provider *> providers;

Provider *provider_locked(HANDLE h)
{
    for (Provider *p : providers) if (p == (Provider *)h && p->magic == PROVIDER_MAGIC) return p;
    return nullptr;
}
Counterset *set_locked(Provider *p, const GUID &g)
{
    for (Counterset *s : p->sets) if (s->info.CounterSetGuid == g) return s;
    return nullptr;
}
bool instance_locked(Provider *p, PerfCountersetInstance *i)
{
    for (PerfCountersetInstance *x : p->instances) if (x == i) return true;
    return false;
}
size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
/* the counter's storage in an instance, or NULL (unknown counter or instance); perf_lock held */
BYTE *counter_locked(Provider *p, PerfCountersetInstance *i, ULONG id, ULONG *size, ULONG *err)
{
    if (!instance_locked(p, i)) { *err = ERR_INVALID_PARAMETER; return nullptr; }
    Counterset *s = set_locked(p, i->CounterSetGuid);
    if (s) for (const PerfCounterInfo &c : s->counters)
        if (c.CounterId == id) { *size = c.Size; return (BYTE *)i + sizeof *i + c.Offset; }
    *err = ERR_NOT_FOUND;
    return nullptr;
}
}

static WINAPI ULONG tt_PerfStartProviderEx(GUID *guid, PerfProviderContext *ctx, HANDLE *out)
{
    if (!guid || !ctx || !out || ctx->ContextSize < sizeof *ctx) return ERR_INVALID_PARAMETER;
    Provider *p = new Provider();
    p->magic = PROVIDER_MAGIC;
    p->guid = *guid;
    tt::ScopedLock l(perf_lock);
    providers.push_back(p);
    *out = (HANDLE)p;
    return 0;
}
static WINAPI ULONG tt_PerfStartProvider(GUID *guid, void *callback, HANDLE *out)
{
    PerfProviderContext ctx = { sizeof ctx, 0, callback, nullptr, nullptr, nullptr };
    return tt_PerfStartProviderEx(guid, &ctx, out);
}
static WINAPI ULONG tt_PerfStopProvider(HANDLE h)
{
    tt::ScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_HANDLE;
    for (size_t i = 0; i < providers.size(); i++) if (providers[i] == p) { providers.erase(providers.begin() + i); break; }
    for (Counterset *s : p->sets) delete s;
    for (PerfCountersetInstance *i : p->instances) free(i);
    tt::kill_magic(p->magic);
    delete p;
    return 0;
}
static WINAPI ULONG tt_PerfSetCounterSetInfo(HANDLE h, PerfCountersetInfo *tmpl, ULONG size)
{
    if (!tmpl || size < sizeof *tmpl) return ERR_INVALID_PARAMETER;
    if (tmpl->NumCounters > (0xFFFFFFFFu - sizeof *tmpl) / sizeof(PerfCounterInfo) ||
        size < sizeof *tmpl + tmpl->NumCounters * sizeof(PerfCounterInfo)) return ERR_INVALID_PARAMETER;
    const PerfCounterInfo *c = (const PerfCounterInfo *)(tmpl + 1);
    ULONG data = 0;
    for (ULONG i = 0; i < tmpl->NumCounters; i++) {
        if (c[i].Offset > 0x100000 || c[i].Size > 0x100000) return ERR_INVALID_PARAMETER;   /* a counter beyond any real data block */
        data = c[i].Offset + c[i].Size > data ? c[i].Offset + c[i].Size : data;
    }
    tt::ScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_PARAMETER;
    if (set_locked(p, tmpl->CounterSetGuid)) return ERR_ALREADY_EXISTS;
    Counterset *s = new Counterset();
    s->info = *tmpl;
    s->counters.assign(c, c + tmpl->NumCounters);
    s->data_size = (data + 7) & ~7u;
    p->sets.push_back(s);
    return 0;
}
static WINAPI PerfCountersetInstance *tt_PerfCreateInstance(HANDLE h, const GUID *set, const WCHAR *name, ULONG id)
{
    if (!h || !set || !name) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    Counterset *s = set_locked(p, *set);
    if (!s) { tt_set_last_error(ERR_NOT_FOUND); return nullptr; }
    size_t nl = wlen(name);
    bool single = s->info.InstanceType == PERF_COUNTERSET_SINGLE_INSTANCE || s->info.InstanceType == PERF_COUNTERSET_SINGLE_AGGREGATE;
    for (PerfCountersetInstance *x : p->instances) {
        if (!(x->CounterSetGuid == *set)) continue;
        /* a single-instance set has one instance; the others one per name and id */
        const WCHAR *xn = (const WCHAR *)((BYTE *)x + x->InstanceNameOffset);
        if (single || (x->InstanceId == id && x->InstanceNameSize == (nl + 1) * 2 && !memcmp(xn, name, nl * 2))) {
            tt_set_last_error(ERR_ALREADY_EXISTS);
            return nullptr;
        }
    }
    if (nl > 0x10000) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    size_t name_size = ((nl + 1) * 2 + 7) & ~(size_t)7;
    size_t total = sizeof(PerfCountersetInstance) + s->data_size + name_size;
    PerfCountersetInstance *i = (PerfCountersetInstance *)calloc(1, total);
    if (!i) { tt_set_last_error(ERR_OUTOFMEMORY); return nullptr; }
    i->CounterSetGuid = *set;
    i->dwSize = (ULONG)total;
    i->InstanceId = id;
    i->InstanceNameOffset = (ULONG)(sizeof *i + s->data_size);
    i->InstanceNameSize = (ULONG)((nl + 1) * 2);
    memcpy((BYTE *)i + i->InstanceNameOffset, name, (nl + 1) * 2);
    p->instances.push_back(i);
    return i;
}
static WINAPI ULONG tt_PerfDeleteInstance(HANDLE h, PerfCountersetInstance *inst)
{
    if (!h || !inst) return ERR_INVALID_PARAMETER;
    tt::ScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_PARAMETER;
    for (size_t k = 0; k < p->instances.size(); k++)
        if (p->instances[k] == inst) { p->instances.erase(p->instances.begin() + k); free(inst); return 0; }
    return ERR_NOT_FOUND;
}
static WINAPI PerfCountersetInstance *tt_PerfQueryInstance(HANDLE h, const GUID *set, const WCHAR *name, ULONG id)
{
    if (!h || !set || !name) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    size_t nl = wlen(name);
    for (PerfCountersetInstance *x : p->instances)
        if (x->CounterSetGuid == *set && x->InstanceId == id && x->InstanceNameSize == (nl + 1) * 2 &&
            !memcmp((BYTE *)x + x->InstanceNameOffset, name, nl * 2)) return x;
    tt_set_last_error(ERR_NOT_FOUND);
    return nullptr;
}
/* the counter's slot holds the address of the program's value (PERF_ATTRIB_BY_REFERENCE counters) */
static WINAPI ULONG tt_PerfSetCounterRefValue(HANDLE h, PerfCountersetInstance *inst, ULONG id, void *addr)
{
    if (!h || !inst) return ERR_INVALID_PARAMETER;
    tt::ScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_PARAMETER;
    ULONG size = 0, err = 0;
    BYTE *c = counter_locked(p, inst, id, &size, &err);
    if (!c) return err;
    /* review 79 F7: the address fits the counter's slot only when it is pointer-sized at least (a 4-byte last
     * counter of a 64-bit program would run into the instance name) */
    if (size < sizeof addr) return ERR_INVALID_PARAMETER;
    memcpy(c, &addr, sizeof addr);
    return 0;
}
namespace {
/* op: 0 set, 1 add, 2 subtract; n: 4 or 8 bytes */
ULONG counter_value(HANDLE h, PerfCountersetInstance *inst, ULONG id, ULONGLONG v, int op, ULONG n)
{
    if (!h || !inst) return ERR_INVALID_PARAMETER;
    tt::ScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_PARAMETER;
    ULONG size = 0, err = 0;
    BYTE *c = counter_locked(p, inst, id, &size, &err);
    if (!c) return err;
    if (size != n) return ERR_INVALID_PARAMETER;   /* a 32-bit setter on a 64-bit counter or the other way round */
    if (n == 4) { ULONG x; memcpy(&x, c, 4); x = op == 0 ? (ULONG)v : op == 1 ? x + (ULONG)v : x - (ULONG)v; memcpy(c, &x, 4); }
    else { ULONGLONG x; memcpy(&x, c, 8); x = op == 0 ? v : op == 1 ? x + v : x - v; memcpy(c, &x, 8); }
    return 0;
}
}
static WINAPI ULONG tt_PerfSetULongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONG v) { return counter_value(h, i, id, v, 0, 4); }
static WINAPI ULONG tt_PerfSetULongLongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONGLONG v) { return counter_value(h, i, id, v, 0, 8); }
static WINAPI ULONG tt_PerfIncrementULongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONG v) { return counter_value(h, i, id, v, 1, 4); }
static WINAPI ULONG tt_PerfIncrementULongLongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONGLONG v) { return counter_value(h, i, id, v, 1, 8); }
static WINAPI ULONG tt_PerfDecrementULongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONG v) { return counter_value(h, i, id, v, 2, 4); }
static WINAPI ULONG tt_PerfDecrementULongLongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONGLONG v) { return counter_value(h, i, id, v, 2, 8); }

TT_EXPORTS("advapi32", perflib,
    TT_X(PerfStartProviderEx), TT_X(PerfStartProvider), TT_X(PerfStopProvider), TT_X(PerfSetCounterSetInfo), TT_X(PerfCreateInstance),
    TT_X(PerfDeleteInstance), TT_X(PerfQueryInstance), TT_X(PerfSetCounterRefValue), TT_X(PerfSetULongCounterValue),
    TT_X(PerfSetULongLongCounterValue), TT_X(PerfIncrementULongCounterValue), TT_X(PerfIncrementULongLongCounterValue),
    TT_X(PerfDecrementULongCounterValue), TT_X(PerfDecrementULongLongCounterValue))
