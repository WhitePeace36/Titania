/*
 * Performance counter providers and consumers, version 2 (advapi32 + kernelbase, perflib.h):
 * - Provider API: PerfStartProvider(Ex)/PerfStopProvider, PerfSetCounterSetInfo, PerfCreate/Query/DeleteInstance,
 *   PerfSetCounterRefValue, PerfSet/Increment/DecrementULong(Long)CounterValue.
 * - Consumer / Query API: PerfOpenQueryHandle/PerfCloseQueryHandle, PerfAddCounters/PerfDeleteCounters,
 *   PerfQueryCounterInfo, PerfQueryCounterData (reading LIVE counter values directly from registered providers,
 *   including PERF_ATTRIB_BY_REFERENCE pointers), PerfEnumerateCounterSet, PerfEnumerateCounterSetInstances,
 *   PerfQueryCounterSetRegistrationInfo.
 *
 * One lock (perf_lock) protects the provider and query registries. All binary consumer blocks are 8-byte aligned
 * per Windows perflib.h.
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/clock_sync.h"
#include "util/filetime.h"
#include "util/guid.h"
#include "util/guid_hash.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "fingerprint.h"
#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <time.h>
#include <unordered_map>
#include <vector>
#include <new>

namespace {

constexpr ULONG ERR_INVALID_HANDLE = 6;
constexpr ULONG ERR_NOT_ENOUGH_MEMORY = 8;
constexpr ULONG ERR_OUTOFMEMORY = 14;
constexpr ULONG ERR_INVALID_PARAMETER = 87;
constexpr ULONG ERR_INVALID_NAME = 123;
constexpr ULONG ERR_ALREADY_EXISTS = 183;
constexpr ULONG ERR_NOACCESS = 998;
constexpr ULONG ERR_NOT_FOUND = 1168;
constexpr ULONG ERR_RPC_SERVER_UNAVAILABLE = 1722;
constexpr ULONG ERR_WMI_GUID_NOT_FOUND = 4200;
constexpr ULONG ERR_WMI_INSTANCE_NOT_FOUND = 4201;
constexpr ULONG ERR_WMI_ITEMID_NOT_FOUND = 4202;

/* ------------------------------------------------------------------ Windows ABI structs (perflib.h) */

struct PerfProviderContext {
    DWORD ContextSize, Reserved;
    void *ControlCallback, *MemAllocRoutine, *MemFreeRoutine, *pMemContext;
};
struct PerfCountersetInfo {
    GUID CounterSetGuid, ProviderGuid;
    ULONG NumCounters, InstanceType;
};
struct PerfCounterInfo {
    ULONG CounterId, Type;
    alignas(8) ULONGLONG Attrib;
    ULONG Size, DetailLevel;
    LONG Scale;
    ULONG Offset;
};
struct PerfCountersetInstance {
    GUID CounterSetGuid;
    ULONG dwSize, InstanceId, InstanceNameOffset, InstanceNameSize;
};
struct PerfCounterIdentifier {
    GUID CounterSetGuid;
    ULONG Status;
    ULONG Size;
    ULONG CounterId;
    ULONG InstanceId;
    ULONG Index;
    ULONG Reserved;
};
struct PerfSystemTime {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
};
struct PerfDataHeader {
    ULONG dwTotalSize;
    ULONG dwNumCounters;
    alignas(8) LONGLONG PerfTimeStamp;
    alignas(8) LONGLONG PerfTime100NSec;
    alignas(8) LONGLONG PerfFreq;
    PerfSystemTime SystemTime;
};
struct PerfCounterHeader {
    ULONG dwStatus;
    ULONG dwType;
    ULONG dwSize;
    ULONG Reserved;
};
struct PerfCounterData {
    ULONG dwDataSize;
    ULONG dwSize;
};
struct PerfMultiCounters {
    ULONG dwSize;
    ULONG dwCounters;
};
struct PerfMultiInstances {
    ULONG dwTotalSize;
    ULONG dwInstances;
};
struct PerfInstanceHeader {
    ULONG Size;
    ULONG InstanceId;
};
struct PerfCountersetRegInfo {
    GUID CounterSetGuid;
    ULONG CounterSetType;
    ULONG DetailLevel;
    ULONG NumCounters;
    ULONG InstanceType;
};
struct PerfCounterRegInfo {
    ULONG CounterId;
    ULONG Type;
    alignas(8) ULONGLONG Attrib;
    ULONG DetailLevel;
    LONG DefaultScale;
    ULONG BaseCounterId;
    ULONG PerfTimeId;
    ULONG PerfFreqId;
    ULONG MultiId;
    ULONG AggregateFunc;
    ULONG Reserved;
};
struct PerfStringBufferHeader {
    DWORD dwSize;
    DWORD dwCounters;
};
struct PerfStringCounterHeader {
    DWORD dwCounterId;
    DWORD dwOffset;
};

static_assert(sizeof(PerfCountersetInfo) == 40, "PERF_COUNTERSET_INFO");
static_assert(sizeof(PerfCounterInfo) == 32 && offsetof(PerfCounterInfo, Attrib) == 8, "PERF_COUNTER_INFO");
static_assert(sizeof(PerfCountersetInstance) == 32, "PERF_COUNTERSET_INSTANCE");
static_assert(sizeof(PerfCounterIdentifier) == 40, "PERF_COUNTER_IDENTIFIER");
static_assert(sizeof(PerfDataHeader) == 48 && alignof(PerfDataHeader) == 8 &&
              offsetof(PerfDataHeader, PerfTimeStamp) == 8 && offsetof(PerfDataHeader, SystemTime) == 32, "PERF_DATA_HEADER");
static_assert(sizeof(PerfCounterHeader) == 16, "PERF_COUNTER_HEADER");
static_assert(sizeof(PerfCounterData) == 8, "PERF_COUNTER_DATA");
static_assert(sizeof(PerfMultiCounters) == 8, "PERF_MULTI_COUNTERS");
static_assert(sizeof(PerfMultiInstances) == 8, "PERF_MULTI_INSTANCES");
static_assert(sizeof(PerfInstanceHeader) == 8, "PERF_INSTANCE_HEADER");
static_assert(sizeof(PerfCountersetRegInfo) == 32, "PERF_COUNTERSET_REG_INFO");
static_assert(sizeof(PerfCounterRegInfo) == 48 && alignof(PerfCounterRegInfo) == 8 &&
              offsetof(PerfCounterRegInfo, Attrib) == 8 &&
              offsetof(PerfCounterRegInfo, DetailLevel) == 16 &&
              offsetof(PerfCounterRegInfo, DefaultScale) == 20 &&
              offsetof(PerfCounterRegInfo, BaseCounterId) == 24 &&
              offsetof(PerfCounterRegInfo, Reserved) == 44, "PERF_COUNTER_REG_INFO");
static_assert(sizeof(PerfStringBufferHeader) == 8 && sizeof(PerfStringCounterHeader) == 8, "PERF_STRING_*_HEADER");

constexpr ULONG PERF_COUNTERSET_SINGLE_INSTANCE = 0;
constexpr ULONG PERF_COUNTERSET_FLAG_MULTIPLE = 2;
constexpr ULONG PERF_COUNTERSET_SINGLE_AGGREGATE = 4;
constexpr ULONGLONG PERF_ATTRIB_BY_REFERENCE = 0x1;
constexpr ULONG PERF_SIZE_MASK = 0x00000300;
constexpr ULONG PERF_SIZE_LARGE = 0x00000100;
constexpr ULONG PERF_WILDCARD_COUNTER = 0xFFFFFFFFu;
constexpr ULONG PERF_WILDCARD_INST_ID = 0xFFFFFFFFu;

constexpr ULONG PERF_TYPE_ERROR_RETURN = 0;
constexpr ULONG PERF_TYPE_SINGLE_COUNTER = 1;
constexpr ULONG PERF_TYPE_MULTIPLE_COUNTERS = 2;
constexpr ULONG PERF_TYPE_MULTIPLE_INSTANCES = 4;
constexpr ULONG PERF_TYPE_COUNTERSET = 6;

constexpr ULONG PERF_REG_COUNTERSET_STRUCT = 1;
constexpr ULONG PERF_REG_COUNTER_STRUCT = 2;
constexpr ULONG PERF_REG_COUNTERSET_NAME_STRING = 3;
constexpr ULONG PERF_REG_COUNTERSET_HELP_STRING = 4;
constexpr ULONG PERF_REG_COUNTER_NAME_STRINGS = 5;
constexpr ULONG PERF_REG_COUNTER_HELP_STRINGS = 6;
constexpr ULONG PERF_REG_PROVIDER_NAME = 7;
constexpr ULONG PERF_REG_PROVIDER_GUID = 8;
constexpr ULONG PERF_REG_COUNTERSET_ENGLISH_NAME = 9;
constexpr ULONG PERF_REG_COUNTER_ENGLISH_NAMES = 10;

/* ------------------------------------------------------------------ internal state */

struct InstKeyView {
    GUID set_guid;
    ULONG instance_id;
    const char16_t *name_ptr;
    size_t name_len;
    bool operator==(const InstKeyView &o) const noexcept {
        return instance_id == o.instance_id && name_len == o.name_len && set_guid == o.set_guid &&
               (!name_len || memcmp(name_ptr, o.name_ptr, name_len * sizeof(char16_t)) == 0);
    }
};
struct InstKeyViewHash {
    size_t operator()(const InstKeyView &k) const noexcept {
        size_t h = tt::GuidHash{}(k.set_guid);
        h ^= (size_t)k.instance_id * 0x9E3779B1u + 0x9E3779B9u + (h << 6) + (h >> 2);
        /* FNV-1a over UTF-16 code units */
        uint64_t sh = 14695981039346656037ULL;
        for (size_t i = 0; i < k.name_len; i++) {
            sh ^= (uint16_t)k.name_ptr[i];
            sh *= 1099511628211ULL;
        }
        h ^= (size_t)(sh ^ (sh >> 32)) + 0x9E3779B9u + (h << 6) + (h >> 2);
        return h;
    }
};
struct Counterset {
    PerfCountersetInfo info;
    std::vector<PerfCounterInfo> counters;
    ULONG data_size;
};
struct InstEntry {
    PerfCountersetInstance *inst;
    GUID set_guid;
    ULONG instance_id;
    ULONG data_size;
    size_t vec_idx;
    std::u16string name;   /* canonical name without trailing NUL */
};
struct Provider {
    DWORD magic;
    GUID guid;
    std::vector<Counterset *> sets;
    std::unordered_map<GUID, Counterset *, tt::GuidHash> sets_by_guid;
    std::vector<InstEntry *> instances;
    std::unordered_map<PerfCountersetInstance *, InstEntry *> inst_by_ptr;
    std::unordered_map<InstKeyView, InstEntry *, InstKeyViewHash> inst_by_key;
    std::unordered_map<GUID, size_t, tt::GuidHash> inst_count_by_set;
};
struct QueryItem {
    GUID set_guid;
    ULONG counter_id;
    ULONG instance_id;
    std::u16string instance_name;
    ULONG index;
};
struct Query {
    DWORD magic;
    std::vector<QueryItem> items;
};

constexpr DWORD PROVIDER_MAGIC = 0x50524656;   /* "VFRP" */
constexpr DWORD QUERY_MAGIC = 0x50524651;      /* "QFRP" */

pthread_mutex_t perf_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Provider *> providers;
std::vector<Query *> queries;

static inline size_t align8(size_t n) { return (n + 7u) & ~(size_t)7u; }


static bool u16_ieq(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }

static std::u16string guid_to_u16(const GUID &g)
{
    return tt_guid_format_w(g, true, true);
}

static ULONG check_local_machine(const WCHAR *machine)
{
    if (!machine) return ERROR_SUCCESS;
    std::u16string wm;
    bool oom = false;
    if (!tt_peek_guest_wstr(machine, wm, false, &oom))
        return oom ? ERR_NOT_ENOUGH_MEMORY : ERR_NOACCESS;
    if (wm.empty()) return ERROR_SUCCESS;
    std::string s;
    if (!tt_u16_to_utf8(wm, s)) return ERR_NOT_ENOUGH_MEMORY;
    size_t pos = 0;
    if (s.size() >= 2 && s[0] == '\\' && s[1] == '\\') pos = 2;
    const char *host = s.c_str() + pos;
    if (!*host) return ERR_INVALID_NAME;
    for (const char *p = host; *p; p++) {
        if (*p == '\\' || *p == '/' || isspace((unsigned char)*p)) return ERR_INVALID_NAME;
    }
    std::string local = tt_fp::computer_name();
    if (!strcasecmp(host, local.c_str()) || !strcasecmp(host, "localhost") ||
        !strcmp(host, ".") || !strcmp(host, "127.0.0.1"))
        return ERROR_SUCCESS;
    return ERR_RPC_SERVER_UNAVAILABLE;
}

Provider *provider_locked(HANDLE h)
{
    for (Provider *p : providers) if (p == (Provider *)h && p->magic == PROVIDER_MAGIC) return p;
    return nullptr;
}
Query *query_locked(HANDLE h)
{
    for (Query *q : queries) if (q == (Query *)h && q->magic == QUERY_MAGIC) return q;
    return nullptr;
}
Counterset *set_locked(Provider *p, const GUID &g)
{
    auto it = p->sets_by_guid.find(g);
    return it != p->sets_by_guid.end() ? it->second : nullptr;
}
Counterset *find_any_set_locked(const GUID &g)
{
    for (Provider *p : providers) {
        if (Counterset *s = set_locked(p, g)) return s;
    }
    return nullptr;
}
const InstEntry *instance_locked(Provider *p, PerfCountersetInstance *i)
{
    auto it = p->inst_by_ptr.find(i);
    return it != p->inst_by_ptr.end() ? it->second : nullptr;
}
/* the counter's storage in an instance, or NULL (unknown counter or instance); perf_lock held */
BYTE *counter_locked(Provider *p, PerfCountersetInstance *i, ULONG id, ULONG *size, bool *by_ref, ULONG *err)
{
    const InstEntry *ie = instance_locked(p, i);
    if (!ie) { *err = ERR_INVALID_PARAMETER; return nullptr; }
    Counterset *s = set_locked(p, ie->set_guid);
    if (s) for (const PerfCounterInfo &c : s->counters)
        if (c.CounterId == id) { *size = c.Size; *by_ref = c.Attrib & PERF_ATTRIB_BY_REFERENCE; return (BYTE *)i + sizeof *i + c.Offset; }
    *err = ERR_NOT_FOUND;
    return nullptr;
}

static void append_bytes(std::vector<BYTE> &out, const void *src, size_t n)
{
    if (!n) return;
    size_t pos = out.size();
    out.resize(pos + n);
    memcpy(out.data() + pos, src, n);
}
static void pad_to_8(std::vector<BYTE> &out)
{
    size_t aligned = align8(out.size());
    if (aligned > out.size()) out.resize(aligned, 0);
}

static void append_instance_header(std::vector<BYTE> &out, const InstEntry &ie)
{
    size_t name_bytes = (ie.name.size() + 1) * sizeof(WCHAR);
    ULONG sz = (ULONG)align8(sizeof(PerfInstanceHeader) + name_bytes);
    PerfInstanceHeader ih = { sz, ie.instance_id };
    append_bytes(out, &ih, sizeof ih);
    append_bytes(out, ie.name.c_str(), name_bytes);
    pad_to_8(out);
}

struct PendingRefRead {
    size_t out_off;
    const void *ref;
    ULONG len;
};

static const PerfCounterInfo *find_counter_in_set(const Counterset *cs, ULONG counter_id)
{
    if (!cs) return nullptr;
    for (const PerfCounterInfo &c : cs->counters)
        if (c.CounterId == counter_id) return &c;
    return nullptr;
}

static void append_zero_counter_data(std::vector<BYTE> &out, const PerfCounterInfo &c)
{
    ULONG val_len = (c.Attrib & PERF_ATTRIB_BY_REFERENCE)
                        ? (((c.Type & PERF_SIZE_MASK) == PERF_SIZE_LARGE) ? 8u : 4u)
                        : (c.Size <= 8 ? c.Size : 8u);
    BYTE val[8] = {};
    ULONG block_sz = (ULONG)align8(sizeof(PerfCounterData) + val_len);
    PerfCounterData cd = { val_len, block_sz };
    append_bytes(out, &cd, sizeof cd);
    append_bytes(out, val, val_len);
    pad_to_8(out);
}

static void append_counter_data(std::vector<BYTE> &out, std::vector<PendingRefRead> &ref_reads,
                                const PerfCountersetInstance *inst, ULONG inst_data_size, const PerfCounterInfo &c)
{
    BYTE val[8] = {};
    ULONG val_len = 0;
    const void *pending_ref = nullptr;
    if (c.Attrib & PERF_ATTRIB_BY_REFERENCE) {
        val_len = ((c.Type & PERF_SIZE_MASK) == PERF_SIZE_LARGE) ? 8u : 4u;
        if (c.Size >= sizeof(void *) && c.Offset <= inst_data_size &&
            sizeof(void *) <= inst_data_size - c.Offset) {
            const BYTE *slot = (const BYTE *)inst + sizeof(PerfCountersetInstance) + c.Offset;
            void *ref = nullptr;
            if (tt_peek_copy(&ref, slot, sizeof ref))
                pending_ref = ref;
        }
    } else {
        val_len = c.Size <= 8 ? c.Size : 8u;
        if (val_len && c.Offset <= inst_data_size && val_len <= inst_data_size - c.Offset) {
            const BYTE *slot = (const BYTE *)inst + sizeof(PerfCountersetInstance) + c.Offset;
            tt_peek_copy(val, slot, val_len);
        }
    }
    ULONG block_sz = (ULONG)align8(sizeof(PerfCounterData) + val_len);
    PerfCounterData cd = { val_len, block_sz };
    append_bytes(out, &cd, sizeof cd);
    size_t val_off = out.size();
    append_bytes(out, val, val_len);
    if (pending_ref) ref_reads.push_back({ val_off, pending_ref, val_len });
    pad_to_8(out);
}

static void append_multi_counters(std::vector<BYTE> &out, const std::vector<PerfCounterInfo> &counters)
{
    ULONG n = (ULONG)counters.size();
    ULONG sz = (ULONG)align8(sizeof(PerfMultiCounters) + n * sizeof(ULONG));
    PerfMultiCounters mc = { sz, n };
    append_bytes(out, &mc, sizeof mc);
    for (const PerfCounterInfo &c : counters) append_bytes(out, &c.CounterId, sizeof(ULONG));
    pad_to_8(out);
}

static std::u16string_view ident_name_view(const BYTE *entry_ptr, ULONG entry_size)
{
    if (entry_size <= sizeof(PerfCounterIdentifier)) return {};
    size_t max_w = (entry_size - sizeof(PerfCounterIdentifier)) / sizeof(WCHAR);
    const char16_t *p = reinterpret_cast<const char16_t *>(entry_ptr + sizeof(PerfCounterIdentifier));
    size_t len = 0;
    while (len < max_w && p[len]) len++;
    return std::u16string_view(p, len);
}

static bool extract_ident_name(const BYTE *entry_ptr, ULONG entry_size, std::u16string &out)
{
    out.clear();
    if (entry_size <= sizeof(PerfCounterIdentifier)) return true;
    size_t max_w = (entry_size - sizeof(PerfCounterIdentifier)) / sizeof(WCHAR);
    const BYTE *p = entry_ptr + sizeof(PerfCounterIdentifier);
    size_t len = 0;
    while (len < max_w) {
        char16_t ch = 0;
        memcpy(&ch, p + len * sizeof(WCHAR), sizeof ch);
        if (!ch) break;
        len++;
    }
    if (!len) return true;
    if (!tt::try_str_reserve(out, len)) return false;
    out.resize(len);
    memcpy(&out[0], p, len * sizeof(WCHAR));
    return true;
}

static bool validate_ident_buffer(const BYTE *buf, DWORD cb)
{
    if (!buf || cb < sizeof(PerfCounterIdentifier)) return false;
    DWORD off = 0;
    while (off < cb) {
        if (cb - off < sizeof(PerfCounterIdentifier)) return false;
        PerfCounterIdentifier id;
        memcpy(&id, buf + off, sizeof id);
        if (id.Size < sizeof(PerfCounterIdentifier) || (id.Size & 7u) != 0 || id.Size > cb - off) return false;
        off += id.Size;
    }
    return true;
}

static void fill_perf_timestamps(PerfDataHeader &hdr)
{
    hdr.PerfTimeStamp = (LONGLONG)tt_qpc_fast_100ns();
    hdr.PerfFreq = 10000000LL;
    uint64_t ft = tt_kuser_system_time();
    hdr.PerfTime100NSec = (LONGLONG)ft;
    int64_t sec = tt_ft100_to_unix_sec(ft);
    int64_t days = sec >= 0 ? sec / 86400LL : (sec - 86399LL) / 86400LL;
    int64_t rem = sec - days * 86400LL;
    int64_t y = 0;
    int m = 0, d = 0;
    tt_civil_from_days(days, &y, &m, &d);
    hdr.SystemTime.wYear = (WORD)y;
    hdr.SystemTime.wMonth = (WORD)m;
    hdr.SystemTime.wDayOfWeek = (WORD)(((days % 7) + 11) % 7); /* 1970-01-01 = Thursday (4) */
    hdr.SystemTime.wDay = (WORD)d;
    hdr.SystemTime.wHour = (WORD)(rem / 3600);
    hdr.SystemTime.wMinute = (WORD)((rem % 3600) / 60);
    hdr.SystemTime.wSecond = (WORD)(rem % 60);
    hdr.SystemTime.wMilliseconds = (WORD)((ft % (uint64_t)TT_FT_TICKS_PER_SEC) / 10000ULL);
}

} /* anonymous namespace */

/* ------------------------------------------------------------------ Provider APIs */

static WINAPI ULONG tt_PerfStartProviderEx(GUID *guid, PerfProviderContext *ctx, HANDLE *out)
{
    if (!guid || !ctx || !out) return ERR_INVALID_PARAMETER;
    GUID g{};
    PerfProviderContext c{};
    HANDLE null_h = nullptr;
    if (!tt_probe_peek_copy(&g, guid, sizeof g) || !tt_probe_peek_copy(&c, ctx, sizeof c) || !tt_probe_poke_copy(out, &null_h, sizeof null_h))
        return 998 /* ERROR_NOACCESS */;
    if (c.ContextSize < sizeof c) return ERR_INVALID_PARAMETER;
    Provider *p = new (std::nothrow) Provider();
    if (!p) return ERR_OUTOFMEMORY;
    p->magic = PROVIDER_MAGIC;
    p->guid = g;
    {
        tt::SysvScopedLock l(perf_lock);
        if (!tt::try_vec_grow(providers, providers.size() + 1)) {
            l.unlock();
            tt::kill_magic(p->magic);
            delete p;
            return ERR_OUTOFMEMORY;
        }
        providers.push_back(p);
    }
    HANDLE hp = (HANDLE)p;
    if (!tt_probe_poke_copy(out, &hp, sizeof hp)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(perf_lock);
            for (size_t i = 0; i < providers.size(); i++) {
                if (providers[i] == p) {
                    providers.erase(providers.begin() + i);
                    owned = true;
                    break;
                }
            }
        }
        if (owned) {
            tt::kill_magic(p->magic);
            delete p;
        }
        return 998 /* ERROR_NOACCESS */;
    }
    return 0;
}
static WINAPI ULONG tt_PerfStartProvider(GUID *guid, void *callback, HANDLE *out)
{
    PerfProviderContext ctx = { sizeof ctx, 0, callback, nullptr, nullptr, nullptr };
    return tt_PerfStartProviderEx(guid, &ctx, out);
}
static WINAPI ULONG tt_PerfStopProvider(HANDLE h)
{
    if (!h) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_HANDLE;
    for (size_t i = 0; i < providers.size(); i++) if (providers[i] == p) { providers.erase(providers.begin() + i); break; }
    p->inst_by_key.clear();
    p->inst_by_ptr.clear();
    p->inst_count_by_set.clear();
    p->sets_by_guid.clear();
    for (Counterset *s : p->sets) delete s;
    for (InstEntry *ie : p->instances) { tt_heap_free(ie->inst); delete ie; }
    tt::kill_magic(p->magic);
    delete p;
    return 0;
}
static WINAPI ULONG tt_PerfSetCounterSetInfo(HANDLE h, PerfCountersetInfo *tmpl, ULONG size)
{
    if (!tmpl || size < sizeof *tmpl) return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(tmpl, sizeof *tmpl)) return ERR_NOACCESS;
    PerfCountersetInfo hdr;
    if (!tt_peek_copy(&hdr, tmpl, sizeof hdr)) return ERR_NOACCESS;
    uint64_t need = (uint64_t)sizeof(PerfCountersetInfo) + (uint64_t)hdr.NumCounters * sizeof(PerfCounterInfo);
    if (hdr.NumCounters == 0 || need > (uint64_t)size || need > SIZE_MAX)
        return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(tmpl, (size_t)need)) return ERR_NOACCESS;
    const BYTE *c_bytes = (const BYTE *)tmpl + sizeof(PerfCountersetInfo);
    size_t parsed_bytes = (size_t)hdr.NumCounters * sizeof(PerfCounterInfo);
    if (!tt::try_alloc_probe(parsed_bytes)) return ERR_OUTOFMEMORY;
    std::vector<PerfCounterInfo> parsed;
    parsed.reserve(hdr.NumCounters);
    parsed.resize(hdr.NumCounters);
    if (!tt_peek_copy(parsed.data(), c_bytes, parsed_bytes))
        return ERR_NOACCESS;
    for (ULONG i = 0; i < hdr.NumCounters; i++) {
        /* an instance has one 8-byte slot per counter in the template's order, whatever Offset and Size say (Windows) */
        bool wide = (parsed[i].Attrib & PERF_ATTRIB_BY_REFERENCE) || (parsed[i].Type & PERF_SIZE_MASK) == PERF_SIZE_LARGE;
        parsed[i].Size = wide ? 8 : 4;
        parsed[i].Offset = i * 8;
    }
    tt::SysvScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_PARAMETER;
    if (set_locked(p, hdr.CounterSetGuid)) return ERR_ALREADY_EXISTS;
    if (!tt::try_vec_grow(p->sets, p->sets.size() + 1)) return ERR_OUTOFMEMORY;
    Counterset *s = new (std::nothrow) Counterset();
    if (!s) return ERR_OUTOFMEMORY;
    if (!tt::try_hash_insert_probe(p->sets_by_guid)) {
        delete s;
        return ERR_OUTOFMEMORY;
    }
    s->info = hdr;
    s->counters = std::move(parsed);
    s->data_size = hdr.NumCounters * 8;
    p->sets.push_back(s);
    p->sets_by_guid.emplace(hdr.CounterSetGuid, s);
    return 0;
}
static WINAPI PerfCountersetInstance *tt_PerfCreateInstance(HANDLE h, const GUID *set, const WCHAR *name, ULONG id)
{
    if (!h || !set || !name) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    GUID set_g;
    if (!tt_probe_read_guid(set, &set_g)) { tt_set_last_error(ERR_NOACCESS); return nullptr; }
    std::u16string name_copy;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, name_copy, false, &oom)) {
        tt_set_last_error(oom ? ERR_OUTOFMEMORY : ERR_NOACCESS);
        return nullptr;
    }
    const size_t nl = name_copy.size();
    tt::SysvScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    Counterset *s = set_locked(p, set_g);
    if (!s) { tt_set_last_error(ERR_NOT_FOUND); return nullptr; }
    bool single = s->info.InstanceType == PERF_COUNTERSET_SINGLE_INSTANCE || s->info.InstanceType == PERF_COUNTERSET_SINGLE_AGGREGATE;
    if (single) {
        if (p->inst_count_by_set.find(set_g) != p->inst_count_by_set.end()) {
            tt_set_last_error(ERR_ALREADY_EXISTS);
            return nullptr;
        }
    } else {
        InstKeyView kv = { set_g, id, name_copy.data(), nl };
        if (p->inst_by_key.find(kv) != p->inst_by_key.end()) {
            tt_set_last_error(ERR_ALREADY_EXISTS);
            return nullptr;
        }
    }
    size_t name_chars = 0, name_bytes = 0, name_pad = 0, name_size = 0, tmp_sz = 0, total = 0;
    if (!tt::checked_add(nl, (size_t)1, &name_chars) ||
        !tt::checked_mul(name_chars, sizeof(WCHAR), &name_bytes) ||
        !tt::checked_add(name_bytes, (size_t)7, &name_pad)) {
        tt_set_last_error(ERR_OUTOFMEMORY);
        return nullptr;
    }
    name_size = name_pad & ~(size_t)7;
    if (!tt::checked_add(sizeof(PerfCountersetInstance), (size_t)s->data_size, &tmp_sz) ||
        !tt::checked_add(tmp_sz, name_size, &total) || total > UINT32_MAX) {
        tt_set_last_error(ERR_OUTOFMEMORY);
        return nullptr;
    }
    if (!tt::try_vec_grow(p->instances, p->instances.size() + 1)) {
        tt_set_last_error(ERR_OUTOFMEMORY);
        return nullptr;
    }
    InstEntry *ie = new (std::nothrow) InstEntry();
    if (!ie) { tt_set_last_error(ERR_OUTOFMEMORY); return nullptr; }
    PerfCountersetInstance *i = (PerfCountersetInstance *)tt_heap_alloc(total, true);
    if (!i) { delete ie; tt_set_last_error(ERR_OUTOFMEMORY); return nullptr; }
    size_t m1 = 0, m2 = 0, m3 = 0, map_need = 0;
    bool need_cnt = p->inst_count_by_set.find(set_g) == p->inst_count_by_set.end();
    if (!tt::hash_insert_probe_bytes(p->inst_by_ptr, &m1) ||
        !tt::hash_insert_probe_bytes(p->inst_by_key, &m2) ||
        (need_cnt && !tt::hash_insert_probe_bytes(p->inst_count_by_set, &m3)) ||
        !tt::checked_add(m1, m2, &map_need) ||
        !tt::checked_add(map_need, m3, &map_need) ||
        !tt::try_alloc_probe(map_need)) {
        tt_heap_free(i);
        delete ie;
        tt_set_last_error(ERR_OUTOFMEMORY);
        return nullptr;
    }
    i->CounterSetGuid = set_g;
    i->dwSize = (ULONG)total;
    i->InstanceId = id;
    i->InstanceNameOffset = (ULONG)(sizeof *i + s->data_size);
    i->InstanceNameSize = (ULONG)name_bytes;
    memcpy((BYTE *)i + i->InstanceNameOffset, name_copy.c_str(), name_bytes);
    ie->inst = i;
    ie->set_guid = set_g;
    ie->instance_id = id;
    ie->data_size = s->data_size;
    ie->vec_idx = p->instances.size();
    ie->name = std::move(name_copy);
    p->instances.push_back(ie);
    p->inst_by_ptr.emplace(i, ie);
    p->inst_by_key.emplace(InstKeyView{ set_g, id, ie->name.data(), ie->name.size() }, ie);
    p->inst_count_by_set[set_g]++;
    return i;
}
static WINAPI ULONG tt_PerfDeleteInstance(HANDLE h, PerfCountersetInstance *inst)
{
    if (!h || !inst) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_PARAMETER;
    auto it = p->inst_by_ptr.find(inst);
    if (it == p->inst_by_ptr.end()) return ERR_NOT_FOUND;
    InstEntry *ie = it->second;
    p->inst_by_ptr.erase(it);
    p->inst_by_key.erase(InstKeyView{ ie->set_guid, ie->instance_id, ie->name.data(), ie->name.size() });
    auto cit = p->inst_count_by_set.find(ie->set_guid);
    if (cit != p->inst_count_by_set.end()) {
        if (cit->second <= 1) p->inst_count_by_set.erase(cit);
        else cit->second--;
    }
    size_t idx = ie->vec_idx;
    size_t last = p->instances.size() - 1;
    if (idx != last) {
        InstEntry *moved = p->instances[last];
        p->instances[idx] = moved;
        moved->vec_idx = idx;
    }
    p->instances.pop_back();
    tt_heap_free(inst);
    delete ie;
    return 0;
}
static WINAPI PerfCountersetInstance *tt_PerfQueryInstance(HANDLE h, const GUID *set, const WCHAR *name, ULONG id)
{
    if (!h || !set || !name) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    GUID set_g;
    if (!tt_probe_read_guid(set, &set_g)) { tt_set_last_error(ERR_NOACCESS); return nullptr; }
    std::u16string name_copy;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, name_copy, false, &oom)) {
        tt_set_last_error(oom ? ERR_OUTOFMEMORY : ERR_NOACCESS);
        return nullptr;
    }
    tt::SysvScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
    auto it = p->inst_by_key.find(InstKeyView{ set_g, id, name_copy.data(), name_copy.size() });
    if (it != p->inst_by_key.end()) return it->second->inst;
    tt_set_last_error(ERR_NOT_FOUND);
    return nullptr;
}
static WINAPI ULONG tt_PerfSetCounterRefValue(HANDLE h, PerfCountersetInstance *inst, ULONG id, void *addr)
{
    if (!h || !inst) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock l(perf_lock);
    Provider *p = provider_locked(h);
    if (!p) return ERR_INVALID_PARAMETER;
    ULONG size = 0, err = 0;
    bool by_ref = false;
    BYTE *c = counter_locked(p, inst, id, &size, &by_ref, &err);
    if (!c) return err;
    if (!by_ref) return ERR_INVALID_PARAMETER;
    return tt_poke_copy(c, &addr, sizeof addr) ? 0 : ERR_NOACCESS;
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
    bool by_ref = false;
    BYTE *c = counter_locked(p, inst, id, &size, &by_ref, &err);
    if (!c) return err;
    if (by_ref || size != n) return ERR_INVALID_PARAMETER;
    if (n == 4) {
        ULONG x = 0;
        if (!tt_peek_copy(&x, c, 4)) return ERR_NOACCESS;
        x = op == 0 ? (ULONG)v : op == 1 ? x + (ULONG)v : x - (ULONG)v;
        return tt_poke_copy(c, &x, 4) ? 0 : ERR_NOACCESS;
    }
    ULONGLONG x = 0;
    if (!tt_peek_copy(&x, c, 8)) return ERR_NOACCESS;
    x = op == 0 ? v : op == 1 ? x + v : x - v;
    return tt_poke_copy(c, &x, 8) ? 0 : ERR_NOACCESS;
}
}
static WINAPI ULONG tt_PerfSetULongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONG v) { return counter_value(h, i, id, v, 0, 4); }
static WINAPI ULONG tt_PerfSetULongLongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONGLONG v) { return counter_value(h, i, id, v, 0, 8); }
static WINAPI ULONG tt_PerfIncrementULongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONG v) { return counter_value(h, i, id, v, 1, 4); }
static WINAPI ULONG tt_PerfIncrementULongLongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONGLONG v) { return counter_value(h, i, id, v, 1, 8); }
static WINAPI ULONG tt_PerfDecrementULongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONG v) { return counter_value(h, i, id, v, 2, 4); }
static WINAPI ULONG tt_PerfDecrementULongLongCounterValue(HANDLE h, PerfCountersetInstance *i, ULONG id, ULONGLONG v) { return counter_value(h, i, id, v, 2, 8); }

/* ------------------------------------------------------------------ Consumer / Query APIs */

static WINAPI ULONG tt_PerfOpenQueryHandle(const WCHAR *szMachine, HANDLE *phQuery)
{
    if (!phQuery) return ERR_INVALID_PARAMETER;
    HANDLE null_q = nullptr;
    if (!tt_probe_poke_copy(phQuery, &null_q, sizeof null_q)) return 998 /* ERROR_NOACCESS */;
    if (ULONG err = check_local_machine(szMachine)) return err;
    Query *q = new (std::nothrow) Query();
    if (!q) return ERR_OUTOFMEMORY;
    q->magic = QUERY_MAGIC;
    {
        tt::SysvScopedLock l(perf_lock);
        if (!tt::try_vec_grow(queries, queries.size() + 1)) {
            l.unlock();
            tt::kill_magic(q->magic);
            delete q;
            return ERR_OUTOFMEMORY;
        }
        queries.push_back(q);
    }
    HANDLE hq = (HANDLE)q;
    if (!tt_probe_poke_copy(phQuery, &hq, sizeof hq)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(perf_lock);
            for (size_t i = 0; i < queries.size(); i++) {
                if (queries[i] == q) {
                    queries.erase(queries.begin() + i);
                    owned = true;
                    break;
                }
            }
        }
        if (owned) {
            tt::kill_magic(q->magic);
            delete q;
        }
        return 998 /* ERROR_NOACCESS */;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_PerfCloseQueryHandle(HANDLE hQuery)
{
    tt::SysvScopedLock l(perf_lock);
    Query *q = query_locked(hQuery);
    if (!q) return ERR_INVALID_HANDLE;
    for (size_t i = 0; i < queries.size(); i++) {
        if (queries[i] == q) { queries.erase(queries.begin() + i); break; }
    }
    tt::kill_magic(q->magic);
    delete q;
    return ERROR_SUCCESS;
}

static void rollback_added_locked(Query *q, const BYTE *base, DWORD end_off)
{
    bool erased = false;
    DWORD off = 0;
    while (off < end_off) {
        PerfCounterIdentifier id;
        memcpy(&id, base + off, sizeof id);
        if (id.Status == ERROR_SUCCESS) {
            std::u16string_view iname = ident_name_view(base + off, id.Size);
            for (auto it = q->items.begin(); it != q->items.end(); ++it) {
                if (it->set_guid == id.CounterSetGuid && it->counter_id == id.CounterId &&
                    it->instance_id == id.InstanceId && tt_u16_ieq(it->instance_name, iname)) {
                    q->items.erase(it);
                    erased = true;
                    break;
                }
            }
        }
        off += id.Size;
    }
    if (erased) {
        for (size_t i = 0; i < q->items.size(); i++) q->items[i].index = (ULONG)i;
    }
}

static WINAPI ULONG tt_PerfAddCounters(HANDLE hQuery, PerfCounterIdentifier *pCounters, DWORD cbCounters)
{
    if (!pCounters || cbCounters < sizeof(PerfCounterIdentifier))
        return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(pCounters, cbCounters) || !tt_mem_writable(pCounters, cbCounters))
        return ERR_INVALID_PARAMETER;
    if (!tt::try_alloc_probe(cbCounters)) return ERR_OUTOFMEMORY;
    std::vector<BYTE> local(cbCounters);
    if (!tt_peek_copy(local.data(), pCounters, cbCounters)) return ERR_NOACCESS;
    if (!validate_ident_buffer(local.data(), cbCounters)) return ERR_INVALID_PARAMETER;

    bool any_added = false;
    {
        tt::SysvScopedLock l(perf_lock);
        Query *q = query_locked(hQuery);
        if (!q) return ERR_INVALID_HANDLE;

        BYTE *base = local.data();
        DWORD off = 0;
        while (off < cbCounters) {
            PerfCounterIdentifier id;
            memcpy(&id, base + off, sizeof id);
            ULONG entry_sz = id.Size;
            std::u16string iname;
            if (!extract_ident_name(base + off, entry_sz, iname)) {
                if (any_added) rollback_added_locked(q, base, off);
                return ERR_OUTOFMEMORY;
            }

            Counterset *cs = find_any_set_locked(id.CounterSetGuid);
            if (!cs) {
                id.Status = ERR_WMI_GUID_NOT_FOUND;
                memcpy(base + off, &id, sizeof id);
                off += entry_sz;
                continue;
            }
            bool counter_ok = (id.CounterId == PERF_WILDCARD_COUNTER);
            if (!counter_ok) {
                for (Provider *p : providers) {
                    if (Counterset *pcs = set_locked(p, id.CounterSetGuid)) {
                        if (find_counter_in_set(pcs, id.CounterId)) { counter_ok = true; break; }
                    }
                }
            }
            if (!counter_ok) {
                id.Status = ERR_WMI_ITEMID_NOT_FOUND;
                memcpy(base + off, &id, sizeof id);
                off += entry_sz;
                continue;
            }
            bool multi_set = (cs->info.InstanceType & PERF_COUNTERSET_FLAG_MULTIPLE) != 0;
            if (multi_set && iname.empty()) {
                id.Status = ERR_WMI_INSTANCE_NOT_FOUND;
                memcpy(base + off, &id, sizeof id);
                off += entry_sz;
                continue;
            }
            bool dup = false;
            for (const QueryItem &ex : q->items) {
                if (ex.set_guid == id.CounterSetGuid && ex.counter_id == id.CounterId &&
                    ex.instance_id == id.InstanceId && u16_ieq(ex.instance_name, iname)) {
                    dup = true;
                    break;
                }
            }
            if (dup) {
                id.Status = ERR_ALREADY_EXISTS;
                memcpy(base + off, &id, sizeof id);
                off += entry_sz;
                continue;
            }
            QueryItem item;
            item.set_guid = id.CounterSetGuid;
            item.counter_id = id.CounterId;
            item.instance_id = id.InstanceId;
            item.instance_name = std::move(iname);
            item.index = (ULONG)q->items.size();
            if (!tt::try_vec_grow(q->items, q->items.size() + 1)) {
                if (any_added) rollback_added_locked(q, base, off);
                return ERR_OUTOFMEMORY;
            }
            q->items.push_back(std::move(item));
            any_added = true;

            id.Status = ERROR_SUCCESS;
            id.Index = q->items.back().index;
            memcpy(base + off, &id, sizeof id);
            off += entry_sz;
        }
    }
    if (!tt_poke_copy(pCounters, local.data(), cbCounters)) {
        if (any_added) {
            tt::SysvScopedLock l(perf_lock);
            if (Query *q = query_locked(hQuery))
                rollback_added_locked(q, local.data(), cbCounters);
        }
        return ERR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_PerfDeleteCounters(HANDLE hQuery, PerfCounterIdentifier *pCounters, DWORD cbCounters)
{
    if (!pCounters || cbCounters < sizeof(PerfCounterIdentifier))
        return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(pCounters, cbCounters) || !tt_mem_writable(pCounters, cbCounters))
        return ERR_INVALID_PARAMETER;
    if (!tt::try_alloc_probe(cbCounters)) return ERR_OUTOFMEMORY;
    std::vector<BYTE> local(cbCounters);
    if (!tt_peek_copy(local.data(), pCounters, cbCounters)) return ERR_NOACCESS;
    if (!validate_ident_buffer(local.data(), cbCounters)) return ERR_INVALID_PARAMETER;

    std::vector<QueryItem> removed;
    {
        tt::SysvScopedLock l(perf_lock);
        Query *q = query_locked(hQuery);
        if (!q) return ERR_INVALID_HANDLE;

        BYTE *base = local.data();
        DWORD off = 0;
        while (off < cbCounters) {
            PerfCounterIdentifier id;
            memcpy(&id, base + off, sizeof id);
            ULONG entry_sz = id.Size;
            std::u16string_view iname = ident_name_view(base + off, entry_sz);

            bool erased = false;
            for (auto it = q->items.begin(); it != q->items.end(); ++it) {
                if (it->set_guid == id.CounterSetGuid && it->counter_id == id.CounterId &&
                    it->instance_id == id.InstanceId && tt_u16_ieq(it->instance_name, iname)) {
                    if (!tt::try_vec_grow(removed, removed.size() + 1)) {
                        for (QueryItem &r : removed) q->items.push_back(std::move(r));
                        for (size_t i = 0; i < q->items.size(); i++) q->items[i].index = (ULONG)i;
                        return ERR_OUTOFMEMORY;
                    }
                    removed.push_back(std::move(*it));
                    q->items.erase(it);
                    erased = true;
                    break;
                }
            }
            if (erased) {
                for (size_t i = 0; i < q->items.size(); i++) q->items[i].index = (ULONG)i;
            }
            id.Status = erased ? ERROR_SUCCESS : ERR_NOT_FOUND;
            memcpy(base + off, &id, sizeof id);
            off += entry_sz;
        }
    }
    if (!tt_poke_copy(pCounters, local.data(), cbCounters)) {
        if (!removed.empty()) {
            tt::SysvScopedLock l(perf_lock);
            if (Query *q = query_locked(hQuery)) {
                bool restored = false;
                for (QueryItem &r : removed) {
                    bool dup = false;
                    for (const QueryItem &ex : q->items) {
                        if (ex.set_guid == r.set_guid && ex.counter_id == r.counter_id &&
                            ex.instance_id == r.instance_id && u16_ieq(ex.instance_name, r.instance_name)) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup && tt::try_vec_grow(q->items, q->items.size() + 1)) {
                        q->items.push_back(std::move(r));
                        restored = true;
                    }
                }
                if (restored) {
                    for (size_t i = 0; i < q->items.size(); i++) q->items[i].index = (ULONG)i;
                }
            }
        }
        return ERR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static void *stage_out_bytes(const void *src, size_t n, bool *oom)
{
    *oom = false;
    if (!n) return nullptr;
    void *p = malloc(n);
    if (!p) { *oom = true; return nullptr; }
    memcpy(p, src, n);
    return p;
}

static ULONG deliver_perf_out(void *dst, size_t dst_cap, DWORD *actual_out, DWORD actual_val,
                              void *buf, size_t len, bool require_dst_on_nonempty)
{
    tt::UnwindUndo free_buf(buf, free);
    tt_guest_write(actual_out, &actual_val, sizeof actual_val);
    if (len > dst_cap || (require_dst_on_nonempty ? (!dst && len > 0) : !dst)) {
        free_buf.end();
        free(buf);
        return ERR_NOT_ENOUGH_MEMORY;
    }
    if (len > 0) tt_guest_write(dst, buf, len);
    free_buf.end();
    free(buf);
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_PerfQueryCounterInfo(HANDLE hQuery, PerfCounterIdentifier *pCounters,
                                            DWORD cbCounters, DWORD *pcbCountersActual)
{
    if (!pcbCountersActual || (cbCounters && !pCounters)) return ERR_INVALID_PARAMETER;
    void *raw = nullptr;
    size_t len = 0;
    {
        std::vector<BYTE> out;
        {
            tt::SysvScopedLock l(perf_lock);
            Query *q = query_locked(hQuery);
            if (!q) return ERR_INVALID_HANDLE;

            for (const QueryItem &item : q->items) {
                size_t name_bytes = item.instance_name.empty() ? 0 : (item.instance_name.size() + 1) * sizeof(WCHAR);
                ULONG sz = (ULONG)align8(sizeof(PerfCounterIdentifier) + name_bytes);
                PerfCounterIdentifier id = {};
                id.CounterSetGuid = item.set_guid;
                id.Status = ERROR_SUCCESS;
                id.Size = sz;
                id.CounterId = item.counter_id;
                id.InstanceId = item.instance_id;
                id.Index = item.index;
                append_bytes(out, &id, sizeof id);
                if (name_bytes) append_bytes(out, item.instance_name.c_str(), name_bytes);
                pad_to_8(out);
            }
        }
        bool oom = false;
        len = out.size();
        raw = stage_out_bytes(out.data(), len, &oom);
        if (oom) return ERR_OUTOFMEMORY;
    }
    return deliver_perf_out(pCounters, cbCounters, pcbCountersActual, (DWORD)len, raw, len, true);
}

static WINAPI ULONG tt_PerfQueryCounterData(HANDLE hQuery, PerfDataHeader *pDataBlock,
                                            DWORD cbDataBlock, DWORD *pcbDataBlockActual)
{
    if (!pcbDataBlockActual || (cbDataBlock && !pDataBlock)) return ERR_INVALID_PARAMETER;
    void *raw = nullptr;
    size_t len = 0;
    {
        std::vector<BYTE> out(sizeof(PerfDataHeader), 0);
        std::vector<PendingRefRead> ref_reads;
        ULONG num_counters = 0;

        {
            tt::SysvScopedLock l(perf_lock);
            Query *q = query_locked(hQuery);
            if (!q) return ERR_INVALID_HANDLE;
            num_counters = (ULONG)q->items.size();

            struct MatchedInst {
                const InstEntry *ie;
                const Counterset *cs;
            };

            for (const QueryItem &item : q->items) {
                Counterset *cs = find_any_set_locked(item.set_guid);
                size_t hdr_off = out.size();
                PerfCounterHeader ch = {};
                append_bytes(out, &ch, sizeof ch);

                if (!cs) {
                    ch.dwStatus = ERR_WMI_GUID_NOT_FOUND;
                    ch.dwType = PERF_TYPE_ERROR_RETURN;
                    ch.dwSize = sizeof ch;
                    memcpy(out.data() + hdr_off, &ch, sizeof ch);
                    continue;
                }

                bool multi_counter = (item.counter_id == PERF_WILDCARD_COUNTER);
                if (!multi_counter) {
                    bool found_counter = false;
                    for (Provider *p : providers) {
                        if (Counterset *pcs = set_locked(p, item.set_guid)) {
                            if (find_counter_in_set(pcs, item.counter_id)) { found_counter = true; break; }
                        }
                    }
                    if (!found_counter) {
                        ch.dwStatus = ERR_WMI_ITEMID_NOT_FOUND;
                        ch.dwType = PERF_TYPE_ERROR_RETURN;
                        ch.dwSize = sizeof ch;
                        memcpy(out.data() + hdr_off, &ch, sizeof ch);
                        continue;
                    }
                }

                bool multi_set = (cs->info.InstanceType & PERF_COUNTERSET_FLAG_MULTIPLE) != 0;
                bool wildcard_inst = (item.instance_name == u"*");

                std::vector<MatchedInst> matches;
                for (Provider *p : providers) {
                    Counterset *pcs = set_locked(p, item.set_guid);
                    if (!pcs) continue;
                    if (!multi_counter && !find_counter_in_set(pcs, item.counter_id)) continue;
                    if (p->inst_count_by_set.find(item.set_guid) == p->inst_count_by_set.end()) continue;
                    for (const InstEntry *ie : p->instances) {
                        if (!(ie->set_guid == item.set_guid)) continue;
                        if (!multi_set) {
                            if (!tt::try_vec_grow(matches, matches.size() + 1u)) return ERR_OUTOFMEMORY;
                            matches.push_back({ ie, pcs });
                            break;
                        }
                        if (item.instance_id != PERF_WILDCARD_INST_ID && ie->instance_id != item.instance_id)
                            continue;
                        if (wildcard_inst || u16_ieq(ie->name, item.instance_name)) {
                            if (!tt::try_vec_grow(matches, matches.size() + 1u)) return ERR_OUTOFMEMORY;
                            matches.push_back({ ie, pcs });
                        }
                    }
                    if (!multi_set && !matches.empty()) break;
                }

                bool multi_instance = multi_set && (wildcard_inst || matches.size() > 1);

                if (!multi_instance && matches.empty()) {
                    ch.dwStatus = ERR_WMI_INSTANCE_NOT_FOUND;
                    ch.dwType = PERF_TYPE_ERROR_RETURN;
                    ch.dwSize = sizeof ch;
                    memcpy(out.data() + hdr_off, &ch, sizeof ch);
                    continue;
                }

                if (!multi_counter && !multi_instance) {
                    ch.dwStatus = ERROR_SUCCESS;
                    ch.dwType = PERF_TYPE_SINGLE_COUNTER;
                    const PerfCounterInfo *pc = find_counter_in_set(matches[0].cs, item.counter_id);
                    append_counter_data(out, ref_reads, matches[0].ie->inst, matches[0].ie->data_size, *pc);
                } else if (multi_counter && !multi_instance) {
                    ch.dwStatus = ERROR_SUCCESS;
                    ch.dwType = PERF_TYPE_MULTIPLE_COUNTERS;
                    append_multi_counters(out, cs->counters);
                    ULONG dsz = matches[0].ie->data_size;
                    for (const PerfCounterInfo &c : cs->counters) {
                        if (const PerfCounterInfo *pc = find_counter_in_set(matches[0].cs, c.CounterId))
                            append_counter_data(out, ref_reads, matches[0].ie->inst, dsz, *pc);
                        else
                            append_zero_counter_data(out, c);
                    }
                } else if (!multi_counter && multi_instance) {
                    ch.dwStatus = ERROR_SUCCESS;
                    ch.dwType = PERF_TYPE_MULTIPLE_INSTANCES;
                    size_t mi_off = out.size();
                    PerfMultiInstances mi = { 0, (ULONG)matches.size() };
                    append_bytes(out, &mi, sizeof mi);
                    for (const MatchedInst &m : matches) {
                        append_instance_header(out, *m.ie);
                        const PerfCounterInfo *pc = find_counter_in_set(m.cs, item.counter_id);
                        append_counter_data(out, ref_reads, m.ie->inst, m.ie->data_size, *pc);
                    }
                    mi.dwTotalSize = (ULONG)(out.size() - mi_off);
                    memcpy(out.data() + mi_off, &mi, sizeof mi);
                } else {
                    ch.dwStatus = ERROR_SUCCESS;
                    ch.dwType = PERF_TYPE_COUNTERSET;
                    append_multi_counters(out, cs->counters);
                    size_t mi_off = out.size();
                    PerfMultiInstances mi = { 0, (ULONG)matches.size() };
                    append_bytes(out, &mi, sizeof mi);
                    for (const MatchedInst &m : matches) {
                        append_instance_header(out, *m.ie);
                        ULONG dsz = m.ie->data_size;
                        for (const PerfCounterInfo &c : cs->counters) {
                            if (const PerfCounterInfo *pc = find_counter_in_set(m.cs, c.CounterId))
                                append_counter_data(out, ref_reads, m.ie->inst, dsz, *pc);
                            else
                                append_zero_counter_data(out, c);
                        }
                    }
                    mi.dwTotalSize = (ULONG)(out.size() - mi_off);
                    memcpy(out.data() + mi_off, &mi, sizeof mi);
                }
                ch.dwSize = (ULONG)(out.size() - hdr_off);
                memcpy(out.data() + hdr_off, &ch, sizeof ch);
            }
        }

        /* Dereference BY_REFERENCE pointers outside perf_lock after probing readability. */
        for (const PendingRefRead &r : ref_reads) {
            if (r.ref && tt_mem_readable(r.ref, r.len))
                tt_peek_copy(out.data() + r.out_off, r.ref, r.len);
        }

        PerfDataHeader hdr = {};
        hdr.dwTotalSize = (ULONG)out.size();
        hdr.dwNumCounters = num_counters;
        fill_perf_timestamps(hdr);
        memcpy(out.data(), &hdr, sizeof hdr);

        bool oom = false;
        len = out.size();
        raw = stage_out_bytes(out.data(), len, &oom);
        if (oom) return ERR_OUTOFMEMORY;
    }
    return deliver_perf_out(pDataBlock, cbDataBlock, pcbDataBlockActual, (DWORD)len, raw, len, false);
}

static WINAPI ULONG tt_PerfEnumerateCounterSet(const WCHAR *szMachine, GUID *pCounterSetIds,
                                               DWORD cCounterSetIds, DWORD *pcCounterSetIdsActual)
{
    if (!pcCounterSetIdsActual || (cCounterSetIds && !pCounterSetIds)) return ERR_INVALID_PARAMETER;
    size_t dst_cap = 0;
    if (cCounterSetIds && !tt::checked_mul((size_t)cCounterSetIds, sizeof(GUID), &dst_cap))
        return ERR_INVALID_PARAMETER;
    if (ULONG err = check_local_machine(szMachine)) return err;

    void *raw = nullptr;
    DWORD count = 0;
    size_t bytes = 0;
    {
        std::vector<GUID> guids;
        {
            tt::SysvScopedLock l(perf_lock);
            for (Provider *p : providers) {
                for (Counterset *s : p->sets) {
                    bool dup = false;
                    for (const GUID &g : guids) if (g == s->info.CounterSetGuid) { dup = true; break; }
                    if (!dup) {
                        if (!tt::try_vec_grow(guids, guids.size() + 1u)) return ERR_OUTOFMEMORY;
                        guids.push_back(s->info.CounterSetGuid);
                    }
                }
            }
        }
        bool oom = false;
        count = (DWORD)guids.size();
        bytes = guids.size() * sizeof(GUID);
        raw = stage_out_bytes(guids.data(), bytes, &oom);
        if (oom) return ERR_OUTOFMEMORY;
    }
    return deliver_perf_out(pCounterSetIds, dst_cap, pcCounterSetIdsActual, count, raw, bytes, true);
}

static WINAPI ULONG tt_PerfEnumerateCounterSetInstances(const WCHAR *szMachine, const GUID *pCounterSetId,
                                                        PerfInstanceHeader *pInstances, DWORD cbInstances,
                                                        DWORD *pcbInstancesActual)
{
    if (!pCounterSetId || !pcbInstancesActual || (cbInstances && !pInstances)) return ERR_INVALID_PARAMETER;
    if (ULONG err = check_local_machine(szMachine)) return err;
    if (!tt_mem_readable(pCounterSetId, sizeof(GUID))) return ERR_INVALID_PARAMETER;
    GUID set_guid;
    if (!tt_peek_copy(&set_guid, pCounterSetId, sizeof set_guid)) return ERR_INVALID_PARAMETER;

    void *raw = nullptr;
    size_t len = 0;
    {
        std::vector<BYTE> out;
        {
            tt::SysvScopedLock l(perf_lock);
            if (!find_any_set_locked(set_guid)) return ERR_WMI_GUID_NOT_FOUND;

            for (Provider *p : providers) {
                if (p->inst_count_by_set.find(set_guid) == p->inst_count_by_set.end()) continue;
                for (const InstEntry *ie : p->instances) {
                    if (ie->set_guid == set_guid)
                        append_instance_header(out, *ie);
                }
            }
        }
        bool oom = false;
        len = out.size();
        raw = stage_out_bytes(out.data(), len, &oom);
        if (oom) return ERR_OUTOFMEMORY;
    }
    return deliver_perf_out(pInstances, cbInstances, pcbInstancesActual, (DWORD)len, raw, len, true);
}

static WINAPI ULONG tt_PerfQueryCounterSetRegistrationInfo(const WCHAR *szMachine, const GUID *pCounterSetId,
                                                           ULONG requestCode, DWORD requestLangId,
                                                           BYTE *pbRegInfo, DWORD cbRegInfo,
                                                           DWORD *pcbRegInfoActual)
{
    if (!pCounterSetId || !pcbRegInfoActual || (cbRegInfo && !pbRegInfo)) return ERR_INVALID_PARAMETER;
    if (ULONG err = check_local_machine(szMachine)) return err;
    if (!tt_mem_readable(pCounterSetId, sizeof(GUID))) return ERR_INVALID_PARAMETER;
    GUID set_guid;
    if (!tt_peek_copy(&set_guid, pCounterSetId, sizeof set_guid)) return ERR_INVALID_PARAMETER;

    void *raw = nullptr;
    size_t len = 0;
    {
        std::vector<BYTE> out;
    {
        tt::SysvScopedLock l(perf_lock);
        Counterset *cs = find_any_set_locked(set_guid);
        if (!cs) return ERR_WMI_GUID_NOT_FOUND;

        auto make_counter_reg = [](const PerfCounterInfo &c) {
            PerfCounterRegInfo ri = {};
            ri.CounterId = c.CounterId;
            ri.Type = c.Type;
            ri.Attrib = c.Attrib;
            ri.DetailLevel = c.DetailLevel;
            ri.DefaultScale = c.Scale;
            ri.BaseCounterId = PERF_WILDCARD_COUNTER;
            ri.PerfTimeId = PERF_WILDCARD_COUNTER;
            ri.PerfFreqId = PERF_WILDCARD_COUNTER;
            ri.MultiId = PERF_WILDCARD_COUNTER;
            return ri;
        };

        switch (requestCode) {
        case PERF_REG_COUNTERSET_STRUCT: {
            PerfCountersetRegInfo sri = {};
            sri.CounterSetGuid = cs->info.CounterSetGuid;
            sri.CounterSetType = cs->info.InstanceType;
            sri.DetailLevel = 100; /* PERF_DETAIL_NOVICE */
            sri.NumCounters = (ULONG)cs->counters.size();
            sri.InstanceType = cs->info.InstanceType;
            append_bytes(out, &sri, sizeof sri);
            for (const PerfCounterInfo &c : cs->counters) {
                PerfCounterRegInfo cri = make_counter_reg(c);
                append_bytes(out, &cri, sizeof cri);
            }
            break;
        }
        case PERF_REG_COUNTER_STRUCT: {
            const PerfCounterInfo *found = nullptr;
            for (const PerfCounterInfo &c : cs->counters)
                if (c.CounterId == requestLangId) { found = &c; break; }
            if (!found) return ERR_NOT_FOUND;
            PerfCounterRegInfo cri = make_counter_reg(*found);
            append_bytes(out, &cri, sizeof cri);
            break;
        }
        case PERF_REG_COUNTERSET_NAME_STRING:
        case PERF_REG_COUNTERSET_ENGLISH_NAME: {
            std::u16string nm = guid_to_u16(cs->info.CounterSetGuid);
            append_bytes(out, nm.c_str(), (nm.size() + 1) * sizeof(WCHAR));
            break;
        }
        case PERF_REG_COUNTERSET_HELP_STRING: {
            WCHAR empty = 0;
            append_bytes(out, &empty, sizeof empty);
            break;
        }
        case PERF_REG_COUNTER_NAME_STRINGS:
        case PERF_REG_COUNTER_ENGLISH_NAMES:
        case PERF_REG_COUNTER_HELP_STRINGS: {
            bool help = (requestCode == PERF_REG_COUNTER_HELP_STRINGS);
            std::vector<std::u16string> strs;
            if (!tt::try_vec_grow(strs, cs->counters.size())) return ERR_OUTOFMEMORY;
            for (const PerfCounterInfo &c : cs->counters) {
                if (help) {
                    strs.emplace_back();
                } else {
                    char buf[32];
                    int n = snprintf(buf, sizeof buf, "Counter_%lu", (unsigned long)c.CounterId);
                    std::u16string ws;
                    if (n > 0 && !tt::try_str_reserve(ws, (size_t)n)) return ERR_OUTOFMEMORY;
                    for (const char *p = buf; *p; p++) ws.push_back((char16_t)(unsigned char)*p);
                    strs.push_back(std::move(ws));
                }
            }
            size_t hdr_sz = sizeof(PerfStringBufferHeader) + cs->counters.size() * sizeof(PerfStringCounterHeader);
            size_t str_off = hdr_sz;
            PerfStringBufferHeader sbh = { 0, (DWORD)cs->counters.size() };
            append_bytes(out, &sbh, sizeof sbh);
            for (size_t i = 0; i < cs->counters.size(); i++) {
                PerfStringCounterHeader sch = { cs->counters[i].CounterId, (DWORD)str_off };
                append_bytes(out, &sch, sizeof sch);
                str_off += (strs[i].size() + 1) * sizeof(WCHAR);
            }
            for (const auto &s : strs)
                append_bytes(out, s.c_str(), (s.size() + 1) * sizeof(WCHAR));
            pad_to_8(out);
            sbh.dwSize = (DWORD)out.size();
            memcpy(out.data(), &sbh, sizeof sbh);
            break;
        }
        case PERF_REG_PROVIDER_NAME: {
            std::u16string nm = guid_to_u16(cs->info.ProviderGuid);
            append_bytes(out, nm.c_str(), (nm.size() + 1) * sizeof(WCHAR));
            break;
        }
        case PERF_REG_PROVIDER_GUID:
            append_bytes(out, &cs->info.ProviderGuid, sizeof(GUID));
            break;
        default:
            return ERR_INVALID_PARAMETER;
        }
    }

        bool oom = false;
        len = out.size();
        raw = stage_out_bytes(out.data(), len, &oom);
        if (oom) return ERR_OUTOFMEMORY;
    }
    return deliver_perf_out(pbRegInfo, cbRegInfo, pcbRegInfoActual, (DWORD)len, raw, len, false);
}

#define TT_PERFLIB_EXPORTS \
    TT_X(PerfStartProviderEx), TT_X(PerfStartProvider), TT_X(PerfStopProvider), TT_X(PerfSetCounterSetInfo), \
    TT_X(PerfCreateInstance), TT_X(PerfDeleteInstance), TT_X(PerfQueryInstance), TT_X(PerfSetCounterRefValue), \
    TT_X(PerfSetULongCounterValue), TT_X(PerfSetULongLongCounterValue), TT_X(PerfIncrementULongCounterValue), \
    TT_X(PerfIncrementULongLongCounterValue), TT_X(PerfDecrementULongCounterValue), TT_X(PerfDecrementULongLongCounterValue), \
    TT_X(PerfOpenQueryHandle), TT_X(PerfCloseQueryHandle), TT_X(PerfAddCounters), TT_X(PerfDeleteCounters), \
    TT_X(PerfQueryCounterInfo), TT_X(PerfQueryCounterData), TT_X(PerfEnumerateCounterSet), \
    TT_X(PerfEnumerateCounterSetInstances), TT_X(PerfQueryCounterSetRegistrationInfo)

TT_EXPORTS("advapi32", perflib, TT_PERFLIB_EXPORTS)
TT_EXPORTS("kernelbase", perflib_kb, TT_PERFLIB_EXPORTS)
