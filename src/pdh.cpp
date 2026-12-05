/*
 * Performance counters (pdh.dll): the counters programs actually ask for, from /proc.
 *
 *   \Processor(_Total)\% Processor Time            (also "Processor Information", "% Processor Utility")
 *   \Processor(_Total)\% Idle Time
 *   \Memory\Available Bytes | KBytes | MBytes
 *   \Memory\Committed Bytes, \Memory\Commit Limit
 *   \System\Processor Queue Length                 (runnable tasks minus running ones)
 *
 * Anything else fails with PDH_CSTATUS_NO_COUNTER, which callers handle. Rates need two
 * collections, as on Windows: the first PdhGetFormattedCounterValue after one sample is
 * PDH_INVALID_DATA. Paths are matched case-insensitively; localised names are not known.
 */
#include "titania.h"
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <string>
#include <unistd.h>
#include <unordered_set>
#include <vector>

typedef LONG PDH_STATUS;
static const PDH_STATUS PDH_CSTATUS_NO_COUNTER = (PDH_STATUS)0xC0000BB9, PDH_INVALID_HANDLE = (PDH_STATUS)0xC0000BBC,
                        PDH_INVALID_ARGUMENT = (PDH_STATUS)0xC0000BBD, PDH_INVALID_DATA = (PDH_STATUS)0xC0000BC6,
                        PDH_CSTATUS_INVALID_DATA = (PDH_STATUS)0xC0000BBA;
enum : DWORD { PDH_FMT_LONG = 0x100, PDH_FMT_DOUBLE = 0x200, PDH_FMT_LARGE = 0x400, PDH_FMT_NOCAP100 = 0x8000 };

enum kind { K_CPU, K_IDLE, K_AVAIL, K_COMMITTED, K_COMMIT_LIMIT, K_QUEUE };
struct cpu_sample { uint64_t busy, total; };
struct query;
struct counter { uint32_t magic; query *q; kind k; double scale; cpu_sample prev, cur; int samples; double value; };
struct query { uint32_t magic; std::vector<counter *> counters; };
static const uint32_t QMAGIC = 0x51484450, CMAGIC = 0x43484450;
struct PDH_FMT_COUNTERVALUE_ { DWORD CStatus; union { LONG longValue; double doubleValue; LONGLONG largeValue; const char *a; const WCHAR *w; }; };

static bool cpu_read(cpu_sample *s)
{
    FILE *f = fopen("/proc/stat", "re");
    if (!f) return false;
    unsigned long long v[10] = {};
    int n = fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]);
    fclose(f);
    if (n < 4) return false;
    uint64_t idle = v[3] + v[4], total = 0;
    for (int i = 0; i < 8; i++) total += v[i];   /* guest time is already in user/nice */
    s->busy = total - idle; s->total = total;
    return true;
}
extern void tt_commit_kb(unsigned long long *charge, unsigned long long *limit);   /* ntdll_sysinfo.cpp */
static uint64_t meminfo(const char *key)
{
    FILE *f = fopen("/proc/meminfo", "re");
    if (!f) return 0;
    char line[128]; uint64_t r = 0; size_t kl = strlen(key);
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, key, kl) && line[kl] == ':') { r = strtoull(line + kl + 1, NULL, 10) * 1024; break; }
    fclose(f);
    return r;
}
static double queue_length()
{
    FILE *f = fopen("/proc/loadavg", "re");
    if (!f) return 0;
    double a, b, c; int running = 0, total = 0;
    int n = fscanf(f, "%lf %lf %lf %d/%d", &a, &b, &c, &running, &total);
    fclose(f);
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    return n == 5 && running > cpus ? running - cpus : 0;
}

/* "\\machine\Object(instance)\Counter" -> kind */
static bool parse(const char *p, kind *k, double *scale)
{
    *scale = 1;
    if (p[0] == '\\' && p[1] == '\\') { p = strchr(p + 2, '\\'); if (!p) return false; }   /* a machine name: ours */
    if (*p == '\\') p++;
    const char *cs = strrchr(p, '\\');
    if (!cs) return false;
    std::string obj(p, cs - p), ctr(cs + 1);
    std::string inst;
    size_t lp = obj.find('(');
    if (lp != std::string::npos) { inst = obj.substr(lp + 1, obj.find(')') - lp - 1); obj.resize(lp); }
    auto eq = [](const std::string &a, const char *b) { return !strcasecmp(a.c_str(), b); };
    if (eq(obj, "Processor") || eq(obj, "Processor Information")) {
        if (!inst.empty() && !eq(inst, "_Total") && !eq(inst, "0,_Total")) return false;
        if (eq(ctr, "% Processor Time") || eq(ctr, "% Processor Utility")) { *k = K_CPU; return true; }
        if (eq(ctr, "% Idle Time")) { *k = K_IDLE; return true; }
        return false;
    }
    if (eq(obj, "Memory")) {
        if (eq(ctr, "Available Bytes")) { *k = K_AVAIL; return true; }
        if (eq(ctr, "Available KBytes")) { *k = K_AVAIL; *scale = 1.0 / 1024; return true; }
        if (eq(ctr, "Available MBytes")) { *k = K_AVAIL; *scale = 1.0 / (1024 * 1024); return true; }
        if (eq(ctr, "Committed Bytes")) { *k = K_COMMITTED; return true; }
        if (eq(ctr, "Commit Limit")) { *k = K_COMMIT_LIMIT; return true; }
        return false;
    }
    if (eq(obj, "System") && eq(ctr, "Processor Queue Length")) { *k = K_QUEUE; return true; }
    return false;
}

static pthread_mutex_t pdh_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<query *> live_queries;
static std::unordered_set<counter *> live_counters;

static query *as_query_locked(void *h)
{
    if (!h) return nullptr;
    auto it = live_queries.find((query *)h);
    return it != live_queries.end() && (*it)->magic == QMAGIC ? *it : nullptr;
}
static counter *as_counter_locked(void *h)
{
    if (!h) return nullptr;
    auto it = live_counters.find((counter *)h);
    return it != live_counters.end() && (*it)->magic == CMAGIC ? *it : nullptr;
}

static WINAPI PDH_STATUS tt_PdhOpenQueryW(const WCHAR *src, DWORD_PTR user, void **out)
{
    (void)user;
    if (!out) return PDH_INVALID_ARGUMENT;
    if (src && *src) return (PDH_STATUS)0x800007D0;   /* PDH_CSTATUS_NO_MACHINE: log files are not supported */
    query *q = new query(); q->magic = QMAGIC;
    { tt::ScopedLock l(pdh_lock); live_queries.insert(q); }
    *out = q;
    return 0;
}
static WINAPI PDH_STATUS tt_PdhOpenQueryA(const char *src, DWORD_PTR user, void **out)
{ return tt_PdhOpenQueryW(src && *src ? (const WCHAR *)u"x" : NULL, user, out); }
static PDH_STATUS add_counter(void *hq, const char *path, void **out)
{
    tt::ScopedLock l(pdh_lock);
    query *q = as_query_locked(hq);
    if (!q) return PDH_INVALID_HANDLE;
    if (!path || !out) return PDH_INVALID_ARGUMENT;
    kind k; double scale;
    if (!parse(path, &k, &scale)) return PDH_CSTATUS_NO_COUNTER;
    counter *c = new counter(); c->magic = CMAGIC; c->q = q; c->k = k; c->scale = scale;
    q->counters.push_back(c);
    live_counters.insert(c);
    *out = c;
    return 0;
}
static WINAPI PDH_STATUS tt_PdhAddCounterW(void *q, const WCHAR *path, DWORD_PTR user, void **out)
{ (void)user; tt::U8 p(path); return add_counter(q, p.c_str(), out); }
static WINAPI PDH_STATUS tt_PdhAddCounterA(void *q, const char *path, DWORD_PTR user, void **out)
{ (void)user; return add_counter(q, path, out); }
static WINAPI PDH_STATUS tt_PdhAddEnglishCounterW(void *q, const WCHAR *path, DWORD_PTR user, void **out)
{ (void)user; tt::U8 p(path); return add_counter(q, p.c_str(), out); }
static WINAPI PDH_STATUS tt_PdhAddEnglishCounterA(void *q, const char *path, DWORD_PTR user, void **out)
{ (void)user; return add_counter(q, path, out); }
static WINAPI PDH_STATUS tt_PdhValidatePathW(const WCHAR *path)
{ tt::U8 p(path); kind k; double s; return p.c_str() && parse(p.c_str(), &k, &s) ? 0 : PDH_CSTATUS_NO_COUNTER; }
static WINAPI PDH_STATUS tt_PdhValidatePathA(const char *path)
{ kind k; double s; return path && parse(path, &k, &s) ? 0 : PDH_CSTATUS_NO_COUNTER; }

static WINAPI PDH_STATUS tt_PdhCollectQueryData(void *hq)
{
    tt::ScopedLock l(pdh_lock);
    query *q = as_query_locked(hq);
    if (!q) return PDH_INVALID_HANDLE;
    cpu_sample cpu = {}; bool have_cpu = false;
    for (counter *c : q->counters) {
        switch (c->k) {
        case K_CPU: case K_IDLE:
            if (!have_cpu) have_cpu = cpu_read(&cpu);
            c->prev = c->cur; c->cur = cpu; c->samples++;
            break;
        case K_AVAIL: c->value = (double)meminfo("MemAvailable"); c->samples++; break;
        /* the charge and limit SystemPerformanceInformation reports (bug: Linux' CommitLimit, an
         * overcommit-ratio figure that can stand below the charge) */
        case K_COMMITTED: { unsigned long long ch; tt_commit_kb(&ch, nullptr); c->value = (double)ch * 1024; c->samples++; break; }
        case K_COMMIT_LIMIT: { unsigned long long li; tt_commit_kb(nullptr, &li); c->value = (double)li * 1024; c->samples++; break; }
        case K_QUEUE: c->value = queue_length(); c->samples++; break;
        }
    }
    return 0;
}
static WINAPI PDH_STATUS tt_PdhGetFormattedCounterValue(void *hc, DWORD fmt, DWORD *type, PDH_FMT_COUNTERVALUE_ *v)
{
    tt::ScopedLock l(pdh_lock);
    counter *c = as_counter_locked(hc);
    if (!c) return PDH_INVALID_HANDLE;
    if (!v) return PDH_INVALID_ARGUMENT;
    if (type) *type = 0;
    double x;
    if (c->k == K_CPU || c->k == K_IDLE) {
        uint64_t dt = c->cur.total - c->prev.total;
        if (c->samples < 2 || !dt) { v->CStatus = (DWORD)PDH_CSTATUS_INVALID_DATA; v->largeValue = 0; return PDH_INVALID_DATA; }
        x = 100.0 * (double)(c->cur.busy - c->prev.busy) / (double)dt;
        if (c->k == K_IDLE) x = 100.0 - x;
        if (!(fmt & PDH_FMT_NOCAP100) && x > 100) x = 100;
        if (x < 0) x = 0;
    } else {
        if (!c->samples) { v->CStatus = (DWORD)PDH_CSTATUS_INVALID_DATA; v->largeValue = 0; return PDH_INVALID_DATA; }
        x = c->value * c->scale;
    }
    v->CStatus = 0;
    if (fmt & PDH_FMT_DOUBLE) v->doubleValue = x;
    else if (fmt & PDH_FMT_LARGE) v->largeValue = (LONGLONG)x;
    else v->longValue = (LONG)x;
    return 0;
}
static WINAPI PDH_STATUS tt_PdhRemoveCounter(void *hc)
{
    tt::ScopedLock l(pdh_lock);
    counter *c = as_counter_locked(hc);
    if (!c) return PDH_INVALID_HANDLE;
    live_counters.erase(c);
    auto &v = c->q->counters;
    for (size_t i = 0; i < v.size(); i++) if (v[i] == c) { v.erase(v.begin() + i); break; }
    tt::kill_magic(c->magic); delete c;
    return 0;
}
static WINAPI PDH_STATUS tt_PdhCloseQuery(void *hq)
{
    tt::ScopedLock l(pdh_lock);
    query *q = as_query_locked(hq);
    if (!q) return PDH_INVALID_HANDLE;
    live_queries.erase(q);
    for (counter *c : q->counters) { live_counters.erase(c); tt::kill_magic(c->magic); delete c; }
    tt::kill_magic(q->magic); delete q;
    return 0;
}

TT_EXPORTS("pdh", pdh,
    TT_X(PdhOpenQueryW), TT_X(PdhOpenQueryA), TT_X(PdhAddCounterW), TT_X(PdhAddCounterA), TT_X(PdhAddEnglishCounterW),
    TT_X(PdhAddEnglishCounterA), TT_X(PdhValidatePathW), TT_X(PdhValidatePathA), TT_X(PdhCollectQueryData),
    TT_X(PdhGetFormattedCounterValue), TT_X(PdhRemoveCounter), TT_X(PdhCloseQuery))
