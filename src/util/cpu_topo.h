/* What Linux says about the processors, for a list of CPUs: cores, caches, modules, packages, NUMA nodes and efficiency
 * classes. root: in front of every path, for made-up trees (tests/cpu_topo_unix.cpp). */
#pragma once
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <new>
#include <string>
#include <utility>
#include <vector>

struct tt_topo_cache { int level, type; uint32_t size, line, ways; uint64_t mask; };
/* masks: bit i is ids[i]; eff: EfficiencyClass per core; modules: cores sharing an L2 cluster (RelationProcessorModule) */
struct tt_cpu_topo {
    int n = 0;
    std::vector<int> ids;
    std::vector<uint64_t> cores, modules, packages;
    std::vector<uint64_t> nodes;   /* the caller's, from tt_topo_nodes */
    std::vector<bool> smt;
    std::vector<uint8_t> eff;
    std::vector<tt_topo_cache> caches;
};
static inline int tt_topo_int(const std::string &path, int def)
{
    FILE *f = fopen(path.c_str(), "re"); if (!f) return def;
    int v = def; if (fscanf(f, "%d", &v) != 1) v = def;
    fclose(f); return v;
}
static inline bool tt_topo_str(const std::string &path, std::string &out)
{
    out.clear();
    FILE *f = fopen(path.c_str(), "re"); if (!f) return false;
    char *line = nullptr;
    size_t cap = 0;
    ssize_t n;
    for (;;) {
        errno = 0;
        n = ::getline(&line, &cap, f);
        if (n >= 0) break;
        if (errno == EINTR && !feof(f)) { clearerr(f); continue; }
        free(line);
        fclose(f);
        return false;
    }
    fclose(f);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == ' ')) n--;
    out.assign(line, (size_t)n);
    free(line);
    return true;
}
static inline bool tt_topo_str(const std::string &path, char *out, size_t n)
{
    if (!out || !n) return false;
    std::string s;
    if (!tt_topo_str(path, s)) return false;
    size_t cp = s.size() < n - 1 ? s.size() : n - 1;
    if (cp) memcpy(out, s.data(), cp);
    out[cp] = 0;
    return true;
}
/* "0-3,8,10-11" -> ids */
static inline std::vector<int> tt_parse_cpulist(const char *s)
{
    std::vector<int> r;
    while (*s) {
        char *e; long a = strtol(s, &e, 10); if (e == s) break;
        long z = a; s = e;
        if (*s == '-') { z = strtol(s + 1, &e, 10); s = e; }
        for (long i = a; i <= z && i - a < 4096; i++) r.push_back((int)i);
        if (*s == ',') s++; else if (*s) s++;
    }
    return r;
}
/* the CPUs of a list as a mask of their places in ids */
static inline uint64_t tt_topo_mask(const std::vector<int> &ids, const char *list)
{
    uint64_t m = 0;
    for (int c : tt_parse_cpulist(list)) for (size_t i = 0; i < ids.size(); i++) if (ids[i] == c) { m |= (uint64_t)1 << i; break; }
    return m;
}
/* the NUMA nodes, one with every CPU where /sys names none. Apart from the rest: a few files where the rest takes a thousand (allocators ask for the nodes as they start) */
static inline std::vector<uint64_t> tt_topo_nodes(const std::string &root, const std::vector<int> &ids)
{
    std::vector<uint64_t> nodes;
    std::string buf;
    std::vector<int> online;
    if (tt_topo_str(root + "/sys/devices/system/node/online", buf)) online = tt_parse_cpulist(buf.c_str());
    for (int nn : online) {
        if (nn < 0 || nn >= 64 || !tt_topo_str(root + "/sys/devices/system/node/node" + std::to_string(nn) + "/cpulist", buf)) continue;
        nodes.resize((size_t)nn);
        nodes.push_back(tt_topo_mask(ids, buf.c_str()));
    }
    if (nodes.empty()) nodes.push_back(ids.size() >= 64 ? ~0ull : ((uint64_t)1 << ids.size()) - 1);
    return nodes;
}
static inline tt_cpu_topo *tt_cpu_topo_read(const std::string &root, const std::vector<int> &ids)
{
    tt_cpu_topo *nt = new (std::nothrow) tt_cpu_topo();
    if (!nt) return nullptr;
    std::string buf, v, list;
    nt->n = (int)ids.size();
    nt->ids = ids;
    std::vector<long> cap;   /* cpu_capacity (hybrid CPUs: bigger is faster), -1 if unknown */
    auto bit = [](int i) { return (uint64_t)1 << i; };
    auto mask_of_list = [&](const char *list) { return tt_topo_mask(ids, list); };
    auto add = [](std::vector<uint64_t> &v, uint64_t m) { for (uint64_t x : v) if (x == m) return; v.push_back(m); };
    std::vector<std::pair<long, uint64_t>> pkg_keys;   /* key -> mask */
    for (int i = 0; i < nt->n; i++) {
        char p[160];
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", ids[i]);
        long pkg = tt_topo_int(root + p, 0);
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpu_capacity", ids[i]);
        cap.push_back(tt_topo_int(root + p, -1));
        /* the core: its threads, by the list's new and its old name (bug: package and core_id, which some processors
         * count anew in each die: two cores became one with SMT) */
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/", ids[i]);
        const std::string dir = root + p;
        const bool listed = tt_topo_str(dir + "core_cpus_list", buf) || tt_topo_str(dir + "thread_siblings_list", buf);
        add(nt->cores, (listed ? mask_of_list(buf.c_str()) : 0) | bit(i));
        bool found = false;
        for (auto &k : pkg_keys) if (k.first == pkg) { k.second |= bit(i); found = true; }
        if (!found) pkg_keys.push_back({ pkg, bit(i) });
        if (tt_topo_str(dir + "cluster_cpus_list", buf))   /* Linux 5.16+; else each core is its own module (below) */
            add(nt->modules, mask_of_list(buf.c_str()) | bit(i));
        for (int c = 0; c < 8; c++) {
            char base[160];
            snprintf(base, sizeof base, "/sys/devices/system/cpu/cpu%d/cache/index%d/", ids[i], c);
            std::string b = root + base;
            if (!tt_topo_str(b + "level", v)) break;
            tt_topo_cache tc = {};
            tc.level = atoi(v.c_str());
            tc.type = tt_topo_str(b + "type", v) ? (v == "Data" ? 2 : v == "Instruction" ? 1 : 0) : 0;
            if (tt_topo_str(b + "size", v)) { tc.size = (uint32_t)atoi(v.c_str()); if (v.find('K') != std::string::npos) tc.size *= 1024; else if (v.find('M') != std::string::npos) tc.size *= 1024 * 1024; }
            tc.line = (uint32_t)tt_topo_int(b + "coherency_line_size", 64);
            tc.ways = (uint32_t)tt_topo_int(b + "ways_of_associativity", 8);
            tc.mask = tt_topo_str(b + "shared_cpu_list", list) ? mask_of_list(list.c_str()) : bit(i);
            bool dup = false;
            for (auto &x : nt->caches) if (x.level == tc.level && x.type == tc.type && x.mask == tc.mask) dup = true;
            if (!dup) nt->caches.push_back(tc);
        }
    }
    /* EfficiencyClass: the rank of the core's capacity among the distinct capacities (0: slowest).
     * Intel hybrid: the CPUs of the PMU cpu_core are the P cores; all others (cpu_atom; cpu_lowpower from Arrow Lake H on)
     * are class 0, low power E cores too (inferred: Windows tells those apart by their missing L3). Asked first: x86 has
     * cpu_capacity as well by now, 1024 for all with Hyper-Threading, more for favoured P cores without (bug: one class,
     * or three). ARM and RISC-V: cpu_capacity. Without either: cpufreq/cpuinfo_max_freq when a >=20%
     * spread exists (avoiding false splits on homogeneous favored-core boost bins). */
    bool has_cap = false;
    if (tt_topo_str(root + "/sys/devices/cpu_core/cpus", buf)) {
        const uint64_t p_cores = mask_of_list(buf.c_str());
        for (int i = 0; i < nt->n; i++) cap[i] = p_cores & bit(i) ? 2 : 1;
        has_cap = true;
    }
    for (long c : cap) has_cap |= c >= 0;
    if (!has_cap) {
        std::vector<long> freq(nt->n, -1);
        long fmin = LONG_MAX, fmax = 0;
        for (int i = 0; i < nt->n; i++) {
            char p[160];
            snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", ids[i]);
            long f = tt_topo_int(root + p, -1);
            freq[i] = f;
            if (f > 0) {
                if (f < fmin) fmin = f;
                if (f > fmax) fmax = f;
            }
        }
        if (fmax > 0 && fmin < LONG_MAX && (int64_t)fmax * 5 >= (int64_t)fmin * 6) {
            long mid = fmin + (fmax - fmin) / 2;
            for (int i = 0; i < nt->n; i++)
                if (freq[i] > 0) cap[i] = (freq[i] >= mid) ? 2 : 1;
        }
    }
    std::vector<long> caps;
    for (long c : cap) if (c >= 0) { bool dup = false; for (long x : caps) dup |= x == c; if (!dup) caps.push_back(c); }
    for (uint64_t core : nt->cores) {
        nt->smt.push_back(__builtin_popcountll(core) > 1);
        long c = cap[__builtin_ctzll(core)]; uint8_t rank = 0;
        if (c >= 0) for (long x : caps) rank += x < c;
        nt->eff.push_back(rank);
    }
    for (auto &k : pkg_keys) nt->packages.push_back(k.second);
    if (nt->modules.empty()) nt->modules = nt->cores;
    return nt;
}
