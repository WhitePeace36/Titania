/* src/util/cpu_topo.h on made-up /sys trees: hybrid Intel processors, two CCDs, SMT off, holes in the numbering, NUMA nodes,
 * virtual machines, ARM (contents as Documentation/ABI/testing/sysfs-devices-system-cpu and admin-guide/cputopology.rst
 * describe them; the Intel ones as the kernel's hybrid PMUs cpu_core, cpu_atom and cpu_lowpower list their CPUs) */
#include "util/cpu_topo.h"
#include <functional>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>

static int fails;
static const char *which = "";
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d %s: %s  ", which, __LINE__, #c, "" __VA_ARGS__); show(); } } while (0)
static std::string top, root;
static std::unique_ptr<tt_cpu_topo> t;

static void show()
{
    if (!t) { printf("\n"); return; }
    printf("classes");
    for (size_t i = 0; i < t->cores.size(); i++) printf(" %llx:%d", (unsigned long long)t->cores[i], t->eff[i]);
    printf("\n");
}
static void put(const std::string &path, const std::string &text)
{
    std::string p = root + path;
    for (size_t i = top.size() + 1; (i = p.find('/', i)) != std::string::npos; i++) mkdir(p.substr(0, i).c_str(), 0755);
    FILE *f = fopen(p.c_str(), "w");
    if (!f) { perror(p.c_str()); exit(2); }
    fprintf(f, "%s\n", text.c_str());
    fclose(f);
}
struct cpu {
    int pkg = 0, core = 0; std::string threads = "", l2 = "", l3 = ""; int cap = -1, freq = 0; int l3_kb = 32768;
};
static void put_cpu(int id, const cpu &c)
{
    const std::string d = "/sys/devices/system/cpu/cpu" + std::to_string(id) + "/";
    put(d + "topology/physical_package_id", std::to_string(c.pkg));
    put(d + "topology/core_id", std::to_string(c.core));
    put(d + "topology/core_cpus_list", c.threads);
    put(d + "topology/thread_siblings_list", c.threads);
    if (!c.l2.empty()) put(d + "topology/cluster_cpus_list", c.l2);
    if (c.cap >= 0) put(d + "cpu_capacity", std::to_string(c.cap));
    if (c.freq) put(d + "cpufreq/cpuinfo_max_freq", std::to_string(c.freq));
    auto cache = [&](int index, int level, const char *type, int kb, const std::string &shared) {
        const std::string e = d + "cache/index" + std::to_string(index) + "/";
        put(e + "level", std::to_string(level)); put(e + "type", type); put(e + "size", std::to_string(kb) + "K");
        put(e + "coherency_line_size", "64"); put(e + "ways_of_associativity", "12"); put(e + "shared_cpu_list", shared);
    };
    cache(0, 1, "Data", 48, c.threads); cache(1, 1, "Instruction", 32, c.threads);
    if (!c.l2.empty()) cache(2, 2, "Unified", 2048, c.l2);
    if (!c.l3.empty()) cache(3, 3, "Unified", c.l3_kb, c.l3);
}
static std::string list(int a, int b) { return a == b ? std::to_string(a) : std::to_string(a) + "-" + std::to_string(b); }
static void tree(const char *name) { which = name; root = top + "/" + name; t.reset(); }
static void parse(const char *online) { put("/sys/devices/system/cpu/online", online); t.reset(tt_cpu_topo_read(root, tt_parse_cpulist(online))); t->nodes = tt_topo_nodes(root, t->ids); }
/* the classes of all cores, in order, as a string of digits */
static std::string classes() { std::string s; for (uint8_t e : t->eff) s += (char)('0' + e); return s; }
static int smt_cores() { int n = 0; for (bool b : t->smt) n += b; return n; }
static std::vector<uint64_t> caches(int level) { std::vector<uint64_t> r; for (auto &c : t->caches) if (c.level == level && c.type != 1) r.push_back(c.mask); return r; }
typedef std::vector<uint64_t> masks;

/* p cores (two threads each with smt), then e cores in groups of four with one L2; the last lp of them have no L3 */
static int hybrid(int p, bool smt, int e, int lp, const std::function<int(int)> &cap)
{
    int id = 0, n = p * (smt ? 2 : 1) + e;
    const std::string l3 = list(0, n + (lp ? -lp : 0) - 1);
    for (int i = 0; i < p; i++) {
        const std::string both = list(id, smt ? id + 1 : id);
        for (int k = 0; k < (smt ? 2 : 1); k++, id++) put_cpu(id, { .core = i * 4, .threads = both, .l2 = both, .l3 = l3, .cap = cap(id) });
    }
    const int first = id;
    for (int i = 0; i < e; i++, id++) {
        const bool low = i >= e - lp;
        const int a = low ? first + e - lp : first + i / 4 * 4;
        put_cpu(id, { .core = p * 4 + i, .threads = std::to_string(id), .l2 = list(a, low ? n - 1 : a + 3), .l3 = low ? "" : l3, .cap = cap(id) });
    }
    return first;
}

int main()
{
    char dir[] = "/tmp/titania-cputopo-XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 2; }
    top = dir;
    const auto same = [](int) { return 1024; };
    const auto none = [](int) { return -1; };

    /* CPU2-1: 8 P cores with Hyper-Threading and 8 E cores; newer kernels give every CPU the capacity 1024 */
    tree("8P8E");
    CHECK(hybrid(8, true, 8, 0, same) == 16);
    put("/sys/devices/cpu_core/cpus", "0-15"); put("/sys/devices/cpu_atom/cpus", "16-23");
    parse("0-23");
    CHECK(t->n == 24 && t->cores.size() == 16 && smt_cores() == 8);
    CHECK(classes() == "1111111100000000");
    CHECK(t->modules.size() == 10 && caches(2).size() == 10 && caches(3) == masks{ 0xFFFFFF });
    CHECK(t->packages == masks{ 0xFFFFFF } && t->nodes == masks{ 0xFFFFFF });
    /* a program held on the P cores sees a uniform processor */
    t.reset(tt_cpu_topo_read(root, tt_parse_cpulist("0-7")));
    CHECK(t->cores.size() == 4 && classes() == "0000" && caches(3) == masks{ 0xFF });

    tree("8P8E-older-kernel");
    hybrid(8, true, 8, 0, none);
    put("/sys/devices/cpu_core/cpus", "0-15"); put("/sys/devices/cpu_atom/cpus", "16-23");
    parse("0-23");
    CHECK(classes() == "1111111100000000");

    /* CPU2-2: without Hyper-Threading the kernel sets capacities, the favoured P cores have a higher one */
    tree("6P8E-no-smt");
    hybrid(6, false, 8, 0, [](int c) { return c < 2 ? 1024 : c < 6 ? 960 : 600; });
    put("/sys/devices/cpu_core/cpus", "0-5"); put("/sys/devices/cpu_atom/cpus", "6-13");
    parse("0-13");
    CHECK(t->cores.size() == 14 && smt_cores() == 0);
    CHECK(classes() == "11111100000000");

    /* Meteor Lake: the two low power E cores are in cpu_atom too, they have an L2 of their own and no L3 */
    tree("meteor-lake");
    hybrid(6, true, 10, 2, same);
    put("/sys/devices/cpu_core/cpus", "0-11"); put("/sys/devices/cpu_atom/cpus", "12-21");
    parse("0-21");
    CHECK(t->cores.size() == 16 && classes() == "1111110000000000");
    CHECK(caches(3) == masks{ 0xFFFFF } && caches(2).back() == 0x300000);

    /* Arrow Lake H: they are another kind of core and have a PMU of their own */
    tree("arrow-lake-h");
    hybrid(6, false, 10, 2, [](int c) { return c < 6 ? 1024 : c < 14 ? 700 : 400; });
    put("/sys/devices/cpu_core/cpus", "0-5"); put("/sys/devices/cpu_atom/cpus", "6-13"); put("/sys/devices/cpu_lowpower/cpus", "14-15");
    parse("0-15");
    CHECK(classes() == "1111110000000000");

    /* Ryzen with two CCDs, 3D V-Cache on the first: one class, two last level caches; the second CCD clocks higher */
    tree("two-ccd");
    for (int i = 0; i < 32; i++) {
        const int c = i % 16, a = c / 8 * 8;
        const std::string th = std::to_string(c) + "," + std::to_string(c + 16);
        put_cpu(i, { .core = c, .threads = th, .l2 = th, .l3 = list(a, a + 7) + "," + list(a + 16, a + 23),
                     .cap = 1024, .freq = a ? 5700000 : 5250000, .l3_kb = a ? 32768 : 98304 });
    }
    parse("0-31");
    CHECK(t->cores.size() == 16 && smt_cores() == 16 && t->cores[0] == 0x10001 && classes() == "0000000000000000");
    CHECK(caches(3) == (masks{ 0x00FF00FF, 0xFF00FF00 }) && t->packages.size() == 1);
    CHECK(t->caches[3].level == 3 && t->caches[3].size == 98304u * 1024);

    /* cores of two clocks: the capacities decide where there are any, the clocks only without them (CPUT-Q1: what Windows
     * says is not recorded) */
    for (int cap : { 1024, -1 }) {
        tree(cap < 0 ? "no-capacities-two-clocks" : "equal-capacities-two-clocks");
        for (int i = 0; i < 8; i++) put_cpu(i, { .core = i, .threads = std::to_string(i), .l2 = std::to_string(i), .l3 = i < 4 ? "0-3" : "4-7", .cap = cap, .freq = i < 4 ? 5100000 : 3300000 });
        parse("0-7");
        CHECK(classes() == (cap < 0 ? "11110000" : "00000000"));
    }
    /* 4 Zen 5 and 8 Zen 5c cores with SMT, each kind with an L3 of its own */
    tree("zen5-zen5c");
    for (int i = 0; i < 24; i++) {
        const int c = i % 12;
        const std::string th = std::to_string(c) + "," + std::to_string(c + 12);
        put_cpu(i, { .core = c, .threads = th, .l2 = th, .l3 = c < 4 ? "0-3,12-15" : "4-11,16-23", .cap = 1024, .freq = c < 4 ? 5100000 : 3300000, .l3_kb = c < 4 ? 16384 : 8192 });
    }
    parse("0-23");
    CHECK(t->cores.size() == 12 && smt_cores() == 12 && classes() == "000000000000");
    CHECK(caches(3) == (masks{ 0x00F00F, 0xFF0FF0 }));

    /* CPU2-15: core_id counts anew in each die */
    tree("core-id-per-die");
    for (int i = 0; i < 8; i++) put_cpu(i, { .core = i % 4, .threads = std::to_string(i), .l3 = i < 4 ? "0-3" : "4-7" });
    parse("0-7");
    CHECK(t->cores.size() == 8 && smt_cores() == 0);
    CHECK(t->modules == t->cores);

    /* SMT switched off: the second threads (odd numbers) are gone */
    tree("smt-off");
    for (int i = 0; i < 8; i += 2) put_cpu(i, { .core = i / 2, .threads = std::to_string(i), .l2 = std::to_string(i), .l3 = "0,2,4,6", .cap = 1024 });
    parse("0,2,4,6");
    CHECK(t->n == 4 && t->cores == (masks{ 1, 2, 4, 8 }) && smt_cores() == 0 && classes() == "0000" && caches(3) == masks{ 0xF });

    tree("hole");
    for (int i : { 0, 1, 4, 5, 6, 7 }) put_cpu(i, { .core = i / 2, .threads = list(i / 2 * 2, i / 2 * 2 + 1), .l2 = list(i / 2 * 2, i / 2 * 2 + 1), .l3 = "0-1,4-7", .cap = 1024 });
    parse("0-1,4-7");
    CHECK(t->ids[2] == 4 && t->cores == (masks{ 3, 12, 48 }) && smt_cores() == 3 && caches(3) == masks{ 0x3F });

    /* two sockets, and a node 2 with memory only */
    tree("numa");
    for (int i = 0; i < 8; i++) put_cpu(i, { .pkg = i / 4, .core = i % 4, .threads = std::to_string(i), .l3 = i < 4 ? "0-3" : "4-7", .cap = 1024 });
    put("/sys/devices/system/node/node0/cpulist", "0-3"); put("/sys/devices/system/node/node1/cpulist", "4-7"); put("/sys/devices/system/node/node2/cpulist", "");
    put("/sys/devices/system/node/online", "0-2");
    put("/sys/devices/system/node/node5/cpulist", "0");   /* not in the list: not looked for */
    parse("0-7");
    CHECK(t->cores.size() == 8 && t->packages == (masks{ 0x0F, 0xF0 }) && t->nodes == (masks{ 0x0F, 0xF0, 0 }));

    /* a virtual machine: no capacities, no clusters, no clocks, every CPU a package */
    tree("vm");
    for (int i = 0; i < 4; i++) put_cpu(i, { .pkg = i, .threads = std::to_string(i) });
    parse("0-3");
    CHECK(t->cores.size() == 4 && t->packages.size() == 4 && classes() == "0000" && t->modules == t->cores);

    /* ARM: little, big and prime cores are ranked by capacity */
    tree("arm");
    for (int i = 0; i < 8; i++) put_cpu(i, { .core = i, .threads = std::to_string(i), .l3 = "0-7", .cap = i < 4 ? 430 : i < 7 ? 760 : 1024 });
    parse("0-7");
    CHECK(classes() == "00001112");

    tree("one-cpu");
    put_cpu(0, { .threads = "0", .l2 = "0", .l3 = "0", .cap = 1024 });
    parse("0");
    CHECK(t->n == 1 && t->cores == masks{ 1 } && t->packages == masks{ 1 } && t->nodes == masks{ 1 } && classes() == "0");

    /* kernels before 5.3 have only the old name of the list; a container may hide /sys altogether */
    tree("old-names");
    for (int i = 0; i < 4; i++) {
        const std::string d = "/sys/devices/system/cpu/cpu" + std::to_string(i) + "/topology/";
        put(d + "physical_package_id", "0"); put(d + "core_id", std::to_string(i / 2)); put(d + "thread_siblings_list", list(i / 2 * 2, i / 2 * 2 + 1));
    }
    parse("0-3");
    CHECK(t->cores == (masks{ 3, 12 }) && smt_cores() == 2);
    tree("no-sys");
    parse("0-3");
    CHECK(t->cores.size() == 4 && t->packages == masks{ 15 } && t->nodes == masks{ 15 } && classes() == "0000");

    const std::string rm = "rm -rf -- '" + top + "'";
    if (system(rm.c_str())) fails++;
    if (fails) { printf("CPU_TOPO FAILED (%d)\n", fails); return 1; }
    printf("CPU_TOPO OK\n");
    return 0;
}
