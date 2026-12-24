/* What programs are told about the processors comes from one topology: counts, records, CPU sets, NUMA calls, WMI and the
 * number of the current processor (CPU2-1, CPU2-6, CPU2-11, CPU2-14, RDR-9). Started by tests/cpu_topology.sh:
 *   real N  on this computer's last two processors, or on its only one (N of them): every source agrees
 *   tree    on a made-up one: P cores 0 and 1 (node 0), E cores 2 and 3 with one L2 and no L3 (node 1), node 2 with memory
 *           only, two batteries and a USB supply; every source agrees and says that */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <winternl.h>
#include <wbemcli.h>
#include <stdio.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: %s  ", __LINE__, #c); printf("" __VA_ARGS__); printf("\n"); } } while (0)
typedef LONG (WINAPI *qsi_t)(ULONG, void *, ULONG, ULONG *);
typedef SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX lpix;

static DWORD ncpu, ncores, nnodes;
static ULONG_PTR node_mask[64];
static BYTE core_of[64], eff_of[64], llc_of[64], node_of[64];

static BYTE lowest(ULONG_PTR m) { BYTE b = 0; while (!(m >> b & 1)) b++; return b; }
static void records(void)
{
    static BYTE buf[1 << 16];
    BYTE level[64] = { 0 };
    DWORD len = sizeof buf, groups = 0;
    CHECK(GetLogicalProcessorInformationEx(RelationAll, (lpix *)buf, &len), "%lu", GetLastError());
    for (DWORD o = 0; o < len; o += ((lpix *)(buf + o))->Size) {
        lpix *x = (lpix *)(buf + o);
        if (x->Relationship == RelationGroup) {
            groups++;
            CHECK(x->Group.GroupInfo[0].ActiveProcessorCount == ncpu && x->Group.GroupInfo[0].MaximumProcessorCount == GetMaximumProcessorCount(0),
                  "active %u maximum %u GetMaximumProcessorCount %lu of %lu", x->Group.GroupInfo[0].ActiveProcessorCount, x->Group.GroupInfo[0].MaximumProcessorCount, GetMaximumProcessorCount(0), ncpu);
        }
        if (x->Relationship == RelationNumaNode) { CHECK(x->NumaNode.NodeNumber == nnodes); node_mask[nnodes++] = x->NumaNode.GroupMask.Mask; }
        if (x->Relationship == RelationProcessorCore) ncores++;
        for (DWORD i = 0; i < ncpu; i++) {
            if (x->Relationship == RelationProcessorCore && x->Processor.GroupMask[0].Mask >> i & 1) { core_of[i] = lowest(x->Processor.GroupMask[0].Mask); eff_of[i] = x->Processor.EfficiencyClass; }
            if (x->Relationship == RelationNumaNode && x->NumaNode.GroupMask.Mask >> i & 1) node_of[i] = (BYTE)x->NumaNode.NodeNumber;
            if (x->Relationship == RelationCache && x->Cache.Type != CacheInstruction && x->Cache.GroupMask.Mask >> i & 1 && x->Cache.Level >= level[i]) { level[i] = x->Cache.Level; llc_of[i] = lowest(x->Cache.GroupMask.Mask); }
        }
    }
    CHECK(groups == 1 && nnodes && ncores);
}
static void cpu_sets(void)
{
    BOOL (WINAPI *get)(void *, ULONG, ULONG *, HANDLE, ULONG) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemCpuSetInformation");
    struct { DWORD size, type, id; WORD group; BYTE index, core, llc, node, eff, flags; DWORD sched; ULONGLONG tag; } s[64];
    ULONG len = 0;
    CHECK(get && get(s, sizeof s, &len, NULL, 0) && len == ncpu * 32);
    for (DWORD i = 0; i < ncpu; i++)
        CHECK(s[i].index == i && s[i].core == core_of[i] && s[i].llc == llc_of[i] && s[i].node == node_of[i] && s[i].eff == eff_of[i],
              "cpu %lu: core %u/%u llc %u/%u node %u/%u class %u/%u", i, s[i].core, core_of[i], s[i].llc, llc_of[i], s[i].node, node_of[i], s[i].eff, eff_of[i]);
}
static void numa(qsi_t qsi)
{
    ULONG high = 99, len = 0;
    CHECK(GetNumaHighestNodeNumber(&high) && high + 1 == nnodes, "highest %lu, %lu records", high, nnodes);
    struct { ULONG highest, reserved; GROUP_AFFINITY a[64]; } map = { 99 };
    struct { ULONG highest, reserved; ULONGLONG avail[64]; } mem = { 99 };
    CHECK(!qsi(55, &map, sizeof map, &len) && map.highest + 1 == nnodes && len == 8 + nnodes * sizeof(GROUP_AFFINITY), "highest %lu length %lu", map.highest, len);
    CHECK(!qsi(60, &mem, sizeof mem, &len) && mem.highest + 1 == nnodes && len == 8 + nnodes * 8, "highest %lu length %lu", mem.highest, len);
    for (DWORD n = 0; n < nnodes; n++) {
        ULONGLONG m = 99, a = 0; GROUP_AFFINITY ga = { 99 };
        CHECK(GetNumaNodeProcessorMask((UCHAR)n, &m) && m == node_mask[n], "node %lu: %llx %llx", n, m, (ULONGLONG)node_mask[n]);
        CHECK(GetNumaNodeProcessorMaskEx((USHORT)n, &ga) && ga.Mask == node_mask[n] && !ga.Group && map.a[n].Mask == node_mask[n]);
        CHECK(GetNumaAvailableMemoryNode((UCHAR)n, &a) && a && mem.avail[n], "node %lu: %llu %llu", n, a, mem.avail[n]);
    }
    SetLastError(0);
    ULONGLONG m;
    CHECK(!GetNumaNodeProcessorMask((UCHAR)nnodes, &m) && GetLastError() == ERROR_INVALID_PARAMETER);
    for (DWORD i = 0; i < ncpu; i++) {
        UCHAR n = 99; USHORT nx = 99; PROCESSOR_NUMBER p = { 0, (BYTE)i, 0 };
        CHECK(GetNumaProcessorNode((UCHAR)i, &n) && n == node_of[i] && GetNumaProcessorNodeEx(&p, &nx) && nx == n, "cpu %lu: %u %u %u", i, n, nx, node_of[i]);
    }
}
static void numbers(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ULONG (WINAPI *rtl)(void) = (void *)GetProcAddress(nt, "RtlGetCurrentProcessorNumber");
    LONG (WINAPI *ntex)(PROCESSOR_NUMBER *) = (void *)GetProcAddress(nt, "NtGetCurrentProcessorNumberEx");
    for (DWORD i = 0; i < ncpu; i++) {
        PROCESSOR_NUMBER p = { 9, 99, 9 }, q = { 9, 99, 9 };
        CHECK(SetThreadAffinityMask(GetCurrentThread(), (ULONG_PTR)1 << i));
        GetCurrentProcessorNumberEx(&p);
        CHECK(GetCurrentProcessorNumber() == i && p.Number == i && !p.Group && !p.Reserved, "cpu %lu: %lu %u", i, GetCurrentProcessorNumber(), p.Number);
        CHECK(rtl && rtl() == i);
        CHECK(!ntex || (!ntex(&q) && q.Number == i && !q.Group && !q.Reserved), "cpu %lu: %u", i, q.Number);
    }
    CHECK(SetThreadAffinityMask(GetCurrentThread(), ncpu >= 8 * sizeof(ULONG_PTR) ? ~(ULONG_PTR)0 : ((ULONG_PTR)1 << ncpu) - 1));
    CHECK(GetCurrentProcessorNumber() < ncpu);
}
static long wmi_cpu(IWbemServices *svc, const WCHAR *prop)
{
    long r = -1; ULONG got = 0;
    IEnumWbemClassObject *en = NULL; IWbemClassObject *o = NULL;
    BSTR lang = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT * FROM Win32_Processor");
    if (SUCCEEDED(IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK) {
        VARIANT v; VariantInit(&v);
        if (SUCCEEDED(IWbemClassObject_Get(o, prop, 0, &v, NULL, NULL)) && SUCCEEDED(VariantChangeType(&v, &v, 0, VT_I4))) r = V_I4(&v);
        VariantClear(&v);
        IWbemClassObject_Release(o);
    }
    if (en) IEnumWbemClassObject_Release(en);
    SysFreeString(lang); SysFreeString(q);
    return r;
}
static void wmi(int tree)
{
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)) && SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc))
          && SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)));
    SysFreeString(ns);
    if (!svc) return;
    CHECK(wmi_cpu(svc, L"NumberOfCores") == (long)ncores, "%ld, %lu records", wmi_cpu(svc, L"NumberOfCores"), ncores);
    CHECK(wmi_cpu(svc, L"NumberOfLogicalProcessors") == (long)ncpu);
    if (tree) CHECK(wmi_cpu(svc, L"L2CacheSize") == 6144 && wmi_cpu(svc, L"L3CacheSize") == 30720, "%ld %ld", wmi_cpu(svc, L"L2CacheSize"), wmi_cpu(svc, L"L3CacheSize"));
    IWbemServices_Release(svc); IWbemLocator_Release(loc);
}
int main(int argc, char **argv)
{
    const int tree = argc > 1 && !strcmp(argv[1], "tree");
    SYSTEM_INFO si; GetSystemInfo(&si);
    ncpu = si.dwNumberOfProcessors;
    CHECK(ncpu == (argc > 2 ? (DWORD)atoi(argv[2]) : 4), "%lu", ncpu);
    if (ncpu > 64) return 1;
    records();
    cpu_sets();
    numa((qsi_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation"));
    numbers();
    wmi(tree);
    if (tree) {
        CHECK(ncores == 4 && eff_of[0] == 1 && eff_of[1] == 1 && eff_of[2] == 0 && eff_of[3] == 0, "%lu cores, classes %u %u %u %u", ncores, eff_of[0], eff_of[1], eff_of[2], eff_of[3]);
        CHECK(llc_of[0] == 0 && llc_of[1] == 0 && llc_of[2] == 2 && llc_of[3] == 2);
        CHECK(nnodes == 3 && node_mask[0] == 3 && node_mask[1] == 12 && node_mask[2] == 0, "%lu nodes", nnodes);
        ULONGLONG a = 0;
        CHECK(GetNumaAvailableMemoryNode(1, &a) && a == 1550 * 1024, "%llu", a);
        /* 60 Wh at 90 % and 20 Wh at 10 %, charging by USB */
        SYSTEM_POWER_STATUS ps; memset(&ps, 0xEE, sizeof ps);
        CHECK(GetSystemPowerStatus(&ps) && ps.ACLineStatus == 1 && ps.BatteryLifePercent == 70 && ps.BatteryFlag == (1 | 8),
              "line %u percent %u flags %u", ps.ACLineStatus, ps.BatteryLifePercent, ps.BatteryFlag);
    }
    printf(fails ? "CPU TOPOLOGY FAILED (%d)\n" : "CPU TOPOLOGY OK\n", fails);
    return fails != 0;
}
