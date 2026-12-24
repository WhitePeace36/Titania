/* Machine identity (src/fingerprint.cpp, docs/arch/identity.md).
 *   fingerprint.exe dump    every identity value a program can read, one "key=value" per line, after checks that
 *                           the APIs agree with each other and the values look like Windows'. tests/fingerprint.sh
 *                           runs it twice (two starts) and compares, and on a fake host (TITANIA_FP_ROOT) against
 *                           tests/fingerprint.golden, so a change of a value or of its derivation fails.
 *   fingerprint.exe setguid G   sets the prefix's MachineGuid (the golden run's fixed install)
 *   fingerprint.exe api     GetComputerName(Ex), GetVolumeInformation, the volume GUID APIs: success and error cases.
 *   fingerprint.exe disk    \\.\PhysicalDriveN, \\.\C:, \\?\Volume{G} with their IOCTLs, QueryDosDevice: success and
 *                           error cases, the values as WMI's ("disk fake": also the fake host's partition and device ids).
 *   fingerprint.exe vol X   drive X:'s serial and the persisted volume keys; mhz: the reported clock (registry, WMI);
 *                           setcpubrand B: the CPU brand the prefix's clock was persisted for.
 *   fingerprint.exe guidrace L [G]  drive L:'s volume GUID and the orphaned \\??\\Volume values (eight at once: one
 *                           GUID); G: a file to wait for first, with the registry open (the start gate).
 *   fingerprint.exe ownaddr     the own name's IPv4 addresses and the adapters' OperStatus.
 *   fingerprint.exe hotplug D   disks plugged in and removed while running (D: the fake host's /sys/block): numbers and
 *                           handles keep naming their disks. */
#define COBJMACROS
#define _WIN32_DCOM
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <objbase.h>
#include <wbemidl.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <cpuid.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static void out(const char *k, const char *v) { printf("%s=%s\n", k, v); }
static void outu(const char *k, unsigned long long v) { char b[32]; snprintf(b, sizeof b, "%llu", v); out(k, b); }
static void outx(const char *k, unsigned long long v) { char b[32]; snprintf(b, sizeof b, "%08llX", v); out(k, b); }
static void w2a(const WCHAR *w, char *a, int n) { WideCharToMultiByte(CP_UTF8, 0, w, -1, a, n, NULL, NULL); }

/* ---- WMI */
static IWbemServices *svc;
static int wmi_open(void)
{
    IWbemLocator *loc = NULL;
    if (FAILED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc))) return 0;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    HRESULT hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns); IWbemLocator_Release(loc);
    return SUCCEEDED(hr);
}
static void var_str(VARIANT *v, char *s, int n)
{
    if (V_VT(v) == VT_BSTR) w2a(V_BSTR(v), s, n);
    else if (V_VT(v) == VT_I4) snprintf(s, n, "%ld", (long)V_I4(v));
    else if (V_VT(v) == VT_BOOL) snprintf(s, n, "%d", V_BOOL(v) ? 1 : 0);
    else snprintf(s, n, "(vt %d)", V_VT(v));
}
/* the values of `props` (comma-separated) of every instance; `first` gets instance 0's first property */
static int wmi_dump(const WCHAR *cls, const char *props, char *first, int nfirst)
{
    WCHAR q[128]; swprintf(q, 128, L"SELECT * FROM %ls", cls);
    BSTR lang = SysAllocString(L"WQL"), bq = SysAllocString(q);
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, lang, bq, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    SysFreeString(lang); SysFreeString(bq);
    if (FAILED(hr)) { printf("FAIL: query %ls: %08lx\n", cls, (unsigned long)hr); fails++; return 0; }
    int idx = 0;
    IWbemClassObject *o; ULONG got;
    while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1) {
        char list[512]; snprintf(list, sizeof list, "%s", props);
        int pi = 0;
        for (char *p = strtok(list, ","); p; p = strtok(NULL, ","), pi++) {
            WCHAR wp[64]; MultiByteToWideChar(CP_UTF8, 0, p, -1, wp, 64);
            VARIANT v; VariantInit(&v);
            char val[512] = "(missing)";
            if (SUCCEEDED(IWbemClassObject_Get(o, wp, 0, &v, NULL, NULL))) var_str(&v, val, sizeof val);
            VariantClear(&v);
            char key[160]; snprintf(key, sizeof key, "wmi.%ls[%d].%s", cls, idx, p);
            out(key, val);
            if (!idx && !pi && first) snprintf(first, nfirst, "%s", val);
        }
        IWbemClassObject_Release(o);
        idx++;
    }
    IEnumWbemClassObject_Release(en);
    return idx;
}
/* one property of instance 0 */
static void wmi_one(const WCHAR *cls, const char *prop, char *val, int n)
{
    WCHAR q[160]; swprintf(q, 160, L"SELECT %hs FROM %ls", prop, cls);
    BSTR lang = SysAllocString(L"WQL"), bq = SysAllocString(q);
    IEnumWbemClassObject *en = NULL;
    snprintf(val, n, "(missing)");
    if (SUCCEEDED(IWbemServices_ExecQuery(svc, lang, bq, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en) {
        IWbemClassObject *o; ULONG got;
        if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1) {
            WCHAR wp[64]; MultiByteToWideChar(CP_UTF8, 0, prop, -1, wp, 64);
            VARIANT v; VariantInit(&v);
            if (SUCCEEDED(IWbemClassObject_Get(o, wp, 0, &v, NULL, NULL))) var_str(&v, val, n);
            VariantClear(&v);
            IWbemClassObject_Release(o);
        }
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(lang); SysFreeString(bq);
}

static int reg_sz(HKEY root, const char *key, const char *name, char *val, DWORD n)
{
    val[0] = 0;   /* the 64-bit view: a 32-bit program has no MachineGuid in its own, as on Windows */
    return !RegGetValueA(root, key, name, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, val, &n);
}
static DWORD reg_dword(HKEY root, const char *key, const char *name)
{
    DWORD d = 0xFFFFFFFF, n = sizeof d;
    RegGetValueA(root, key, name, RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, NULL, &d, &n);
    return d;
}
#define NTCV "Software\\Microsoft\\Windows NT\\CurrentVersion"
#define CNKEY "System\\CurrentControlSet\\Control\\ComputerName\\ComputerName"

static int is_guid_lower(const char *g)   /* MachineGuid: lower-case 8-4-4-4-12, no braces */
{
    if (strlen(g) != 36) return 0;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (g[i] != '-') return 0; }
        else if (!((g[i] >= '0' && g[i] <= '9') || (g[i] >= 'a' && g[i] <= 'f'))) return 0;
    }
    return 1;
}

typedef NTSTATUS (NTAPI *qvif_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);


/* the product key DigitalProductId(4) carries (Windows 8+ encoding, as key readers decode it) */
static void decode_key(const BYTE *k15, char *out)
{
    static const char chars[] = "BCDFGHJKMPQRTVWXY2346789";
    BYTE k[15]; memcpy(k, k15, 15);
    int win8 = (k[14] / 6) & 1, last = 0;
    k[14] = (BYTE)((k[14] & 0xF7) | ((win8 & 2) * 4));
    char d[26]; d[25] = 0;
    for (int i = 24; i >= 0; i--) {
        int cur = 0;
        for (int j = 14; j >= 0; j--) { cur = cur * 256 ^ k[j]; k[j] = (BYTE)(cur / 24); cur %= 24; }
        d[i] = chars[cur]; last = cur;
    }
    char s[27];
    if (win8) {   /* the first digit says where the N goes */
        int n = 0;
        for (int i = 1; i <= last; i++) s[n++] = d[i];
        s[n++] = 'N';
        for (int i = last + 1; i < 25; i++) s[n++] = d[i];
        s[n] = 0;
    } else memcpy(s, d, 26);
    int o = 0;
    for (int i = 0; i < 25; i++) { if (i && i % 5 == 0) out[o++] = '-'; out[o++] = s[i]; }
    out[o] = 0;
}
static unsigned long long fnv_bytes(const BYTE *b, size_t n) { unsigned long long h = 1469598103934665603ull; for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 1099511628211ull; return h; }
static int cpu_ident(char *out, int n)   /* what Windows writes as CentralProcessor Identifier */
{
    unsigned a, b, c, d; char v[13];
    __cpuid(0, a, b, c, d); memcpy(v, &b, 4); memcpy(v + 4, &d, 4); memcpy(v + 8, &c, 4); v[12] = 0;
    __cpuid(1, a, b, c, d);
    return snprintf(out, n, "%s Family %u Model %u Stepping %u", !strcmp(v, "AuthenticAMD") || !strcmp(v, "HygonGenuine") ? "AMD64" : "Intel64",
                    ((a >> 8) & 0xF) + ((a >> 20) & 0xFF), ((a >> 4) & 0xF) | ((a >> 12) & 0xF0), a & 0xF);
}
/* IOCTL_STORAGE_QUERY_PROPERTY's string at `off` */
static const char *desc_str(const BYTE *b, DWORD got, DWORD off) { return off && off < got ? (const char *)b + off : ""; }

static int fake_host;   /* "dump fake": tests/fingerprint.sh's fake host (TITANIA_FP_ROOT): its adapters are not GetAdaptersAddresses' */
static void dump(void)
{
    char buf[512], a[512], b[512];
    /* ---- CPUID: the real CPU (Titania never changes it); EBX's APIC id depends on the core this runs on */
    unsigned r0[4], r1[4];
    __cpuid(0, r0[0], r0[1], r0[2], r0[3]);
    char vendor[13]; memcpy(vendor, &r0[1], 4); memcpy(vendor + 4, &r0[3], 4); memcpy(vendor + 8, &r0[2], 4); vendor[12] = 0;
    out("cpuid.vendor", vendor);
    __cpuid(1, r1[0], r1[1], r1[2], r1[3]);
    outx("cpuid.1.eax", r1[0]); outx("cpuid.1.ebx", r1[1] & 0x00FFFFFF); outx("cpuid.1.ecx", r1[2]); outx("cpuid.1.edx", r1[3]);
    /* ---- WMI */
    CHECK(wmi_open());
    if (svc) {
        wmi_dump(L"Win32_BIOS", "Manufacturer,SMBIOSBIOSVersion,Version,SerialNumber,ReleaseDate,SMBIOSMajorVersion,SMBIOSMinorVersion", NULL, 0);
        wmi_dump(L"Win32_BaseBoard", "Manufacturer,Product,Version,SerialNumber", NULL, 0);
        char uuid[64]; wmi_dump(L"Win32_ComputerSystemProduct", "UUID,IdentifyingNumber,Name,Vendor,Version", uuid, sizeof uuid);
        char csname[64]; wmi_dump(L"Win32_ComputerSystem", "Name,DNSHostName,Manufacturer,Model,UserName,HypervisorPresent", csname, sizeof csname);
        char osserial[64]; wmi_dump(L"Win32_OperatingSystem", "SerialNumber,InstallDate,Version,BuildNumber,Caption,CSName", osserial, sizeof osserial);
        wmi_dump(L"Win32_Processor", "ProcessorId,Name,Manufacturer,Caption,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed", NULL, 0);
        wmi_dump(L"Win32_DiskDrive", "SerialNumber,Model,PNPDeviceID,Size,DeviceID", NULL, 0);
        wmi_dump(L"Win32_PhysicalMedia", "SerialNumber,Tag", NULL, 0);
        wmi_dump(L"Win32_NetworkAdapter", "MACAddress,GUID,PNPDeviceID,NetConnectionID,Index,InterfaceIndex,Caption", NULL, 0);
        char lvol[32]; wmi_dump(L"Win32_LogicalDisk", "VolumeSerialNumber", lvol, sizeof lvol);
        wmi_dump(L"Win32_VideoController", "PNPDeviceID", NULL, 0);
        wmi_dump(L"Win32_PhysicalMemory", "SerialNumber,Capacity", NULL, 0);

        /* the same values through the other APIs */
        char pid[64]; CHECK(reg_sz(HKEY_LOCAL_MACHINE, NTCV, "ProductId", pid, sizeof pid));
        CHECK(!strcmp(pid, osserial));   /* bug: no ProductId in the registry */
        int p1, p2, p3, p4; char tail;
        CHECK(sscanf(pid, "%5d-%5d-%5d-AA%3d%c", &p1, &p2, &p3, &p4, &tail) == 4 && strlen(pid) == 23);
        DWORD inst = reg_dword(HKEY_LOCAL_MACHINE, NTCV, "InstallDate");
        CHECK(inst != 0xFFFFFFFF && inst > 1600000000u);
        wmi_one(L"Win32_OperatingSystem", "InstallDate", a, sizeof a);
        time_t t = (time_t)inst; struct tm *tm = gmtime(&t);
        snprintf(b, sizeof b, "%04d%02d%02d%02d%02d%02d.000000+000", tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday, tm->tm_hour, tm->tm_min, tm->tm_sec);
        CHECK(!strcmp(a, b));   /* bug: WMI said 2020-01-01 */
        ULONGLONG itime = 0; DWORD n8 = sizeof itime;
        CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, NTCV, "InstallTime", RRF_RT_REG_QWORD | RRF_SUBKEY_WOW6464KEY, NULL, &itime, &n8) && itime == (ULONGLONG)inst * 10000000ull + 116444736000000000ull);
        WCHAR cn[64]; DWORD cl = 64;
        CHECK(GetComputerNameW(cn, &cl)); w2a(cn, a, sizeof a);
        CHECK(!strcmp(a, csname));   /* bug: "TITANIA" here, the host name in WMI */
        CHECK(reg_sz(HKEY_LOCAL_MACHINE, CNKEY, "ComputerName", b, sizeof b) && !strcmp(a, b));
        {   /* the environment and the account lookups name the same computer (bug: COMPUTERNAME=TITANIA, no USERDOMAIN,
             * LookupAccountName's domain "TITANIA") */
            char e[64], un[64], dom[64]; DWORD ul = sizeof un, dl = sizeof dom; SID_NAME_USE use;
            BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sid;
            CHECK(GetEnvironmentVariableA("COMPUTERNAME", e, sizeof e) && !strcmp(e, a));
            CHECK(GetEnvironmentVariableA("USERDOMAIN", e, sizeof e) && !strcmp(e, a));
            CHECK(GetEnvironmentVariableA("LOGONSERVER", e, sizeof e) && e[0] == '\\' && e[1] == '\\' && !strcmp(e + 2, a));
            CHECK(GetUserNameA(un, &ul));
            CHECK(LookupAccountNameA(NULL, un, sid, &sl, dom, &dl, &use) && !strcmp(dom, a) && use == SidTypeUser);
            ul = sizeof un; dl = sizeof dom;
            CHECK(LookupAccountSidA(NULL, sid, un, &ul, dom, &dl, &use) && !strcmp(dom, a));
            sl = sizeof sid; dl = sizeof dom;
            SetLastError(0xdeadbeef);
            CHECK(!LookupAccountNameA(NULL, "no-such-user-here", sid, &sl, dom, &dl, &use) && GetLastError() == ERROR_NONE_MAPPED);
            /* LookupAccountNameA (bug: unresolved): a short domain buffer asks for its size */
            sl = sizeof sid; dl = 1;
            SetLastError(0xdeadbeef);
            CHECK(!LookupAccountNameA(NULL, un, sid, &sl, dom, &dl, &use) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && dl == strlen(a) + 1);
            sl = sizeof sid; dl = sizeof dom;
            SetLastError(0xdeadbeef);
            /* a NULL name is the computer's domain account (Wine advapi32 security.c test_LookupAccountName: SidTypeDomain) */
            CHECK(LookupAccountNameA(NULL, NULL, sid, &sl, dom, &dl, &use) && use == SidTypeDomain);
        }
        CHECK(strlen(a) >= 1 && strlen(a) <= 15 && strspn(a, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") == strlen(a));
        wmi_one(L"Win32_ComputerSystem", "HypervisorPresent", a, sizeof a);
        CHECK(atoi(a) == (int)(r1[2] >> 31));   /* bug: always false */
        /* SMBIOS: the system UUID as WMI's */
        UINT need = GetSystemFirmwareTable(0x52534D42 /* 'RSMB' */, 0, NULL, 0);
        BYTE *sm = malloc(need);
        CHECK(sm && GetSystemFirmwareTable(0x52534D42 /* 'RSMB' */, 0, sm, need) == need);
        if (sm) {
            unsigned long long h = 1469598103934665603ull;
            for (UINT i = 0; i < need; i++) h = (h ^ sm[i]) * 1099511628211ull;
            snprintf(a, sizeof a, "%016llX", h); out("rsmb.fnv", a);
            BYTE *p = sm + 8, *end = sm + need;
            while (p + 4 <= end && p[0] != 1) { p += p[1]; while (p + 1 < end && (p[0] || p[1])) p++; p += 2; }
            if (p + 0x18 <= end && p[0] == 1) {
                BYTE *u = p + 8;
                snprintf(a, sizeof a, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                         u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
                CHECK(!strcmp(a, uuid));
            } else CHECK(!"no SMBIOS type 1");
            free(sm);
        }
        /* volume serials: one value in every API (bug: a constant, st_dev, st_dev) */
        DWORD vs = 0;
        CHECK(GetVolumeInformationA("C:\\", NULL, 0, &vs, NULL, NULL, NULL, 0));
        snprintf(a, sizeof a, "%08lX", (unsigned long)vs); CHECK(!strcmp(a, lvol));
        DWORD zs = 0;
        CHECK(GetVolumeInformationA("Z:\\", NULL, 0, &zs, NULL, NULL, NULL, 0));
        HANDLE f = CreateFileA("C:\\windows", 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        if (f != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION bi; CHECK(GetFileInformationByHandle(f, &bi) && bi.dwVolumeSerialNumber == vs);
            FILE_ID_INFO id; CHECK(GetFileInformationByHandleEx(f, FileIdInfo, &id, sizeof id) && id.VolumeSerialNumber == vs);
            qvif_t q = (qvif_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryVolumeInformationFile");
            BYTE fv[64]; IO_STATUS_BLOCK io;
            CHECK(q && !q(f, &io, fv, sizeof fv, 1 /* FileFsVolumeInformation */) && *(ULONG *)(fv + 8) == vs && *(ULONG *)(fv + 12) == 0);
            CloseHandle(f);
        }
        /* network adapters: WMI's GUID is GetAdaptersAddresses' name */
        ULONG len = 0; GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &len);
        IP_ADAPTER_ADDRESSES *aa = malloc(len ? len : 1);
        if (aa && GetAdaptersAddresses(AF_UNSPEC, 0, NULL, aa, &len) == NO_ERROR) {
            int i = 0;
            for (IP_ADAPTER_ADDRESSES *x = aa; x; x = x->Next) {
                if (x->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
                char mac[32] = ""; for (ULONG k = 0; k < x->PhysicalAddressLength && k < 8; k++) sprintf(mac + strlen(mac), k ? "-%02X" : "%02X", x->PhysicalAddress[k]);
                MIB_IF_ROW2 row; memset(&row, 0, sizeof row); row.InterfaceIndex = x->IfIndex;
                char perm[32] = "";
                if (GetIfEntry2(&row) == NO_ERROR) for (ULONG k = 0; k < row.PhysicalAddressLength && k < 8; k++) sprintf(perm + strlen(perm), k ? "-%02X" : "%02X", row.PermanentPhysicalAddress[k]);
                char key[64]; snprintf(key, sizeof key, "net[%d].name", i); out(key, x->AdapterName);
                snprintf(key, sizeof key, "net[%d].mac", i); out(key, mac);
                snprintf(key, sizeof key, "net[%d].permanent", i); out(key, perm);
                snprintf(key, sizeof key, "net[%d].ifindex", i); outu(key, x->IfIndex);
                i++;
            }
        }
        free(aa);
        BSTR lang = SysAllocString(L"WQL"), bq = SysAllocString(L"SELECT GUID, InterfaceIndex FROM Win32_NetworkAdapter");
        IEnumWbemClassObject *en = NULL;
        if (!fake_host && SUCCEEDED(IWbemServices_ExecQuery(svc, lang, bq, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en) {
            IWbemClassObject *o; ULONG got;
            while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &got) == S_OK && got == 1) {
                VARIANT v; VariantInit(&v);
                VARIANT vi; VariantInit(&vi);
                LONG wifi = SUCCEEDED(IWbemClassObject_Get(o, L"InterfaceIndex", 0, &vi, NULL, NULL)) && V_VT(&vi) == VT_I4 ? V_I4(&vi) : -1;
                if (SUCCEEDED(IWbemClassObject_Get(o, L"GUID", 0, &v, NULL, NULL)) && V_VT(&v) == VT_BSTR) {
                    w2a(V_BSTR(&v), a, sizeof a);
                    ULONG l2 = 0; GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &l2);
                    IP_ADAPTER_ADDRESSES *ab = malloc(l2 ? l2 : 1); int found = 0;
                    if (ab && GetAdaptersAddresses(AF_UNSPEC, 0, NULL, ab, &l2) == NO_ERROR)
                        for (IP_ADAPTER_ADDRESSES *x = ab; x; x = x->Next) if (!_stricmp(x->AdapterName, a)) found = (LONG)x->IfIndex == wifi ? 2 : 1;
                    free(ab);
                    CHECK(found);   /* bug: WMI made a GUID of its own */
                    CHECK(found == 2);   /* bug: InterfaceIndex counted the sorted names, not IfIndex */
                }
                VariantClear(&v);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(lang); SysFreeString(bq);
    }
    /* ---- registry */
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Cryptography", "MachineGuid", a, sizeof a)); out("reg.MachineGuid", a);
    CHECK(is_guid_lower(a));
    reg_sz(HKEY_LOCAL_MACHINE, NTCV, "ProductId", a, sizeof a); out("reg.ProductId", a);
    outu("reg.InstallDate", reg_dword(HKEY_LOCAL_MACHINE, NTCV, "InstallDate"));
    reg_sz(HKEY_LOCAL_MACHINE, NTCV, "CurrentBuild", a, sizeof a); out("reg.CurrentBuild", a);
    reg_sz(HKEY_LOCAL_MACHINE, NTCV, "CurrentBuildNumber", b, sizeof b); out("reg.CurrentBuildNumber", b);
    DWORD ubr = reg_dword(HKEY_LOCAL_MACHINE, NTCV, "UBR"); outu("reg.UBR", ubr);
    reg_sz(HKEY_LOCAL_MACHINE, CNKEY, "ComputerName", a, sizeof a); out("reg.ComputerName", a);
    static const char *const strs[] = { "DisplayVersion", "ReleaseId", "BuildLab", "BuildLabEx", "ProductName", "EditionID" };
    for (int i = 0; i < 6; i++) { char k[64]; reg_sz(HKEY_LOCAL_MACHINE, NTCV, strs[i], a, sizeof a); snprintf(k, sizeof k, "reg.%s", strs[i]); out(k, a); CHECK(a[0]); }
    /* the DNS host name: one value in GetComputerNameEx, gethostname, GetNetworkParams and the registry */
    char dns[256];
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname", dns, sizeof dns)); out("reg.Hostname", dns);
    { WCHAR wd[256]; DWORD dl = 256; CHECK(GetComputerNameExW(ComputerNameDnsHostname, wd, &dl)); w2a(wd, a, sizeof a); CHECK(!strcmp(a, dns)); out("GetComputerNameEx.DnsHostname", a);
      dl = 256; CHECK(GetComputerNameExW(ComputerNamePhysicalDnsFullyQualified, wd, &dl)); w2a(wd, a, sizeof a); CHECK(!strcmp(a, dns)); }
    { WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd); char h[256] = ""; CHECK(!gethostname(h, sizeof h) && !strcmp(h, dns)); out("gethostname", h);
      struct hostent *he = gethostbyname(h); CHECK(he != NULL);   /* the own name resolves, whatever the Linux host is called now */
      WSACleanup(); }
    { ULONG fl = 0; GetNetworkParams(NULL, &fl); FIXED_INFO *fi = malloc(fl ? fl : 1);
      char dom[256] = "x"; reg_sz(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Domain", dom, sizeof dom);
      CHECK(fi && GetNetworkParams(fi, &fl) == NO_ERROR && !strcmp(fi->HostName, dns));
      if (fi) CHECK(!strcmp(fi->DomainName, dom));   /* bug: the live host's domain suffix, not the persisted one */
      free(fi); }
    /* the own name resolves to the adapters' addresses, never to loopback alone, also when the host's name does not
     * resolve (the fake host's never does; bug: "localhost", so a LAN game host advertised 127.0.0.1) */
    char tb[512];
    { WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
      int lan = 0;
      ULONG l2 = 0; GetAdaptersAddresses(AF_INET, 0, NULL, NULL, &l2);
      IP_ADAPTER_ADDRESSES *ab = malloc(l2 ? l2 : 1);
      if (ab && GetAdaptersAddresses(AF_INET, 0, NULL, ab, &l2) == NO_ERROR)
          for (IP_ADAPTER_ADDRESSES *x = ab; x; x = x->Next) if (x->IfType != IF_TYPE_SOFTWARE_LOOPBACK && x->OperStatus == IfOperStatusUp && x->FirstUnicastAddress) lan = 1;
      free(ab);
      struct hostent *he = gethostbyname(dns);
      CHECK(he != NULL);
      /* also on a host whose /etc/hosts names its name 127.0.1.1 (Debian/Arch default; bug: Guild Wars 2 logged
       * "IpAddr: 127.0.1.1": the Linux host's name was resolved first) */
      if (he && lan) {
          int loop_only = 1;
          for (char **p = he->h_addr_list; *p; p++) if ((unsigned char)(*p)[0] != 127) loop_only = 0;
          CHECK(!loop_only);
      }
      struct addrinfo hints = { 0 }, *ai = NULL; hints.ai_family = AF_INET;
      CHECK(!getaddrinfo(dns, "80", &hints, &ai) && ai);
      if (ai && lan) CHECK(((struct sockaddr_in *)ai->ai_addr)->sin_port == htons(80) && ((unsigned char *)&((struct sockaddr_in *)ai->ai_addr)->sin_addr)[0] != 127);
      if (ai) freeaddrinfo(ai);
      WSACleanup(); }
    /* HKLM\HARDWARE: the CPU as CPUID and WMI say (bug: "Intel64 Family 6 Model 0 Stepping 0" on every CPU, ~MHz the
     * current clock), the firmware as WMI's DMI values (bug: absent) */
    {
        char want[96]; cpu_ident(want, sizeof want);
        CHECK(reg_sz(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "Identifier", a, sizeof a) && !strcmp(a, want));
        out("reg.hw.Identifier", a);
        /* the CPU in the environment, as Windows sets it: the Identifier with the vendor, GetSystemInfo's level and
         * revision (bug: absent; Guild Wars 2 logged "AuthenticAMD:15" for a Zen CPU, its own CPUID base family) */
        {
            unsigned ca, cb, cc, cd; char v[13], e[128], x[160];
            __cpuid(0, ca, cb, cc, cd); memcpy(v, &cb, 4); memcpy(v + 4, &cd, 4); memcpy(v + 8, &cc, 4); v[12] = 0;
            snprintf(x, sizeof x, "%s, %s", want, v);
            CHECK(GetEnvironmentVariableA("PROCESSOR_IDENTIFIER", e, sizeof e) && !strcmp(e, x));
            SYSTEM_INFO s3; GetSystemInfo(&s3);
            snprintf(x, sizeof x, "%u", s3.wProcessorLevel);
            CHECK(GetEnvironmentVariableA("PROCESSOR_LEVEL", e, sizeof e) && !strcmp(e, x));
            snprintf(x, sizeof x, "%04x", s3.wProcessorRevision);
            CHECK(GetEnvironmentVariableA("PROCESSOR_REVISION", e, sizeof e) && !strcmp(e, x));
            __cpuid(1, ca, cb, cc, cd);
            if (((ca >> 8) & 0xF) == 0xF) CHECK(s3.wProcessorLevel == 0xF + ((ca >> 20) & 0xFF));   /* Zen: 23, 25, 26, never the base family 15 */
        }
        DWORD mhz = reg_dword(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "~MHz");
        outu("reg.hw.~MHz", mhz);
        CHECK(mhz > 0 && mhz < 100000);
        SYSTEM_INFO si2; GetNativeSystemInfo(&si2);
        snprintf(tb, sizeof tb, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%lu", si2.dwNumberOfProcessors - 1);
        CHECK(reg_dword(HKEY_LOCAL_MACHINE, tb, "~MHz") == mhz && reg_sz(HKEY_LOCAL_MACHINE, tb, "Identifier", buf, sizeof buf) && !strcmp(buf, want));
        if (svc) {
            wmi_one(L"Win32_Processor", "Caption", tb, sizeof tb); CHECK(!strcmp(tb, want));
            wmi_one(L"Win32_Processor", "MaxClockSpeed", tb, sizeof tb); CHECK((DWORD)atoi(tb) == mhz);
        }
        static const char *const bios[] = { "SystemManufacturer", "SystemProductName", "SystemFamily", "SystemSKU", "SystemVersion", "BaseBoardManufacturer",
                                            "BaseBoardProduct", "BaseBoardVersion", "BIOSVendor", "BIOSVersion", "BIOSReleaseDate" };
        for (int i = 0; i < 11; i++) {
            char k[64]; snprintf(k, sizeof k, "reg.bios.%s", bios[i]);
            CHECK(reg_sz(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", bios[i], a, sizeof a)); out(k, a);
        }
        outu("reg.bios.BiosMajorRelease", reg_dword(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BiosMajorRelease"));
        outu("reg.bios.BiosMinorRelease", reg_dword(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BiosMinorRelease"));
        if (svc) {
            reg_sz(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer", a, sizeof a);
            wmi_one(L"Win32_ComputerSystemProduct", "Vendor", tb, sizeof tb); CHECK(!strcmp(a, tb));
            reg_sz(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVersion", a, sizeof a);
            wmi_one(L"Win32_BIOS", "SMBIOSBIOSVersion", tb, sizeof tb); CHECK(!strcmp(a, tb));
        }
        BYTE ms[512]; DWORD ml = sizeof ms;
        CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System", "SystemBiosVersion", RRF_RT_REG_MULTI_SZ, NULL, ms, &ml) && ml > 2);
        if (svc) { wmi_one(L"Win32_BIOS", "Version", tb, sizeof tb); CHECK(!strcmp((char *)ms, tb)); }
        out("reg.hw.SystemBiosVersion", (char *)ms);
        /* SYSTEM\HardwareConfig: LastConfig is the SMBIOS UUID */
        CHECK(reg_sz(HKEY_LOCAL_MACHINE, "SYSTEM\\HardwareConfig", "LastConfig", a, sizeof a));
        if (svc) {
            wmi_one(L"Win32_ComputerSystemProduct", "UUID", tb, sizeof tb);
            char lu[64]; snprintf(lu, sizeof lu, "{%s}", tb); for (char *c = lu; *c; c++) *c = (char)tolower((unsigned char)*c);
            CHECK(!strcmp(a, lu));
        }
        snprintf(tb, sizeof tb, "SYSTEM\\HardwareConfig\\%s", a);
        CHECK(reg_sz(HKEY_LOCAL_MACHINE, tb, "SystemManufacturer", buf, sizeof buf));
    }
    /* DigitalProductId(4): Windows' layouts with the ProductId (bug: absent) */
    {
        BYTE d3[0x200], d4[0x600]; DWORD l3 = sizeof d3, l4 = sizeof d4;
        char pid2[64] = ""; reg_sz(HKEY_LOCAL_MACHINE, NTCV, "ProductId", pid2, sizeof pid2);
        CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, NTCV, "DigitalProductId", RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, d3, &l3) && l3 == 0xA4 && *(DWORD *)d3 == 0xA4);
        CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, NTCV, "DigitalProductId4", RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, d4, &l4) && l4 == 0x4F8 && *(DWORD *)d4 == 0x4F8);
        CHECK(*(WORD *)(d3 + 4) == 3 && *(WORD *)(d4 + 4) == 4);
        CHECK(!memcmp(d3 + 8, pid2, strlen(pid2) + 1));
        CHECK(!memcmp(d3 + 0x34, d4 + 0x328, 15));
        char key[32]; decode_key(d3 + 0x34, key); out("reg.DigitalProductId.key", key);
        snprintf(a, sizeof a, "%016llX", fnv_bytes(d3, l3)); out("reg.DigitalProductId.fnv", a);
        WCHAR *ed = (WCHAR *)(d4 + 0x378); w2a(ed, a, sizeof a); CHECK(!strcmp(a, "Professional"));
        BYTE w3[0x200]; DWORD lw = sizeof w3;   /* the 32-bit view: the same */
        CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion", "DigitalProductId", RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, w3, &lw) && lw == l3 && !memcmp(w3, d3, l3));
    }
    /* volume GUIDs: one per drive, the same in every API and in MountedDevices (bug: Volume{7174616e-6961-...}, the
     * same on every machine) */
    {
        DWORD drv = GetLogicalDrives(); int listed = 0;
        WCHAR vol[64]; HANDLE fv = FindFirstVolumeW(vol, 64);
        CHECK(fv != INVALID_HANDLE_VALUE);
        char seen[26][64] = { { 0 } };
        if (fv != INVALID_HANDLE_VALUE) { do { w2a(vol, seen[listed], 64); listed++; } while (listed < 26 && FindNextVolumeW(fv, vol, 64)); FindVolumeClose(fv); }
        int ndrv = 0;
        for (int d = 0; d < 26; d++) if (drv >> d & 1) {
            ndrv++;
            WCHAR root[4] = { (WCHAR)('A' + d), ':', '\\', 0 }, paths[16]; DWORD ret = 0;
            char k[32]; snprintf(k, sizeof k, "volguid.%c", 'A' + d);
            if (!GetVolumeNameForVolumeMountPointW(root, vol, 64)) { CHECK(!"GetVolumeNameForVolumeMountPointW"); continue; }
            w2a(vol, a, sizeof a); out(k, a);
            CHECK(strlen(a) == 49 && !strncmp(a, "\\\\?\\Volume{", 11) && a[47] == '}' && a[48] == '\\' && strncmp(a + 11, "7174616e-6961", 13));
            for (char *c = a + 11; *c != '}'; c++) CHECK(!(*c >= 'A' && *c <= 'F'));   /* lower case, as Windows */
            int found = 0; for (int i = 0; i < listed; i++) if (!strcmp(seen[i], a)) found = 1;
            CHECK(found);   /* FindFirst/NextVolume lists it */
            CHECK(GetVolumePathNamesForVolumeNameW(vol, paths, 16, &ret) && paths[0] == root[0] && paths[1] == ':' && ret == 5);
            DWORD s1 = 0, s2 = 0;
            CHECK(GetVolumeInformationW(root, NULL, 0, &s1, NULL, NULL, NULL, 0) && GetVolumeInformationW(vol, NULL, 0, &s2, NULL, NULL, NULL, 0) && s1 == s2);
            /* MountedDevices: \DosDevices\X: and \??\Volume{guid} with the same data, the GUID's bytes after DMIO:ID: */
            char dn[32]; snprintf(dn, sizeof dn, "\\DosDevices\\%c:", 'A' + d);
            BYTE m1[64], m2[64]; DWORD n1 = sizeof m1, n2 = sizeof m2;
            char vn[64]; snprintf(vn, sizeof vn, "\\??\\%.*s", 44, a + 4);
            CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", dn, RRF_RT_REG_BINARY, NULL, m1, &n1) && n1 == 24 && !memcmp(m1, "DMIO:ID:", 8));
            CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", vn, RRF_RT_REG_BINARY, NULL, m2, &n2) && n2 == n1 && !memcmp(m1, m2, n1));
            GUID g; memcpy(&g, m1 + 8, 16);
            snprintf(tb, sizeof tb, "{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", (unsigned long)g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                     g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
            CHECK(!strncmp(a + 10, tb, 38));
        }
        CHECK(listed == ndrv);   /* every drive's volume, nothing else */
    }

    /* every drive's volume serial */
    DWORD drives = GetLogicalDrives();
    for (int d = 2; d < 26; d++) if (drives >> d & 1) {
        char r[4] = { (char)('A' + d), ':', '\\', 0 }, k[16]; DWORD vs = 0;
        snprintf(k, sizeof k, "volume.%c", 'A' + d);
        if (GetVolumeInformationA(r, NULL, 0, &vs, NULL, NULL, NULL, 0)) outx(k, vs); else out(k, "(error)");
    }
    /* ---- names and SID */
    WCHAR w[256]; DWORD wl = 256;
    CHECK(GetComputerNameW(w, &wl)); w2a(w, a, sizeof a); out("GetComputerName", a);
    wl = 256; CHECK(GetUserNameW(w, &wl)); w2a(w, a, sizeof a); out("GetUserName", a);
    HANDLE tok; BYTE tu[256]; DWORD tl;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && GetTokenInformation(tok, TokenUser, tu, sizeof tu, &tl)) {
        char *s = NULL;
        CHECK(ConvertSidToStringSidA(((TOKEN_USER *)tu)->User.Sid, &s));
        if (s) { out("user.sid", s); CHECK(!strncmp(s, "S-1-5-21-", 9)); LocalFree(s); }
        CloseHandle(tok);
    } else CHECK(!"token user");
    /* ---- version: one build everywhere */
    RTL_OSVERSIONINFOW vi = { sizeof vi };
    NTSTATUS (NTAPI *rgv)(RTL_OSVERSIONINFOW *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
    CHECK(rgv && !rgv(&vi));
    snprintf(a, sizeof a, "%lu.%lu.%lu", vi.dwMajorVersion, vi.dwMinorVersion, vi.dwBuildNumber); out("version", a);
    ULONG kbuild = *(volatile ULONG *)0x7FFE0260;
    CHECK(kbuild == vi.dwBuildNumber && *(volatile ULONG *)0x7FFE026C == vi.dwMajorVersion);
    PEB *peb = NtCurrentTeb()->ProcessEnvironmentBlock;
#ifdef _WIN64
    USHORT pbuild = *(USHORT *)((BYTE *)peb + 0x120);
#else
    USHORT pbuild = *(USHORT *)((BYTE *)peb + 0x0AC);
#endif
    CHECK(pbuild == vi.dwBuildNumber);
    snprintf(a, sizeof a, "%lu", vi.dwBuildNumber);
    CHECK(!strcmp(a, b));   /* registry CurrentBuildNumber */
    void (WINAPI *fam)(ULONGLONG *, DWORD *, DWORD *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetDeviceFamilyInfoEnum");
    ULONGLONG uap = 0; if (fam) fam(&uap, NULL, NULL);
    CHECK(fam && (uap >> 16 & 0xFFFF) == vi.dwBuildNumber && (uap & 0xFFFF) == ubr);
    if (svc) { wmi_one(L"Win32_OperatingSystem", "BuildNumber", a, sizeof a); CHECK((DWORD)atoi(a) == vi.dwBuildNumber); }
    outx("kuser.cookie", *(volatile ULONG *)0x7FFE0330);   /* per boot, not per process */
    SYSTEM_INFO si; GetNativeSystemInfo(&si);
    outu("sysinfo.processors", si.dwNumberOfProcessors); outu("sysinfo.level", si.wProcessorLevel); outu("sysinfo.revision", si.wProcessorRevision);
    MEMORYSTATUSEX ms = { sizeof ms }; GlobalMemoryStatusEx(&ms); outu("memory.total", ms.ullTotalPhys);
    (void)buf;
}

/* ---- API cases */
/* an NT name ("\Device\HarddiskVolumeN\x") back to its DOS name through QueryDosDevice, as programs do */
static int nt_to_dos(const WCHAR *nt, WCHAR *dos, size_t n)
{
    DWORD dm = GetLogicalDrives();
    for (int d = 0; d < 26; d++) if (dm >> d & 1) {
        WCHAR dn[3] = { (WCHAR)('A' + d), ':', 0 }, t[MAX_PATH];
        if (!QueryDosDeviceW(dn, t, MAX_PATH)) continue;
        size_t tl = wcslen(t);
        if (!_wcsnicmp(nt, t, tl) && nt[tl] == '\\') { swprintf(dos, n, L"%ls%ls", dn, nt + tl); return 1; }
    }
    return 0;
}
typedef DWORD (WINAPI *mapped_t)(HANDLE, void *, WCHAR *, DWORD);
typedef DWORD (WINAPI *imgname_t)(HANDLE, WCHAR *, DWORD);
typedef NTSTATUS (NTAPI *ntqo_t)(HANDLE, int, void *, ULONG, ULONG *);
/* every API that names a volume names the drive's own device, the one QueryDosDevice gives (bug, review 136 F1:
 * NtQueryObject, the process image name and GetMappedFileName said HarddiskVolume1 for every drive, so a Z: or D:
 * image mapped back to C:) */
static void nt_names(const WCHAR *file)
{
    WCHAR nt[MAX_PATH], dos[MAX_PATH];
    HANDLE f = CreateFileW(file, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(GetFinalPathNameByHandleW(f, nt, MAX_PATH, VOLUME_NAME_NT) && nt_to_dos(nt, dos, MAX_PATH) && !_wcsicmp(dos, file));
    ntqo_t ntqo = (ntqo_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    union { UNICODE_STRING us; BYTE b[2048]; } on; ULONG rl = 0;
    CHECK(ntqo && !ntqo(f, 1 /* ObjectNameInformation */, &on, sizeof on, &rl));
    swprintf(nt, MAX_PATH, L"%.*ls", (int)(on.us.Length / 2), on.us.Buffer);
    CHECK(nt_to_dos(nt, dos, MAX_PATH) && !_wcsicmp(dos, file));
    CloseHandle(f);
}
static void nt_image_names(void)
{
    WCHAR mod[MAX_PATH], nt[MAX_PATH], dos[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, mod, MAX_PATH));
    mapped_t mapped = (mapped_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32GetMappedFileNameW");
    imgname_t img = (imgname_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32GetProcessImageFileNameW");
    CHECK(mapped && mapped(GetCurrentProcess(), GetModuleHandleW(NULL), nt, MAX_PATH) && nt_to_dos(nt, dos, MAX_PATH) && !_wcsicmp(dos, mod));
    CHECK(img && img(GetCurrentProcess(), nt, MAX_PATH) && nt_to_dos(nt, dos, MAX_PATH) && !_wcsicmp(dos, mod));
    SetLastError(0xdead); CHECK(img && !img(GetCurrentProcess(), nt, 4) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    nt_names(mod);
    nt_names(L"C:\\windows");
}
static void api(void)
{
    WCHAR w[64], w2[64]; char a[64]; DWORD n;
    {   /* Titania's own data is out of a program's reach: HKLM\SECURITY denies access, as on Windows, and nothing is
         * left in HKLM\Software\Titania (bug: Cpu, Volumes, Wow64Views there for any program to read) */
        HKEY k; DWORD d, dl = sizeof d;
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SECURITY", 0, KEY_READ, &k) == ERROR_ACCESS_DENIED);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Security\\Runtime\\Cpu", 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_ACCESS_DENIED);
        CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SECURITY\\Mine", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_ACCESS_DENIED);
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime\\Cpu", "MHz", RRF_RT_REG_DWORD, NULL, &d, &dl) == ERROR_ACCESS_DENIED);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Titania", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_FILE_NOT_FOUND);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Titania", 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_FILE_NOT_FOUND);
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Titania", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
        CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &k));   /* still there */
        RegCloseKey(k);
        char owner[256]; DWORD ol = sizeof owner, ul = 256; char user[256];
        CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", "RegisteredOwner", RRF_RT_REG_SZ, NULL, owner, &ol));
        CHECK(GetUserNameA(user, &ul) && !strcmp(owner, user));   /* bug: "Titania" */
        /* every other API that names a key reaches neither SECURITY nor SAM (review 170 M1: copy, delete, rename did) */
        HKEY dst;
        CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TtCopy", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &dst, NULL));
        CHECK(RegCopyTreeW(HKEY_LOCAL_MACHINE, L"SECURITY\\Runtime", dst) == ERROR_ACCESS_DENIED);
        CHECK(RegCopyTreeA(HKEY_LOCAL_MACHINE, "Sam", dst) == ERROR_ACCESS_DENIED);
        CHECK(RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"SECURITY") == ERROR_ACCESS_DENIED);
        CHECK(RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime\\Cpu") == ERROR_ACCESS_DENIED);
        CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "SAM", KEY_WOW64_64KEY, 0) == ERROR_ACCESS_DENIED);
        CHECK(RegRenameKey(HKEY_LOCAL_MACHINE, L"SECURITY", L"Mine") == ERROR_ACCESS_DENIED);
        CHECK(RegRenameKey(HKEY_LOCAL_MACHINE, L"SECURITY\\Runtime", L"Mine") == ERROR_ACCESS_DENIED);
        /* SAM itself is open, SAM\SAM is the system's (Win11 26100, sweep156 rows tool.export.HKLM_SAM and tool.query_s.HKLM_SAM) */
        CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SAM", 0, KEY_READ, &k));
        {
            HKEY in; char name[16]; DWORD nl = sizeof name;
            CHECK(!RegEnumKeyExA(k, 0, name, &nl, NULL, NULL, NULL, NULL) && !strcmp(name, "SAM"));
            CHECK(RegOpenKeyExA(k, "SAM", 0, KEY_READ, &in) == ERROR_ACCESS_DENIED);
            CHECK(RegDeleteTreeA(k, "SAM") == ERROR_ACCESS_DENIED); CHECK(RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SAM") == ERROR_ACCESS_DENIED);
        }
        RegCloseKey(k);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SAM\\SAM", 0, KEY_READ, &k) == ERROR_ACCESS_DENIED);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Mine", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);   /* nothing renamed */
        /* the whole of HKLM copied: without them */
        CHECK(!RegCopyTreeW(HKEY_LOCAL_MACHINE, NULL, dst));
        CHECK(RegOpenKeyExA(dst, "SECURITY", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
        CHECK(RegOpenKeyExA(dst, "SAM", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
        CHECK(!RegOpenKeyExA(dst, "HARDWARE\\DESCRIPTION\\System", 0, KEY_READ, &k)); RegCloseKey(k);
        RegCloseKey(dst);
        CHECK(!RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TtCopy"));
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TtCopy");
        /* ... or saved */
        char file[MAX_PATH], line[512]; GetTempPathA(MAX_PATH, file); strcat(file, "tt-hklm.hiv"); DeleteFileA(file);
        CHECK(!RegSaveKeyA(HKEY_LOCAL_MACHINE, file, NULL));
        FILE *f = fopen(file, "rb"); int closed = 0, hw = 0;
        CHECK(f != NULL && fread(line, 1, 4, f) == 4 && !memcmp(line, "regf", 4));   /* a hive (Win11 26100, q1440.save.NtSaveKey.normal) */
        if (f) fclose(f);
        CHECK(!RegLoadAppKeyA(file, &k, KEY_READ, 0, 0));
        for (DWORD i = 0, n; n = sizeof line, !RegEnumKeyExA(k, i, line, &n, NULL, NULL, NULL, NULL); i++) {
            closed += !_strnicmp(line, "SECURITY", 8) || !_strnicmp(line, "SAM", 3);
            hw += !_stricmp(line, "SOFTWARE");
        }
        RegCloseKey(k);
        CHECK(!closed && hw);
        DeleteFileA(file);
    }
    {   /* both are listed under HKLM, as on Windows */
        char name[256]; int sec = 0, sam = 0;
        for (DWORD i = 0, nl = sizeof name; !RegEnumKeyExA(HKEY_LOCAL_MACHINE, i, name, &nl, NULL, NULL, NULL, NULL); i++, nl = sizeof name)
            { sec += !strcmp(name, "SECURITY"); sam += !strcmp(name, "SAM"); }
        CHECK(sec == 1 && sam == 1);
    }
    /* GetComputerNameW */
    n = 64; CHECK(GetComputerNameW(w, &n) && n == wcslen(w) && n >= 1 && n <= 15);
    DWORD len = n;
    n = len; SetLastError(0xdead); wcscpy(w2, L"x");
    CHECK(!GetComputerNameW(w2, &n) && GetLastError() == ERROR_BUFFER_OVERFLOW && n == len + 1);   /* no room for the terminator */
    n = 0; CHECK(!GetComputerNameW(NULL, &n) && GetLastError() == ERROR_BUFFER_OVERFLOW && n == len + 1);
    n = len + 1; CHECK(GetComputerNameW(w2, &n) && n == len && !wcscmp(w, w2));   /* exactly enough */
    /* GetComputerNameA */
    n = 64; CHECK(GetComputerNameA(a, &n) && n == len && strlen(a) == len);
    n = 1; CHECK(!GetComputerNameA(a, &n) && GetLastError() == ERROR_BUFFER_OVERFLOW && n == len + 1);
    /* GetComputerNameExW */
    n = 64; CHECK(GetComputerNameExW(ComputerNameNetBIOS, w2, &n) && !wcscmp(w, w2) && n == len);
    n = 64; CHECK(GetComputerNameExW(ComputerNamePhysicalDnsHostname, w2, &n) && n == wcslen(w2) && n >= 1 && n <= 63);
    DWORD dlen = n;
    n = dlen; CHECK(!GetComputerNameExW(ComputerNameDnsHostname, w2, &n) && GetLastError() == ERROR_MORE_DATA && n == dlen + 1);
    n = 64; wcscpy(w2, L"junk"); CHECK(GetComputerNameExW(ComputerNameDnsDomain, w2, &n) && n == 0 && !w2[0]);   /* a workgroup machine */
    n = 1; CHECK(!GetComputerNameExW(ComputerNameNetBIOS, w2, &n) && GetLastError() == ERROR_MORE_DATA && n == len + 1);
    n = 64; CHECK(!GetComputerNameExW(ComputerNameMax, w2, &n) && GetLastError() == ERROR_INVALID_PARAMETER);
    n = 64; CHECK(!GetComputerNameExW((COMPUTER_NAME_FORMAT)-1, w2, &n) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* GetVolumeInformationW */
    DWORD s = 0, s2 = 0, maxc = 0, fl = 0; WCHAR fs[16], label[16];
    CHECK(GetVolumeInformationW(L"C:\\", label, 16, &s, &maxc, &fl, fs, 16) && s && maxc == 255 && !wcscmp(fs, L"NTFS") && !label[0]);
    CHECK(GetVolumeInformationW(L"c:/", NULL, 0, &s2, NULL, NULL, NULL, 0) && s2 == s);
    s2 = 0; CHECK(GetVolumeInformationW(L"\\\\?\\C:\\", NULL, 0, &s2, NULL, NULL, NULL, 0) && s2 == s);
    WCHAR vol[64];
    if (GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 64)) {
        s2 = 0; CHECK(GetVolumeInformationW(vol, NULL, 0, &s2, NULL, NULL, NULL, 0) && s2 == s);
        size_t vl = wcslen(vol); vol[vl - 1] = 0;   /* no trailing backslash */
        SetLastError(0xdead); CHECK(!GetVolumeInformationW(vol, NULL, 0, &s2, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_NAME);
    } else CHECK(!"GetVolumeNameForVolumeMountPointW");
    CHECK(GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, NULL, 0));   /* nothing asked for */
    /* GetVolumeNameForVolumeMountPointW: a drive that does not exist, a buffer one too small, not a drive */
    {
        WCHAR v1[64], v2[64];
        CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", v1, 64) && GetVolumeNameForVolumeMountPointW(L"c:\\", v2, 64) && !wcscmp(v1, v2));
        SetLastError(0xdead); CHECK(!GetVolumeNameForVolumeMountPointW(L"C:\\", v2, 49) && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
        CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", v2, 50) && !wcscmp(v1, v2));   /* exactly enough */
        DWORD dm = GetLogicalDrives(); int miss = 0;
        for (int d = 3; d < 25; d++) if (!(dm >> d & 1)) { miss = d; break; }
        if (miss) { WCHAR m[4] = { (WCHAR)('A' + miss), ':', '\\', 0 }; SetLastError(0xdead); CHECK(!GetVolumeNameForVolumeMountPointW(m, v2, 64) && GetLastError() == ERROR_FILE_NOT_FOUND); }
        /* a UNC share of a server that does not exist: the open of the mount point fails first (STATUS_BAD_NETWORK_PATH),
         * before any reparse-point check (bug: the test wanted ERROR_NOT_A_REPARSE_POINT, the answer for a local directory) */
        SetLastError(0xdead); CHECK(!GetVolumeNameForVolumeMountPointW(L"\\\\server\\share\\", v2, 64) && GetLastError() == ERROR_BAD_NETPATH);
        SetLastError(0xdead); CHECK(!GetVolumeNameForVolumeMountPointW(L"\\\\?\\UNC\\server\\share\\", v2, 64) && GetLastError() == ERROR_BAD_NETPATH);   /* the same share */
        SetLastError(0xdead); CHECK(!GetVolumeNameForVolumeMountPointW(NULL, v2, 64) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* the name in upper case is the same volume; another GUID, or the old fixed pattern, is none */
        for (WCHAR *c = v1 + 11; *c && *c != '}'; c++) if (*c >= 'a' && *c <= 'f') *c -= 32;
        DWORD s3 = 0; CHECK(GetVolumeInformationW(v1, NULL, 0, &s3, NULL, NULL, NULL, 0) && s3 == s);
        WCHAR paths[16]; DWORD ret = 0; CHECK(GetVolumePathNamesForVolumeNameW(v1, paths, 16, &ret) && !wcscmp(paths, L"C:\\"));
        SetLastError(0xdead); CHECK(!GetVolumeInformationW(L"\\\\?\\Volume{7174616e-6961-4002-8000-000000000003}\\", NULL, 0, &s3, NULL, NULL, NULL, 0) && GetLastError() == ERROR_PATH_NOT_FOUND);
        /* Win11 26100 (Wave 906, Wine kernel32:volume): a well-formed GUID no volume has: ERROR_FILE_NOT_FOUND */
        SetLastError(0xdead); CHECK(!GetVolumePathNamesForVolumeNameW(L"\\\\?\\Volume{00000000-0000-4000-8000-000000000000}\\", paths, 16, &ret) && GetLastError() == ERROR_FILE_NOT_FOUND);
    }
    /* the current drive's root */
    WCHAR cwd[MAX_PATH]; GetCurrentDirectoryW(MAX_PATH, cwd);
    WCHAR root[4] = { cwd[0], ':', '\\', 0 };
    DWORD sc = 0; s2 = 0;
    CHECK(GetVolumeInformationW(NULL, NULL, 0, &s2, NULL, NULL, NULL, 0) && GetVolumeInformationW(root, NULL, 0, &sc, NULL, NULL, NULL, 0) && s2 == sc);
    /* errors: not the root, no trailing backslash, no such drive, not a drive (Win11 26100, Wave 906 / Wine kernel32:volume:
     * "C:\\windows" is ERROR_INVALID_NAME; "C:" is drive-relative, the root only while C:'s current directory is) */
    SetLastError(0xdead); CHECK(!GetVolumeInformationW(L"C:\\windows\\", NULL, 0, &s2, NULL, NULL, NULL, 0) && GetLastError() == ERROR_DIR_NOT_ROOT);
    SetLastError(0xdead); CHECK(!GetVolumeInformationW(L"C:\\windows", NULL, 0, &s2, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_NAME);
    CHECK(SetCurrentDirectoryW(L"C:\\windows"));
    SetLastError(0xdead); CHECK(!GetVolumeInformationW(L"C:", NULL, 0, &s2, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdead); CHECK(!GetVolumeInformationA("C:", NULL, 0, &s2, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_NAME);
    CHECK(SetCurrentDirectoryW(L"C:\\"));
    s2 = 0; CHECK(GetVolumeInformationW(L"C:", NULL, 0, &s2, NULL, NULL, NULL, 0) && s2 == s);
    CHECK(SetCurrentDirectoryW(cwd));
    int missing = 0; DWORD drives = GetLogicalDrives();
    for (int d = 3; d < 25; d++) if (!(drives >> d & 1)) { missing = d; break; }
    if (missing) {
        WCHAR m[4] = { (WCHAR)('A' + missing), ':', '\\', 0 };
        SetLastError(0xdead); CHECK(!GetVolumeInformationW(m, NULL, 0, &s2, NULL, NULL, NULL, 0) && GetLastError() == ERROR_PATH_NOT_FOUND);
    }
    SetLastError(0xdead); CHECK(!GetVolumeInformationW(L"nonsense\\", NULL, 0, &s2, NULL, NULL, NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND);   /* a relative folder that is not there: run21 sweep333 q1440.p2.GetVolumeInformation(Global\) A 0/2 | W 0/2 */
    /* GetVolumeInformationA */
    s2 = 0; char fsa[16];
    CHECK(GetVolumeInformationA("C:\\", NULL, 0, &s2, NULL, NULL, fsa, sizeof fsa) && s2 == s && !strcmp(fsa, "NTFS"));
    /* the same serial for a file on the volume, from any thread */
    HANDLE f = CreateFileW(L"C:\\windows", 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    BY_HANDLE_FILE_INFORMATION bi;
    CHECK(f != INVALID_HANDLE_VALUE && GetFileInformationByHandle(f, &bi) && bi.dwVolumeSerialNumber == s);
    CloseHandle(f);    nt_image_names();
}

/* ---- \\.\PhysicalDriveN, \\.\C: (src/diskdev.cpp): the same disks, order and serials as WMI */
typedef NTSTATUS (NTAPI *ntcf_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *ntdic_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
static void disk(void)
{
    char key[96], val[512];
    BYTE buf[4096]; DWORD got;
    STORAGE_PROPERTY_QUERY q; memset(&q, 0, sizeof q);
    CHECK(wmi_open());
    int n = 0;
    for (;; n++) {
        char path[64]; snprintf(path, sizeof path, "\\\\.\\PhysicalDrive%d", n);
        HANDLE h = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { CHECK(GetLastError() == ERROR_FILE_NOT_FOUND); break; }   /* one past the last disk */
        /* StorageDeviceProperty: the header first (how programs size the buffer), then all of it */
        q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
        STORAGE_DESCRIPTOR_HEADER hd = { 0 };
        CHECK(DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, &hd, sizeof hd, &got, NULL) && got == sizeof hd && hd.Size >= sizeof(STORAGE_DEVICE_DESCRIPTOR));
        CHECK(DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL) && got == hd.Size);
        STORAGE_DEVICE_DESCRIPTOR *dd = (STORAGE_DEVICE_DESCRIPTOR *)buf;
        CHECK(dd->Version == sizeof(STORAGE_DEVICE_DESCRIPTOR) && dd->Size == got && dd->DeviceType == 0);
        snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.vendor", n); out(key, desc_str(buf, got, dd->VendorIdOffset));
        snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.product", n); out(key, desc_str(buf, got, dd->ProductIdOffset));
        snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.revision", n); out(key, desc_str(buf, got, dd->ProductRevisionOffset));
        snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.serial", n); out(key, desc_str(buf, got, dd->SerialNumberOffset));
        snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.bus", n); outu(key, dd->BusType);
        snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.removable", n); outu(key, dd->RemovableMedia);
        /* = WMI's Win32_DiskDrive of the same index */
        char q2[128]; WCHAR wq[128];
        snprintf(q2, sizeof q2, "SELECT * FROM Win32_DiskDrive WHERE Index = %d", n); MultiByteToWideChar(CP_UTF8, 0, q2, -1, wq, 128);
        BSTR lang = SysAllocString(L"WQL"), bq = SysAllocString(wq);
        IEnumWbemClassObject *en = NULL; int matched = 0;
        if (svc && SUCCEEDED(IWbemServices_ExecQuery(svc, lang, bq, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en) {
            IWbemClassObject *o; ULONG g2;
            if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &g2) == S_OK && g2 == 1) {
                VARIANT v; VariantInit(&v);
                if (SUCCEEDED(IWbemClassObject_Get(o, L"SerialNumber", 0, &v, NULL, NULL)) && V_VT(&v) == VT_BSTR) { w2a(V_BSTR(&v), val, sizeof val); CHECK(!strcmp(val, desc_str(buf, got, dd->SerialNumberOffset))); matched++; }
                VariantClear(&v);
                if (SUCCEEDED(IWbemClassObject_Get(o, L"Model", 0, &v, NULL, NULL)) && V_VT(&v) == VT_BSTR) { w2a(V_BSTR(&v), val, sizeof val); CHECK(!strcmp(val, desc_str(buf, got, dd->ProductIdOffset))); matched++; }
                VariantClear(&v);
                if (SUCCEEDED(IWbemClassObject_Get(o, L"Size", 0, &v, NULL, NULL))) {
                    VariantChangeType(&v, &v, 0, VT_BSTR); w2a(V_BSTR(&v), val, sizeof val);
                    DISK_GEOMETRY_EX gx; CHECK(DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, &gx, sizeof gx, &got, NULL) && got >= 32);
                    CHECK((unsigned long long)gx.DiskSize.QuadPart == strtoull(val, NULL, 10)); matched++;
                }
                VariantClear(&v);
                IWbemClassObject_Release(o);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(lang); SysFreeString(bq);
        CHECK(matched == 3);
        /* a buffer smaller than the descriptor: as much as fits, Size tells the whole */
        CHECK(DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, 12, &got, NULL) && got == 12 && ((STORAGE_DESCRIPTOR_HEADER *)buf)->Size == hd.Size);
        /* StorageAdapterProperty */
        q.PropertyId = StorageAdapterProperty;
        STORAGE_ADAPTER_DESCRIPTOR ad; memset(&ad, 0xCC, sizeof ad);
        CHECK(DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, &ad, sizeof ad, &got, NULL) && got == sizeof ad && ad.Size == sizeof ad && ad.BusType == dd->BusType);
        /* PropertyExistsQuery: TRUE, nothing returned */
        q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyExistsQuery; got = 7;
        CHECK(DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, NULL, 0, &got, NULL) && got == 0);
        q.QueryType = PropertyStandardQuery;
        /* errors: no query (STATUS_INFO_LENGTH_MISMATCH), no room for the header, an unknown property, an unknown query type */
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, 4, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_BAD_LENGTH);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, NULL, 0, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_BAD_LENGTH);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, 4, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        q.PropertyId = (STORAGE_PROPERTY_ID)999;
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_NOT_SUPPORTED);
        /* an unknown query type, as the mask query: STATUS_NOT_SUPPORTED, as classpnp (bug, review 136 X2: ERROR_INVALID_PARAMETER) */
        q.PropertyId = StorageDeviceProperty; q.QueryType = (STORAGE_QUERY_TYPE)7;
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_NOT_SUPPORTED);
        q.QueryType = PropertyMaskQuery;
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_NOT_SUPPORTED);
        q.QueryType = PropertyStandardQuery;
        /* IOCTL_STORAGE_GET_DEVICE_NUMBER */
        STORAGE_DEVICE_NUMBER sdn; memset(&sdn, 0xCC, sizeof sdn);
        CHECK(DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn, sizeof sdn, &got, NULL) && got == sizeof sdn && sdn.DeviceType == FILE_DEVICE_DISK && sdn.DeviceNumber == (DWORD)n && sdn.PartitionNumber == 0);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn, 8, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        /* geometry */
        DISK_GEOMETRY dg;
        CHECK(DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &dg, sizeof dg, &got, NULL) && got == sizeof dg && dg.TracksPerCylinder == 255 && dg.SectorsPerTrack == 63 && dg.BytesPerSector >= 512);
        CHECK(dg.MediaType == (dd->RemovableMedia ? RemovableMedia : FixedMedia));
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &dg, sizeof dg - 1, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, buf, 24, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, buf, 31, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        /* GEOMETRY_EX with room for disk.c's DISK_GEOMETRY_EX_INTERNAL: the partition and detection information too, a
         * raw disk's (never partition table ids), min(buffer, 112) bytes (bug, review 136 X1: 32 bytes, so a program
         * hashing Partition.Gpt.DiskId hashed its own uninitialised buffer) */
        {
            typedef struct { DISK_GEOMETRY Geometry; LARGE_INTEGER DiskSize; DISK_PARTITION_INFO Partition; DISK_DETECTION_INFO Detection; } GEOX;
            CHECK(sizeof(GEOX) == 112 && offsetof(GEOX, Partition) == 32 && offsetof(GEOX, Detection) == 56 && sizeof(DISK_PARTITION_INFO) == 24 && sizeof(DISK_DETECTION_INFO) == 56);
            GEOX *gx = (GEOX *)buf;
            static const DWORD sizes[] = { 32, 40, 55, 56, 111, 112, 4096 };
            for (int i = 0; i < 7; i++) {
                memset(buf, 0xCC, sizeof buf); got = 0xdead;
                CHECK(DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, buf, sizes[i], &got, NULL));
                DWORD want = sizes[i] < 112 ? sizes[i] : 112;
                CHECK(got == want && buf[want] == 0xCC);   /* not a byte more */
                CHECK(gx->Geometry.TracksPerCylinder == 255 && gx->Geometry.SectorsPerTrack == 63 && gx->Geometry.BytesPerSector == dg.BytesPerSector);
                int zero = 1; for (DWORD k = 32; k < want; k++) if (buf[k] && !(want >= 56 && (k == 32 || k == 36)) && !(want >= 112 && k == 56)) zero = 0;
                CHECK(zero);   /* nothing undefined: zero beyond what is filled */
                if (want >= 56) CHECK(gx->Partition.SizeOfPartitionInfo == sizeof(DISK_PARTITION_INFO) && gx->Partition.PartitionStyle == PARTITION_STYLE_RAW && !gx->Partition.Mbr.Signature);
                if (want >= 112) CHECK(gx->Detection.SizeOfDetectInfo == sizeof(DISK_DETECTION_INFO) && gx->Detection.DetectionType == DetectNone);
            }
            snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.geometry", n);
            snprintf(val, sizeof val, "%llu:%d:%lu:%lu:%lu:%llu", (unsigned long long)gx->Geometry.Cylinders.QuadPart, (int)gx->Geometry.MediaType,
                     gx->Geometry.TracksPerCylinder, gx->Geometry.SectorsPerTrack, gx->Geometry.BytesPerSector, (unsigned long long)gx->DiskSize.QuadPart);
            out(key, val);
        }
        /* a disk has no volume extents; no data access: lengths, SMART, reads (ERROR_ACCESS_DENIED, as a standard user's handle) */
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_INVALID_FUNCTION);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, SMART_GET_VERSION, NULL, 0, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        SENDCMDINPARAMS sci; memset(&sci, 0, sizeof sci); sci.irDriveRegs.bCommandReg = 0xEC;
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, SMART_RCV_DRIVE_DATA, &sci, sizeof sci, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_GET_HOTPLUG_INFO, NULL, 0, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_INVALID_FUNCTION);
        SetLastError(0xdead); CHECK(!ReadFile(h, buf, 512, &got, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(GetFileType(h) == FILE_TYPE_DISK);
        /* overlapped: completes at once, the event set */
        OVERLAPPED ov; memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn, sizeof sdn, &got, &ov) && WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0);
        DWORD ob = 0; CHECK(GetOverlappedResult(h, &ov, &ob, FALSE) && ob == sizeof sdn);
        CloseHandle(ov.hEvent);
        /* the device ids (fake host: sdc's VPD page 0x83, the NVMe's NGUID) */
        q.PropertyId = StorageDeviceIdProperty;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL)) {
            STORAGE_DEVICE_ID_DESCRIPTOR *di = (STORAGE_DEVICE_ID_DESCRIPTOR *)buf;
            CHECK(di->Size == got && di->NumberOfIdentifiers >= 1);
            STORAGE_IDENTIFIER *id = (STORAGE_IDENTIFIER *)di->Identifiers;
            char hx[200] = ""; for (int k = 0; k < id->IdentifierSize && k < 64; k++) sprintf(hx + strlen(hx), "%02X", id->Identifier[k]);
            snprintf(key, sizeof key, "ioctl.PhysicalDrive%d.id0", n); snprintf(val, sizeof val, "%d:%d:%d:%s", id->CodeSet, id->Type, id->Association, hx); out(key, val);
        } else CHECK(GetLastError() == ERROR_NOT_SUPPORTED);
        CloseHandle(h);
        SetLastError(0xdead); CHECK(!DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn, sizeof sdn, &got, NULL) && GetLastError() == ERROR_INVALID_HANDLE);   /* closed */
    }
    outu("ioctl.disks", n);
    /* opens: data access needs an administrator (a standard user's ERROR_ACCESS_DENIED); attributes only, \\?\ and NT names open */
    if (n) {
        static const DWORD denied[] = { GENERIC_READ, GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE, GENERIC_ALL, FILE_READ_DATA, FILE_APPEND_DATA };
        for (int i = 0; i < 6; i++) { SetLastError(0xdead); CHECK(CreateFileA("\\\\.\\PhysicalDrive0", denied[i], 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED); }
        HANDLE h = CreateFileA("\\\\.\\PHYSICALDRIVE0", FILE_READ_ATTRIBUTES | SYNCHRONIZE, 3, NULL, OPEN_EXISTING, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
        h = CreateFileW(L"\\\\?\\PhysicalDrive0", 0, 3, NULL, OPEN_EXISTING, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
        ntcf_t ntcf = (ntcf_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateFile");
        ntdic_t ntdic = (ntdic_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
        UNICODE_STRING us; WCHAR nm[] = L"\\??\\PhysicalDrive0"; us.Buffer = nm; us.Length = (USHORT)(wcslen(nm) * 2); us.MaximumLength = us.Length + 2;
        OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        IO_STATUS_BLOCK io; h = NULL;
        CHECK(ntcf && !ntcf(&h, SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 3, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0) && io.Information == 0);
        q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
        CHECK(h && ntdic && !ntdic(h, NULL, NULL, NULL, &io, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf) && io.Status == 0 && io.Information == ((STORAGE_DESCRIPTOR_HEADER *)buf)->Size);
        CHECK(ntdic(h, NULL, NULL, NULL, &io, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, buf, sizeof buf) == (NTSTATUS)0xC0000022);   /* STATUS_ACCESS_DENIED */
        if (h) CloseHandle(h);
    }
    SetLastError(0xdead); CHECK(CreateFileA("\\\\.\\PhysicalDrive999", 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdead); CHECK(CreateFileA("\\\\.\\PhysicalDrive", 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdead); CHECK(CreateFileA("\\\\.\\PhysicalDrive-1", 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* \\.\C: the volume: its disk (drive_c's, PHYSICALDRIVE0) and extent */
    DWORD drives = GetLogicalDrives(); int missing = 0;
    for (int d = 3; d < 25; d++) if (!(drives >> d & 1)) { missing = d; break; }
    if (missing) { char m[8]; snprintf(m, sizeof m, "\\\\.\\%c:", 'A' + missing); SetLastError(0xdead); CHECK(CreateFileA(m, 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND); }
    /* Volume handles allow GENERIC_READ/WRITE for IOCTLs while raw block ReadFile/WriteFile remain denied */
    {
        HANDLE vr = CreateFileA("\\\\.\\C:", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(vr != INVALID_HANDLE_VALUE && GetFileType(vr) == FILE_TYPE_DISK);
        if (vr != INVALID_HANDLE_VALUE) {
            BYTE rb[512]; DWORD nr = 0;
            SetLastError(0xdead); CHECK(!ReadFile(vr, rb, sizeof rb, &nr, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0xdead); CHECK(!WriteFile(vr, rb, sizeof rb, &nr, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
            CloseHandle(vr);
        }
    }
    HANDLE v = CreateFileA("\\\\.\\C:", 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(v != INVALID_HANDLE_VALUE);
    if (v != INVALID_HANDLE_VALUE) {
        VOLUME_DISK_EXTENTS ve; memset(&ve, 0xCC, sizeof ve);
        if (DeviceIoControl(v, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, &ve, sizeof ve, &got, NULL)) {
            CHECK(got == sizeof ve && ve.NumberOfDiskExtents == 1 && ve.Extents[0].DiskNumber == 0 && ve.Extents[0].ExtentLength.QuadPart > 0);
            outu("ioctl.C.disk", ve.Extents[0].DiskNumber); outu("ioctl.C.start", ve.Extents[0].StartingOffset.QuadPart); outu("ioctl.C.length", ve.Extents[0].ExtentLength.QuadPart);
            STORAGE_DEVICE_NUMBER sdn;
            CHECK(DeviceIoControl(v, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn, sizeof sdn, &got, NULL) && sdn.DeviceNumber == 0);
            outu("ioctl.C.partition", sdn.PartitionNumber);
            /* the volume passes the disk IOCTLs to its disk */
            q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
            CHECK(DeviceIoControl(v, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL));
            SetLastError(0xdead); CHECK(!DeviceIoControl(v, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, &ve, 16, &got, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        } else { CHECK(GetLastError() == ERROR_INVALID_FUNCTION); CHECK(!fake_host); out("ioctl.C.disk", "none"); }   /* drive_c on no listed disk (a VM's virtio-blk, tmpfs) */
        CloseHandle(v);
    }
    /* NtCreateFile "\??\C:" is the volume too */
    { ntcf_t ntcf = (ntcf_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateFile");
      UNICODE_STRING us; WCHAR nm[] = L"\\??\\C:"; us.Buffer = nm; us.Length = (USHORT)(wcslen(nm) * 2); us.MaximumLength = us.Length + 2;
      OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
      IO_STATUS_BLOCK io; HANDLE h = NULL;
      CHECK(ntcf && !ntcf(&h, SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 3, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0));
      if (h) { CHECK(GetFileType(h) == FILE_TYPE_DISK); CloseHandle(h); } }
    /* a volume handle as RootDirectory: names relative to the volume's root, an empty name the volume again (bug: the
     * open failed with STATUS_INVALID_HANDLE) */
    { ntcf_t ntcf = (ntcf_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateFile");
      HANDLE v = CreateFileA("\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
      HANDLE f = CreateFileA("C:\\vroot177.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
      CHECK(v != INVALID_HANDLE_VALUE && f != INVALID_HANDLE_VALUE && WriteFile(f, "vroot", 5, &w, NULL));
      CloseHandle(f);
      /* Win11 26100 (ntdll:file:7509-7512): relative NtCreateFile under a raw volume handle (\??\C:) returns STATUS_INVALID_PARAMETER */
      struct { const WCHAR *name; ULONG opts; ACCESS_MASK acc; NTSTATUS want; int type; } c[] = {
          { L"vroot177.txt", FILE_NON_DIRECTORY_FILE, GENERIC_READ, (NTSTATUS)0xC000000D, 0 },
          { L"windows", FILE_DIRECTORY_FILE, FILE_LIST_DIRECTORY, (NTSTATUS)0xC000000D, 0 },
          { L"", 0, SYNCHRONIZE | FILE_READ_ATTRIBUTES, (NTSTATUS)0xC000000D, 0 },
          { L"no-such-file-177", 0, GENERIC_READ, (NTSTATUS)0xC000000D, 0 },
          { L"no-such-dir-177\\x", 0, GENERIC_READ, (NTSTATUS)0xC000000D, 0 },
          { L"\\windows", FILE_DIRECTORY_FILE, FILE_LIST_DIRECTORY, (NTSTATUS)0xC000000D, 0 },
      };
      for (int i = 0; ntcf && v != INVALID_HANDLE_VALUE && i < (int)(sizeof c / sizeof c[0]); i++) {
          UNICODE_STRING us; us.Buffer = (WCHAR *)c[i].name; us.Length = (USHORT)(wcslen(c[i].name) * 2); us.MaximumLength = us.Length + 2;
          OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, v, NULL);
          IO_STATUS_BLOCK io; HANDLE h = NULL;
          NTSTATUS st = ntcf(&h, c[i].acc | SYNCHRONIZE, &oa, &io, NULL, 0, 7, FILE_OPEN, c[i].opts | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
          if (st != c[i].want) printf("FAIL vroot case %d: status %08lx\n", i, (unsigned long)st);
          CHECK(st == c[i].want);
          if (!st && h) {
              CHECK(GetFileType(h) == (DWORD)c[i].type);
              if (i == 0) { char b[8] = ""; DWORD r = 0; CHECK(ReadFile(h, b, sizeof b, &r, NULL) && r == 5 && !memcmp(b, "vroot", 5)); }
              if (i == 1) { WCHAR fp[MAX_PATH]; CHECK(GetFinalPathNameByHandleW(h, fp, MAX_PATH, 0) && !_wcsicmp(fp, L"\\\\?\\C:\\windows")); }
              CloseHandle(h);
          }
      }
      /* the same below a directory handle, and FILE_OPEN_BY_FILE_ID (OpenFileById) is refused as unsupported */
      HANDLE d = CreateFileA("C:\\windows", FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
      CHECK(d != INVALID_HANDLE_VALUE);
      if (ntcf && d != INVALID_HANDLE_VALUE) {
          WCHAR nm[] = L"\\system32"; UNICODE_STRING us; us.Buffer = nm; us.Length = (USHORT)(wcslen(nm) * 2); us.MaximumLength = us.Length + 2;
          OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, d, NULL);
          IO_STATUS_BLOCK io; HANDLE h = NULL;
          NTSTATUS st = ntcf(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, NULL, 0, 7, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
          CHECK(st == (NTSTATUS)0xC000000D);   /* Win11 26100 (ntdll:path:704): leading '\' under RootDirectory -> STATUS_INVALID_PARAMETER */
          if (!st && h) CloseHandle(h);
          CloseHandle(d);
      }
      if (ntcf && v != INVALID_HANDLE_VALUE) {
          LONGLONG id = 5; UNICODE_STRING us; us.Buffer = (WCHAR *)&id; us.Length = 8; us.MaximumLength = 8;
          OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, 0, v, NULL);
          IO_STATUS_BLOCK io; HANDLE h = NULL;
          NTSTATUS st = ntcf(&h, GENERIC_READ | SYNCHRONIZE, &oa, &io, NULL, 0, 7, FILE_OPEN, 0x2000 /* FILE_OPEN_BY_FILE_ID */ | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
          CHECK(st == (NTSTATUS)0xC0000034 || st == (NTSTATUS)0xC000000D);   /* FILE_OPEN_BY_FILE_ID supported; bogus id -> NOT_FOUND/INVALID_PARAMETER */
          if (!st && h) CloseHandle(h);
      }
      DeleteFileA("C:\\vroot177.txt");
      if (v != INVALID_HANDLE_VALUE) CloseHandle(v); }
    /* \\?\Volume{G} without the trailing backslash is the volume device, as \\.\C: (FindFirstVolume, cut the backslash,
     * open, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: the standard enumeration; bug, review 136 X4: the open failed) */
    {
        WCHAR vn[64];
        CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vn, 64) && wcslen(vn) == 49);
        vn[48] = 0;
        HANDLE c = CreateFileA("\\\\.\\C:", 0, 3, NULL, OPEN_EXISTING, 0, NULL), g = CreateFileW(vn, 0, 3, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(c != INVALID_HANDLE_VALUE && g != INVALID_HANDLE_VALUE && GetFileType(g) == FILE_TYPE_DISK);
        VOLUME_DISK_EXTENTS e1, e2; DWORD g1 = 0, g2 = 0;
        memset(&e1, 0, sizeof e1); memset(&e2, 0, sizeof e2);
        BOOL r1 = DeviceIoControl(c, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, &e1, sizeof e1, &g1, NULL);
        DWORD err1 = GetLastError();
        BOOL r2 = DeviceIoControl(g, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, &e2, sizeof e2, &g2, NULL);
        CHECK(r1 == r2 && (r1 ? g1 == g2 && !memcmp(&e1, &e2, sizeof e1) : GetLastError() == err1));
        /* Volume GUID open with GENERIC_READ succeeds for IOCTLs while raw ReadFile/WriteFile stay denied; "\\.\Volume{G}" is the same device */
        {
            HANDLE gr = CreateFileW(vn, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(gr != INVALID_HANDLE_VALUE && GetFileType(gr) == FILE_TYPE_DISK);
            if (gr != INVALID_HANDLE_VALUE) {
                BYTE rb[512]; DWORD nr = 0;
                SetLastError(0xdead); CHECK(!ReadFile(gr, rb, sizeof rb, &nr, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
                CloseHandle(gr);
            }
        }
        vn[2] = '.';
        HANDLE g3 = CreateFileW(vn, FILE_READ_ATTRIBUTES, 3, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(g3 != INVALID_HANDLE_VALUE && GetFileType(g3) == FILE_TYPE_DISK); CloseHandle(g3);
        vn[2] = '?';
        /* a mapping of a device handle: no file behind it (bug, review 136 L2: a mapping on fd -1 whose views failed) */
        SetLastError(0xdead); CHECK(!CreateFileMappingW(g, NULL, PAGE_READONLY, 0, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
        /* a device handle has no host path (bug, review 136 L1: its path was the Windows name, so the path fallbacks
         * (times, stat, a RootDirectory join) acted on "\\.\C:" or, for "//./C:", "/C:" on the host) */
        { ntcf_t ntcf = (ntcf_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateFile");
          UNICODE_STRING us; WCHAR nm[] = L"windows"; us.Buffer = nm; us.Length = (USHORT)(wcslen(nm) * 2); us.MaximumLength = us.Length + 2;
          OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, g, NULL);
          IO_STATUS_BLOCK io; HANDLE r = NULL;
          /* Win11 26100 (ntdll:file:7509-7512): relative NtCreateFile under a raw volume handle fails with STATUS_INVALID_PARAMETER */
          CHECK(ntcf && ntcf(&r, SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, NULL, 0, 3, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE, NULL, 0) == (NTSTATUS)0xC000000D);
          if (r) CloseHandle(r); }
        HANDLE sl = CreateFileA("//./C:", FILE_WRITE_ATTRIBUTES, 3, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(sl != INVALID_HANDLE_VALUE && GetFileType(sl) == FILE_TYPE_DISK);
        FILETIME ft; GetSystemTimeAsFileTime(&ft); SetFileTime(sl, NULL, &ft, &ft);   /* acts on no host path */
        CloseHandle(sl);
        CloseHandle(c); CloseHandle(g);
        /* with the backslash: the root directory, not the device */
        vn[48] = '\\'; vn[49] = 0;
        HANDLE dir = CreateFileW(vn, 0, 3, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        STORAGE_DEVICE_NUMBER sd;
        CHECK(dir != INVALID_HANDLE_VALUE && !DeviceIoControl(dir, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sd, sizeof sd, &got, NULL));
        CloseHandle(dir);
        /* a GUID no drive has, a malformed one */
        SetLastError(0xdead); CHECK(CreateFileA("\\\\?\\Volume{00000000-0000-4000-8000-000000000000}", 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
        SetLastError(0xdead); CHECK(CreateFileA("\\\\.\\Volume{nothing}", 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
        /* QueryDosDevice: every drive, PhysicalDriveN and the Volume{G} names; a GUID's target is its drive's (X4) */
        static WCHAR all[16384]; WCHAR t1[MAX_PATH], t2[MAX_PATH];
        vn[48] = 0;
        DWORD len = QueryDosDeviceW(NULL, all, 16384);
        CHECK(len > 2 && !all[len - 1] && !all[len - 2]);
        int has_c = 0, has_pd0 = 0, has_vol = 0, has_drives = 1; DWORD dm = GetLogicalDrives();
        for (WCHAR *p = all; *p; p += wcslen(p) + 1) {
            if (!wcscmp(p, L"C:")) has_c = 1;
            if (!wcscmp(p, L"PhysicalDrive0")) has_pd0 = 1;
            if (!_wcsicmp(p, vn + 4)) has_vol = 1;
        }
        for (int d = 0; d < 26; d++) if (dm >> d & 1) {
            WCHAR dn[3] = { (WCHAR)('A' + d), ':', 0 }; int f = 0;
            for (WCHAR *p = all; *p; p += wcslen(p) + 1) if (!wcscmp(p, dn)) f = 1;
            if (!f) has_drives = 0;
        }
        CHECK(has_c && has_vol && has_drives && has_pd0 == (n > 0));
        CHECK(QueryDosDeviceW(L"C:", t1, MAX_PATH) && QueryDosDeviceW(vn + 4, t2, MAX_PATH) && !wcscmp(t1, t2) && !wcscmp(t1, L"\\Device\\HarddiskVolume1"));
        if (n) CHECK(QueryDosDeviceW(L"PhysicalDrive0", t1, MAX_PATH) && !wcscmp(t1, L"\\Device\\Harddisk0\\DR0"));
        SetLastError(0xdead); CHECK(!QueryDosDeviceW(L"PhysicalDrive999", t1, MAX_PATH) && GetLastError() == ERROR_FILE_NOT_FOUND);
        SetLastError(0xdead); CHECK(!QueryDosDeviceW(L"Volume{00000000-0000-4000-8000-000000000000}", t1, MAX_PATH) && GetLastError() == ERROR_FILE_NOT_FOUND);
        SetLastError(0xdead); CHECK(!QueryDosDeviceW(NULL, all, 4) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    }
    /* the C:\ directory is not the volume */
    HANDLE dirh = CreateFileA("C:\\", 0, 3, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    STORAGE_DEVICE_NUMBER sdn2;
    SetLastError(0xdead); CHECK(dirh != INVALID_HANDLE_VALUE && !DeviceIoControl(dirh, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn2, sizeof sdn2, &got, NULL));
    CloseHandle(dirh);
}

/* ---- hotplug: PhysicalDriveN keeps naming its disk while disks come and go (bug: the number was the index into the
 * live list, so a disk plugged in re-pointed every cached number and open handle after it) */
static int hp_serial_h(HANDLE h, char *s, size_t n)
{
    BYTE buf[1024]; DWORD got = 0;
    STORAGE_PROPERTY_QUERY q; memset(&q, 0, sizeof q);
    q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL)) return 0;
    snprintf(s, n, "%s", desc_str(buf, got, ((STORAGE_DEVICE_DESCRIPTOR *)buf)->SerialNumberOffset));
    return 1;
}
static HANDLE hp_open(int n)
{
    char path[64]; snprintf(path, sizeof path, "\\\\.\\PhysicalDrive%d", n);
    return CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
}
static int hp_serial(int n, char *s, size_t len)
{
    HANDLE h = hp_open(n);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int r = hp_serial_h(h, s, len);
    CloseHandle(h);
    return r;
}
static int hp_number(HANDLE h)
{
    STORAGE_DEVICE_NUMBER dn; DWORD got;
    return DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &dn, sizeof dn, &got, NULL) ? (int)dn.DeviceNumber : -1;
}
static void hp_put(const char *path, const char *text)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &w, NULL));
    CloseHandle(f);
}
/* a new disk `name` with `serial` appears at once (made under a dot name, which the list skips, then renamed) */
static void hp_plug(const char *blk, const char *name, const char *serial)
{
    char tmp[MAX_PATH], p[MAX_PATH], fin[MAX_PATH];
    snprintf(tmp, sizeof tmp, "%s\\.%s", blk, name); snprintf(fin, sizeof fin, "%s\\%s", blk, name);
    CHECK(CreateDirectoryA(tmp, NULL));
    snprintf(p, sizeof p, "%s\\device", tmp); CHECK(CreateDirectoryA(p, NULL));
    snprintf(p, sizeof p, "%s\\device\\model", tmp); hp_put(p, "Hotplug Disk\n");
    snprintf(p, sizeof p, "%s\\serial", tmp); hp_put(p, serial);
    snprintf(p, sizeof p, "%s\\size", tmp); hp_put(p, "2048\n");
    CHECK(MoveFileA(tmp, fin));
}
static void hp_unplug(const char *blk, const char *name)
{
    char a[MAX_PATH], b[MAX_PATH];
    snprintf(a, sizeof a, "%s\\%s", blk, name); snprintf(b, sizeof b, "%s\\.%s", blk, name);
    CHECK(MoveFileA(a, b));
}
static void hp_replug(const char *blk, const char *name) { char a[MAX_PATH], b[MAX_PATH]; snprintf(a, sizeof a, "%s\\.%s", blk, name); snprintf(b, sizeof b, "%s\\%s", blk, name); CHECK(MoveFileA(a, b)); }
/* hpshare D: a process started before a hotplug and one started after it ("disklist F") see the same numbers: they are
 * the session's, not the process's (bug: each process numbered the disks it met
 * first, so a launcher and a game started after a hotplug disagreed). "n=serial;" for every present number. */
static void hp_list(char *out, size_t len)
{
    char s[128]; size_t o = 0; out[0] = 0;
    for (int n = 0; n < 16; n++)
        if (hp_serial(n, s, sizeof s) && o < len) o += (size_t)snprintf(out + o, len - o, "%d=%s;", n, s);
}
static int disklist(const char *file)
{
    char l[2048]; hp_list(l, sizeof l);
    hp_put(file, l);
    return 0;
}
/* a process started now lists the numbers (round 1: after this one met the new disks; else before) as this one does */
static void hp_compare(int round)
{
    char mine[2048], other[2048] = "", exe[MAX_PATH], cmd[2 * MAX_PATH], file[MAX_PATH];
    snprintf(file, sizeof file, "C:\\hpshare%d.txt", round);
    if (round == 1) hp_list(mine, sizeof mine);   /* this process meets the new disks first */
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" disklist %s", exe, file);
    STARTUPINFOA si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    WaitForSingleObject(pi.hProcess, 30000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (round != 1) hp_list(mine, sizeof mine);   /* the started process met them first */
    HANDLE f = CreateFileA(file, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD r = 0;
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, other, sizeof other - 1, &r, NULL); other[r] = 0; CloseHandle(f); }
    DeleteFileA(file);
    printf("round %d: here %s started %s\n", round, mine, other);
    CHECK(mine[0] && !strcmp(mine, other));
}
static void hpshare(const char *blk)
{
    char l[2048]; hp_list(l, sizeof l);   /* numbered before the hotplug */
    CHECK(l[0] != 0);
    /* the removable disk goes and two fixed disks whose serials sort first arrive: a fresh numbering would differ */
    hp_unplug(blk, "sdb"); hp_plug(blk, "sdg", "AAAA-SHARE-1"); hp_plug(blk, "sdh", "AAAA-SHARE-2");
    hp_compare(1);
    hp_unplug(blk, "sdh"); hp_plug(blk, "sdi", "AAAA-SHARE-3");
    hp_compare(2);
    /* the program-visible table is Windows' only: "0".."Count-1", Count, NextInstance (bug: Titania's own disk
     * keys and arrival stamps were values there, an artifact a program or an anti-cheat sees) */
    HKEY k; DWORD count = 0, cl = sizeof count, idx = 0, other = 0;
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\disk\\Enum", 0, KEY_READ, &k));
    CHECK(!RegQueryValueExA(k, "Count", NULL, NULL, (BYTE *)&count, &cl) && count >= 4);
    for (DWORD i = 0;; i++) {
        char nm[256]; DWORD nl = sizeof nm, t = 0;
        if (RegEnumValueA(k, i, nm, &nl, NULL, &t, NULL, NULL)) break;
        char *e; unsigned long v = strtoul(nm, &e, 10);
        if (nm[0] >= '0' && nm[0] <= '9' && !*e && v < count && t == REG_SZ) idx++;
        else if ((!strcmp(nm, "Count") || !strcmp(nm, "NextInstance")) && t == REG_DWORD) continue;
        else { printf("disk\\Enum value %s\n", nm); other++; }
    }
    RegCloseKey(k);
    CHECK(idx == count && other == 0);
    hp_unplug(blk, "sdg"); hp_unplug(blk, "sdi"); hp_replug(blk, "sdb");
}

static void hotplug(const char *blk)
{
    char was[8][128], s[128], dos[256];
    int n = 0;
    while (n < 8 && hp_serial(n, was[n], sizeof was[n])) n++;
    CHECK(n == 4);   /* fingerprint.sh's fake host: sdc, nvme0n1, sda, sdb (removable, last) */
    if (n != 4) return;
    HANDLE h1 = hp_open(1), hl = hp_open(n - 1);
    CHECK(h1 != INVALID_HANDLE_VALUE && hl != INVALID_HANDLE_VALUE);
    /* a fixed disk whose serial sorts before all others arrives: the next number, the others keep theirs */
    hp_plug(blk, "sdd", "AAAA-HOTPLUG-1");
    for (int i = 0; i < n; i++) CHECK(hp_serial(i, s, sizeof s) && !strcmp(s, was[i]));
    CHECK(hp_serial(n, s, sizeof s) && !strcmp(s, "AAAA-HOTPLUG-1"));
    CHECK(hp_serial_h(h1, s, sizeof s) && !strcmp(s, was[1]) && hp_number(h1) == 1);   /* an open handle too */
    CHECK(QueryDosDeviceA("PhysicalDrive4", dos, sizeof dos) && !strcmp(dos, "\\Device\\Harddisk4\\DR4"));
    /* the removable disk goes: its number is free, its handle fails, nothing moves up */
    hp_unplug(blk, "sdb");
    HANDLE x = hp_open(n - 1);
    CHECK(x == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    if (x != INVALID_HANDLE_VALUE) CloseHandle(x);
    SetLastError(0xdeadbeef);
    CHECK(!hp_serial_h(hl, s, sizeof s) && GetLastError() == ERROR_DEV_NOT_EXIST);
    CHECK(hp_number(hl) == -1 && GetLastError() == ERROR_DEV_NOT_EXIST);
    CHECK(hp_serial(n, s, sizeof s) && !strcmp(s, "AAAA-HOTPLUG-1"));
    SetLastError(0xdeadbeef);
    CHECK(!QueryDosDeviceA("PhysicalDrive3", dos, sizeof dos) && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* another disk arrives: the lowest free number (the removed disk's); the old handle still names the removed disk */
    hp_plug(blk, "sde", "AAAA-HOTPLUG-2");
    CHECK(hp_serial(n - 1, s, sizeof s) && !strcmp(s, "AAAA-HOTPLUG-2"));
    CHECK(!hp_serial_h(hl, s, sizeof s) && GetLastError() == ERROR_DEV_NOT_EXIST);
    CHECK(hp_serial(n, s, sizeof s) && !strcmp(s, "AAAA-HOTPLUG-1") && hp_serial(0, s, sizeof s) && !strcmp(s, was[0]));
    /* the removed disk comes back: a new arrival, the next free number (5) */
    hp_replug(blk, "sdb");
    CHECK(hp_serial(n + 1, s, sizeof s) && !strcmp(s, was[n - 1]));
    CHECK(!hp_serial_h(hl, s, sizeof s) && GetLastError() == ERROR_DEV_NOT_EXIST);
    CloseHandle(h1); CloseHandle(hl);
    hp_unplug(blk, "sdd"); hp_unplug(blk, "sde");   /* the fake host as it was (sdb back) */
}

/* guidrace L: drive L:'s volume GUID (a drive new to the prefix: fingerprint.sh starts eight of these at once) and
 * the \??\Volume values no \DosDevices\ value names (bug: each racing process stored its own GUID, one orphaned) */
static int guidrace(char l, const char *gate)
{
    WCHAR root[4] = { (WCHAR)l, ':', '\\', 0 }, wn[64]; char name[64];
    if (gate) {   /* the registry loaded, then all eight meet the new drive together */
        HKEY g; if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", 0, KEY_QUERY_VALUE, &g)) RegCloseKey(g);
        char here[MAX_PATH];   /* tells the script that this one waits at the gate */
        snprintf(here, sizeof here, "%s.%lu", gate, GetCurrentProcessId());
        CloseHandle(CreateFileA(here, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        for (int i = 0; i < 30000 && GetFileAttributesA(gate) == INVALID_FILE_ATTRIBUTES; i++) Sleep(1);
    }
    if (!GetVolumeNameForVolumeMountPointW(root, wn, 64)) { printf("GetVolumeNameForVolumeMountPoint %lu\n", GetLastError()); return 1; }
    w2a(wn, name, sizeof name);
    printf("guid=%s\n", name);
    HKEY k; int orphans = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\MountedDevices", 0, KEY_QUERY_VALUE, &k)) { printf("no MountedDevices\n"); return 1; }
    static struct { char n[128]; BYTE d[64]; DWORD dl; } v[256]; int nv = 0;
    for (DWORD i = 0; nv < 256; i++) {
        DWORD nl = sizeof v[nv].n; v[nv].dl = sizeof v[nv].d;
        if (RegEnumValueA(k, i, v[nv].n, &nl, NULL, NULL, v[nv].d, &v[nv].dl)) break;
        nv++;
    }
    RegCloseKey(k);
    for (int i = 0; i < nv; i++) {
        if (strncmp(v[i].n, "\\??\\Volume{", 11)) continue;
        int named = 0;
        for (int j = 0; j < nv; j++) named |= !strncmp(v[j].n, "\\DosDevices\\", 12) && v[j].dl == v[i].dl && !memcmp(v[j].d, v[i].d, v[i].dl);
        if (!named) { printf("orphan %s\n", v[i].n); orphans++; }
    }
    printf("orphans=%d\n", orphans);
    return 0;
}

/* ownaddr: the addresses the own name resolves to when the host's name does not, and the adapters' OperStatus
 * (fingerprint.sh runs it in a network namespace with an adapter that is up without a carrier) */
static int ownaddr(void)
{
    char dns[256], a[INET6_ADDRSTRLEN];
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    if (!reg_sz(HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services\\Tcpip\\Parameters", "Hostname", dns, sizeof dns)) { printf("no Hostname\n"); return 1; }
    struct addrinfo hints = { 0 }, *ai = NULL; hints.ai_family = AF_UNSPEC;
    if (getaddrinfo(dns, NULL, &hints, &ai)) { printf("getaddrinfo %d\n", WSAGetLastError()); return 1; }
    for (struct addrinfo *x = ai; x; x = x->ai_next)
        if (x->ai_family == AF_INET) printf("addr=%s\n", inet_ntop(AF_INET, &((struct sockaddr_in *)x->ai_addr)->sin_addr, a, sizeof a));
    freeaddrinfo(ai);
    ULONG l = 0; GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &l);
    IP_ADAPTER_ADDRESSES *ab = malloc(l ? l : 1);
    if (ab && GetAdaptersAddresses(AF_UNSPEC, 0, NULL, ab, &l) == NO_ERROR)
        for (IP_ADAPTER_ADDRESSES *x = ab; x; x = x->Next) {
            char n[128]; w2a(x->FriendlyName, n, sizeof n); printf("oper.%s=%d\n", n, (int)x->OperStatus);
            for (IP_ADAPTER_UNICAST_ADDRESS *u = x->FirstUnicastAddress; u; u = u->Next)
                if (u->Address.lpSockaddr->sa_family == AF_INET)
                    printf("oper.%s=%d\n", inet_ntop(AF_INET, &((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr, a, sizeof a), (int)x->OperStatus);
        }
    free(ab);
    WSACleanup();
    return 0;
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    if (argc > 2 && !strcmp(argv[1], "setguid")) {
        HKEY k; LONG r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Cryptography", 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k);
        if (!r) { r = RegSetValueExA(k, "MachineGuid", 0, REG_SZ, (const BYTE *)argv[2], (DWORD)strlen(argv[2]) + 1); RegCloseKey(k); }
        printf(r ? "setguid failed %ld\n" : "SETGUID OK\n", (long)r);
        return r != 0;
    }
    if (argc > 3 && !strcmp(argv[1], "volfirst")) {   /* a fresh process asks for the serial of argv[3] (on drive argv[2]) by handle first,
                                                         * then by GetVolumeInformation: the same (bug, review 136 F2) */
        HANDLE f = CreateFileA(argv[3], 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        BY_HANDLE_FILE_INFORMATION bi; DWORD s = 0; char root[4] = { argv[2][0], ':', '\\', 0 };
        CHECK(f != INVALID_HANDLE_VALUE && GetFileInformationByHandle(f, &bi));
        CHECK(GetVolumeInformationA(root, NULL, 0, &s, NULL, NULL, NULL, 0) && s == bi.dwVolumeSerialNumber);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        printf(fails ? "VOLFIRST FAILED %08lX %08lX\n" : "VOLFIRST OK\n", bi.dwVolumeSerialNumber, s);
        return fails != 0;
    }
    if (argc > 2 && !strcmp(argv[1], "vol")) {   /* the serial of drive argv[2] and the persisted volume keys (fingerprint.sh: X3;
                                                    * Titania's private data: readable with TITANIA_TEST_HOOKS=1 only) */
        char root[4] = { argv[2][0], ':', '\\', 0 }; DWORD s = 0;
        if (!GetVolumeInformationA(root, NULL, 0, &s, NULL, NULL, NULL, 0)) { printf("GetVolumeInformation %lu\n", GetLastError()); return 1; }
        printf("serial=%08lX\n", s);
        HKEY k;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime\\Volumes", 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k)) {
            for (DWORD i = 0;; i++) {
                char nm[400]; DWORD nl = sizeof nm, d = 0, dl = sizeof d, t = 0;
                if (RegEnumValueA(k, i, nm, &nl, NULL, &t, (BYTE *)&d, &dl)) break;
                if (t == REG_DWORD) printf("volkey=%s=%08lX\n", nm, d);
            }
            RegCloseKey(k);
        }
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "mhz")) {   /* the reported nominal clock: registry and WMI (fingerprint.sh: X5) */
        char tb[64];
        CHECK(wmi_open());
        wmi_one(L"Win32_Processor", "MaxClockSpeed", tb, sizeof tb);
        printf("mhz=%lu:%s\n", reg_dword(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "~MHz"), tb);
        return fails != 0;
    }
    if (argc > 2 && !strcmp(argv[1], "setcpubrand")) {   /* as if the prefix had been seeded on another CPU */
        HKEY k; LONG r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime\\Cpu", 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k);
        if (!r) { r = RegSetValueExA(k, "Brand", 0, REG_SZ, (const BYTE *)argv[2], (DWORD)strlen(argv[2]) + 1); RegCloseKey(k); }
        printf(r ? "setcpubrand failed %ld\n" : "SETCPUBRAND OK\n", (long)r);
        return r != 0;
    }
    if (argc > 2 && !strcmp(argv[1], "guidrace")) return guidrace(argv[2][0], argc > 3 ? argv[3] : NULL);
    if (argc > 1 && !strcmp(argv[1], "ownaddr")) return ownaddr();
    if (argc > 2 && !strcmp(argv[1], "hotplug")) {
        hotplug(argv[2]);
        printf(fails ? "%d failures\n" : "FINGERPRINT HOTPLUG OK\n", fails);
        return fails != 0;
    }
    if (argc > 2 && !strcmp(argv[1], "disklist")) return disklist(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "hpshare")) {
        hpshare(argv[2]);
        printf(fails ? "%d failures\n" : "FINGERPRINT HPSHARE OK\n", fails);
        return fails != 0;
    }
    fake_host = argc > 2 && !strcmp(argv[2], "fake");
    if (argc > 1 && !strcmp(argv[1], "wipe")) {   /* the whole of HKLM restored and deleted (a scratch prefix): SECURITY and SAM stay */
        char file[MAX_PATH], name[256]; GetTempPathA(MAX_PATH, file); strcat(file, "tt-wipe.hiv"); DeleteFileA(file);
        FILE *f = fopen(file, "w");
        if (f) { fputs("TITANIA REGISTRY 1\n\n[Restored] 0\n", f); fclose(f); }
        CHECK(!RegRestoreKeyA(HKEY_LOCAL_MACHINE, file, 0));
        HKEY k; CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Restored", 0, KEY_READ, &k)); RegCloseKey(k);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
        DeleteFileA(file);
        for (int pass = 0; pass < 2; pass++) {
            if (pass) CHECK(!RegDeleteTreeA(HKEY_LOCAL_MACHINE, NULL));
            int sec = 0, sam = 0, other = 0;
            for (DWORD i = 0, nl = sizeof name; !RegEnumKeyExA(HKEY_LOCAL_MACHINE, i, name, &nl, NULL, NULL, NULL, NULL); i++, nl = sizeof name)
                { sec += !strcmp(name, "SECURITY"); sam += !strcmp(name, "SAM"); other += strcmp(name, "SECURITY") && strcmp(name, "SAM"); }
            CHECK(sec == 1 && sam == 1 && other == !pass);
        }
        printf(fails ? "WIPE FAILED\n" : "FINGERPRINT WIPE OK\n");
        return fails != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "api")) api();
    else if (argc > 1 && !strcmp(argv[1], "disk")) disk();
    else dump();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("FINGERPRINT %s OK\n", argc > 1 && !strcmp(argv[1], "api") ? "API" : argc > 1 && !strcmp(argv[1], "disk") ? "DISK" : "DUMP");
    return 0;
}
