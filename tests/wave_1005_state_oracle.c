/* Wave 1005: Win11 26100 system-state parity (Blueprint #7, tools/win_probe/state_oracle.c):
 *   registry defaults (REG_MULTI_SZ Session Manager / ProductOptions values, SubSystems, DOS Devices, KnownDLLs
 *   sechost, Environment Path/USERNAME/NUMBER_OF_PROCESSORS, kernel driver services, HKCR .dll/.bat, Control Panel),
 *   the object namespace (\ObjectTypes and the other system directories, CONIN$/CONOUT$ links, \Device entries),
 *   KUSER_SHARED_DATA ProcessorFeatures (RDTSCP and siblings agree with IsProcessorFeaturePresent),
 *   TEB StaticUnicodeString, NtQuery{System,InformationProcess,Object,VirtualMemory} sizes and statuses,
 *   WMI datetime properties typed CIM_DATETIME.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <wbemcli.h>
#include <cpuid.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define SENT 0xDEADBEEFu
typedef LONG NTS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US;
typedef struct { ULONG Length; HANDLE Root; US *Name; ULONG Attr; void *Sd, *Qos; } OA;
typedef struct { US Name, TypeName; } ODI;
typedef NTS (NTAPI *NtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, OA *);
typedef NTS (NTAPI *NtQueryDirectoryObject_t)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef NTS (NTAPI *NtQueryInfo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *NtQuerySystemInformation_t)(ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *NtQueryVirtualMemory_t)(HANDLE, void *, ULONG, void *, SIZE_T, SIZE_T *);
typedef NTS (NTAPI *NtClose_t)(HANDLE);
static NtOpenDirectoryObject_t pOpenDir;
static NtQueryDirectoryObject_t pQueryDir;
static NtQueryInfo_t pQIP, pQO;
static NtQuerySystemInformation_t pQSI;
static NtQueryVirtualMemory_t pQVM;
static NtClose_t pClose;
static BYTE g_buf[65536];

/* ------------------------------------------------------------------ registry */
static DWORD reg_sz(HKEY root, const WCHAR *key, const WCHAR *val, DWORD flags, WCHAR *out, DWORD cap)
{
    DWORD n = cap * sizeof(WCHAR), type = 0;
    out[0] = 0;
    return (DWORD)RegGetValueW(root, key, val, flags, &type, out, &n);
}

static int multi_has(const WCHAR *m, const WCHAR *s)
{
    for (; *m; m += wcslen(m) + 1)
        if (!_wcsicmp(m, s)) return 1;
    return 0;
}

static void test_registry(void)
{
    static const WCHAR sm[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    WCHAR b[1024], k[256];
    DWORD d = 0, n = sizeof d;

    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", L"ProductSuite",
                  RRF_RT_REG_MULTI_SZ, b, 1024) && multi_has(b, L"Terminal Server"), "ProductSuite multi-string");
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", L"ProductSuite",
                 RRF_RT_REG_SZ, b, 1024) == ERROR_UNSUPPORTED_TYPE, "ProductSuite is no REG_SZ");
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, sm, L"BootExecute", RRF_RT_REG_MULTI_SZ, b, 1024) &&
          !wcscmp(b, L"autocheck autochk *") && !b[wcslen(b) + 1], "BootExecute");
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, sm, L"ObjectDirectories", RRF_RT_REG_MULTI_SZ, b, 1024) &&
          multi_has(b, L"\\Windows") && multi_has(b, L"\\RPC Control"), "ObjectDirectories");
    CHECK(!RegGetValueW(HKEY_LOCAL_MACHINE, sm, L"CriticalSectionTimeout", RRF_RT_REG_DWORD, NULL, &d, &n) &&
          d == 2592000, "CriticalSectionTimeout %lu", d);
    swprintf(k, 256, L"%ls\\SubSystems", sm);
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, k, L"Required", RRF_RT_REG_MULTI_SZ, b, 1024) && multi_has(b, L"Debug") &&
          multi_has(b, L"Windows"), "SubSystems Required");
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, k, L"Windows", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, b, 1024) &&
          wcsstr(b, L"csrss.exe"), "SubSystems Windows");
    swprintf(k, 256, L"%ls\\DOS Devices", sm);
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, k, L"NUL", RRF_RT_REG_SZ, b, 1024) && !wcscmp(b, L"\\Device\\Null"), "DOS NUL");
    swprintf(k, 256, L"%ls\\KnownDLLs", sm);
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, k, L"sechost", RRF_RT_REG_SZ, b, 1024) && !_wcsicmp(b, L"sechost.dll"), "KnownDLLs sechost");
    CHECK(reg_sz(HKEY_LOCAL_MACHINE, k, L"no-such-dll", RRF_RT_REG_SZ, b, 1024) == ERROR_FILE_NOT_FOUND, "KnownDLLs missing");

    swprintf(k, 256, L"%ls\\Environment", sm);
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, k, L"Path", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, b, 1024) &&
          !_wcsnicmp(b, L"%SystemRoot%\\system32;%SystemRoot%;", 34), "Environment Path '%ls'", b);
    CHECK(!reg_sz(HKEY_LOCAL_MACHINE, k, L"USERNAME", RRF_RT_REG_SZ, b, 1024) && !wcscmp(b, L"SYSTEM"), "USERNAME");
    {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        CHECK(!reg_sz(HKEY_LOCAL_MACHINE, k, L"NUMBER_OF_PROCESSORS", RRF_RT_REG_SZ, b, 1024) &&
              _wtoi(b) > 0 && (DWORD)_wtoi(b) >= si.dwNumberOfProcessors, "NUMBER_OF_PROCESSORS '%ls' vs %lu", b, si.dwNumberOfProcessors);
    }

    static const struct { const WCHAR *svc; DWORD start; } drv[] = {
        { L"Afd", 1 }, { L"MountMgr", 0 }, { L"Null", 1 }, { L"Tcpip", 0 },
    };
    for (size_t i = 0; i < sizeof drv / sizeof drv[0]; i++) {
        DWORD t = 0, s = 9;
        swprintf(k, 256, L"SYSTEM\\CurrentControlSet\\Services\\%ls", drv[i].svc);
        n = sizeof t;
        CHECK(!RegGetValueW(HKEY_LOCAL_MACHINE, k, L"Type", RRF_RT_REG_DWORD, NULL, &t, &n) && t == 1, "%ls Type %lu", drv[i].svc, t);
        n = sizeof s;
        CHECK(!RegGetValueW(HKEY_LOCAL_MACHINE, k, L"Start", RRF_RT_REG_DWORD, NULL, &s, &n) && s == drv[i].start,
              "%ls Start %lu", drv[i].svc, s);
    }
    {
        HKEY h;
        CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Afd\\Parameters", 0, KEY_READ, &h), "Afd\\Parameters");
        RegCloseKey(h);
    }
    CHECK(!reg_sz(HKEY_CLASSES_ROOT, L".dll", NULL, RRF_RT_REG_SZ, b, 1024) && !wcscmp(b, L"dllfile"), "HKCR .dll");
    CHECK(!reg_sz(HKEY_CLASSES_ROOT, L".bat", NULL, RRF_RT_REG_SZ, b, 1024) && !wcscmp(b, L"batfile"), "HKCR .bat");

    CHECK(!reg_sz(HKEY_CURRENT_USER, L"Control Panel\\Mouse", L"DoubleClickSpeed", RRF_RT_REG_SZ, b, 1024) &&
          (UINT)_wtoi(b) == GetDoubleClickTime(), "Mouse DoubleClickSpeed '%ls'", b);
    CHECK(!reg_sz(HKEY_CURRENT_USER, L"Control Panel\\Desktop", L"WheelScrollLines", RRF_RT_REG_SZ, b, 1024) &&
          !wcscmp(b, L"3"), "Desktop WheelScrollLines");
    {
        int r, g, bl;
        COLORREF c = GetSysColor(COLOR_WINDOW);
        CHECK(!reg_sz(HKEY_CURRENT_USER, L"Control Panel\\Colors", L"Window", RRF_RT_REG_SZ, b, 1024) &&
              swscanf(b, L"%d %d %d", &r, &g, &bl) == 3 && RGB(r, g, bl) == c, "Colors Window '%ls'", b);
    }
}

/* ------------------------------------------------------------------ object namespace */
static NTS open_dir(const WCHAR *path, HANDLE *h)
{
    US u = { (USHORT)(wcslen(path) * 2), (USHORT)(wcslen(path) * 2 + 2), (WCHAR *)path };
    OA oa = { sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    return pOpenDir(h, 3 /* DIRECTORY_QUERY | DIRECTORY_TRAVERSE */, &oa);
}

/* the entry's type name, or "" if the directory does not list it */
static const WCHAR *dir_entry_type(const WCHAR *dir, const WCHAR *name, WCHAR *type, size_t cap)
{
    HANDLE h;
    ULONG ctx = 0, rl, n;
    type[0] = 0;
    if (open_dir(dir, &h)) return type;
    for (n = 0; n < 100000; n++) {
        ODI *e = (ODI *)g_buf;
        NTS st = pQueryDir(h, g_buf, sizeof g_buf, TRUE, n == 0, &ctx, &rl);
        if (st != 0 && st != 0x105) break;
        if (e->Name.Length == wcslen(name) * 2 && !_wcsnicmp(e->Name.Buffer, name, wcslen(name))) {
            size_t l = e->TypeName.Length / 2 < cap - 1 ? e->TypeName.Length / 2 : cap - 1;
            memcpy(type, e->TypeName.Buffer, l * 2);
            type[l] = 0;
            break;
        }
    }
    pClose(h);
    return type;
}

static void test_objns(void)
{
    static const struct { const WCHAR *dir, *name, *type; } want[] = {
        { L"\\", L"ObjectTypes", L"Directory" }, { L"\\", L"Callback", L"Directory" },
        { L"\\", L"KernelObjects", L"Directory" }, { L"\\", L"Windows", L"Directory" },
        { L"\\", L"RPC Control", L"Directory" }, { L"\\", L"FileSystem", L"Directory" },
        { L"\\ObjectTypes", L"Type", L"Type" }, { L"\\ObjectTypes", L"Event", L"Type" },
        { L"\\ObjectTypes", L"ALPC Port", L"Type" }, { L"\\ObjectTypes", L"WindowStation", L"Type" },
        { L"\\GLOBAL??", L"CONIN$", L"SymbolicLink" }, { L"\\GLOBAL??", L"CONOUT$", L"SymbolicLink" },
        { L"\\Device", L"KsecDD", L"Device" }, { L"\\Device", L"MountPointManager", L"Device" },
    };
    WCHAR t[64];
    HANDLE h;
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++)
        CHECK(!wcscmp(dir_entry_type(want[i].dir, want[i].name, t, 64), want[i].type), "%ls\\%ls type '%ls'",
              want[i].dir, want[i].name, t);
    CHECK(!*dir_entry_type(L"\\ObjectTypes", L"NoSuchType", t, 64), "\\ObjectTypes lists no unknown type");
    CHECK(!open_dir(L"\\ObjectTypes", &h), "open \\ObjectTypes");
    if (h) pClose(h);
    CHECK((ULONG)open_dir(L"\\NoSuchDirectory1005", &h) == 0xC0000034u, "missing directory: OBJECT_NAME_NOT_FOUND");
}

/* ------------------------------------------------------------------ KUSER / TEB */
static DWORD WINAPI teb_thread(void *p)
{
    BYTE *teb = (BYTE *)NtCurrentTeb();
    US *s = (US *)(teb + (sizeof(void *) == 8 ? 0x1258 : 0xBF8));
    *(int *)p = s->MaximumLength == 522 && (BYTE *)s->Buffer == teb + (sizeof(void *) == 8 ? 0x1268 : 0xC00);
    return 0;
}

static void test_kuser_teb(void)
{
    const BYTE *pf = (const BYTE *)0x7FFE0274;   /* KUSER_SHARED_DATA.ProcessorFeatures[64] */
    int ok = 0;
    for (DWORD i = 0; i < 64; i++)
        CHECK(pf[i] == (IsProcessorFeaturePresent(i) ? 1 : 0), "PF %lu: kuser %u, api %d", i, pf[i], IsProcessorFeaturePresent(i));
    unsigned a, b, c, d;
    /* the CPUID bits behind PF_RDRAND_INSTRUCTION_AVAILABLE (28) and PF_RDTSCP_INSTRUCTION_AVAILABLE (32) */
    if (__get_cpuid(1, &a, &b, &c, &d)) CHECK(pf[28] == !!(c & (1u << 30)), "PF 28 vs CPUID RDRAND");
    if (__get_cpuid(0x80000001u, &a, &b, &c, &d)) CHECK(pf[32] == !!(d & (1u << 27)), "PF 32 vs CPUID RDTSCP");
    teb_thread(&ok);
    CHECK(ok, "main thread TEB StaticUnicodeString");
    ok = 0;
    HANDLE t = CreateThread(NULL, 0, teb_thread, &ok, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && ok, "new thread TEB StaticUnicodeString");
    if (t) CloseHandle(t);
}

/* ------------------------------------------------------------------ info classes */
static NTS qsi(ULONG cls, ULONG len, ULONG *rl)
{
    *rl = SENT;
    memset(g_buf, 0, sizeof g_buf);
    return pQSI(cls, len ? g_buf : NULL, len, rl);
}
static NTS qip(ULONG cls, ULONG len, ULONG *rl)
{
    *rl = SENT;
    memset(g_buf, 0, sizeof g_buf);
    return pQIP(GetCurrentProcess(), cls, len ? g_buf : NULL, len, rl);
}
static NTS qo(HANDLE h, ULONG cls, ULONG len, ULONG *rl)
{
    *rl = SENT;
    memset(g_buf, 0, sizeof g_buf);
    return pQO(h, cls, g_buf, len, rl);
}

#define LEN_MISMATCH 0xC0000004u
static void test_qsi(void)
{
    const int x64 = sizeof(void *) == 8;
    ULONG rl;
    NTS st;
    /* SystemPerformanceInformation: 312 bytes and up, returns what it wrote */
    CHECK((ULONG)qsi(2, 311, &rl) == LEN_MISMATCH && rl == 0x178, "qsi 2 len 311 rl %lu", rl);
    CHECK(!qsi(2, 312, &rl) && rl == 312, "qsi 2 len 312 rl %lu", rl);
    CHECK(!qsi(2, 328, &rl) && rl == 328, "qsi 2 len 328 rl %lu", rl);
    /* SystemDeviceInformation: exactly 24 bytes */
    CHECK(!qsi(7, 24, &rl) && rl == 24, "qsi 7 len 24 rl %lu", rl);
    CHECK((ULONG)qsi(7, 23, &rl) == LEN_MISMATCH && rl == 24, "qsi 7 len 23 rl %lu", rl);
    CHECK((ULONG)qsi(7, 40, &rl) == LEN_MISMATCH && rl == 24, "qsi 7 len 40 rl %lu", rl);
    /* class 31: lengths below 4 are invalid parameters */
    CHECK((ULONG)qsi(31, 0, &rl) == 0xC000000Du && rl == 0, "qsi 31 len 0 rl %lu", rl);
    CHECK((ULONG)qsi(31, 1, &rl) == 0xC000000Du && rl == 0, "qsi 31 len 1 rl %lu", rl);
    CHECK((ULONG)qsi(31, 4, &rl) == LEN_MISMATCH && rl && rl != SENT, "qsi 31 len 4 rl %lu", rl);
    /* SystemBootEnvironmentInformation: x64 from FirmwareType on (20), WoW64 the whole 32 bytes */
    ULONG need = x64 ? 20 : 32;
    CHECK((ULONG)qsi(90, need - 1, &rl) == LEN_MISMATCH && rl == 32, "qsi 90 len need-1 rl %lu", rl);
    CHECK(!qsi(90, need, &rl) && rl == need, "qsi 90 len need rl %lu", rl);
    CHECK(!qsi(90, need + 16, &rl) && rl == 32, "qsi 90 len need+16 rl %lu", rl);
    CHECK(*(ULONG *)(g_buf + 16) == 1 || *(ULONG *)(g_buf + 16) == 2, "qsi 90 FirmwareType");
    /* kernel lists Titania reports empty: grow loops end */
    CHECK(!qsi(12, 4096, &rl) && rl != SENT, "qsi 12 big");
    if (x64) CHECK(!qsi(22, 4096, &rl) && rl != SENT, "qsi 22 big");
    CHECK(!qsi(66, 4096, &rl) && rl != SENT, "qsi 66 big");
    CHECK((ULONG)qsi(12, 4, &rl) == LEN_MISMATCH && rl && rl != SENT, "qsi 12 small rl %lu", rl);
    if (!x64) {
        CHECK((ULONG)qsi(66, 4, &rl) == LEN_MISMATCH && rl == SENT, "WoW64 qsi 66 small: rl untouched");
        CHECK((ULONG)qsi(42, 1, &rl) == 0xC0000017u && rl == SENT, "WoW64 qsi 42 len 1: NO_MEMORY");
        CHECK((ULONG)qsi(42, 4, &rl) == 0xC0000017u && rl == SENT, "WoW64 qsi 42 len 4: NO_MEMORY");
        CHECK((ULONG)qsi(53, 65536, &rl) == LEN_MISMATCH && rl == SENT, "WoW64 qsi 53 big: rl untouched");
        CHECK((ULONG)qsi(88, 0, &rl) == 0xC0000005u, "WoW64 qsi 88 no buffer: access violation status");
        CHECK((ULONG)qsi(88, 4, &rl) == 0xC000000Bu && rl != SENT, "WoW64 qsi 88 pid 0: INVALID_CID");
        CHECK((ULONG)qsi(88, 1, &rl) == 0xC000000Bu, "WoW64 qsi 88 len 1 pid 0: INVALID_CID");
    }
    st = qsi(51, 65536, &rl);
    CHECK(!st && rl == 0, "qsi 51 big: %08lX rl %lu", (ULONG)st, rl);
}

static void test_qip(void)
{
    const int x64 = sizeof(void *) == 8;
    ULONG rl, need = x64 ? 72 : 36;
    /* ProcessPooledUsageAndLimits */
    CHECK(!qip(14, need, &rl) && rl == need, "qip 14 need rl %lu", rl);
    CHECK((ULONG)qip(14, need - 1, &rl) == LEN_MISMATCH, "qip 14 need-1");
    CHECK((ULONG)qip(14, need + 16, &rl) == LEN_MISMATCH, "qip 14 need+16");
    /* ProcessPriorityClass: exactly 2 bytes */
    CHECK((ULONG)qip(18, 1, &rl) == LEN_MISMATCH && rl == SENT, "qip 18 len 1");
    CHECK(!qip(18, 2, &rl) && rl == 2, "qip 18 len 2 rl %lu", rl);
    CHECK((ULONG)qip(18, 18, &rl) == LEN_MISMATCH && rl == SENT, "qip 18 len 18");
    /* class 47: odd lengths are invalid */
    CHECK((ULONG)qip(47, 0, &rl) == 0xC0000023u, "qip 47 len 0");
    CHECK((ULONG)qip(47, 1, &rl) == 0xC000000Du && rl == SENT, "qip 47 len 1 rl %lu", rl);
    CHECK(!qip(47, 4, &rl), "qip 47 len 4");
    /* ProcessHandleSnapshotInformation */
    CHECK((ULONG)qip(51, 4, &rl) == LEN_MISMATCH && rl && rl != SENT, "qip 51 small rl %lu", rl);
    CHECK(!qip(51, 65536, &rl) && rl >= (x64 ? 16u : 8u), "qip 51 big rl %lu", rl);
    CHECK(*(ULONG_PTR *)g_buf > 0, "qip 51 NumberOfHandles");
    /* ProcessHandleTable (58): as many handles as fit */
    CHECK((ULONG)qip(58, 1, &rl) == LEN_MISMATCH && rl == SENT, "qip 58 len 1");
    CHECK(!qip(58, 4, &rl) && rl == 4, "qip 58 len 4 rl %lu", rl);
}

static void test_qo_qvm(void)
{
    const int x64 = sizeof(void *) == 8;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ULONG rl, n1 = x64 ? 16 : 8, n2 = x64 ? 120 : 112;
    SIZE_T srl;
    BYTE mri[64];
    CHECK(!qo(ev, 1, n1, &rl) && rl == n1, "qo unnamed name rl %lu", rl);
    CHECK((ULONG)qo(ev, 1, n1 - 1, &rl) == LEN_MISMATCH && rl == n1, "qo name short rl %lu", rl);
    CHECK(!qo(ev, 2, n2, &rl), "qo type at need");
    if (x64) CHECK(rl == n2, "qo type rl %lu", rl);
    CHECK((ULONG)qo(ev, 2, n2 - 1, &rl) == LEN_MISMATCH && rl == n2, "qo type short rl %lu", rl);
    CloseHandle(ev);

    /* MemoryRegionInformation: x64 accepts it up to RegionSize (24), WoW64 the whole 28 bytes */
    ULONG need = x64 ? 24 : 28;
    srl = SENT;
    CHECK((ULONG)pQVM(GetCurrentProcess(), (void *)test_qo_qvm, 3, mri, need - 1, &srl) == LEN_MISMATCH,
          "qvm 3 need-1");
    srl = SENT;
    CHECK(!pQVM(GetCurrentProcess(), (void *)test_qo_qvm, 3, mri, need, &srl) && srl == need, "qvm 3 need rl %lu",
          (ULONG)srl);
}

/* ------------------------------------------------------------------ WMI */
static void test_wmi(void)
{
    static const struct { const WCHAR *cls, *prop; } dt[] = {
        { L"Win32_OperatingSystem", L"LastBootUpTime" }, { L"Win32_OperatingSystem", L"InstallDate" },
        { L"Win32_OperatingSystem", L"LocalDateTime" }, { L"Win32_BIOS", L"ReleaseDate" },
    };
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)),
          "WbemLocator");
    if (loc && SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc))) {
        for (size_t i = 0; i < sizeof dt / sizeof dt[0]; i++) {
            BSTR c = SysAllocString(dt[i].cls);
            IWbemClassObject *o = NULL;
            CIMTYPE t = 0;
            VARIANT v;
            VariantInit(&v);
            CHECK(SUCCEEDED(IWbemServices_GetObject(svc, c, 0, NULL, &o, NULL)) && o &&
                  SUCCEEDED(IWbemClassObject_Get(o, dt[i].prop, 0, &v, &t, NULL)) && t == CIM_DATETIME,
                  "%ls.%ls CIMTYPE %ld", dt[i].cls, dt[i].prop, (long)t);
            VariantClear(&v);
            if (o) IWbemClassObject_Release(o);
            SysFreeString(c);
        }
        IWbemServices_Release(svc);
    } else {
        CHECK(0, "ConnectServer ROOT\\CIMV2");
    }
    if (loc) IWbemLocator_Release(loc);
    SysFreeString(ns);
    CoUninitialize();
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pOpenDir = (NtOpenDirectoryObject_t)GetProcAddress(nt, "NtOpenDirectoryObject");
    pQueryDir = (NtQueryDirectoryObject_t)GetProcAddress(nt, "NtQueryDirectoryObject");
    pQIP = (NtQueryInfo_t)GetProcAddress(nt, "NtQueryInformationProcess");
    pQO = (NtQueryInfo_t)GetProcAddress(nt, "NtQueryObject");
    pQSI = (NtQuerySystemInformation_t)GetProcAddress(nt, "NtQuerySystemInformation");
    pQVM = (NtQueryVirtualMemory_t)GetProcAddress(nt, "NtQueryVirtualMemory");
    pClose = (NtClose_t)GetProcAddress(nt, "NtClose");
    if (!pOpenDir || !pQueryDir || !pQIP || !pQO || !pQSI || !pQVM || !pClose) {
        printf("FAIL: ntdll exports\n");
        return 1;
    }
    test_registry();
    test_objns();
    test_kuser_teb();
    test_qsi();
    test_qip();
    test_qo_qvm();
    test_wmi();
    if (g_fail) {
        printf("WAVE_1005 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1005 OK\n");
    return 0;
}
