/* Wave 1299: Honest Windows 11 (10.0.26100.3775) OS compliance regression test
 * Covers AC1-AC4, AC6-AC15, AC17-AC18 on both x86_64 and i386. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <wbemidl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;
typedef struct {
    ULONG Attributes, GrantedAccess, HandleCount, PointerCount;
    ULONG PagedPoolCharge, NonPagedPoolCharge, Reserved[3];
    ULONG NameInfoSize, TypeInfoSize, SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO_;
typedef struct { USTR_ Name; USTR_ TypeName; } OBJ_DIR_INFO_;
typedef struct {
    HANDLE Section; PVOID MappedBase, ImageBase; ULONG ImageSize, Flags;
    USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName;
    CHAR FullPathName[256];
} RTL_MOD_INFO_;
typedef struct { ULONG NumberOfModules; RTL_MOD_INFO_ Modules[1]; } RTL_MODS_;
typedef struct {
    ULONG NextEntryOffset, NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount, NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime, UserTime, KernelTime;
    USTR_ ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
} SYS_PROC_HEAD_;

static void init_us(USTR_ *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n; u->MaximumLength = n + 2; u->Buffer = (PWSTR)s;
}

typedef NTSTATUS (WINAPI *pNtCreateFile_t)(HANDLE *, ACCESS_MASK, OA_ *, IOSB_ *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtDeviceIoControlFile_t)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationFile_t)(HANDLE, IOSB_ *, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtQueryDirectoryObject_t)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtOpenProcess_t)(HANDLE *, ACCESS_MASK, OA_ *, CID_ *);
typedef NTSTATUS (WINAPI *pApiSetQueryPresence_t)(const USTR_ *, BOOLEAN *);
typedef NTSTATUS (WINAPI *pApiSetQueryPresenceEx_t)(const USTR_ *, BOOLEAN *, BOOLEAN *);
typedef BOOL (WINAPI *pIsApiSetImplemented_t)(LPCSTR);
typedef void (WINAPI *pQueryInterruptTime_t)(ULONGLONG *);
typedef UINT (WINAPI *pGetSystemDEPPolicy_t)(void);

static pNtCreateFile_t pNtCreateFile;
static pNtDeviceIoControlFile_t pNtDeviceIoControlFile;
static pNtQueryObject_t pNtQueryObject;
static pNtQueryInformationFile_t pNtQueryInformationFile;
static pNtQuerySystemInformation_t pNtQuerySystemInformation;
static pNtOpenDirectoryObject_t pNtOpenDirectoryObject;
static pNtQueryDirectoryObject_t pNtQueryDirectoryObject;
static pNtOpenProcess_t pNtOpenProcess;

static int query_obj_name(HANDLE h, WCHAR *out, size_t out_chars)
{
    BYTE buf[1024];
    ULONG ret = 0;
    NTSTATUS st = pNtQueryObject(h, 1 /* ObjectNameInformation */, buf, sizeof(buf), &ret);
    if (st != 0) return 0;
    USTR_ *u = (USTR_ *)buf;
    size_t n = u->Length / sizeof(WCHAR);
    if (n >= out_chars) n = out_chars - 1;
    if (n && u->Buffer) memcpy(out, u->Buffer, n * sizeof(WCHAR));
    out[n] = 0;
    return 1;
}

static int query_obj_type(HANDLE h, WCHAR *out, size_t out_chars)
{
    BYTE buf[1024];
    ULONG ret = 0;
    NTSTATUS st = pNtQueryObject(h, 2 /* ObjectTypeInformation */, buf, sizeof(buf), &ret);
    if (st != 0) return 0;
    USTR_ *u = (USTR_ *)buf;
    size_t n = u->Length / sizeof(WCHAR);
    if (n >= out_chars) n = out_chars - 1;
    if (n && u->Buffer) memcpy(out, u->Buffer, n * sizeof(WCHAR));
    out[n] = 0;
    return 1;
}

static int dir_contains(const WCHAR *dir_path, const WCHAR *want)
{
    USTR_ us; init_us(&us, dir_path);
    OA_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hd = NULL;
    if (pNtOpenDirectoryObject(&hd, 0x0001 /* DIRECTORY_QUERY */, &oa) != 0 || !hd) return 0;
    BYTE buf[8192];
    ULONG ctx = 0, ret = 0;
    int found = 0;
    BOOLEAN first = TRUE;
    while (pNtQueryDirectoryObject(hd, buf, sizeof(buf), FALSE, first, &ctx, &ret) == 0 ||
           ret > 0) {
        first = FALSE;
        OBJ_DIR_INFO_ *ent = (OBJ_DIR_INFO_ *)buf;
        int any = 0;
        while (ent->Name.Buffer) {
            any = 1;
            size_t len = ent->Name.Length / sizeof(WCHAR);
            if (len == wcslen(want) && _wcsnicmp(ent->Name.Buffer, want, len) == 0) {
                found = 1;
                break;
            }
            ent++;
        }
        if (found || !any) break;
        ret = 0;
    }
    CloseHandle(hd);
    return found;
}

/* AC1: \Device\DeviceApi\CMApi + \Device\DeviceApi */
static void test_ac1_cmapi(void)
{
    CHECK(dir_contains(L"\\Device", L"DeviceApi"));
    USTR_ us; init_us(&us, L"\\Device\\DeviceApi\\CMApi");
    OA_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
    IOSB_ io = { { 0x12345678 }, 0x99 };
    HANDLE h = NULL;
    NTSTATUS st = pNtCreateFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, 0,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
    CHECK(st == 0 && h != NULL && io.Information == 1);
    if (h) {
        WCHAR buf[256] = { 0 };
        CHECK(query_obj_type(h, buf, 256) && _wcsicmp(buf, L"File") == 0);
        CHECK(query_obj_name(h, buf, 256) && _wcsicmp(buf, L"\\Device\\DeviceApi\\CMApi") == 0);
        BYTE outb[16] = { 0 };
        IOSB_ ioc = { { 0 }, 0x55 };
        NTSTATUS ist = pNtDeviceIoControlFile(h, NULL, NULL, NULL, &ioc, 0x00470000u, NULL, 0, outb, sizeof(outb));
        CHECK(ist == (NTSTATUS)0xC0000010u /* STATUS_INVALID_DEVICE_REQUEST */);
        DWORD retb = 0;
        SetLastError(0);
        CHECK(!DeviceIoControl(h, 0x00470000u, NULL, 0, outb, sizeof(outb), &retb, NULL) && GetLastError() == ERROR_INVALID_FUNCTION);
        BY_HANDLE_FILE_INFORMATION bhfi;
        SetLastError(0);
        CHECK(!GetFileInformationByHandle(h, &bhfi) && GetLastError() == ERROR_INVALID_FUNCTION);
        FILE_BASIC_INFO fbi;
        SetLastError(0);
        CHECK(!GetFileInformationByHandleEx(h, FileBasicInfo, &fbi, sizeof(fbi)) && GetLastError() == ERROR_INVALID_FUNCTION);
        CloseHandle(h);
    }
}

/* AC2: PROC_SUPER_MAGIC sequential reads */
static void test_ac2_proc_reads(void)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\status", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        char acc[4096];
        DWORD total = 0, got = 0;
        while (total + 64 < sizeof(acc) && ReadFile(h, acc + total, 64, &got, NULL) && got > 0)
            total += got;
        acc[total] = 0;
        CHECK(total > 64);
        CHECK(strstr(acc, "Pid:") != NULL);
        CloseHandle(h);
    }
    HANDLE h2 = CreateFileA("Z:\\proc\\version", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE);
    if (h2 != INVALID_HANDLE_VALUE) {
        char buf[256] = { 0 };
        OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD got = 0;
        BOOL ok = ReadFile(h2, buf, sizeof(buf) - 1, &got, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(h2, &ov, &got, TRUE);
        CHECK(ok && got > 5);
        CloseHandle(ov.hEvent);
        CloseHandle(h2);
    }
}

/* AC3: Thread stack VirtualQuery Win11 DeallocationStack / PAGE_GUARD / StackLimit layout */
static DWORD WINAPI stack_vq_worker(void *param)
{
    int *ok_out = (int *)param;
    volatile int local_marker = 0x12345678;
    (void)local_marker;
    BYTE *teb = (BYTE *)NtCurrentTeb();
#ifdef _WIN64
    uintptr_t sbase = *(uintptr_t *)(teb + 0x08);
    uintptr_t slim  = *(uintptr_t *)(teb + 0x10);
    uintptr_t dalloc = *(uintptr_t *)(teb + 0x1478);
#else
    uintptr_t sbase = *(uintptr_t *)(teb + 0x04);
    uintptr_t slim  = *(uintptr_t *)(teb + 0x08);
    uintptr_t dalloc = *(uintptr_t *)(teb + 0x0E0C);
#endif
    int ok = 1;
    if (!dalloc || slim <= dalloc + 0x1000 || sbase <= slim) {
        printf("FAIL stack TEB bounds dalloc=%p slim=%p sbase=%p\n", (void *)dalloc, (void *)slim, (void *)sbase);
        *ok_out = 0; return 0;
    }
    MEMORY_BASIC_INFORMATION mbi;
    const uintptr_t guard = sizeof(void *) == 8 ? 0x3000 : 0x2000;   /* Windows 11 26100: three pages on x64, two on x86 (q1440.place.*.thread_CreateThread) */
    /* 1. Reserved region [DeallocationStack, StackLimit - guard) */
    if (!VirtualQuery((void *)dalloc, &mbi, sizeof(mbi)) ||
        (uintptr_t)mbi.BaseAddress != dalloc ||
        (uintptr_t)mbi.AllocationBase != dalloc ||
        mbi.State != MEM_RESERVE || mbi.Protect != 0 || mbi.Type != MEM_PRIVATE ||
        mbi.AllocationProtect != PAGE_READWRITE ||
        (uintptr_t)mbi.BaseAddress + mbi.RegionSize != slim - guard) {
        printf("FAIL stack reserve: base=%p abase=%p sz=%Ix state=%lx prot=%lx aprot=%lx want_end=%p\n",
               mbi.BaseAddress, mbi.AllocationBase, (size_t)mbi.RegionSize, mbi.State, mbi.Protect, mbi.AllocationProtect, (void *)(slim - guard));
        ok = 0;
    }
    /* 2. Guard pages [StackLimit - guard, StackLimit) */
    if (!VirtualQuery((void *)(slim - guard), &mbi, sizeof(mbi)) ||
        (uintptr_t)mbi.BaseAddress != slim - guard ||
        (uintptr_t)mbi.AllocationBase != dalloc ||
        mbi.State != MEM_COMMIT || mbi.Protect != (PAGE_READWRITE | PAGE_GUARD) ||
        mbi.RegionSize != guard || mbi.Type != MEM_PRIVATE) {
        printf("FAIL stack guard: base=%p abase=%p sz=%Ix state=%lx prot=%lx\n",
               mbi.BaseAddress, mbi.AllocationBase, (size_t)mbi.RegionSize, mbi.State, mbi.Protect);
        ok = 0;
    }
    /* 3. Committed stack [StackLimit, StackBase) covering &local_marker */
    if (!VirtualQuery((void *)slim, &mbi, sizeof(mbi)) ||
        (uintptr_t)mbi.BaseAddress != slim ||
        (uintptr_t)mbi.AllocationBase != dalloc ||
        mbi.State != MEM_COMMIT || mbi.Protect != PAGE_READWRITE ||
        mbi.Type != MEM_PRIVATE ||
        (uintptr_t)&local_marker < (uintptr_t)mbi.BaseAddress ||
        (uintptr_t)&local_marker >= (uintptr_t)mbi.BaseAddress + mbi.RegionSize) {
        printf("FAIL stack commit: base=%p abase=%p sz=%Ix state=%lx prot=%lx sp=%p\n",
               mbi.BaseAddress, mbi.AllocationBase, (size_t)mbi.RegionSize, mbi.State, mbi.Protect, (const void *)&local_marker);
        ok = 0;
    }
    *ok_out = ok;
    return 0;
}

static void test_ac3_stack_vq(void)
{
    int ok = 0;
    HANDLE th = CreateThread(NULL, 0, stack_vq_worker, &ok, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
    }
    CHECK(ok == 1);
}

/* AC4: QueryInterruptTimePrecise >= QueryInterruptTime */
static void test_ac4_interrupt_time(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pQueryInterruptTime_t pQit = (pQueryInterruptTime_t)(void *)GetProcAddress(kb, "QueryInterruptTime");
    pQueryInterruptTime_t pQitP = (pQueryInterruptTime_t)(void *)GetProcAddress(kb, "QueryInterruptTimePrecise");
    CHECK(pQit != NULL && pQitP != NULL);
    if (!pQit || !pQitP) return;
    int inversions = 0;
    for (int i = 0; i < 200; i++) {
        ULONGLONG t1 = 0, t2 = 0;
        pQit(&t1);
        pQitP(&t2);
        if (t2 < t1) inversions++;
    }
    CHECK(inversions == 0);
}

/* AC6: api-ms-win-core-ioring-l1-1-0 present on Win11 26100 */
static void test_ac6_ioring_apiset(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pIsApiSetImplemented_t pImpl = (pIsApiSetImplemented_t)(void *)GetProcAddress(kb, "IsApiSetImplemented");
    pApiSetQueryPresence_t pPres = (pApiSetQueryPresence_t)(void *)GetProcAddress(ntdll, "ApiSetQueryApiSetPresence");
    pApiSetQueryPresenceEx_t pPresEx = (pApiSetQueryPresenceEx_t)(void *)GetProcAddress(ntdll, "ApiSetQueryApiSetPresenceEx");
    CHECK(pImpl && pPres && pPresEx);
    if (pImpl) CHECK(pImpl("api-ms-win-core-ioring-l1-1-0") == TRUE);
    USTR_ us; init_us(&us, L"api-ms-win-core-ioring-l1-1-0");
    BOOLEAN p = 0, ins = 0;
    if (pPres) CHECK(pPres(&us, &p) == 0 && p == TRUE);
    p = 0;
    if (pPresEx) CHECK(pPresEx(&us, &ins, &p) == 0 && ins == TRUE && p == TRUE);
    HMODULE h = LoadLibraryA("api-ms-win-core-ioring-l1-1-0.dll");
    CHECK(h != NULL && h == kb);
    if (h) FreeLibrary(h);
}

/* AC7: 3-way DEP policy alignment (KUSER, GetSystemDEPPolicy, BCD 25000020, WMI Win32_OperatingSystem) */
static void test_ac7_dep_alignment(void)
{
    pGetSystemDEPPolicy_t pDep = (pGetSystemDEPPolicy_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemDEPPolicy");
    CHECK(pDep != NULL && pDep() == 1);
    BYTE kuser_mp = *(volatile BYTE *)0x7FFE02D5;
    CHECK((kuser_mp & 3) == 1);
    BYTE b[16] = { 0 }; DWORD type = 0, cb = sizeof(b);
    LONG r = RegGetValueW(HKEY_LOCAL_MACHINE,
                          L"BCD00000000\\Objects\\{fa926493-6f1c-4193-a414-58f0b2456d1e}\\Elements\\25000020",
                          L"Element", RRF_RT_REG_BINARY, &type, b, &cb);
    ULONGLONG bcd_nx = 0;
    CHECK(r == ERROR_SUCCESS && cb == 8);
    if (cb == 8) { memcpy(&bcd_nx, b, 8); CHECK(bcd_nx == 3); }

    /* WMI Win32_OperatingSystem.DataExecutionPrevention_SupportPolicy == 1 */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int did_init = SUCCEEDED(hr);
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL);
    if (loc) {
        IWbemServices *svc = NULL;
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svc != NULL);
        if (svc) {
            IEnumWbemClassObject *en = NULL;
            BSTR lang = SysAllocString(L"WQL");
            BSTR q = SysAllocString(L"SELECT DataExecutionPrevention_SupportPolicy FROM Win32_OperatingSystem");
            hr = IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
            SysFreeString(lang); SysFreeString(q);
            CHECK(SUCCEEDED(hr) && en != NULL);
            if (en) {
                IWbemClassObject *obj = NULL;
                ULONG ret = 0;
                if (SUCCEEDED(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret)) && ret == 1 && obj) {
                    VARIANT v; VariantInit(&v);
                    hr = IWbemClassObject_Get(obj, L"DataExecutionPrevention_SupportPolicy", 0, &v, NULL, NULL);
                    CHECK(SUCCEEDED(hr));
                    int val = (v.vt == VT_UI1) ? (int)v.bVal : (v.vt == VT_I4) ? (int)v.lVal : (int)v.uiVal;
                    CHECK(val == 1);
                    VariantClear(&v);
                    IWbemClassObject_Release(obj);
                } else CHECK(0);
                IEnumWbemClassObject_Release(en);
            }
            IWbemServices_Release(svc);
        }
        IWbemLocator_Release(loc);
    }
    if (did_init) CoUninitialize();
}

/* AC8: FileVolumeNameInformation derives volume from drive letter */
static void test_ac8_file_volume_name(void)
{
    WCHAR want_c[128] = { 0 };
    CHECK(QueryDosDeviceW(L"C:", want_c, 128) > 0);
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
    CHECK(GetTempFileNameW(tmp_dir, L"w99", 0, tmp_file) != 0);
    HANDLE h = CreateFileW(tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        BYTE buf[512] = { 0 };
        IOSB_ io = { { 0 }, 0 };
        NTSTATUS st = pNtQueryInformationFile(h, &io, buf, sizeof(buf), 58 /* FileVolumeNameInformation */);
        CHECK(st == 0);
        ULONG nbytes = *(ULONG *)buf;
        WCHAR got[256] = { 0 };
        size_t nc = nbytes / sizeof(WCHAR);
        if (nc >= 256) nc = 255;
        memcpy(got, buf + 4, nc * sizeof(WCHAR));
        got[nc] = 0;
        CHECK(_wcsicmp(got, want_c) == 0);
        CloseHandle(h);
    }
}

/* AC9: NtQueryObject HandleCount & ObjectNameInformation for device/volume/disk/AFD handles */
static void test_ac9_query_object(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    if (ev) {
        OBJ_BASIC_INFO_ bi; ULONG ret = 0;
        CHECK(pNtQueryObject(ev, 0, &bi, sizeof(bi), &ret) == 0 && bi.HandleCount == 1);
        HANDLE dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup);
        CHECK(pNtQueryObject(ev, 0, &bi, sizeof(bi), &ret) == 0 && bi.HandleCount == 2);
        CloseHandle(dup);
        CHECK(pNtQueryObject(ev, 0, &bi, sizeof(bi), &ret) == 0 && bi.HandleCount == 1);
        CloseHandle(ev);
    }
    WCHAR name[256];
    HANDLE hnsi = CreateFileW(L"\\\\.\\Nsi", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hnsi != INVALID_HANDLE_VALUE);
    if (hnsi != INVALID_HANDLE_VALUE) {
        CHECK(query_obj_name(hnsi, name, 256) && _wcsicmp(name, L"\\Device\\Nsi") == 0);
        CloseHandle(hnsi);
    }
    HANDLE hksec = CreateFileW(L"\\\\.\\KsecDD", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hksec != INVALID_HANDLE_VALUE);
    if (hksec != INVALID_HANDLE_VALUE) {
        CHECK(query_obj_name(hksec, name, 256) && _wcsicmp(name, L"\\Device\\KsecDD") == 0);
        CloseHandle(hksec);
    }
    USTR_ afd_us; init_us(&afd_us, L"\\Device\\Afd");
    OA_ afd_oa = { sizeof(afd_oa), NULL, &afd_us, 0x40, NULL, NULL };
    IOSB_ afd_io = { { 0 }, 0 };
    HANDLE hafd = NULL;
    CHECK(pNtCreateFile(&hafd, GENERIC_READ | GENERIC_WRITE, &afd_oa, &afd_io, NULL, 0, 3, 1, 0, NULL, 0) == 0 && hafd);
    if (hafd) {
        CHECK(query_obj_name(hafd, name, 256) && _wcsicmp(name, L"\\Device\\Afd") == 0);
        CloseHandle(hafd);
    }
    WCHAR want_c[128] = { 0 };
    QueryDosDeviceW(L"C:", want_c, 128);
    HANDLE hvol = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hvol != INVALID_HANDLE_VALUE);
    if (hvol != INVALID_HANDLE_VALUE) {
        CHECK(query_obj_name(hvol, name, 256) && _wcsicmp(name, want_c) == 0);
        CloseHandle(hvol);
    }
    HANDLE hdisk = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hdisk != INVALID_HANDLE_VALUE) {
        CHECK(query_obj_name(hdisk, name, 256) && _wcsicmp(name, L"\\Device\\Harddisk0\\DR0") == 0);
        CloseHandle(hdisk);
    }
}

/* AC10: NtOpenProcess ObjectName mix & {0, tid} owner lookup */
static void test_ac10_open_process(void)
{
    OA_ oa = { sizeof(oa), NULL, NULL, 0, NULL, NULL };
    CID_ cid = { NULL, (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
    HANDLE hp = NULL;
    CHECK(pNtOpenProcess(&hp, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) == 0 && hp != NULL);
    if (hp) {
        CHECK(GetProcessId(hp) == GetCurrentProcessId());
        CloseHandle(hp);
    }
    USTR_ us; init_us(&us, L"\\BaseNamedObjects\\NoSuchProc");
    OA_ oa_named = { sizeof(oa_named), NULL, &us, 0x40, NULL, NULL };
    CID_ cid_pid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), NULL };
    hp = NULL;
    CHECK(pNtOpenProcess(&hp, PROCESS_QUERY_LIMITED_INFORMATION, &oa_named, &cid_pid) == (NTSTATUS)0xC0000030u);
    CHECK(pNtOpenProcess(&hp, PROCESS_QUERY_LIMITED_INFORMATION, &oa_named, (CID_ *)(uintptr_t)0x10) == (NTSTATUS)0xC0000005u);
    CHECK(pNtOpenProcess(&hp, PROCESS_QUERY_LIMITED_INFORMATION, &oa_named, NULL) == (NTSTATUS)0xC0000034u);
}

/* AC11: KUSER_SHARED_DATA BootId + UnparkedProcessorCount/ActiveProcessorCount */
static void test_ac11_kuser_boot_cpus(void)
{
    ULONG boot_id = *(volatile ULONG *)0x7FFE02C4;
    USHORT unparked = *(volatile USHORT *)0x7FFE036A;
    ULONG active = *(volatile ULONG *)0x7FFE03C0;
    SYSTEM_INFO si; GetSystemInfo(&si);
    CHECK(boot_id >= 1);
    CHECK((ULONG)unparked == si.dwNumberOfProcessors);
    CHECK(active == si.dwNumberOfProcessors);
}

/* AC12: SystemTimeOfDayInformation TimeZoneId */
static void test_ac12_tod_tzid(void)
{
    BYTE buf[48] = { 0 };
    ULONG ret = 0;
    CHECK(pNtQuerySystemInformation(3 /* SystemTimeOfDayInformation */, buf, sizeof(buf), &ret) == 0 && ret == 48);
    ULONG tzid = *(ULONG *)(buf + 24);
    ULONG kuser_tzid = *(volatile ULONG *)0x7FFE0240;
    TIME_ZONE_INFORMATION tzi;
    ULONG want = GetTimeZoneInformation(&tzi);
    CHECK(want <= 2 && tzid == want);   /* Windows 11 26100 in a zone without daylight saving time: 0 (the check was "1 or 2") */
    CHECK(tzid == kuser_tzid);
}

/* AC13: ACPI EnumSystemFirmwareTables / GetSystemFirmwareTable consistency */
static void test_ac13_acpi(void)
{
    UINT sz = EnumSystemFirmwareTables(0x41435049u /* 'ACPI' */, NULL, 0);
    CHECK(sz >= 4 && (sz % 4) == 0);
    if (sz >= 4) {
        DWORD *ids = (DWORD *)calloc(1, sz);
        CHECK(ids != NULL);
        if (ids) {
            UINT got = EnumSystemFirmwareTables(0x41435049u, ids, sz);
            CHECK(got == sz);
            for (UINT i = 0; i < got / 4; i++) {
                UINT tsz = GetSystemFirmwareTable(0x41435049u, ids[i], NULL, 0);
                CHECK(tsz >= 36);
            }
            free(ids);
        }
    }
    BYTE xsdt[64] = { 0 };
    UINT xsz = GetSystemFirmwareTable(0x41435049u, 0x54445358u /* 'XSDT' */, xsdt, sizeof(xsdt));
    CHECK(xsz >= 36);
}

/* AC14: SecureBoot\State & BCD winload.efi/winload.exe match firmware mode */
static void test_ac14_uefi_bcd(void)
{
    BYTE sb[2] = { 0 }; ULONG ret = 0;
    NTSTATUS st = pNtQuerySystemInformation(145, sb, sizeof(sb), &ret);
    int is_uefi = (st == 0);
    DWORD v = 0, cb = sizeof(v);
    LONG r = RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                          L"UEFISecureBootEnabled", RRF_RT_REG_DWORD, NULL, &v, &cb);
    if (is_uefi) CHECK(r == ERROR_SUCCESS && v == sb[0]);
    else CHECK(r != ERROR_SUCCESS);

    WCHAR app[128] = { 0 }; cb = sizeof(app);
    r = RegGetValueW(HKEY_LOCAL_MACHINE,
                     L"BCD00000000\\Objects\\{fa926493-6f1c-4193-a414-58f0b2456d1e}\\Elements\\12000002",
                     L"Element", RRF_RT_REG_SZ, NULL, app, &cb);
    CHECK(r == ERROR_SUCCESS);
    CHECK(_wcsicmp(app, is_uefi ? L"\\Windows\\system32\\winload.efi" : L"\\Windows\\system32\\winload.exe") == 0);
}

/* AC15: Running SCM drivers present in SystemModuleInformation & \Driver */
static void test_ac15_driver_alignment(void)
{
    ULONG need = 0;
    pNtQuerySystemInformation(11 /* SystemModuleInformation */, NULL, 0, &need);
    CHECK(need > sizeof(RTL_MODS_));
    RTL_MODS_ *mods = (RTL_MODS_ *)calloc(1, need + 4096);
    CHECK(mods != NULL);
    if (mods) {
        ULONG ret = 0;
        CHECK(pNtQuerySystemInformation(11, mods, need + 4096, &ret) == 0);
        static const char *const want_mods[] = {
            "ksecdd.sys", "nsiproxy.sys", "condrv.sys", "npfs.sys", "msfs.sys", "mup.sys", "CLASSPNP.SYS",
        };
        for (size_t i = 0; i < sizeof(want_mods) / sizeof(want_mods[0]); i++) {
            int found = 0;
            for (ULONG j = 0; j < mods->NumberOfModules; j++) {
                const char *fn = mods->Modules[j].FullPathName + mods->Modules[j].OffsetToFileName;
                if (_stricmp(fn, want_mods[i]) == 0) { found = 1; break; }
            }
            CHECK(found == 1);
        }
        SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
        CHECK(scm != NULL);
        if (scm) {
            DWORD bytes = 0, cnt = 0, resume = 0;
            EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, NULL, 0, &bytes, &cnt, &resume, NULL);
            if (bytes > 0) {
                ENUM_SERVICE_STATUS_PROCESSA *svcs = (ENUM_SERVICE_STATUS_PROCESSA *)calloc(1, bytes);
                if (svcs && EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, (BYTE *)svcs, bytes, &bytes, &cnt, &resume, NULL)) {
                    CHECK(cnt >= 14);
                    for (DWORD k = 0; k < cnt; k++) {
                        WCHAR wdrv[128] = { 0 };
                        MultiByteToWideChar(CP_ACP, 0, svcs[k].lpServiceName, -1, wdrv, 128);
                        CHECK(dir_contains(L"\\Driver", wdrv));
                    }
                }
                free(svcs);
            }
            CloseServiceHandle(scm);
        }
        free(mods);
    }
}

/* AC17: ProcessorFeatures 11, 22, 35 consistent with KUSER_SHARED_DATA */
static void test_ac17_proc_features(void)
{
    CHECK(IsProcessorFeaturePresent(11 /* PF_SSE_DAZ_MODE_AVAILABLE */) == TRUE);
    CHECK((*(volatile BYTE *)(0x7FFE0274 + 11)) == 1);
    CHECK((IsProcessorFeaturePresent(22) ? 1 : 0) == (*(volatile BYTE *)(0x7FFE0274 + 22)));
    CHECK((IsProcessorFeaturePresent(35) ? 1 : 0) == (*(volatile BYTE *)(0x7FFE0274 + 35)));
}

/* AC18: SystemProcessInformation never leaks "titania.exe" */
static void test_ac18_no_titania_proc(void)
{
    ULONG sz = 65536;
    BYTE *buf = (BYTE *)malloc(sz);
    ULONG ret = 0;
    while (buf && pNtQuerySystemInformation(5 /* SystemProcessInformation */, buf, sz, &ret) == (NTSTATUS)0xC0000004u) {
        sz = ret + 65536;
        free(buf);
        buf = (BYTE *)malloc(sz);
    }
    CHECK(buf != NULL);
    if (!buf) return;
    int saw_self = 0, saw_titania = 0;
    DWORD self_pid = GetCurrentProcessId();
    for (BYTE *p = buf; ; ) {
        SYS_PROC_HEAD_ *h = (SYS_PROC_HEAD_ *)p;
        if (h->ImageName.Buffer && h->ImageName.Length) {
            size_t nc = h->ImageName.Length / sizeof(WCHAR);
            if (nc == 11 && _wcsnicmp(h->ImageName.Buffer, L"titania.exe", 11) == 0) saw_titania = 1;
            if ((DWORD)(ULONG_PTR)h->UniqueProcessId == self_pid) saw_self = 1;
        }
        if (!h->NextEntryOffset) break;
        p += h->NextEntryOffset;
    }
    CHECK(saw_self == 1);
    CHECK(saw_titania == 0);
    free(buf);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtCreateFile = (pNtCreateFile_t)(void *)GetProcAddress(ntdll, "NtCreateFile");
    pNtDeviceIoControlFile = (pNtDeviceIoControlFile_t)(void *)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    pNtQueryObject = (pNtQueryObject_t)(void *)GetProcAddress(ntdll, "NtQueryObject");
    pNtQueryInformationFile = (pNtQueryInformationFile_t)(void *)GetProcAddress(ntdll, "NtQueryInformationFile");
    pNtQuerySystemInformation = (pNtQuerySystemInformation_t)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation");
    pNtOpenDirectoryObject = (pNtOpenDirectoryObject_t)(void *)GetProcAddress(ntdll, "NtOpenDirectoryObject");
    pNtQueryDirectoryObject = (pNtQueryDirectoryObject_t)(void *)GetProcAddress(ntdll, "NtQueryDirectoryObject");
    pNtOpenProcess = (pNtOpenProcess_t)(void *)GetProcAddress(ntdll, "NtOpenProcess");
    CHECK(pNtCreateFile && pNtDeviceIoControlFile && pNtQueryObject && pNtQueryInformationFile &&
          pNtQuerySystemInformation && pNtOpenDirectoryObject && pNtQueryDirectoryObject && pNtOpenProcess);
    if (g_fail) return 1;

    test_ac1_cmapi();
    test_ac2_proc_reads();
    test_ac3_stack_vq();
    test_ac4_interrupt_time();
    test_ac6_ioring_apiset();
    test_ac7_dep_alignment();
    test_ac8_file_volume_name();
    test_ac9_query_object();
    test_ac10_open_process();
    test_ac11_kuser_boot_cpus();
    test_ac12_tod_tzid();
    test_ac13_acpi();
    test_ac14_uefi_bcd();
    test_ac15_driver_alignment();
    test_ac17_proc_features();
    test_ac18_no_titania_proc();

    if (g_fail) {
        printf("WAVE_1299_WIN11_AC_COMPLIANCE FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1299_WIN11_AC_COMPLIANCE OK\n");
    return 0;
}
