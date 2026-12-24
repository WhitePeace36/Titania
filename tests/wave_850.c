/* Wave 850 regression test: Windows 10.0.26100 Oracle parity for NT Kernel / NtQuery* / Anti-Cheat \Driver & SCM / PEB / Section. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef NTSTATUS (NTAPI *NtCreateFile_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *,
                                         ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *NtOpenFile_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *NtClose_t)(HANDLE);
typedef NTSTATUS (NTAPI *NtQueryVirtualMemory_t)(HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (NTAPI *NtQuerySystemInformation_t)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *NtQueryInformationProcess_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *NtQueryInformationThread_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *NtQueryIoCompletion_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *NtCreateSection_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *NtExtendSection_t)(HANDLE, LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *NtMapViewOfSectionEx_t)(HANDLE, HANDLE, void **, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *NtUnmapViewOfSection_t)(HANDLE, void *);
typedef NTSTATUS (NTAPI *NtQueryDirectoryFileEx_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, ULONG, ULONG, UNICODE_STRING *);
typedef NTSTATUS (NTAPI *NtReadVirtualMemory_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (NTAPI *NtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *NtQueryDirectoryObject_t)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef NTSTATUS (NTAPI *LdrGetProcedureAddress_t)(HMODULE, const ANSI_STRING *, ULONG, void **);
typedef NTSTATUS (NTAPI *NtSystemDebugControl_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
typedef BOOLEAN  (NTAPI *RtlIsNameInExpression_t)(const UNICODE_STRING *, const UNICODE_STRING *, BOOLEAN, const WCHAR *);
typedef BOOL     (WINAPI *QueueUserAPC2_t)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG);

static void init_us(UNICODE_STRING *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static uintptr_t read_teb_ptr(size_t off)
{
    uintptr_t v = 0;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:(%1), %0" : "=r"(v) : "r"(off));
#else
    __asm__ volatile("movl %%fs:(%1), %0" : "=r"(v) : "r"(off));
#endif
    return v;
}

static void test_volume_and_device_opens(HMODULE nt)
{
    NtOpenFile_t pOpen = (NtOpenFile_t)(void *)GetProcAddress(nt, "NtOpenFile");
    NtCreateFile_t pCreate = (NtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    NtClose_t pClose = (NtClose_t)(void *)GetProcAddress(nt, "NtClose");
    CHECK(pOpen && pCreate && pClose);
    if (!pOpen || !pCreate || !pClose) return;

    WCHAR vol_guid[128] = { 0 };
    WCHAR raw[128] = { 0 };
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", raw, 128));
    swprintf(vol_guid, 128, L"\\??\\%ls", raw + 4);
    size_t gl = wcslen(vol_guid);
    if (gl > 0 && vol_guid[gl - 1] == L'\\') vol_guid[gl - 1] = 0;

    const WCHAR *devs[] = { L"\\??\\C:", L"\\??\\PhysicalDrive0", L"\\??\\NUL", vol_guid };
    const ULONG opts[] = { 0x01u /* FILE_DIRECTORY_FILE */, 0x40u /* FILE_NON_DIRECTORY_FILE */, 0x00u };
    for (size_t i = 0; i < 4; i++) {
        for (size_t j = 0; j < 3; j++) {
            UNICODE_STRING us; init_us(&us, devs[i]);
            OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &us, .Attributes = 0x40u };
            IO_STATUS_BLOCK io = { { 0 }, 99 };
            HANDLE h = NULL;
            NTSTATUS st = pOpen(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, opts[j]);
            CHECK(st == 0 && h != NULL && io.Information == 0);
            if (h) pClose(h);
            io.Information = 99; h = NULL;
            st = pCreate(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 1, opts[j], NULL, 0);
            CHECK(st == 0 && h != NULL && io.Information == 0);
            if (h) pClose(h);
        }
    }

    /* NUL read open also returns info=0 */
    {
        UNICODE_STRING us; init_us(&us, L"\\??\\NUL");
        OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &us, .Attributes = 0x40u };
        IO_STATUS_BLOCK io = { { 0 }, 99 };
        HANDLE h = NULL;
        NTSTATUS st = pOpen(&h, GENERIC_READ | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x40u);
        CHECK(st == 0 && h != NULL && io.Information == 0);
        if (h) pClose(h);
    }

    /* Unused drive: \??\Q: -> STATUS_OBJECT_NAME_NOT_FOUND, \??\Q:\ -> STATUS_OBJECT_PATH_NOT_FOUND */
    DWORD drives = GetLogicalDrives();
    WCHAR uc = L'Q';
    for (int c = 'Y'; c >= 'D'; c--) if (!(drives & (1u << (c - 'A')))) { uc = (WCHAR)c; break; }
    WCHAR ud[16], uds[16];
    swprintf(ud, 16, L"\\??\\%lc:", uc);
    swprintf(uds, 16, L"\\??\\%lc:\\", uc);
    for (size_t j = 0; j < 3; j++) {
        UNICODE_STRING us; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h;
        init_us(&us, ud);
        oa = (OBJECT_ATTRIBUTES){ .Length = sizeof(oa), .ObjectName = &us, .Attributes = 0x40u };
        memset(&io, 0, sizeof io); h = NULL;
        CHECK(pOpen(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, opts[j]) == (NTSTATUS)0xC0000034);
        init_us(&us, uds);
        oa = (OBJECT_ATTRIBUTES){ .Length = sizeof(oa), .ObjectName = &us, .Attributes = 0x40u };
        memset(&io, 0, sizeof io); h = NULL;
        CHECK(pOpen(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, opts[j]) == (NTSTATUS)0xC000003A);
    }
}

static DWORD WINAPI noop_worker(LPVOID arg) { (void)arg; return 0; }

static void test_ntquery_parity(HMODULE nt)
{
    NtQueryVirtualMemory_t pQVM = (NtQueryVirtualMemory_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    NtQuerySystemInformation_t pQSI = (NtQuerySystemInformation_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    NtQueryInformationProcess_t pQIP = (NtQueryInformationProcess_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    NtQueryInformationThread_t pQIT = (NtQueryInformationThread_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    NtQueryIoCompletion_t pQIoc = (NtQueryIoCompletion_t)(void *)GetProcAddress(nt, "NtQueryIoCompletion");
    CHECK(pQVM && pQSI && pQIP && pQIT && pQIoc);

    HANDLE cur = GetCurrentProcess();
    void *priv = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, NULL);
    void *view = hMap ? MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 8192) : NULL;
    CHECK(priv && view);

    /* QVM class 3: RegionType == 0 on Win11 26100 */
    struct { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; } ri;
    SIZE_T rl = 0;
    memset(&ri, 0x55, sizeof ri);
    CHECK(pQVM(cur, priv, 3, &ri, sizeof ri, &rl) == 0 && rl == sizeof ri && ri.AllocationBase == priv && ri.RegionType == 0);
    memset(&ri, 0x55, sizeof ri);
    CHECK(pQVM(cur, (void *)nt, 3, &ri, sizeof ri, &rl) == 0 && rl == sizeof ri && ri.AllocationBase == (void *)nt && ri.RegionType == 0);

    /* QVM class 5: MemorySharedCommitInformation (x64 supported, WoW64 STATUS_INVALID_INFO_CLASS) */
    {
        SIZE_T sc = 0xdead; rl = 0xdead;
        NTSTATUS st = pQVM(cur, priv, 5, &sc, sizeof sc, &rl);
#ifdef _WIN64
        CHECK(st == 0 && rl == 8 && sc != 0 && sc < 4096);
        sc = 0; rl = 0;
        CHECK(pQVM(cur, view, 5, &sc, sizeof sc, &rl) == 0 && rl == 8 && sc < 4096);
        rl = 0xdead;
        CHECK(pQVM(cur, view, 5, &sc, 1, &rl) == (NTSTATUS)0xC0000004 && rl == 0xdead);
#else
        CHECK(st == (NTSTATUS)0xC0000003);
#endif
    }

    /* QVM class 6: MemoryImageInformation */
    {
        struct { void *ImageBase; SIZE_T SizeOfImage; ULONG ImageFlags; } ii;
        memset(&ii, 0x55, sizeof ii); rl = 0;
        CHECK(pQVM(cur, (void *)nt, 6, &ii, sizeof ii, &rl) == 0 && rl == sizeof ii && ii.ImageBase == (void *)nt && ii.SizeOfImage > 0);
        memset(&ii, 0x55, sizeof ii); rl = 0;
        CHECK(pQVM(cur, priv, 6, &ii, sizeof ii, &rl) == 0 && rl == sizeof ii && ii.ImageBase == NULL && ii.SizeOfImage == 0);
        memset(&ii, 0x55, sizeof ii); rl = 0;
        CHECK(pQVM(cur, view, 6, &ii, sizeof ii, &rl) == 0 && rl == sizeof ii && ii.ImageBase == NULL && ii.SizeOfImage == 0);
        rl = 0xdead;
        CHECK(pQVM(cur, (void *)nt, 6, &ii, 4, &rl) == (NTSTATUS)0xC0000004 && rl == 0xdead);
    }

    if (view) UnmapViewOfFile(view);
    if (hMap) CloseHandle(hMap);
    if (priv) VirtualFree(priv, 0, MEM_RELEASE);

    /* QSI class 33: SystemExceptionInformation */
    {
        ULONG exi[4] = { 1, 2, 3, 4 }, qrl = 0;
        CHECK(pQSI(33, exi, sizeof exi, &qrl) == 0 && qrl == 16);
    }

    /* NtQueryIoCompletion: small buffer must NOT overwrite ReturnLength */
    {
        HANDLE hiocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(hiocp != NULL);
        ULONG sb = 0, irl = 0xdead;
        CHECK(pQIoc(hiocp, 0, &sb, 2, &irl) == (NTSTATUS)0xC0000004 && irl == 0xdead);
        if (hiocp) CloseHandle(hiocp);
    }

    /* QIP ProcessDebugObjectHandle (rl=sizeof(HANDLE)) & ProcessDeviceMap (36-byte query) */
    {
        HANDLE dh = (HANDLE)(uintptr_t)0x55AAu; ULONG prl = 0xdead;
#ifdef _WIN64
        CHECK(pQIP(cur, 30, &dh, sizeof dh, &prl) == (NTSTATUS)0xC0000353 && dh == NULL && prl == sizeof(HANDLE));
#else
        CHECK(pQIP(cur, 30, &dh, sizeof dh, &prl) == (NTSTATUS)0xC0000353 && dh == (HANDLE)(uintptr_t)0x55AAu && prl == sizeof(HANDLE));
#endif
        struct { ULONG DriveMap; UCHAR DriveType[32]; } dm;
        memset(&dm, 0, sizeof dm); prl = 0xdead;
        CHECK(pQIP(cur, 23, &dm, sizeof dm, &prl) == 0 && (dm.DriveMap & (1u << 2)) != 0 && prl == 36);
    }

    /* QIT ThreadTebInformation (class 26) */
    {
        uintptr_t out_self = 0;
#ifdef _WIN64
        ULONG self_off = 0x30u;
#else
        ULONG self_off = 0x18u;
#endif
        uintptr_t my_teb = read_teb_ptr(self_off);
        struct { void *TebInformation; ULONG TebOffset; ULONG BytesToRead; } ti = { &out_self, self_off, (ULONG)sizeof(out_self) };
        ULONG trl = 0xdead;
        CHECK(pQIT(GetCurrentThread(), 26, &ti, sizeof ti, &trl) == 0 && out_self == my_teb && trl == sizeof(out_self));
        ULONG d = 0; trl = 0xdead;
        NTSTATUS sst = pQIT(GetCurrentThread(), 26, &d, sizeof d, &trl);
#ifdef _WIN64
        CHECK(sst == (NTSTATUS)0xC0000004 && trl == 0xdead);
#else
        CHECK(sst == (NTSTATUS)0xC000000D && trl == 0xdead);
#endif
        /* Access check: handle without THREAD_GET_CONTEXT|THREAD_SET_CONTEXT -> STATUS_ACCESS_DENIED */
        HANDLE hro = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
        if (hro) {
            CHECK(pQIT(hro, 26, &ti, sizeof ti, &trl) == (NTSTATUS)0xC0000022);
            CloseHandle(hro);
        }
        /* Exited thread -> STATUS_THREAD_IS_TERMINATING (no dangling TEB read) */
        HANDLE hdone = CreateThread(NULL, 0, noop_worker, NULL, 0, NULL);
        CHECK(hdone != NULL);
        if (hdone) {
            WaitForSingleObject(hdone, 2000);
            CHECK(pQIT(hdone, 26, &ti, sizeof ti, &trl) == (NTSTATUS)0xC000004B);
            CloseHandle(hdone);
        }
    }
}

static volatile LONG g_sapc_cnt;
static void CALLBACK sapc_cb(ULONG_PTR p) { InterlockedExchangeAdd(&g_sapc_cnt, (LONG)p); }
static void CALLBACK sapc_set_ev(ULONG_PTR p) { SetEvent((HANDLE)p); }
static DWORD WINAPI sapc_inf_worker(LPVOID arg)
{
    SetEvent((HANDLE)arg);
    Sleep(INFINITE);
    return 0;
}
static volatile LONGLONG sapc_ran_at;
static void CALLBACK sapc_note_time(ULONG_PTR p) { LARGE_INTEGER c; QueryPerformanceCounter(&c); sapc_ran_at = c.QuadPart; SetEvent((HANDLE)p); }
static DWORD WINAPI sapc_fin_worker(LPVOID arg) { return SignalObjectAndWait(((HANDLE *)arg)[0], ((HANDLE *)arg)[1], 5000, FALSE); }
static DWORD WINAPI sapc_worker(LPVOID arg)
{
    HANDLE *evs = (HANDLE *)arg;
    SetEvent(evs[0]);
    WaitForSingleObject(evs[1], 2000);
    return 0;
}

static void test_vm_section_rvm_direx_apc(HMODULE nt)
{
    NtCreateSection_t pCSec = (NtCreateSection_t)(void *)GetProcAddress(nt, "NtCreateSection");
    NtExtendSection_t pESec = (NtExtendSection_t)(void *)GetProcAddress(nt, "NtExtendSection");
    NtMapViewOfSectionEx_t pMapEx = (NtMapViewOfSectionEx_t)(void *)GetProcAddress(nt, "NtMapViewOfSectionEx");
    NtUnmapViewOfSection_t pUnmap = (NtUnmapViewOfSection_t)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    NtQueryDirectoryFileEx_t pQDFEx = (NtQueryDirectoryFileEx_t)(void *)GetProcAddress(nt, "NtQueryDirectoryFileEx");
    NtReadVirtualMemory_t pRVM = (NtReadVirtualMemory_t)(void *)GetProcAddress(nt, "NtReadVirtualMemory");
    NtClose_t pClose = (NtClose_t)(void *)GetProcAddress(nt, "NtClose");

    /* NtExtendSection on pagefile-backed section -> STATUS_SECTION_NOT_EXTENDED */
    {
        HANDLE hSec = NULL; LARGE_INTEGER isz; isz.QuadPart = 4096;
        CHECK(pCSec(&hSec, SECTION_ALL_ACCESS, NULL, &isz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0);
        LARGE_INTEGER ns; ns.QuadPart = 65536;
        CHECK(pESec(hSec, &ns) == (NTSTATUS)0xC0000087 && ns.QuadPart == 65536);
        ns.QuadPart = 4096;
        CHECK(pESec(hSec, &ns) == (NTSTATUS)0xC0000087 && ns.QuadPart == 4096);
        /* NtMapViewOfSectionEx non-zero reserved bits -> STATUS_INVALID_PARAMETER */
        struct { void *lo, *hi; SIZE_T align; } req = { NULL, NULL, 0 };
        struct { uint64_t type_res; void *ptr; } ep = { 1ULL | (1ULL << 16), &req };
        void *base = NULL; SIZE_T vsz = 4096;
        NTSTATUS mst = pMapEx(hSec, GetCurrentProcess(), &base, NULL, &vsz, 0, PAGE_READWRITE, &ep, 1);
        CHECK(mst == (NTSTATUS)0xC000000D);
        if (mst == 0 && base) pUnmap(GetCurrentProcess(), base);
        pClose(hSec);
    }

    /* FlushViewOfFile on private memory -> FALSE + ERROR_INVALID_ADDRESS; VirtualLock on reserved -> FALSE + ERROR_NOACCESS */
    {
        void *norm = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *resv = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE);
        SetLastError(0);
        CHECK(!FlushViewOfFile(norm, 4096) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0);
        CHECK(!VirtualLock(resv, 4096) && GetLastError() == ERROR_NOACCESS);
        VirtualFree(norm, 0, MEM_RELEASE);
        VirtualFree(resv, 0, MEM_RELEASE);
    }

    /* NtReadVirtualMemory partial_cross & kernel_addr */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        memset(pages, 0xA5, 4096);
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        BYTE out[32]; memset(out, 0, sizeof out); SIZE_T nr = 999;
        CHECK(pRVM(GetCurrentProcess(), pages + 4096 - 16, out, sizeof out, &nr) == (NTSTATUS)0x8000000D && nr == 0 && out[0] == 0);
        nr = 999;
#ifdef _WIN64
        CHECK(pRVM(GetCurrentProcess(), (void *)(uintptr_t)0x800000000000ULL, out, 16, &nr) == (NTSTATUS)0xC0000005 && nr == 999);
#else
        CHECK(pRVM(GetCurrentProcess(), (void *)(uintptr_t)0xFFFF0000u, out, 16, &nr) == (NTSTATUS)0x8000000D && nr == 0);
#endif
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* NtQueryDirectoryFileEx ignores unknown high flag bits */
    {
        WCHAR tmp[MAX_PATH], dirp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(dirp, MAX_PATH, L"%ls\\w850_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dirp, NULL);
        HANDLE hd = CreateFileW(dirp, FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hd != INVALID_HANDLE_VALUE);
        BYTE dbuf[512]; IO_STATUS_BLOCK io = { { 0 }, 0 };
        while (pQDFEx(hd, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 2, 0x02u, NULL) == 0) {}
        CHECK(pQDFEx(hd, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, 2, 0x80000000u, NULL) == (NTSTATUS)0x80000006);
        CloseHandle(hd);
        RemoveDirectoryW(dirp);
    }

    /* QueueUserAPC2 SPECIAL_USER_APC */
    {
        QueueUserAPC2_t pQApc2 = (QueueUserAPC2_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueueUserAPC2");
        CHECK(pQApc2 != NULL);
        if (pQApc2) {
            HANDLE evs[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
            g_sapc_cnt = 0;
            HANDLE ht = CreateThread(NULL, 0, sapc_worker, evs, 0, NULL);
            WaitForSingleObject(evs[0], 2000);
            SetLastError(0);
            BOOL ok = pQApc2(sapc_cb, ht, 7, 1u);
            DWORD gle = GetLastError();
            SetEvent(evs[1]);
            WaitForSingleObject(ht, 2000);
#ifdef _WIN64
            CHECK(ok && g_sapc_cnt == 7);
            (void)gle;
            /* recorded on Windows 11 26100 x64: not during a Sleep that is not alertable (q1440.special.special.Sleep; this line, wave_850.c:355:
             * 102h), but at its end; it had to run during the Sleep here */
            HANDLE ev_r = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ev_d = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE hinf = CreateThread(NULL, 0, sapc_inf_worker, ev_r, 0, NULL);
            WaitForSingleObject(ev_r, 2000);
            Sleep(10);
            CHECK(pQApc2(sapc_set_ev, hinf, (ULONG_PTR)ev_d, 1u));
            CHECK(WaitForSingleObject(ev_d, 100) == WAIT_TIMEOUT);
            TerminateThread(hinf, 0);
            WaitForSingleObject(hinf, 2000);
            CHECK(WaitForSingleObject(ev_d, 0) == WAIT_TIMEOUT);
            ResetEvent(ev_r);
            HANDLE fin[2] = { ev_r, CreateEventW(NULL, TRUE, FALSE, NULL) };
            LARGE_INTEGER let_go;
            HANDLE hfin = CreateThread(NULL, 0, sapc_fin_worker, fin, 0, NULL);
            CHECK(WaitForSingleObject(ev_r, 2000) == WAIT_OBJECT_0);
            Sleep(10);
            CHECK(pQApc2(sapc_note_time, hfin, (ULONG_PTR)ev_d, 1u));
            Sleep(10);
            QueryPerformanceCounter(&let_go);
            SetEvent(fin[1]);
            CHECK(WaitForSingleObject(ev_d, 2000) == WAIT_OBJECT_0);
            CHECK(sapc_ran_at >= let_go.QuadPart);   /* (not during its wait) */
            DWORD fin_code = 99;
            CHECK(WaitForSingleObject(hfin, 2000) == WAIT_OBJECT_0 && GetExitCodeThread(hfin, &fin_code) && fin_code == WAIT_OBJECT_0);
            CloseHandle(hfin); CloseHandle(fin[1]);
            CloseHandle(hinf); CloseHandle(ev_r); CloseHandle(ev_d);
#else
            CHECK(!ok && gle == ERROR_NOT_SUPPORTED && g_sapc_cnt == 0);
#endif
            CloseHandle(ht); CloseHandle(evs[0]); CloseHandle(evs[1]);
        }
    }
}

static void test_ac_peb_ldr_sysdbg_rtl(HMODULE nt)
{
    /* \Driver object directory */
    NtOpenDirectoryObject_t pOpenDir = (NtOpenDirectoryObject_t)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    NtQueryDirectoryObject_t pQueryDir = (NtQueryDirectoryObject_t)(void *)GetProcAddress(nt, "NtQueryDirectoryObject");
    NtClose_t pClose = (NtClose_t)(void *)GetProcAddress(nt, "NtClose");
    {
        UNICODE_STRING us; init_us(&us, L"\\Driver");
        OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &us, .Attributes = 0x40u };
        HANDLE hd = NULL;
        CHECK(pOpenDir(&hd, 1u, &oa) == 0 && hd != NULL);
        BYTE qbuf[4096]; memset(qbuf, 0, sizeof qbuf);
        ULONG ctx = 0, rl = 0;
        NTSTATUS qst = pQueryDir(hd, qbuf, sizeof qbuf, FALSE, TRUE, &ctx, &rl);
        const struct { UNICODE_STRING Name; UNICODE_STRING TypeName; } *di = (const void *)qbuf;
        CHECK((qst == 0 || qst == 0x105) && di->Name.Length > 0 && di->Name.Buffer != NULL);
        if (hd) pClose(hd);
    }

    /* SCM SERVICE_DRIVER enumeration */
    {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
        CHECK(scm != NULL);
        BYTE small[16]; DWORD need = 0, cnt = 0, res = 0;
        SetLastError(0);
        CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, small, sizeof small, &need, &cnt, &res, NULL) &&
              GetLastError() == ERROR_MORE_DATA && need > 16);
        BYTE *buf = (BYTE *)calloc(1, need + 4096);
        DWORD sz = need + 4096; need = 0; cnt = 0; res = 0;
        CHECK(EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, buf, sz, &need, &cnt, &res, NULL) && cnt > 0);
        const ENUM_SERVICE_STATUS_PROCESSW *ents = (const ENUM_SERVICE_STATUS_PROCESSW *)buf;
        for (DWORD i = 0; i < cnt; i++)
            CHECK(ents[i].ServiceStatusProcess.dwProcessId == 0);
        free(buf);
        CloseServiceHandle(scm);
    }

    /* PEB NumberOfHeaps / ProcessHeaps */
    {
#ifdef _WIN64
        uintptr_t peb = read_teb_ptr(0x60u);
        uint32_t nh = *(uint32_t *)(peb + 0xE8u);
        HANDLE *phs = *(HANDLE **)(peb + 0xF0u);
#else
        uintptr_t peb = read_teb_ptr(0x30u);
        uint32_t nh = *(uint32_t *)(peb + 0x88u);
        HANDLE *phs = *(HANDLE **)(peb + 0x90u);
#endif
        MEMORY_BASIC_INFORMATION hmbi;
        memset(&hmbi, 0, sizeof hmbi);
        /* Win11 26100 (24H2, sweep110): PEB->NumberOfHeaps stays 0 while PEB->ProcessHeaps points at valid MEM_PRIVATE memory. */
        CHECK(nh == 0 && phs != NULL && phs[0] == GetProcessHeap() &&
              VirtualQuery(phs, &hmbi, sizeof hmbi) != 0 &&
              hmbi.State == MEM_COMMIT && hmbi.Type == MEM_PRIVATE);
    }

    /* LdrGetProcedureAddress case-sensitive missing name -> 0xC0000139 */
    {
        LdrGetProcedureAddress_t pLdr = (LdrGetProcedureAddress_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
        ANSI_STRING as = { 7, 8, "ntclose" };
        void *fn = (void *)1;
        CHECK(pLdr(nt, &as, 0, &fn) == (NTSTATUS)0xC0000139 && fn == NULL);
    }

    /* NtSystemDebugControl cmd 0 & cmd 29 */
    {
        NtSystemDebugControl_t pSDC = (NtSystemDebugControl_t)(void *)GetProcAddress(nt, "NtSystemDebugControl");
#ifdef _WIN64
        typedef NTSTATUS (NTAPI *RtlAdjustPrivilege_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
        RtlAdjustPrivilege_t pAdj = (RtlAdjustPrivilege_t)(void *)GetProcAddress(nt, "RtlAdjustPrivilege");
        BOOLEAN was = FALSE;
        CHECK(pSDC(0, NULL, 0, NULL, 0, NULL) == (NTSTATUS)0xC0000354);
        CHECK(pSDC(29, NULL, 0, NULL, 0, NULL) == (NTSTATUS)0xC0000022);
        if (pAdj && pAdj(20 /* SeDebugPrivilege */, TRUE, FALSE, &was) == 0) {
            CHECK(pSDC(29, NULL, 0, NULL, 0, NULL) == (NTSTATUS)0xC0000004);
            pAdj(20, was, FALSE, &was);
        }
#else
        CHECK(pSDC(0, NULL, 0, NULL, 0, NULL) == (NTSTATUS)0xC0000002);
        CHECK(pSDC(29, NULL, 0, NULL, 0, NULL) == (NTSTATUS)0xC0000004);
#endif
    }

    /* RtlIsNameInExpression DOS_STAR (<) and DOS_QM (>) */
    {
        RtlIsNameInExpression_t pExpr = (RtlIsNameInExpression_t)(void *)GetProcAddress(nt, "RtlIsNameInExpression");
        UNICODE_STRING e, n1, n2, n3;
        init_us(&e, L"FOO<"); init_us(&n1, L"foo"); init_us(&n2, L"foobar"); init_us(&n3, L"foo.txt");
        CHECK(pExpr(&e, &n1, TRUE, NULL) && pExpr(&e, &n2, TRUE, NULL) && !pExpr(&e, &n3, TRUE, NULL));
        init_us(&e, L"A>.TXT"); init_us(&n1, L"ab.txt"); init_us(&n2, L"a.txt"); init_us(&n3, L"abc.txt");
        CHECK(pExpr(&e, &n1, TRUE, NULL) && pExpr(&e, &n2, TRUE, NULL) && !pExpr(&e, &n3, TRUE, NULL));
        init_us(&e, L"A>>.C"); init_us(&n1, L"a.b.c");
        CHECK(pExpr(&e, &n1, TRUE, NULL));
        init_us(&e, L"FOO\""); init_us(&n1, L"foo."); init_us(&n2, L"foo"); init_us(&n3, L"fooa");
        CHECK(pExpr(&e, &n1, TRUE, NULL) && pExpr(&e, &n2, TRUE, NULL) && !pExpr(&e, &n3, TRUE, NULL));
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    test_volume_and_device_opens(nt);
    test_ntquery_parity(nt);
    test_vm_section_rvm_direx_apc(nt);
    test_ac_peb_ldr_sysdbg_rtl(nt);
    if (fails) { printf("WAVE_850 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_850 OK\n");
    return 0;
}
