/*
 * Topic 540 regression test: Real-Game P0 Blockers
 *   1. ARC Raiders / The Finals / BDO: ntdll (and win32u) syscall stubs FIRST in .text
 *      (RVA-sorted Nt* & Zw* indices 0..473 == exact SSNs 0..473, non-syscall Nt* after 473,
 *       strictly ascending .pdata, disk==memory .text/.rdata/.pdata/CheckSum parity)
 *      + NtReleaseSemaphore validation order & ntdll_obj alignment probing.
 *   2. Battle.net startup crash: multi-threaded child TerminateProcess + concurrent
 *      DuplicateHandle + immediate WaitForSingleObject(hProc, 0) == WAIT_OBJECT_0 race.
 *   3. Embers of the Uncrowned WMI HWID queries: Win32_IP4RouteTable + Win32_NetworkAdapter
 *      follow-up, ASSOCIATORS OF {Win32_LogicalDisk / Win32_DiskPartition / Win32_DiskDrive}.
 *   4. NtQueryInformationProcess(ProcessConsoleHostProcess=49) & RtlAreLongPathsEnabled().
 */
#define COBJMACROS
#define INITGUID
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000L)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS_)0x80000002L)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000DL)

static int fails;
#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (%s)\n", __LINE__, msg, #c); fails++; } } while (0)

typedef NTSTATUS_ (WINAPI *NtReleaseSemaphore_t)(HANDLE, LONG, LONG *);
typedef NTSTATUS_ (WINAPI *NtSetEvent_t)(HANDLE, LONG *);
typedef NTSTATUS_ (WINAPI *NtQueryEvent_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtQuerySemaphore_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtReleaseMutant_t)(HANDLE, LONG *);
typedef NTSTATUS_ (WINAPI *NtQueryMutant_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtSetTimer_t)(HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
typedef NTSTATUS_ (WINAPI *NtWaitForSingleObject_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *NtQueryInformationProcess_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef BOOLEAN   (WINAPI *RtlAreLongPathsEnabled_t)(void);

/* ------------------------------------------------------------------ Part 2 child mode */

static DWORD WINAPI child_worker(LPVOID arg)
{
    HANDLE ev = (HANDLE)arg;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 4 * 1024 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (buf) {
        for (size_t off = 0; off < 4 * 1024 * 1024; off += 4096)
            buf[off] = (BYTE)(off >> 12);
    }
    WaitForSingleObject(ev, 60000);
    return 0;
}

static int run_mt_child(void)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[4] = {0};
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, child_worker, ev, 0, NULL);
    BYTE *big = (BYTE *)VirtualAlloc(NULL, 16 * 1024 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (big) {
        for (size_t off = 0; off < 16 * 1024 * 1024; off += 4096)
            big[off] = (BYTE)(off >> 12);
    }
    Sleep(5);
    DWORD w = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "R", 1, &w, NULL);
    Sleep(60000);
    SetEvent(ev);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    return 0;
}

/* ------------------------------------------------------------------ Part 1: ntdll stub-first layout & obj parity */

#ifdef _WIN64
typedef struct {
    const char *name;
    DWORD rva;
} eat_entry_t;

static int cmp_eat_rva(const void *a, const void *b)
{
    const eat_entry_t *ea = (const eat_entry_t *)a;
    const eat_entry_t *eb = (const eat_entry_t *)b;
    if (ea->rva < eb->rva) return -1;
    if (ea->rva > eb->rva) return 1;
    return strcmp(ea->name, eb->name);
}

static void test_ntdll_stub_first_layout(HMODULE nt)
{
    const BYTE *base = (const BYTE *)nt;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "ntdll MZ");
    const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    CHECK(nth->Signature == IMAGE_NT_SIGNATURE, "ntdll PE");
    CHECK(nth->OptionalHeader.BaseOfCode == 0x1000, "ntdll BaseOfCode == 0x1000");

    /* Verify .text is Section[0] at RVA 0x1000 */
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nth);
    CHECK(!memcmp(sec[0].Name, ".text", 6) && sec[0].VirtualAddress == 0x1000, "ntdll .text at 0x1000");

    /* Collect all Nt* and Zw* exports from EAT */
    const IMAGE_DATA_DIRECTORY *edd = &nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    CHECK(edd->VirtualAddress != 0 && edd->Size != 0, "ntdll export dir present");
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + edd->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD  *ords  = (const WORD  *)(base + ed->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);

    eat_entry_t *nt_list = (eat_entry_t *)calloc(ed->NumberOfNames, sizeof(eat_entry_t));
    eat_entry_t *zw_list = (eat_entry_t *)calloc(ed->NumberOfNames, sizeof(eat_entry_t));
    size_t n_nt = 0, n_zw = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        DWORD rva = funcs[ords[i]];
        if (nm[0] == 'N' && nm[1] == 't') {
            nt_list[n_nt].name = nm;
            nt_list[n_nt].rva = rva;
            n_nt++;
        } else if (nm[0] == 'Z' && nm[1] == 'w') {
            zw_list[n_zw].name = nm;
            zw_list[n_zw].rva = rva;
            n_zw++;
        }
    }
    qsort(nt_list, n_nt, sizeof(eat_entry_t), cmp_eat_rva);
    qsort(zw_list, n_zw, sizeof(eat_entry_t), cmp_eat_rva);

    CHECK(n_nt >= 474, "ntdll has >= 474 Nt* exports");
    CHECK(n_zw >= 474, "ntdll has >= 474 Zw* exports");
    CHECK(n_nt >= 1 && !strcmp(nt_list[0].name, "NtAccessCheck") && nt_list[0].rva == 0x1000,
          "RVA-sorted Nt*[0] == NtAccessCheck at 0x1000");
    CHECK(n_nt > 4 && !strcmp(nt_list[4].name, "NtWaitForSingleObject") && nt_list[4].rva == 0x1000 + 4 * 32,
          "RVA-sorted Nt*[4] == NtWaitForSingleObject (SSN 4)");
    CHECK(n_zw > 4 && !strcmp(zw_list[4].name, "ZwWaitForSingleObject") && zw_list[4].rva == 0x1000 + 4 * 32,
          "RVA-sorted Zw*[4] == ZwWaitForSingleObject (SSN 4)");

    /* Every RVA-sorted index 0..473 must sit at 0x1000 + 32*i with exact SSN == i
     * (NtQuerySystemTime/ZwQuerySystemTime uses plain "mov eax, ssn; jmp [table]" = 0xB8 <ssn>). */
    int bad_nt_ssn = 0, bad_zw_ssn = 0;
    for (size_t i = 0; i < 474 && i < n_nt; i++) {
        const BYTE *p = base + nt_list[i].rva;
        DWORD expected_rva = 0x1000u + (DWORD)(i * 32u);
        DWORD ssn = 0;
        int is_sys = (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8);
        int is_plain = (p[0] == 0xB8 && !strcmp(nt_list[i].name, "NtQuerySystemTime"));
        if (is_sys) memcpy(&ssn, p + 4, 4);
        else if (is_plain) memcpy(&ssn, p + 1, 4);
        if (nt_list[i].rva != expected_rva || (!is_sys && !is_plain) || ssn != (DWORD)i)
            bad_nt_ssn++;
    }
    for (size_t i = 0; i < 474 && i < n_zw; i++) {
        const BYTE *p = base + zw_list[i].rva;
        DWORD expected_rva = 0x1000u + (DWORD)(i * 32u);
        DWORD ssn = 0;
        int is_sys = (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8);
        int is_plain = (p[0] == 0xB8 && !strcmp(zw_list[i].name, "ZwQuerySystemTime"));
        if (is_sys) memcpy(&ssn, p + 4, 4);
        else if (is_plain) memcpy(&ssn, p + 1, 4);
        if (zw_list[i].rva != expected_rva || (!is_sys && !is_plain) || ssn != (DWORD)i)
            bad_zw_ssn++;
    }
    CHECK(bad_nt_ssn == 0, "all Nt*[0..473] match exact SSN 0..473 contiguously from 0x1000");
    CHECK(bad_zw_ssn == 0, "all Zw*[0..473] match exact SSN 0..473 contiguously from 0x1000");

    /* Non-syscall Nt* exports MUST sort strictly after SSN 473 */
    const char *non_sys[] = {
#ifndef _WIN64
        "NtCurrentTeb",   /* x86 only: inline on x86-64, where ntdll exports none (Topic 578) */
#endif
        "NtGetTickCount", "NtdllDefWindowProc_A",
        "NtdllDefWindowProc_W", "NtdllDialogWndProc_A", "NtdllDialogWndProc_W"
    };
    DWORD last_stub_end = 0x1000u + 474u * 32u;
    for (size_t k = 0; k < sizeof(non_sys) / sizeof(non_sys[0]); k++) {
        const BYTE *fn = (const BYTE *)GetProcAddress(nt, non_sys[k]);
        CHECK(fn != NULL, non_sys[k]);
        if (fn) {
            DWORD rva = (DWORD)(fn - base);
            CHECK(rva >= last_stub_end, "non-syscall Nt* RVA >= end of syscall stubs");
        }
    }

    /* Verify .pdata entries are strictly ascending */
    const IMAGE_DATA_DIRECTORY *pdd = &nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    CHECK(pdd->VirtualAddress != 0 && pdd->Size >= 474 * sizeof(RUNTIME_FUNCTION), "ntdll .pdata covers all stubs");
    const RUNTIME_FUNCTION *rf = (const RUNTIME_FUNCTION *)(base + pdd->VirtualAddress);
    DWORD n_rf = pdd->Size / sizeof(RUNTIME_FUNCTION);
    int pdata_bad = 0;
    for (DWORD i = 0; i < n_rf; i++) {
        if (rf[i].BeginAddress >= rf[i].EndAddress) pdata_bad++;
        if (i > 0 && rf[i - 1].EndAddress > rf[i].BeginAddress) pdata_bad++;
    }
    CHECK(pdata_bad == 0, "ntdll .pdata strictly ascending with no overlaps");
    CHECK(n_rf > 0 && rf[0].BeginAddress == 0x1000 && rf[0].EndAddress == 0x1020,
          "ntdll .pdata[0] is stub 0 at 0x1000..0x1020");

    /* Verify on-disk C:\windows\system32\ntdll.dll matches in-memory .text / .rdata / .pdata / CheckSum */
    HANDLE hf = CreateFileA("C:\\windows\\system32\\ntdll.dll", GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open disk ntdll.dll");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD sz = GetFileSize(hf, NULL);
        BYTE *disk = (BYTE *)malloc(sz);
        DWORD got = 0;
        CHECK(disk && sz == nth->OptionalHeader.SizeOfImage && ReadFile(hf, disk, sz, &got, NULL) && got == sz,
              "read disk ntdll.dll matches SizeOfImage");
        if (disk && got == sz) {
            const IMAGE_NT_HEADERS *dnth = (const IMAGE_NT_HEADERS *)(disk + ((const IMAGE_DOS_HEADER *)disk)->e_lfanew);
            CHECK(dnth->OptionalHeader.CheckSum == nth->OptionalHeader.CheckSum, "disk==mem CheckSum");
            CHECK(dnth->OptionalHeader.BaseOfCode == nth->OptionalHeader.BaseOfCode, "disk==mem BaseOfCode");
            CHECK(dnth->OptionalHeader.SizeOfCode == nth->OptionalHeader.SizeOfCode, "disk==mem SizeOfCode");
            const IMAGE_SECTION_HEADER *dsec = IMAGE_FIRST_SECTION(dnth);
            CHECK(!memcmp(disk + dsec[0].PointerToRawData, base + sec[0].VirtualAddress, sec[0].SizeOfRawData),
                  "disk==mem .text exact match");
            CHECK(!memcmp(disk + pdd->VirtualAddress, base + pdd->VirtualAddress, pdd->Size),
                  "disk==mem .pdata exact match");
        }
        free(disk);
        CloseHandle(hf);
    }

    free(nt_list);
    free(zw_list);
}
#endif

static void test_ntdll_obj_parity(HMODULE nt)
{
    NtReleaseSemaphore_t pRelSem = (NtReleaseSemaphore_t)GetProcAddress(nt, "NtReleaseSemaphore");
    NtSetEvent_t         pSetEv  = (NtSetEvent_t)GetProcAddress(nt, "NtSetEvent");
    NtQueryEvent_t       pQEv    = (NtQueryEvent_t)GetProcAddress(nt, "NtQueryEvent");
    NtQuerySemaphore_t   pQSem   = (NtQuerySemaphore_t)GetProcAddress(nt, "NtQuerySemaphore");
    NtReleaseMutant_t    pRelMut = (NtReleaseMutant_t)GetProcAddress(nt, "NtReleaseMutant");
    NtQueryMutant_t      pQMut   = (NtQueryMutant_t)GetProcAddress(nt, "NtQueryMutant");
    NtSetTimer_t         pSetTmr = (NtSetTimer_t)GetProcAddress(nt, "NtSetTimer");
    CHECK(pRelSem && pSetEv && pQEv && pQSem && pRelMut && pQMut && pSetTmr, "resolve ntdll_obj sync exports");
    if (!pRelSem || !pSetEv || !pQEv || !pQSem || !pRelMut || !pQMut || !pSetTmr) return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL, "alloc align test page");
    if (!pg) return;

    LONG prev = 0;
    /* ReleaseCount <= 0 must return STATUS_INVALID_PARAMETER BEFORE handle lookup and BEFORE prev probe */
    CHECK(pRelSem((HANDLE)(INT_PTR)-1, 0, &prev) == ST_INVALID_PARAMETER,
          "NtReleaseSemaphore(-1, 0, &prev) == STATUS_INVALID_PARAMETER");
    CHECK(pRelSem((HANDLE)(uintptr_t)0xdead0, -5, (LONG *)(pg + 1)) == ST_INVALID_PARAMETER,
          "NtReleaseSemaphore(bad, -5, unaligned) == STATUS_INVALID_PARAMETER");

    HANDLE sem = CreateSemaphoreA(NULL, 0, 5, NULL);
    HANDLE ev  = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE mut = CreateMutexA(NULL, TRUE, NULL);
    CHECK(sem && ev && mut, "create sync objects");

    /* 4-byte alignment checks on output pointers */
    CHECK(pRelSem(sem, 1, (LONG *)(pg + 1)) == ST_DATATYPE_MISALIGN, "NtReleaseSemaphore unaligned prev");
    CHECK(pRelSem(sem, 1, (LONG *)(pg + 4)) == ST_SUCCESS, "NtReleaseSemaphore aligned prev");
    CHECK(pSetEv(ev, (LONG *)(pg + 1)) == ST_DATATYPE_MISALIGN, "NtSetEvent unaligned prev");
    CHECK(pQEv(ev, 0, pg + 1, 8, NULL) == ST_DATATYPE_MISALIGN, "NtQueryEvent unaligned buf");
    CHECK(pQEv(ev, 0, pg, 8, (ULONG *)(pg + 1)) == ST_DATATYPE_MISALIGN, "NtQueryEvent unaligned ret");
    CHECK(pQSem(sem, 0, pg + 1, 8, NULL) == ST_DATATYPE_MISALIGN, "NtQuerySemaphore unaligned buf");
    CHECK(pQMut(mut, 0, pg + 1, 8, NULL) == ST_DATATYPE_MISALIGN, "NtQueryMutant unaligned buf");
    CHECK(pRelMut(mut, (LONG *)(pg + 1)) == ST_DATATYPE_MISALIGN, "NtReleaseMutant unaligned prev");

    /* NtSetTimer negative period must fail before handle lookup */
    LARGE_INTEGER due;
    due.QuadPart = -100000;
    CHECK(pSetTmr((HANDLE)(uintptr_t)0xdead0, &due, NULL, NULL, FALSE, -1, NULL) == ST_INVALID_PARAMETER,
          "NtSetTimer(bad, due, period=-1) == STATUS_INVALID_PARAMETER");

    CloseHandle(mut);
    CloseHandle(ev);
    CloseHandle(sem);
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ Part 2: Battle.net Mojo race */

typedef struct {
    HANDLE hProc;
    DWORD delay_ms;
} kill_ctx_t;

static DWORD WINAPI kill_thread(LPVOID arg)
{
    kill_ctx_t *k = (kill_ctx_t *)arg;
    if (k->delay_ms) Sleep(k->delay_ms);
    TerminateProcess(k->hProc, 0);
    return 0;
}

static void test_bnet_mojo_race(HMODULE nt)
{
    NtWaitForSingleObject_t pNtWFSO = (NtWaitForSingleObject_t)GetProcAddress(nt, "NtWaitForSingleObject");
    CHECK(pNtWFSO != NULL, "resolve NtWaitForSingleObject");

    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n || n >= MAX_PATH) return;

    HANDLE hEv = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(hEv != NULL, "create event for dup race");

    int access_denied_hits = 0;
    int race_failures = 0;
    const int ITERS = 15;
    for (int it = 0; it < ITERS; it++) {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE rpipe = NULL, wpipe = NULL;
        if (!CreatePipe(&rpipe, &wpipe, &sa, 0)) { fails++; break; }
        SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);

        WCHAR cmd[MAX_PATH + 32];
        _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --mt-child", exe);
        cmd[sizeof(cmd) / sizeof(cmd[0]) - 1] = 0;

        STARTUPINFOW si;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wpipe;
        si.hStdError  = GetStdHandle(STD_ERROR_HANDLE);
        si.hStdInput  = GetStdHandle(STD_INPUT_HANDLE);

        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(wpipe);
        if (!ok) { CloseHandle(rpipe); fails++; break; }

        char ready = 0;
        DWORD got = 0;
        ReadFile(rpipe, &ready, 1, &got, NULL);
        CloseHandle(rpipe);

        kill_ctx_t kc = { pi.hProcess, (DWORD)(it % 3) };
        HANDLE kt = CreateThread(NULL, 0, kill_thread, &kc, 0, NULL);

        for (int tries = 0; tries < 5000; tries++) {
            HANDLE dup = NULL;
            if (DuplicateHandle(GetCurrentProcess(), hEv, pi.hProcess, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                if (dup) DuplicateHandle(pi.hProcess, dup, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
                continue;
            }
            DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED) {
                access_denied_hits++;
                DWORD w = WaitForSingleObject(pi.hProcess, 0);
                if (w != WAIT_OBJECT_0) {
                    fprintf(stderr, "FAIL iter %d: DuplicateHandle->ERROR_ACCESS_DENIED but WFSO(0)=%lu\n", it, (unsigned long)w);
                    race_failures++;
                }
                if (pNtWFSO) {
                    LARGE_INTEGER zero;
                    zero.QuadPart = 0;
                    NTSTATUS_ nw = pNtWFSO(pi.hProcess, FALSE, &zero);
                    if (nw != 0) {
                        fprintf(stderr, "FAIL iter %d: NtWFSO(0)=0x%lx\n", it, (unsigned long)nw);
                        race_failures++;
                    }
                }
            }
            break;
        }

        if (kt) { WaitForSingleObject(kt, 5000); CloseHandle(kt); }
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    CHECK(access_denied_hits == ITERS, "saw ERROR_ACCESS_DENIED on every killed child");
    CHECK(race_failures == 0, "zero WFSO(0) != WAIT_OBJECT_0 races after ERROR_ACCESS_DENIED");
    CloseHandle(hEv);
}

/* ------------------------------------------------------------------ Part 3: Embers WMI HWID queries */

static HRESULT run_wql_first(IWbemServices *svc, const WCHAR *query_str, IWbemClassObject **out_obj, int *out_count)
{
    if (out_obj) *out_obj = NULL;
    if (out_count) *out_count = 0;
    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(query_str);
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    SysFreeString(q);
    SysFreeString(lang);
    if (FAILED(hr) || !en) return hr;

    int count = 0;
    for (;;) {
        IWbemClassObject *obj = NULL;
        ULONG ret = 0;
        HRESULT nhr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret);
        if (FAILED(nhr) || ret == 0 || !obj) break;
        if (count == 0 && out_obj) {
            *out_obj = obj;
        } else {
            IWbemClassObject_Release(obj);
        }
        count++;
    }
    IEnumWbemClassObject_Release(en);
    if (out_count) *out_count = count;
    return S_OK;
}

static void test_wmi_hwid(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");
    if (FAILED(hr)) return;

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc, "create IWbemLocator");
    if (FAILED(hr) || !loc) { CoUninitialize(); return; }

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc, "ConnectServer ROOT\\CIMV2");
    if (FAILED(hr) || !svc) { IWbemLocator_Release(loc); CoUninitialize(); return; }

    /* 1. Win32_IP4RouteTable default route -> Win32_NetworkAdapter follow-up */
    IWbemClassObject *route = NULL;
    int rcount = 0;
    hr = run_wql_first(svc, L"SELECT InterfaceIndex, Destination FROM Win32_IP4RouteTable WHERE Destination='0.0.0.0'",
                       &route, &rcount);
    CHECK(hr == S_OK, "SELECT Win32_IP4RouteTable WHERE Destination='0.0.0.0' succeeds");
    if (route) {
        VARIANT vIdx, vDst;
        VariantInit(&vIdx);
        VariantInit(&vDst);
        CHECK(SUCCEEDED(IWbemClassObject_Get(route, L"InterfaceIndex", 0, &vIdx, NULL, NULL)), "route.InterfaceIndex");
        CHECK(SUCCEEDED(IWbemClassObject_Get(route, L"Destination", 0, &vDst, NULL, NULL)), "route.Destination");
        LONG ifidx = (V_VT(&vIdx) == VT_I4) ? V_I4(&vIdx) : (V_VT(&vIdx) == VT_UI4 ? (LONG)V_UI4(&vIdx) : 0);
        CHECK(V_VT(&vDst) == VT_BSTR && wcscmp(V_BSTR(&vDst), L"0.0.0.0") == 0, "route.Destination == 0.0.0.0");
        CHECK(ifidx > 0, "default route InterfaceIndex > 0");
        VariantClear(&vDst);
        VariantClear(&vIdx);
        IWbemClassObject_Release(route);

        if (ifidx > 0) {
            WCHAR nq[160];
            _snwprintf(nq, sizeof(nq) / sizeof(nq[0]),
                       L"SELECT InterfaceIndex, Name, Index, MACAddress FROM Win32_NetworkAdapter WHERE InterfaceIndex=%ld",
                       (long)ifidx);
            IWbemClassObject *nic = NULL;
            int ncnt = 0;
            hr = run_wql_first(svc, nq, &nic, &ncnt);
            CHECK(hr == S_OK && ncnt >= 1 && nic != NULL, "follow-up Win32_NetworkAdapter WHERE InterfaceIndex=<idx>");
            if (nic) {
                VARIANT vMac;
                VariantInit(&vMac);
                CHECK(SUCCEEDED(IWbemClassObject_Get(nic, L"MACAddress", 0, &vMac, NULL, NULL)) &&
                      V_VT(&vMac) == VT_BSTR && SysStringLen(V_BSTR(&vMac)) > 0,
                      "adapter has MACAddress");
                VariantClear(&vMac);
                IWbemClassObject_Release(nic);
            }
        }
    }

    /* 2. ASSOCIATORS OF {Win32_LogicalDisk.DeviceID='C:'} -> Win32_DiskPartition -> Win32_DiskDrive */
    IWbemClassObject *part = NULL;
    int pcnt = 0;
    hr = run_wql_first(svc,
                       L"ASSOCIATORS OF {Win32_LogicalDisk.DeviceID='C:'} WHERE AssocClass=Win32_LogicalDiskToPartition",
                       &part, &pcnt);
    CHECK(hr == S_OK && pcnt >= 1 && part != NULL, "ASSOCIATORS OF Win32_LogicalDisk -> Win32_DiskPartition");
    if (part) {
        VARIANT vDid;
        VariantInit(&vDid);
        CHECK(SUCCEEDED(IWbemClassObject_Get(part, L"DeviceID", 0, &vDid, NULL, NULL)) &&
              V_VT(&vDid) == VT_BSTR && SysStringLen(V_BSTR(&vDid)) > 0,
              "partition DeviceID non-empty");
        if (V_VT(&vDid) == VT_BSTR && SysStringLen(V_BSTR(&vDid)) > 0) {
            WCHAR dq[256];
            _snwprintf(dq, sizeof(dq) / sizeof(dq[0]),
                       L"ASSOCIATORS OF {Win32_DiskPartition.DeviceID='%ls'} WHERE AssocClass=Win32_DiskDriveToDiskPartition",
                       V_BSTR(&vDid));
            IWbemClassObject *drv = NULL;
            int dcnt = 0;
            hr = run_wql_first(svc, dq, &drv, &dcnt);
            CHECK(hr == S_OK && dcnt >= 1 && drv != NULL, "ASSOCIATORS OF Win32_DiskPartition -> Win32_DiskDrive");
            if (drv) {
                VARIANT vDId, vModel;
                VariantInit(&vDId);
                VariantInit(&vModel);
                CHECK(SUCCEEDED(IWbemClassObject_Get(drv, L"DeviceID", 0, &vDId, NULL, NULL)) &&
                      V_VT(&vDId) == VT_BSTR && SysStringLen(V_BSTR(&vDId)) > 0,
                      "drive DeviceID non-empty");
                CHECK(SUCCEEDED(IWbemClassObject_Get(drv, L"Model", 0, &vModel, NULL, NULL)) &&
                      V_VT(&vModel) == VT_BSTR,
                      "drive Model present");
                VariantClear(&vModel);
                VariantClear(&vDId);
                IWbemClassObject_Release(drv);
            }
        }
        VariantClear(&vDid);
        IWbemClassObject_Release(part);
    }

    /* 3. Empty key value in ASSOCIATORS OF must return S_OK with 0 rows (not WBEM_E_INVALID_QUERY) */
    int ecnt = -1;
    hr = run_wql_first(svc,
                       L"ASSOCIATORS OF {Win32_DiskPartition.DeviceID=''} WHERE AssocClass=Win32_DiskDriveToDiskPartition",
                       NULL, &ecnt);
    CHECK(hr == S_OK && ecnt == 0, "ASSOCIATORS OF empty DeviceID -> S_OK, 0 rows");

    /* 4. Reverse direction with ResultClass */
    IWbemClassObject *rpart = NULL;
    int rpcnt = 0;
    hr = run_wql_first(svc,
                       L"ASSOCIATORS OF {Win32_DiskDrive.DeviceID='\\\\\\\\.\\\\PHYSICALDRIVE0'} WHERE ResultClass=Win32_DiskPartition",
                       &rpart, &rpcnt);
    CHECK(hr == S_OK && rpcnt >= 1 && rpart != NULL, "reverse ASSOCIATORS OF Win32_DiskDrive -> Win32_DiskPartition");
    if (rpart) IWbemClassObject_Release(rpart);

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();
}

/* ------------------------------------------------------------------ Part 4: cls=49 & RtlAreLongPathsEnabled */

static void test_proc_cls49_and_longpaths(HMODULE nt)
{
    NtQueryInformationProcess_t pQIP = (NtQueryInformationProcess_t)GetProcAddress(nt, "NtQueryInformationProcess");
    RtlAreLongPathsEnabled_t pLong   = (RtlAreLongPathsEnabled_t)GetProcAddress(nt, "RtlAreLongPathsEnabled");
    CHECK(pQIP != NULL, "resolve NtQueryInformationProcess");
    CHECK(pLong != NULL, "resolve RtlAreLongPathsEnabled");
    if (pLong) {
        BOOLEAN enabled = pLong();
        CHECK(enabled == TRUE, "RtlAreLongPathsEnabled() == TRUE");
    }
    if (!pQIP) return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL, "alloc cls49 page");
    if (!pg) return;

    ULONG_PTR val = (ULONG_PTR)0x12345678u;
    ULONG ret = 0;
#ifdef _WIN64
    CHECK(pQIP((HANDLE)(INT_PTR)-1, 49, &val, sizeof(val), &ret) == ST_SUCCESS &&
          val == 0 && ret == sizeof(val),
          "NtQueryInformationProcess(cls=49) valid");

    ret = 0;
    CHECK(pQIP((HANDLE)(INT_PTR)-1, 49, &val, sizeof(val) - 1, &ret) == ST_INFO_LENGTH_MISMATCH &&
          ret == 0,
          "NtQueryInformationProcess(cls=49) small len");

    ret = 0;
    CHECK(pQIP((HANDLE)(INT_PTR)-1, 49, &val, sizeof(val) + 4, &ret) == ST_INFO_LENGTH_MISMATCH &&
          ret == 0,
          "NtQueryInformationProcess(cls=49) oversized len");

    CHECK(pQIP((HANDLE)(INT_PTR)-1, 49, pg + 1, sizeof(ULONG_PTR), NULL) == ST_DATATYPE_MISALIGN,
          "NtQueryInformationProcess(cls=49) unaligned buf");

    CHECK(pQIP((HANDLE)(INT_PTR)-1, 49, (void *)(uintptr_t)0x1000, sizeof(ULONG_PTR), NULL) == ST_ACCESS_VIOLATION,
          "NtQueryInformationProcess(cls=49) bad ptr");
#else
    /* Win11 10.0.26100 WoW64 rejects ProcessConsoleHostProcess (cls=49) with STATUS_INVALID_INFO_CLASS */
    CHECK(pQIP((HANDLE)(INT_PTR)-1, 49, &val, sizeof(val), &ret) == (NTSTATUS)0xC0000003L,
          "NtQueryInformationProcess(cls=49) WoW64 invalid info class");
#endif

    VirtualFree(pg, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--mt-child"))
        return run_mt_child();

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return 1;

#ifdef _WIN64
    test_ntdll_stub_first_layout(nt);
#endif
    test_ntdll_obj_parity(nt);
    test_bnet_mojo_race(nt);
    test_wmi_hwid();
    test_proc_cls49_and_longpaths(nt);

    if (fails) {
        fprintf(stderr, "GAME_P0_540 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("GAME_P0_540 OK\n");
    return 0;
}
