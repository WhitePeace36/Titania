/* Wave 1231:
 *  1. P1-4: PEB/TEB/LDR metadata lives on guest-visible MEM_COMMIT (never MEM_FREE!) memory:
 *     PEB->Ldr, LDR_DATA_TABLE_ENTRY, LDR_DDAG_NODE, FullDllName/BaseDllName.Buffer, HashLinks,
 *     PEB->LoaderLock, PEB->FastPebLock, TEB->TlsExpansionSlots, TEB->ThreadLocalStoragePointer,
 *     TEB->ReservedForOle, RtlGetUnloadEventTrace() & RtlGetUnloadEventTraceEx().
 *  2. Builtin PE & Anti-Cheat integrity siblings:
 *     - GetModuleInformation(kernel32).EntryPoint == kernel32 + AddressOfEntryPoint != NULL & matches LDR EntryPoint
 *     - ImageRvaToSection(kernel32, DIR_IMPORT) != NULL (.rdata, 20 zero bytes)
 *     - x64: RtlLookupFunctionEntry(PEB->KernelCallbackTable[0]) != NULL after loading user32
 *     - i386: kernel32 BaseOfData == .rdata RVA, .data Characteristics == 0xC0000080, PAGE_READWRITE
 *     - taskschd.dll & mscoree.dll on-disk PE CheckSum matches in-memory CheckSum, taskschd TYPELIB in memory,
 *       and non-kernel stub_pe (msiexec.exe) has valid CheckSum/TimeDateStamp/OSVersion 10/SizeOfInitializedData.
 *  3. General TITANIA_DEBUG=1 upgrades:
 *     - Per-thread recent-CreateFileW ring dumped on non-zero ExitProcess & MessageBox
 *     - FindFirstFileW logs compact guest caller chain under TITANIA_DEBUG=1
 *     - Flight recorder does not evict direct-syscall worker threads behind >16 fail-slot threads. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

static void check_committed(const char *label, const void *ptr)
{
    if (!ptr) {
        CHECK(0, "%s is NULL", label);
        return;
    }
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T got = VirtualQuery(ptr, &mbi, sizeof mbi);
    CHECK(got == sizeof mbi && mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) == PAGE_READWRITE,
          "%s (%p): got=%lu State=0x%lx Protect=0x%lx Type=0x%lx",
          label, ptr, (unsigned long)got, (unsigned long)mbi.State,
          (unsigned long)mbi.Protect, (unsigned long)mbi.Type);
}

static DWORD read_file_pe_checksum(const WCHAR *path, DWORD *out_ts, WORD *out_os, DWORD *out_init_data)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BYTE buf[0x1000];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof buf, &got, NULL);
    CloseHandle(h);
    if (!ok || got < 0x200 || buf[0] != 'M' || buf[1] != 'Z') return 0;
    DWORD lfa = 0;
    memcpy(&lfa, buf + 0x3C, 4);
    if (lfa + sizeof(IMAGE_NT_HEADERS) > got) return 0;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + lfa);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    if (out_ts) *out_ts = nt->FileHeader.TimeDateStamp;
    if (out_os) *out_os = nt->OptionalHeader.MajorOperatingSystemVersion;
    if (out_init_data) *out_init_data = nt->OptionalHeader.SizeOfInitializedData;
    return nt->OptionalHeader.CheckSum;
}

static DWORD mem_pe_checksum(HMODULE mod)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    return nt->OptionalHeader.CheckSum;
}

typedef HRESULT (WINAPI *co_init_ex_t)(LPVOID, DWORD);
typedef void (WINAPI *co_uninit_t)(void);
static co_init_ex_t pCoInitEx;
static co_uninit_t pCoUninit;

/* ---- Worker thread for P1-4 TLS/OLE teardown + flight-recorder crowding test ---- */
static DWORD WINAPI worker_tls_ole_fn(void *arg)
{
    DWORD slot = *(DWORD *)arg;
    TlsSetValue(slot, (void *)(uintptr_t)0x12315678u);
    void *got = TlsGetValue(slot);
    if (got != (void *)(uintptr_t)0x12315678u) return 1;
    if (!pCoInitEx || !pCoUninit) return 6;
    HRESULT hr = pCoInitEx(NULL, 0 /* COINIT_MULTITHREADED */);
    if (FAILED(hr)) return 2;
    const BYTE *teb = (const BYTE *)NtCurrentTeb();
#ifdef _WIN64
    void *exp = *(void *const *)(teb + 0x1780);
    void *ole = *(void *const *)(teb + 0x1758);
    void *tlsp = *(void *const *)(teb + 0x058);
#else
    void *exp = *(void *const *)(teb + 0xF94);
    void *ole = *(void *const *)(teb + 0xF80);
    void *tlsp = *(void *const *)(teb + 0x02C);
#endif
    MEMORY_BASIC_INFORMATION mbi;
    if (!exp || VirtualQuery(exp, &mbi, sizeof mbi) != sizeof mbi || mbi.State != MEM_COMMIT) return 3;
    if (!ole || VirtualQuery(ole, &mbi, sizeof mbi) != sizeof mbi || mbi.State != MEM_COMMIT) return 4;
    if (tlsp && (VirtualQuery(tlsp, &mbi, sizeof mbi) != sizeof mbi || mbi.State != MEM_COMMIT)) return 5;
    pCoUninit();
    return 0;
}

static void test_guest_metadata_memory(void)
{
    const BYTE *teb = (const BYTE *)NtCurrentTeb();
    const BYTE *peb = (const BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock;
#ifdef _WIN64
    PEB_LDR_DATA *ldr = *(PEB_LDR_DATA *const *)(peb + 0x018);
    void *fast_peb_lock = *(void *const *)(peb + 0x038);
    void *loader_lock = *(void *const *)(peb + 0x110);
    void *tls_ptr = *(void *const *)(teb + 0x058);
#else
    PEB_LDR_DATA *ldr = *(PEB_LDR_DATA *const *)(peb + 0x00C);
    void *fast_peb_lock = *(void *const *)(peb + 0x01C);
    void *loader_lock = *(void *const *)(peb + 0x0A0);
    void *tls_ptr = *(void *const *)(teb + 0x02C);
#endif
    check_committed("PEB->Ldr", ldr);
    check_committed("PEB->FastPebLock", fast_peb_lock);
    check_committed("PEB->LoaderLock", loader_lock);
    if (tls_ptr) check_committed("TEB->ThreadLocalStoragePointer", tls_ptr);

    /* Walk first LDR entry and verify entry, DDAG node, FullDllName/BaseDllName buffers, and HashLinks */
    CHECK(ldr && ldr->InMemoryOrderModuleList.Flink != &ldr->InMemoryOrderModuleList, "LDR list non-empty");
    if (ldr && ldr->InMemoryOrderModuleList.Flink != &ldr->InMemoryOrderModuleList) {
        BYTE *entry = (BYTE *)CONTAINING_RECORD(ldr->InMemoryOrderModuleList.Flink, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        check_committed("first LDR_DATA_TABLE_ENTRY", entry);
        LDR_DATA_TABLE_ENTRY *le = (LDR_DATA_TABLE_ENTRY *)entry;
        check_committed("first LDR FullDllName.Buffer", le->FullDllName.Buffer);
#ifdef _WIN64
        void *ddag = *(void *const *)(entry + 0x98);
        LIST_ENTRY *hash_links = (LIST_ENTRY *)(entry + 0x70);
#else
        void *ddag = *(void *const *)(entry + 0x50);
        LIST_ENTRY *hash_links = (LIST_ENTRY *)(entry + 0x3C);
#endif
        check_committed("first LDR DdagNode", ddag);
        check_committed("first LDR HashLinks.Flink", hash_links->Flink);
        check_committed("first LDR HashLinks.Blink", hash_links->Blink);
    }

    /* Allocate > 64 TLS slots to force expansion slot usage and check TEB->TlsExpansionSlots */
    DWORD slots[70];
    int n_slots = 0;
    DWORD exp_slot = TLS_OUT_OF_INDEXES;
    for (int i = 0; i < 70; i++) {
        DWORD s = TlsAlloc();
        if (s == TLS_OUT_OF_INDEXES) break;
        slots[n_slots++] = s;
        if (s >= 64 && exp_slot == TLS_OUT_OF_INDEXES) exp_slot = s;
    }
    CHECK(exp_slot != TLS_OUT_OF_INDEXES && exp_slot >= 64, "allocated expansion TLS slot (%lu)", (unsigned long)exp_slot);
    if (exp_slot != TLS_OUT_OF_INDEXES) {
        CHECK(TlsSetValue(exp_slot, (void *)(uintptr_t)0x1231ABCDu), "TlsSetValue(exp_slot)");
        CHECK(TlsGetValue(exp_slot) == (void *)(uintptr_t)0x1231ABCDu, "TlsGetValue(exp_slot)");
    }
#ifdef _WIN64
    void *tls_exp = *(void *const *)(teb + 0x1780);
#else
    void *tls_exp = *(void *const *)(teb + 0xF94);
#endif
    check_committed("TEB->TlsExpansionSlots", tls_exp);

    /* CoInitializeEx populates TEB->ReservedForOle */
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    pCoInitEx = ole32 ? (co_init_ex_t)(void *)GetProcAddress(ole32, "CoInitializeEx") : NULL;
    pCoUninit = ole32 ? (co_uninit_t)(void *)GetProcAddress(ole32, "CoUninitialize") : NULL;
    CHECK(pCoInitEx && pCoUninit, "ole32 CoInitializeEx/CoUninitialize found");
    HRESULT hr = pCoInitEx ? pCoInitEx(NULL, 0 /* COINIT_MULTITHREADED */) : E_FAIL;
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
#ifdef _WIN64
    void *ole_tls = *(void *const *)(teb + 0x1758);
#else
    void *ole_tls = *(void *const *)(teb + 0xF80);
#endif
    check_committed("TEB->ReservedForOle", ole_tls);

    /* Spawn worker thread to verify TLS expansion + ReservedForOle allocation & clean thread-exit teardown */
    if (exp_slot != TLS_OUT_OF_INDEXES) {
        HANDLE th = CreateThread(NULL, 0, worker_tls_ole_fn, &exp_slot, 0, NULL);
        CHECK(th != NULL, "CreateThread worker_tls_ole_fn");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "worker thread join");
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(ec == 0, "worker thread exit code=%lu", (unsigned long)ec);
            CloseHandle(th);
        }
    }
    if (pCoUninit) pCoUninit();
    for (int i = 0; i < n_slots; i++) TlsFree(slots[i]);

    /* RtlGetUnloadEventTrace & RtlGetUnloadEventTraceEx */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void *(WINAPI *rtl_uet_t)(void);
    typedef void (WINAPI *rtl_uet_ex_t)(ULONG **, ULONG **, void **);
    rtl_uet_t pUet = (rtl_uet_t)(void *)GetProcAddress(nt, "RtlGetUnloadEventTrace");
    rtl_uet_ex_t pUetEx = (rtl_uet_ex_t)(void *)GetProcAddress(nt, "RtlGetUnloadEventTraceEx");
    CHECK(pUet && pUetEx, "RtlGetUnloadEventTrace(Ex) exported");
    if (pUet) check_committed("RtlGetUnloadEventTrace()", pUet());
    if (pUetEx) {
        ULONG *psz = NULL, *pcnt = NULL;
        void *ptrace = NULL;
        pUetEx(&psz, &pcnt, &ptrace);
        check_committed("RtlGetUnloadEventTraceEx size", psz);
        check_committed("RtlGetUnloadEventTraceEx count", pcnt);
        check_committed("RtlGetUnloadEventTraceEx trace", ptrace);
        if (psz && pcnt) CHECK(*psz >= 0x5C && *pcnt == 64, "unload trace meta size=%lu count=%lu", (unsigned long)*psz, (unsigned long)*pcnt);
    }
}

static void test_builtin_pe_integrity(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandleA(kernel32)");
    const BYTE *kb = (const BYTE *)k32;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)kb;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(kb + dos->e_lfanew);
    CHECK(nt->OptionalHeader.AddressOfEntryPoint != 0, "kernel32 AddressOfEntryPoint != 0");
    void *expected_ep = (void *)(kb + nt->OptionalHeader.AddressOfEntryPoint);

    /* GetModuleInformation(kernel32).EntryPoint == kernel32 + AddressOfEntryPoint != NULL */
    HMODULE psapi = LoadLibraryA("psapi.dll");
    typedef BOOL (WINAPI *gmi_t)(HANDLE, HMODULE, LPMODULEINFO, DWORD);
    gmi_t pGmi = psapi ? (gmi_t)(void *)GetProcAddress(psapi, "GetModuleInformation") : NULL;
    CHECK(pGmi != NULL, "GetModuleInformation found");
    if (pGmi) {
        MODULEINFO mi;
        memset(&mi, 0, sizeof mi);
        CHECK(pGmi(GetCurrentProcess(), k32, &mi, sizeof mi), "GetModuleInformation(kernel32)");
        CHECK(mi.EntryPoint == expected_ep && mi.EntryPoint != NULL,
              "GetModuleInformation.EntryPoint=%p expected=%p", mi.EntryPoint, expected_ep);
    }

    /* Verify LDR_DATA_TABLE_ENTRY.EntryPoint matches too */
    PEB_LDR_DATA *ldr = NtCurrentTeb()->ProcessEnvironmentBlock->Ldr;
    int found_k32_ldr = 0;
    for (LIST_ENTRY *e = ldr->InMemoryOrderModuleList.Flink; e != &ldr->InMemoryOrderModuleList; e = e->Flink) {
        LDR_DATA_TABLE_ENTRY *le = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (le->DllBase == k32) {
            found_k32_ldr = 1;
            void *ldr_ep = *(void *const *)((const BYTE *)le + (sizeof(void *) == 8 ? 0x38 : 0x1C));
            CHECK(ldr_ep == expected_ep, "LDR EntryPoint=%p expected=%p", ldr_ep, expected_ep);
            break;
        }
    }
    CHECK(found_k32_ldr, "found kernel32 in PEB->Ldr");

    /* ImageRvaToSection(kernel32, DIR_IMPORT) != NULL (.rdata) */
    HMODULE dbghelp = LoadLibraryA("dbghelp.dll");
    typedef PIMAGE_SECTION_HEADER (WINAPI *irts_t)(const IMAGE_NT_HEADERS *, PVOID, ULONG);
    irts_t pIrts = dbghelp ? (irts_t)(void *)GetProcAddress(dbghelp, "ImageRvaToSection") : NULL;
    CHECK(pIrts != NULL, "ImageRvaToSection found");
    DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD imp_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    CHECK(imp_rva >= 0x1000 && imp_sz == 20, "kernel32 DIR_IMPORT rva=0x%lx sz=%lu", (unsigned long)imp_rva, (unsigned long)imp_sz);
    if (pIrts && imp_rva) {
        PIMAGE_SECTION_HEADER sec = pIrts(nt, (PVOID)k32, imp_rva);
        CHECK(sec != NULL && memcmp(sec->Name, ".rdata", 6) == 0,
              "ImageRvaToSection(kernel32, DIR_IMPORT) sec=%p name=%.8s", (void *)sec, sec ? (const char *)sec->Name : "(null)");
        BYTE zeros[20];
        memset(zeros, 0, sizeof zeros);
        CHECK(memcmp(kb + imp_rva, zeros, 20) == 0, "kernel32 DIR_IMPORT 20-byte zero terminator");
    }

#ifdef _WIN64
    /* x64: user32 PEB->KernelCallbackTable[0] has a valid .pdata entry */
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "LoadLibraryA(user32.dll)");
    const BYTE *peb = (const BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock;
    void *const *kcb = *(void *const *const *)(peb + 0x058);
    CHECK(kcb != NULL && kcb[0] != NULL, "PEB->KernelCallbackTable=%p [0]=%p", (void *)kcb, kcb ? kcb[0] : NULL);
    if (kcb && kcb[0]) {
        DWORD64 img_base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)kcb[0], &img_base, NULL);
        CHECK(rf != NULL && img_base == (DWORD64)(uintptr_t)u32,
              "RtlLookupFunctionEntry(kcb[0]=%p) rf=%p base=%p u32=%p",
              kcb[0], (void *)rf, (void *)(uintptr_t)img_base, (void *)u32);
    }
#else
    /* i386: BaseOfData == .rdata RVA, .data Characteristics == 0xC0000080, PAGE_READWRITE */
    const IMAGE_SECTION_HEADER *secs = IMAGE_FIRST_SECTION(nt);
    const IMAGE_SECTION_HEADER *rdata_sec = NULL, *data_sec = NULL;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (memcmp(secs[i].Name, ".rdata", 6) == 0) rdata_sec = &secs[i];
        if (memcmp(secs[i].Name, ".data", 5) == 0) data_sec = &secs[i];
    }
    CHECK(rdata_sec != NULL && nt->OptionalHeader.BaseOfData == rdata_sec->VirtualAddress,
          "i386 BaseOfData=0x%lx rdata=0x%lx",
          (unsigned long)nt->OptionalHeader.BaseOfData, rdata_sec ? (unsigned long)rdata_sec->VirtualAddress : 0ul);
    CHECK(data_sec != NULL && data_sec->Characteristics == 0xC0000080u &&
          nt->OptionalHeader.SizeOfUninitializedData == data_sec->Misc.VirtualSize,
          "i386 .data chars=0x%lx uninit=0x%lx vsize=0x%lx",
          data_sec ? (unsigned long)data_sec->Characteristics : 0ul,
          (unsigned long)nt->OptionalHeader.SizeOfUninitializedData,
          data_sec ? (unsigned long)data_sec->Misc.VirtualSize : 0ul);
    if (data_sec) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        SIZE_T q = VirtualQuery(kb + data_sec->VirtualAddress, &mbi, sizeof mbi);
        CHECK(q == sizeof mbi && mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) == PAGE_READWRITE,
              "i386 .data VirtualQuery State=0x%lx Protect=0x%lx", (unsigned long)mbi.State, (unsigned long)mbi.Protect);
    }
#endif

    /* taskschd.dll disk-vs-memory CheckSum + in-memory TYPELIB resource */
    WCHAR sysdir[MAX_PATH], path[MAX_PATH];
    GetSystemDirectoryW(sysdir, MAX_PATH);
    HMODULE hTask = LoadLibraryA("taskschd.dll");
    CHECK(hTask != NULL, "LoadLibraryA(taskschd.dll)");
    if (hTask) {
        DWORD mem_cs = mem_pe_checksum(hTask);
        swprintf(path, MAX_PATH, L"%ls\\taskschd.dll", sysdir);
        DWORD ts = 0, init_d = 0; WORD os = 0;
        DWORD disk_cs = read_file_pe_checksum(path, &ts, &os, &init_d);
        CHECK(disk_cs != 0 && disk_cs == mem_cs,
              "taskschd.dll CheckSum disk=0x%lx mem=0x%lx", (unsigned long)disk_cs, (unsigned long)mem_cs);
        HRSRC hr = FindResourceW(hTask, MAKEINTRESOURCEW(1), L"TYPELIB");
        CHECK(hr != NULL && SizeofResource(hTask, hr) > 0, "taskschd.dll TYPELIB resource in memory");
    }

    /* mscoree.dll on-disk PE CheckSum (and matches in-memory if loaded) */
    swprintf(path, MAX_PATH, L"%ls\\mscoree.dll", sysdir);
    {
        DWORD ts = 0, init_d = 0; WORD os = 0;
        DWORD disk_cs = read_file_pe_checksum(path, &ts, &os, &init_d);
        CHECK(disk_cs != 0 && ts != 0 && os == 10,
              "mscoree.dll disk CheckSum=0x%lx ts=0x%lx os=%u", (unsigned long)disk_cs, (unsigned long)ts, (unsigned)os);
        HMODULE hMs = LoadLibraryA("mscoree.dll");
        if (hMs) {
            DWORD mem_cs = mem_pe_checksum(hMs);
            CHECK(disk_cs == mem_cs, "mscoree.dll CheckSum disk=0x%lx mem=0x%lx", (unsigned long)disk_cs, (unsigned long)mem_cs);
        }
    }

    /* Non-kernel stub_pe (msiexec.exe): valid CheckSum, TimeDateStamp, OSVersion 10, SizeOfInitializedData */
    swprintf(path, MAX_PATH, L"%ls\\msiexec.exe", sysdir);
    {
        DWORD ts = 0, init_d = 0; WORD os = 0;
        DWORD disk_cs = read_file_pe_checksum(path, &ts, &os, &init_d);
        CHECK(disk_cs != 0 && ts != 0 && os == 10 && init_d > 0,
              "msiexec.exe stub CheckSum=0x%lx ts=0x%lx os=%u initData=0x%lx",
              (unsigned long)disk_cs, (unsigned long)ts, (unsigned)os, (unsigned long)init_d);
    }
}

/* ---- Mode "diag": run in child with TITANIA_DEBUG=1 to verify flight-recorder, CreateFileW ring, FindFirstFileW chain ---- */
static DWORD WINAPI crowd_fail_thread(void *arg)
{
    (void)arg;
    LoadLibraryA("no_such_1231_crowd.dll");
    return 0;
}

#ifdef _WIN64
typedef LONG (WINAPI *raw_nt_close_t)(HANDLE);
static DWORD WINAPI direct_sc_thread(void *arg)
{
    (void)arg;
    BYTE *rwx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!rwx) return 1;
    static const BYTE stub[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x0F, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
    memcpy(rwx, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), rwx, sizeof stub);
    ((raw_nt_close_t)(void *)rwx)((HANDLE)(uintptr_t)0x1231cafeu);
    VirtualFree(rwx, 0, MEM_RELEASE);
    return 0;
}
#endif

static __attribute__((noinline)) void run_diag_child(int use_msgbox)
{
    /* 1. Trigger >16 fail-slot threads BEFORE a direct-syscall worker thread */
    HANDLE ths[18];
    for (int i = 0; i < 18; i++) ths[i] = CreateThread(NULL, 0, crowd_fail_thread, NULL, 0, NULL);
    WaitForMultipleObjects(18, ths, TRUE, 10000);
    for (int i = 0; i < 18; i++) if (ths[i]) CloseHandle(ths[i]);
#ifdef _WIN64
    HANDLE sc_th = CreateThread(NULL, 0, direct_sc_thread, NULL, 0, NULL);
    if (sc_th) { WaitForSingleObject(sc_th, 5000); CloseHandle(sc_th); }
    printf("X64_CHECK 1\n");
#endif
    /* 2. Successful CreateFileW recorded in per-thread ring */
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(fpath, MAX_PATH, L"%ls\\wave1231_probe_file_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE | GENERIC_READ, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    DeleteFileW(fpath);
    /* 3. FindFirstFileW missing pattern logs compact caller chain under TITANIA_DEBUG=1 */
    WCHAR pat[MAX_PATH];
    swprintf(pat, MAX_PATH, L"%ls\\wave1231_no_such_*.xml", tmpdir);
    WIN32_FIND_DATAW fd;
    HANDLE ff = FindFirstFileW(pat, &fd);
    if (ff != INVALID_HANDLE_VALUE) FindClose(ff);
    /* 4. MessageBox or non-zero ExitProcess dumps flight recorder + recent-CreateFileW ring */
    if (use_msgbox) {
        MessageBoxA(NULL, "Wave 1231 diag", "wave1231_mb", MB_OK);
        printf("WAVE_1231_DIAG_MB RAN\n");
        return;
    }
    ExitProcess(9);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "diag")) {
        run_diag_child(0);
        return 9;
    }
    if (argc > 1 && !strcmp(argv[1], "diag-mb")) {
        run_diag_child(1);
        return 0;
    }
    test_guest_metadata_memory();
    test_builtin_pe_integrity();
    if (!g_fails) {
        printf("WAVE_1231 OK\n");
        return 0;
    }
    printf("WAVE_1231 FAILED (%d)\n", g_fails);
    return 1;
}
