/*
 * Topic 535 regression test: Fresh Game Blockers & Cleanups:
 *   1. Builtin .data genuinely RW on x64 (PAGE_READWRITE + direct write without VirtualProtect),
 *      nt_body_ptrs / k32_body_ptrs relocated off .data + 0 (thread creation & GetProcAddress survive
 *      a direct .data + 0 write), and PE section Characteristics <-> VirtualQuery.Protect parity across
 *      all sections of ntdll, kernel32, kernelbase, gdi32, user32 (both x64 and i386).
 *   2. No raw host ELF code pointer leaks from GetProcAddress on kernelbase / user32 / kernel32 / combase
 *      (kernelbase!GetKeyState/GetAsyncKeyState == NULL, legitimate exports lie inside PE image).
 *   3. API-Set api-ms-win-core-fibers-l1-1-2 hosted & FlsGetValue2 preserves LastError.
 *   4. D3DKMTQueryAdapterInfo type 0 (KMTQAITYPE_UMDRIVERPRIVATE) returns STATUS_NOT_SUPPORTED.
 *   5. FlushFileBuffers fails with ERROR_ACCESS_DENIED on read-only / metadata-only handles, succeeds on writable/append.
 *   6. Non-blocking connect() EISCONN transitions ST_CONNECTING -> ST_CONNECTED cleanly.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;

#define ST_SUCCESS           ((NTSTATUS)0x00000000)
#define ST_ACCESS_VIOLATION  ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define ST_NOT_SUPPORTED     ((NTSTATUS)0xC00000BB)

static DWORD expected_section_protect(DWORD ch)
{
    int r = (ch & IMAGE_SCN_MEM_READ) != 0;
    int w = (ch & IMAGE_SCN_MEM_WRITE) != 0;
    int x = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
    if (x && w) return PAGE_EXECUTE_READWRITE;
    if (x && r) return PAGE_EXECUTE_READ;
    if (x)      return PAGE_EXECUTE;
    if (w)      return PAGE_READWRITE;
    if (r)      return PAGE_READONLY;
    return PAGE_NOACCESS;
}

static const IMAGE_SECTION_HEADER *find_sec(HMODULE mod, const char *name)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (!strncmp((const char *)sec[i].Name, name, 8)) return &sec[i];
    return NULL;
}

static DWORD WINAPI simple_thread_proc(LPVOID arg)
{
    return (DWORD)(uintptr_t)arg + 7u;
}

static void test_builtin_sections_and_data_rw(void)
{
    printf("1. builtin PE sections & .data RW\n");
    static const char *const dlls[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "gdi32.dll", "user32.dll" };
    for (size_t i = 0; i < sizeof dlls / sizeof dlls[0]; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        if (!m) m = LoadLibraryA(dlls[i]);
        CHECK(m != NULL, "load %s", dlls[i]);
        if (!m) continue;

        const BYTE *b = (const BYTE *)m;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
        const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);

        /* Header page */
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(b, &mbi, sizeof mbi) == sizeof mbi, "%s hdr VQ", dlls[i]);
        CHECK(mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && mbi.AllocationBase == (PVOID)m && mbi.Protect == PAGE_READONLY,
              "%s hdr prot=%#lx state=%#lx type=%#lx", dlls[i], (unsigned long)mbi.Protect, (unsigned long)mbi.State, (unsigned long)mbi.Type);

        for (WORD s = 0; s < nt->FileHeader.NumberOfSections; s++) {
            DWORD want = expected_section_protect(sec[s].Characteristics);
            const BYTE *va = b + sec[s].VirtualAddress;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(va, &mbi, sizeof mbi) == sizeof mbi, "%s %.8s VQ", dlls[i], (const char *)sec[s].Name);
            CHECK(mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && mbi.AllocationBase == (PVOID)m && mbi.Protect == want,
                  "%s %.8s chars=%#lx prot=%#lx want=%#lx", dlls[i], (const char *)sec[s].Name,
                  (unsigned long)sec[s].Characteristics, (unsigned long)mbi.Protect, (unsigned long)want);
            /* Also check second page of multi-page .data (d.table after nt_body/k32_body page) */
            if (!strncmp((const char *)sec[s].Name, ".data", 8) && sec[s].Misc.VirtualSize > 0x1000) {
                memset(&mbi, 0, sizeof mbi);
                CHECK(VirtualQuery(va + 0x1000, &mbi, sizeof mbi) == sizeof mbi, "%s .data+0x1000 VQ", dlls[i]);
                CHECK(mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && mbi.AllocationBase == (PVOID)m && mbi.Protect == want,
                      "%s .data+0x1000 prot=%#lx want=%#lx", dlls[i], (unsigned long)mbi.Protect, (unsigned long)want);
            }
        }
    }

#ifdef _WIN64
    /* Black Ops Cold War path: direct write to ntdll!.data + 0 without VirtualProtect */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    const IMAGE_SECTION_HEADER *nt_data = find_sec(nt, ".data");
    const IMAGE_SECTION_HEADER *k32_data = find_sec(k32, ".data");
    const IMAGE_SECTION_HEADER *gdi_data = find_sec(gdi, ".data");
    CHECK(nt_data && k32_data && gdi_data, "missing .data section");
    if (nt_data && k32_data && gdi_data) {
        CHECK(nt_data->Characteristics == 0xC0000040u, "ntdll .data chars=%#lx", (unsigned long)nt_data->Characteristics);
        CHECK(k32_data->Characteristics == 0xC0000040u, "kernel32 .data chars=%#lx", (unsigned long)k32_data->Characteristics);
        CHECK(gdi_data->Characteristics == 0xC0000040u, "gdi32 .data chars=%#lx", (unsigned long)gdi_data->Characteristics);

        /* Verify RtlUserThreadStart FF 25 target is off .data + 0 (at .data + 0x200) */
        const BYTE *pUts = (const BYTE *)(void *)GetProcAddress(nt, "RtlUserThreadStart");
        CHECK(pUts && pUts[24] == 0xFF && pUts[25] == 0x25, "RtlUserThreadStart thunk");
        if (pUts && pUts[24] == 0xFF && pUts[25] == 0x25) {
            int32_t disp = 0;
            memcpy(&disp, pUts + 26, 4);
            const BYTE *slot = pUts + 30 + (intptr_t)disp;
            const BYTE *data_base = (const BYTE *)nt + nt_data->VirtualAddress;
            CHECK(slot >= data_base + 0x200 && slot < data_base + 0x1000,
                  "nt_body_ptrs offset=%#lx want >= 0x200", (unsigned long)(slot - data_base));
        }

        /* Write directly to ntdll!.data + 0 without VirtualProtect, spawn a thread while overwritten, then restore */
        volatile uint64_t *nt_d0 = (volatile uint64_t *)((BYTE *)nt + nt_data->VirtualAddress);
        uint64_t saved_nt = *nt_d0;
        *nt_d0 = 0x123456789ABCDEF0ULL;
        CHECK(*nt_d0 == 0x123456789ABCDEF0ULL, "ntdll .data+0 write");

        /* _fltused & LdrSystemDllInitBlock must remain intact */
        const int *pFlt = (const int *)(void *)GetProcAddress(nt, "_fltused");
        const DWORD *pInit = (const DWORD *)(void *)GetProcAddress(nt, "LdrSystemDllInitBlock");
        CHECK(pFlt && *pFlt == 1, "_fltused corrupted");
        CHECK(pInit && *pInit == 0xF0u, "LdrSystemDllInitBlock corrupted");

        /* Thread creation (uses RtlUserThreadStart) must succeed while ntdll!.data + 0 is modified */
        HANDLE th = CreateThread(NULL, 0, simple_thread_proc, (LPVOID)(uintptr_t)35u, 0, NULL);
        CHECK(th != NULL, "CreateThread after ntdll .data+0 write");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "thread wait");
            DWORD ec = 0;
            CHECK(GetExitCodeThread(th, &ec) && ec == 42u, "thread exit code=%lu", (unsigned long)ec);
            CloseHandle(th);
        }
        *nt_d0 = saved_nt;

        /* Direct write to kernel32!.data + 0 without VirtualProtect; GetProcAddress must still work */
        volatile uint64_t *k32_d0 = (volatile uint64_t *)((BYTE *)k32 + k32_data->VirtualAddress);
        uint64_t saved_k32 = *k32_d0;
        *k32_d0 = 0xFEDCBA9876543210ULL;
        CHECK(*k32_d0 == 0xFEDCBA9876543210ULL, "kernel32 .data+0 write");
        CHECK(GetProcAddress(k32, "GetCurrentProcessId") != NULL, "GetProcAddress after k32 .data+0 write");
        *k32_d0 = saved_k32;

        /* Direct write to gdi32!.data tail (d.table only, no body page) without VirtualProtect */
        volatile uint64_t *gdi_tail = (volatile uint64_t *)((BYTE *)gdi + gdi_data->VirtualAddress + gdi_data->Misc.VirtualSize - 8);
        uint64_t saved_gdi = *gdi_tail;
        *gdi_tail = 0x55AA55AA55AA55AAULL;
        CHECK(*gdi_tail == 0x55AA55AA55AA55AAULL, "gdi32 .data write");
        *gdi_tail = saved_gdi;

        /* Unmaterialized x64 builtin .data (d.table): NtWriteVirtualMemory & tt_mem_writable must succeed on first touch */
        typedef NTSTATUS (WINAPI *fn_NtWriteVM)(HANDLE, PVOID, const void *, SIZE_T, SIZE_T *);
        fn_NtWriteVM pNtWriteVM = (fn_NtWriteVM)(void *)GetProcAddress(nt, "NtWriteVirtualMemory");
        HMODULE fresh1 = LoadLibraryA("winmm.dll");
        CHECK(pNtWriteVM && fresh1, "load winmm for unmaterialized NtWriteVirtualMemory");
        if (pNtWriteVM && fresh1) {
            const IMAGE_SECTION_HEADER *f1_data = find_sec(fresh1, ".data");
            CHECK(f1_data && f1_data->Misc.VirtualSize >= 8, "winmm .data");
            if (f1_data && f1_data->Misc.VirtualSize >= 8) {
                BYTE *slot = (BYTE *)fresh1 + f1_data->VirtualAddress + f1_data->Misc.VirtualSize - 8;
                uint64_t val = 0x1122334455667788ULL, zero = 0;
                SIZE_T written = 0;
                /* Do NOT call VirtualQuery or GetProcAddress(fresh1) before NtWriteVirtualMemory */
                CHECK(pNtWriteVM(GetCurrentProcess(), slot, &val, sizeof val, &written) == ST_SUCCESS && written == sizeof val,
                      "NtWriteVirtualMemory on unmaterialized winmm!.data");
                CHECK(*(volatile uint64_t *)slot == val, "winmm!.data value mismatch");
                CHECK(pNtWriteVM(GetCurrentProcess(), slot, &zero, sizeof zero, &written) == ST_SUCCESS && written == sizeof zero,
                      "restore winmm!.data");
            }
        }
        typedef NTSTATUS (WINAPI *fn_ApiSetPres)(const USTR *, BOOLEAN *);
        fn_ApiSetPres pApiSetPres = (fn_ApiSetPres)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresence");
        HMODULE fresh2 = LoadLibraryA("msimg32.dll");
        CHECK(pApiSetPres && fresh2, "load msimg32 for unmaterialized tt_mem_writable");
        if (pApiSetPres && fresh2) {
            const IMAGE_SECTION_HEADER *f2_data = find_sec(fresh2, ".data");
            CHECK(f2_data && f2_data->Misc.VirtualSize >= 8, "msimg32 .data");
            if (f2_data && f2_data->Misc.VirtualSize >= 8) {
                BOOLEAN *slot = (BOOLEAN *)((BYTE *)fresh2 + f2_data->VirtualAddress + f2_data->Misc.VirtualSize - 1);
                static WCHAR wapi[] = L"api-ms-win-core-fibers-l1-1-2";
                USTR us = { (USHORT)(wcslen(wapi) * 2), (USHORT)((wcslen(wapi) + 1) * 2), wapi };
                /* ApiSetQueryApiSetPresence calls tt_mem_writable(present, 1) before writing */
                CHECK(pApiSetPres(&us, slot) == ST_SUCCESS && *slot == TRUE,
                      "tt_mem_writable on unmaterialized msimg32!.data");
                *slot = 0;
            }
        }
    }
#endif
}

static int ptr_in_module(HMODULE m, const void *p)
{
    if (!m || !p) return 0;
    const BYTE *b = (const BYTE *)m;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    const BYTE *pb = (const BYTE *)p;
    return pb >= b && pb < b + nt->OptionalHeader.SizeOfImage;
}

static void test_no_host_elf_pointer_leaks(void)
{
    printf("2. no raw host ELF pointer leaks\n");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(kb && k32 && u32 && cb, "load core dlls");
    if (!kb || !k32 || !u32 || !cb) return;

    /* AION 2 bug + cross-group siblings: must return NULL with ERROR_PROC_NOT_FOUND, never host pointers */
    static const struct { HMODULE mod; const char *dll, *sym; } denied[7] = {
        { NULL, "kernelbase.dll", "GetKeyState" },
        { NULL, "kernelbase.dll", "GetAsyncKeyState" },
        { NULL, "kernelbase.dll", "CreateWindowExW" },
        { NULL, "user32.dll",     "CoInitialize" },
        { NULL, "kernel32.dll",   "NtCreateFile" },
        { NULL, "kernelbase.dll", "NtCreateFile" },
        { NULL, "combase.dll",    "CreateFileW" },
    };
    HMODULE mods[7] = { kb, kb, kb, u32, k32, kb, cb };
    for (size_t i = 0; i < 7; i++) {
        SetLastError(0xdeadbeef);
        FARPROC p = GetProcAddress(mods[i], denied[i].sym);
        DWORD le = GetLastError();
        CHECK(p == NULL && le == ERROR_PROC_NOT_FOUND,
              "%s!%s leaked %p (le=%lu)", denied[i].dll, denied[i].sym, (void *)p, (unsigned long)le);
    }

    /* Legitimate kernelbase exports must resolve to in-image PE addresses */
    static const char *const kb_ok[] = {
        "PathFileExistsW", "FlsGetValue2", "FlsSetValue2", "CharLowerW",
        "CommandLineToArgvW", "GetFileVersionInfoSizeW", "GetModuleBaseNameW",
    };
    for (size_t i = 0; i < sizeof kb_ok / sizeof kb_ok[0]; i++) {
        FARPROC p = GetProcAddress(kb, kb_ok[i]);
        CHECK(p != NULL && ptr_in_module(strcmp(kb_ok[i], "FlsGetValue2") ? kb : GetModuleHandleA("ntdll.dll"), (const void *)p),   /* NTDLL.RtlFlsGetValue2, recorded */
              "kernelbase!%s=%p not in image", kb_ok[i], (void *)p);
    }

    /* Legitimate combase WinRT exports must resolve to in-image PE addresses */
    static const char *const cb_ok[] = {
        "RoInitialize", "WindowsCreateString", "GetRestrictedErrorInfo", "SetRestrictedErrorInfo",
    };
    for (size_t i = 0; i < sizeof cb_ok / sizeof cb_ok[0]; i++) {
        FARPROC p = GetProcAddress(cb, cb_ok[i]);
        CHECK(p != NULL && ptr_in_module(cb, (const void *)p),
              "combase!%s=%p not in image", cb_ok[i], (void *)p);
    }

    /* Legitimate gdi32 Uniscribe exports must resolve to in-image PE addresses */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "load gdi32");
    if (gdi) {
        static const char *const gdi_ok[] = {
            "ScriptSubstituteSingleGlyph", "ScriptPositionSingleGlyph", "LpkPresent",
        };
        for (size_t i = 0; i < sizeof gdi_ok / sizeof gdi_ok[0]; i++) {
            FARPROC p = GetProcAddress(gdi, gdi_ok[i]);
            CHECK(p != NULL && ptr_in_module(GetModuleHandleA("gdi32full.dll"), (const void *)p),   /* forwarders, recorded on Windows 26100 */
                  "gdi32!%s=%p not in gdi32full", gdi_ok[i], (void *)p);
        }
    }
}

static void test_apiset_fibers_and_fls2(void)
{
    printf("3. api-ms-win-core-fibers-l1-1-2 & FlsGetValue2\n");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    HMODULE fib = LoadLibraryExW(L"api-ms-win-core-fibers-l1-1-2", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(fib != NULL && fib == kb, "LoadLibraryExW(api-ms-win-core-fibers-l1-1-2)=%p kb=%p le=%lu",
          (void *)fib, (void *)kb, (unsigned long)GetLastError());

    typedef BOOL (WINAPI *fn_IsApiSet)(const char *);
    fn_IsApiSet pIsApiSet = (fn_IsApiSet)(void *)GetProcAddress(kb, "IsApiSetImplemented");
    CHECK(pIsApiSet && pIsApiSet("api-ms-win-core-fibers-l1-1-2") == TRUE, "IsApiSetImplemented");
    CHECK(pIsApiSet && pIsApiSet("api-ms-win-core-fibers-l1-1-1") == TRUE, "IsApiSetImplemented l1-1-1");
    CHECK(pIsApiSet && pIsApiSet("api-ms-win-core-fibers-l1-1-0") == TRUE, "IsApiSetImplemented l1-1-0");

    typedef NTSTATUS (WINAPI *fn_QueryEx)(const USTR *, BOOLEAN *, BOOLEAN *);
    fn_QueryEx pQueryEx = (fn_QueryEx)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    if (pQueryEx) {
        static WCHAR wname[] = L"api-ms-win-core-fibers-l1-1-2";
        USTR us = { (USHORT)(wcslen(wname) * 2), (USHORT)((wcslen(wname) + 1) * 2), wname };
        BOOLEAN in_schema = FALSE, present = FALSE;
        CHECK(pQueryEx(&us, &in_schema, &present) == ST_SUCCESS && in_schema == TRUE && present == TRUE,
              "ApiSetQueryApiSetPresenceEx in=%u pres=%u", (unsigned)in_schema, (unsigned)present);
    }

    typedef PVOID (WINAPI *fn_FlsGet2)(DWORD);
    typedef BOOL (WINAPI *fn_FlsSet2)(DWORD, PVOID);
    fn_FlsGet2 pFlsGet2 = (fn_FlsGet2)(void *)GetProcAddress(fib ? fib : kb, "FlsGetValue2");
    fn_FlsSet2 pFlsSet2 = (fn_FlsSet2)(void *)GetProcAddress(fib ? fib : kb, "FlsSetValue2");
    CHECK(pFlsGet2 != NULL && pFlsSet2 != NULL, "FlsGetValue2/FlsSetValue2 lookup");
    if (pFlsGet2 && pFlsSet2) {
        DWORD idx = FlsAlloc(NULL);
        CHECK(idx != FLS_OUT_OF_INDEXES, "FlsAlloc");
        if (idx != FLS_OUT_OF_INDEXES) {
            void *val = (void *)(uintptr_t)0xCAFEBABE;
            CHECK(pFlsSet2(idx, val) == TRUE, "FlsSetValue2");

            /* Valid slot: FlsGetValue2 must NOT clobber LastError */
            SetLastError(0x13572468u);
            CHECK(pFlsGet2(idx) == val && GetLastError() == 0x13572468u,
                  "FlsGetValue2 valid clobbered le=%#lx", (unsigned long)GetLastError());

            /* Invalid slots (0 and out-of-range): FlsGetValue2 must return NULL and NOT clobber LastError */
            SetLastError(0x24681357u);
            CHECK(pFlsGet2(0) == NULL && GetLastError() == 0x24681357u,
                  "FlsGetValue2(0) clobbered le=%#lx", (unsigned long)GetLastError());
            CHECK(pFlsGet2(0xFFFFu) == NULL && GetLastError() == 0x24681357u,
                  "FlsGetValue2(0xFFFF) clobbered le=%#lx", (unsigned long)GetLastError());

            /* Regular FlsGetValue clears LastError to 0 */
            SetLastError(0x13572468u);
            CHECK(FlsGetValue(idx) == val && GetLastError() == 0, "FlsGetValue clears le");
            CHECK(FlsFree(idx) == TRUE, "FlsFree");
        }
    }
    if (fib) FreeLibrary(fib);
}

typedef struct {
    UINT hAdapter;
    LUID AdapterLuid;
    ULONG NumOfSources;
    BOOL bPresentMoveRegionsPreferred;
} KMT_ADAPTERINFO_;

typedef struct {
    ULONG NumAdapters;
    KMT_ADAPTERINFO_ *pAdapters;
} KMT_ENUMADAPTERS2_;

typedef struct {
    UINT hAdapter;
    UINT Type;
    VOID *pPrivateDriverData;
    UINT PrivateDriverDataSize;
} KMT_QUERYADAPTERINFO_;

static void test_d3dkmt_type0(void)
{
    printf("4. D3DKMTQueryAdapterInfo type 0\n");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "load gdi32");
    if (!gdi) return;

    typedef NTSTATUS (WINAPI *kmt_fn)(void *);
    kmt_fn pEnum2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn pQAI = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    kmt_fn pClose = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    CHECK(pEnum2 && pQAI && pClose, "D3DKMT exports");
    if (!pEnum2 || !pQAI || !pClose) return;

    KMT_ENUMADAPTERS2_ ea = { 0, NULL };
    CHECK(pEnum2(&ea) == ST_SUCCESS && ea.NumAdapters >= 1, "EnumAdapters2 count=%lu", (unsigned long)ea.NumAdapters);
    if (ea.NumAdapters < 1) return;

    KMT_ADAPTERINFO_ *infos = (KMT_ADAPTERINFO_ *)calloc(ea.NumAdapters, sizeof *infos);
    ea.pAdapters = infos;
    CHECK(pEnum2(&ea) == ST_SUCCESS && infos[0].hAdapter != 0, "EnumAdapters2 fill");
    if (infos[0].hAdapter) {
        UINT hAd = infos[0].hAdapter;
        BYTE buf[64] = { 0 };
        KMT_QUERYADAPTERINFO_ q = { hAd, 0 /* KMTQAITYPE_UMDRIVERPRIVATE */, buf, sizeof buf };
        CHECK(pQAI(&q) == ST_NOT_SUPPORTED, "type 0 valid buf st=%#lx", (unsigned long)pQAI(&q));

        q.PrivateDriverDataSize = 0;
        CHECK(pQAI(&q) == ST_INVALID_PARAMETER, "type 0 zero size");

        q.pPrivateDriverData = NULL;
        q.PrivateDriverDataSize = 64;
        CHECK(pQAI(&q) == ST_INVALID_PARAMETER, "type 0 NULL buf");

        /* Win11 26100: D3DKMT thunks report a faulting buffer as STATUS_INVALID_PARAMETER (Wave 862 e414492f) */
        q.pPrivateDriverData = (void *)(uintptr_t)0x1000;
        q.PrivateDriverDataSize = 16;
        CHECK(pQAI(&q) == ST_INVALID_PARAMETER, "type 0 bad ptr");

        for (ULONG i = 0; i < ea.NumAdapters; i++)
            if (infos[i].hAdapter) pClose(&infos[i].hAdapter);
    }
    free(infos);
}

static void test_flush_file_buffers(void)
{
    printf("5. FlushFileBuffers write access\n");
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(dir, L"fb5", 0, path) != 0, "GetTempFileNameW");

    HANDLE h_rw = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_rw != INVALID_HANDLE_VALUE, "open rw");
    if (h_rw != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(h_rw, "hello", 5, &wr, NULL) && wr == 5, "WriteFile");
        CHECK(FlushFileBuffers(h_rw) == TRUE, "FlushFileBuffers(rw) le=%lu", (unsigned long)GetLastError());
        CloseHandle(h_rw);
    }

    HANDLE h_ro = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_ro != INVALID_HANDLE_VALUE, "open ro");
    if (h_ro != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        BOOL ok = FlushFileBuffers(h_ro);
        DWORD le = GetLastError();
        CHECK(ok == FALSE && le == ERROR_ACCESS_DENIED, "FlushFileBuffers(ro) ok=%d le=%lu", ok, (unsigned long)le);
        CloseHandle(h_ro);
    }

    HANDLE h_meta = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_meta != INVALID_HANDLE_VALUE, "open meta");
    if (h_meta != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        BOOL ok = FlushFileBuffers(h_meta);
        DWORD le = GetLastError();
        CHECK(ok == FALSE && le == ERROR_ACCESS_DENIED, "FlushFileBuffers(meta) ok=%d le=%lu", ok, (unsigned long)le);
        CloseHandle(h_meta);
    }

    HANDLE h_app = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h_app != INVALID_HANDLE_VALUE, "open append");
    if (h_app != INVALID_HANDLE_VALUE) {
        CHECK(FlushFileBuffers(h_app) == TRUE, "FlushFileBuffers(append) le=%lu", (unsigned long)GetLastError());
        CloseHandle(h_app);
    }

    SetLastError(0);
    CHECK(FlushFileBuffers(INVALID_HANDLE_VALUE) == FALSE && GetLastError() == ERROR_INVALID_HANDLE,
          "FlushFileBuffers(INVALID_HANDLE_VALUE) le=%lu", (unsigned long)GetLastError());

    DeleteFileW(path);
}

static void test_winsock_eisconn_transition(void)
{
    printf("6. winsock non-blocking connect EISCONN state transition\n");
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv != INVALID_SOCKET, "srv socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    int slen = sizeof sa;
    CHECK(getsockname(srv, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    CHECK(listen(srv, 4) == 0, "listen");

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET, "cli socket");
    u_long nb = 1;
    CHECK(ioctlsocket(cli, FIONBIO, &nb) == 0, "FIONBIO");
    WSAEVENT ev = WSACreateEvent();
    CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent");
    CHECK(WSAEventSelect(cli, ev, FD_CONNECT | FD_WRITE | FD_READ | FD_CLOSE) == 0, "WSAEventSelect");

    int rc = connect(cli, (struct sockaddr *)&sa, sizeof sa);
    if (rc == SOCKET_ERROR) {
        int err = WSAGetLastError();
        CHECK(err == WSAEWOULDBLOCK, "first connect err=%d", err);
        int got_eisconn = 0;
        for (int i = 0; i < 200; i++) {
            rc = connect(cli, (struct sockaddr *)&sa, sizeof sa);
            if (rc == SOCKET_ERROR) {
                err = WSAGetLastError();
                if (err == WSAEISCONN) { got_eisconn = 1; break; }
                CHECK(err == WSAEALREADY || err == WSAEWOULDBLOCK, "retry connect err=%d", err);
            } else {
                got_eisconn = 1;
                break;
            }
            Sleep(1);
        }
        CHECK(got_eisconn, "never reached WSAEISCONN");
    }

    /* Immediately after WSAEISCONN, send() must succeed (socket transitioned to ST_CONNECTED) */
    CHECK(send(cli, "OK", 2, 0) == 2, "send after EISCONN err=%d", WSAGetLastError());
    WSANETWORKEVENTS ne;
    memset(&ne, 0, sizeof ne);
    if (WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0) {
        CHECK(WSAEnumNetworkEvents(cli, ev, &ne) == 0, "WSAEnumNetworkEvents");
        CHECK((ne.lNetworkEvents & FD_CONNECT) != 0 && ne.iErrorCode[FD_CONNECT_BIT] == 0,
              "FD_CONNECT events=%#lx err=%d", (unsigned long)ne.lNetworkEvents, ne.iErrorCode[FD_CONNECT_BIT]);
    }

    SOCKET acc = accept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "accept");
    if (acc != INVALID_SOCKET) {
        char buf[8] = { 0 };
        CHECK(recv(acc, buf, 2, 0) == 2 && !memcmp(buf, "OK", 2), "recv OK");
        closesocket(acc);
    }

    WSACloseEvent(ev);
    closesocket(cli);
    closesocket(srv);
    WSACleanup();
}

int main(void)
{
    test_builtin_sections_and_data_rw();
    test_no_host_elf_pointer_leaks();
    test_apiset_fibers_and_fls2();
    test_d3dkmt_type0();
    test_flush_file_buffers();
    test_winsock_eisconn_transition();

    if (!fails) printf("GAME_BLOCKERS_535 OK\n");
    else printf("GAME_BLOCKERS_535 FAILED (%d)\n", fails);
    return fails ? 1 : 0;
}
