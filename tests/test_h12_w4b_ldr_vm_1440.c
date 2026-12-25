/* Hunt-12 Wave 4B regression tests:
 *  - H12K-1:  image_cache_map ST_NOEXEC check + MAP_FIXED failure anonymous remap recovery
 *  - H12K-5:  EnumResourceTypesA / EnumResourceNamesA NULL fn -> 1813 + leak-free res_id_a across SEH
 *  - H12K-9:  region_set / region_carve preserve r.awe_gen & region_can_merge checks awe_gen
 *  - H12K-12: read_export_dir / export_at / native_export_ord edge cases
 *  - H12K-13: LoadResource / SizeofResource single RES_DATA snapshot (no TOCTOU double-read)
 *  - H12K-19: IsApiSetImplemented probes guest name pointer safely
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Build a minimal 3-page (0x3000) PE DLL for the current architecture:
 *  page 0 (0x0000): DOS + NT + 2 section headers
 *  page 1 (0x1000): .text (RX) with `mov eax, 0x1337; ret`
 *  page 2 (0x2000): .data (RW) caller populates export or resource directory
 */
static void init_min_pe(BYTE *buf, size_t len)
{
    memset(buf, 0, len);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000UL;
#endif
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x1000;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x1000;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x1000;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x1000;
    sec[0].PointerToRawData = 0x1000;
    sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    memcpy(sec[1].Name, ".data", 5);
    sec[1].Misc.VirtualSize = 0x1000;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x1000;
    sec[1].PointerToRawData = 0x2000;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    /* mov eax, 0x1337; ret */
    static const BYTE code[] = { 0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3 };
    memcpy(buf + 0x1000, code, sizeof code);
}

static BOOL write_temp_file(const char *tag, const BYTE *buf, DWORD len, char *out_path, DWORD out_cap)
{
    char dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof dir, dir);
    if (!n || n >= sizeof dir) return FALSE;
    snprintf(out_path, out_cap, "%sh12_w4b_%lu_%s.dll", dir, (unsigned long)GetCurrentProcessId(), tag);
    HANDLE h = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

/* H12K-1: load >1 MiB DLL (imgcache_dll.dll) and execute code from it */
static void test_h12k1_imgcache(const char *mode)
{
    typedef unsigned int (WINAPI *img_value_fn)(int);
    HMODULE m = LoadLibraryA("imgcache_dll.dll");
    CHECK(m != NULL, "H12K-1(%s): LoadLibraryA(imgcache_dll.dll) failed err=%lu", mode, (unsigned long)GetLastError());
    if (!m) return;
    img_value_fn fn = (img_value_fn)(void *)GetProcAddress(m, "img_value@4");
    if (!fn) fn = (img_value_fn)(void *)GetProcAddress(m, "img_value");
    CHECK(fn != NULL, "H12K-1(%s): GetProcAddress(img_value) failed", mode);
    if (fn) {
        unsigned int v0 = fn(0), v256 = fn(256);
        CHECK(v0 == 0x1000 && v256 == 0x2000, "H12K-1(%s): img_value returned %#x/%#x", mode, v0, v256);
    }
    FreeLibrary(m);
}

/* H12K-5 + H12K-13: build a PE DLL with string-named resource type/name */
static HMODULE load_res_dll(char *path_out, DWORD path_cap)
{
    BYTE buf[0x3000];
    init_min_pe(buf, sizeof buf);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + 0x80);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x400;

    BYTE *r = buf + 0x2000;
    /* Root dir at +0x00: 1 named entry -> "H12TYPE" -> subdir at +0x20 */
    IMAGE_RESOURCE_DIRECTORY *d0 = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x00);
    d0->NumberOfNamedEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e0 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(r + 0x10);
    e0->Name = 0x80000000u | 0x100u;
    e0->OffsetToData = 0x80000000u | 0x20u;

    /* Name dir at +0x20: 1 named entry -> "H12NAME" -> lang dir at +0x40 */
    IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x20);
    d1->NumberOfNamedEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(r + 0x30);
    e1->Name = 0x80000000u | 0x120u;
    e1->OffsetToData = 0x80000000u | 0x40u;

    /* Lang dir at +0x40: 1 ID entry (0x0409) -> data entry at +0x60 */
    IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x40);
    d2->NumberOfIdEntries = 1;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(r + 0x50);
    e2->Name = 0x0409u;
    e2->OffsetToData = 0x60u;

    /* Data entry at +0x60 -> payload at RVA 0x2200, size 16 */
    IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(r + 0x60);
    de->OffsetToData = 0x2200u;
    de->Size = 16u;

    /* Strings at +0x100 and +0x120 */
    static const WCHAR wtype[] = L"H12TYPE";
    static const WCHAR wname[] = L"H12NAME";
    *(WORD *)(r + 0x100) = 7;
    memcpy(r + 0x102, wtype, 7 * sizeof(WCHAR));
    *(WORD *)(r + 0x120) = 7;
    memcpy(r + 0x122, wname, 7 * sizeof(WCHAR));

    memcpy(r + 0x200, "H12_RES_PAYLOAD!", 16);

    if (!write_temp_file("res", buf, sizeof buf, path_out, path_cap)) return NULL;
    return LoadLibraryA(path_out);
}

static int g_seen_type = 0, g_seen_name = 0;

static BOOL CALLBACK enum_type_ok_cb(HMODULE h, LPSTR t, LONG_PTR p)
{
    (void)h; (void)p;
    if (((uintptr_t)t >> 16) && strcmp(t, "H12TYPE") == 0) g_seen_type++;
    return TRUE;
}

static BOOL CALLBACK enum_name_ok_cb(HMODULE h, LPCSTR t, LPSTR n, LONG_PTR p)
{
    (void)h; (void)p;
    if (((uintptr_t)t >> 16) && strcmp(t, "H12TYPE") == 0 &&
        ((uintptr_t)n >> 16) && strcmp(n, "H12NAME") == 0) g_seen_name++;
    return TRUE;
}

static BOOL CALLBACK enum_type_fault_cb(HMODULE h, LPSTR t, LONG_PTR p)
{
    (void)h; (void)t; (void)p;
    RaiseException(STATUS_ACCESS_VIOLATION, 0, 0, NULL);
    return TRUE;
}

static BOOL CALLBACK enum_name_fault_cb(HMODULE h, LPCSTR t, LPSTR n, LONG_PTR p)
{
    (void)h; (void)t; (void)n; (void)p;
    RaiseException(STATUS_ACCESS_VIOLATION, 0, 0, NULL);
    return TRUE;
}

static void test_h12k5_enum_res_a(HMODULE hRes)
{
    /* NULL callback must return FALSE + ERROR_RESOURCE_TYPE_NOT_FOUND (1813), NOT ERROR_NOACCESS (998) */
    SetLastError(0);
    BOOL r = EnumResourceTypesA(hRes, NULL, 0);
    DWORD e = GetLastError();
    CHECK(!r && e == ERROR_RESOURCE_TYPE_NOT_FOUND,
          "H12K-5: EnumResourceTypesA(NULL) r=%d err=%lu (want 0/1813)", r, (unsigned long)e);

    SetLastError(0);
    r = EnumResourceNamesA(hRes, "H12TYPE", NULL, 0);
    e = GetLastError();
    CHECK(!r && e == ERROR_RESOURCE_TYPE_NOT_FOUND,
          "H12K-5: EnumResourceNamesA(NULL) r=%d err=%lu (want 0/1813)", r, (unsigned long)e);

    /* Normal string enumeration still works */
    g_seen_type = 0; g_seen_name = 0;
    CHECK(EnumResourceTypesA(hRes, enum_type_ok_cb, 0) && g_seen_type == 1,
          "H12K-5: EnumResourceTypesA ok failed seen=%d", g_seen_type);
    CHECK(EnumResourceNamesA(hRes, "H12TYPE", enum_name_ok_cb, 0) && g_seen_name == 1,
          "H12K-5: EnumResourceNamesA ok failed seen=%d", g_seen_name);

    /* Callback exceptions caught by enum_guarded: FALSE + ERROR_NOACCESS (998), leak-free across iterations */
    for (int i = 0; i < 200; i++) {
        SetLastError(0);
        r = EnumResourceTypesA(hRes, enum_type_fault_cb, 0);
        e = GetLastError();
        if (r || e != ERROR_NOACCESS) {
            CHECK(0, "H12K-5: EnumResourceTypesA(fault) iter=%d r=%d err=%lu", i, r, (unsigned long)e);
            break;
        }
        SetLastError(0);
        r = EnumResourceNamesA(hRes, "H12TYPE", enum_name_fault_cb, 0);
        e = GetLastError();
        if (r || e != ERROR_NOACCESS) {
            CHECK(0, "H12K-5: EnumResourceNamesA(fault) iter=%d r=%d err=%lu", i, r, (unsigned long)e);
            break;
        }
    }
}

/* H12K-13: concurrent mutation of writable IMAGE_RESOURCE_DATA_ENTRY during LoadResource / SizeofResource */
struct res_flip_ctx {
    volatile IMAGE_RESOURCE_DATA_ENTRY *ent;
    volatile LONG stop;
    HANDLE ready;
};

static DWORD WINAPI res_flip_thread(void *arg)
{
    struct res_flip_ctx *c = (struct res_flip_ctx *)arg;
    SetEvent(c->ready);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->ent->OffsetToData = 0x7FFF0000u;
        c->ent->OffsetToData = 0x2200u;
        c->ent->Size = 0x7FFF0000u;
        c->ent->Size = 16u;
    }
    return 0;
}

static void test_h12k13_res_snapshot(HMODULE hRes)
{
    HRSRC hr = FindResourceA(hRes, "H12NAME", "H12TYPE");
    CHECK(hr != NULL, "H12K-13: FindResourceA failed err=%lu", (unsigned long)GetLastError());
    if (hr) {
        HGLOBAL hg = LoadResource(hRes, hr);
        DWORD sz = SizeofResource(hRes, hr);
        CHECK(hg != NULL && sz == 16 && memcmp(hg, "H12_RES_PAYLOAD!", 16) == 0,
              "H12K-13: baseline Load/SizeofResource failed hg=%p sz=%lu", hg, (unsigned long)sz);
    }

    IMAGE_RESOURCE_DATA_ENTRY ent = { 0x2200u, 16u, 0, 0 };
    struct res_flip_ctx ctx = { &ent, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, res_flip_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "H12K-13: CreateThread failed");
    if (!th) { CloseHandle(ctx.ready); return; }
    WaitForSingleObject(ctx.ready, 5000);

    const BYTE *want_ptr = (const BYTE *)hRes + 0x2200u;
    int bad_load = 0, bad_size = 0;
    for (int i = 0; i < 60000; i++) {
        void *p = LoadResource(hRes, (HRSRC)&ent);
        if (p != NULL && p != want_ptr) { bad_load++; break; }
        DWORD sz = SizeofResource(hRes, (HRSRC)&ent);
        if (sz != 0 && sz != 16u) { bad_size++; break; }
    }
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready);
    CHECK(bad_load == 0, "H12K-13: LoadResource TOCTOU returned out-of-bounds pointer!");
    CHECK(bad_size == 0, "H12K-13: SizeofResource TOCTOU returned unvalidated size!");
}

/* H12K-9: region_set must preserve r.awe_gen across multi-region split */
static DWORD g_veh_code = 0;
static volatile int g_veh_hit = 0;
static PVOID g_veh_target = NULL;

static LONG CALLBACK h12k9_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_hit && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        g_veh_target &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        (PVOID)ep->ExceptionRecord->ExceptionInformation[1] == g_veh_target) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_hit = 1;
        DWORD old = 0;
        VirtualProtect(g_veh_target, 4096, PAGE_EXECUTE_READWRITE, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h12k9_awe_gen(void)
{
    typedef BOOL (WINAPI *alloc_pfn_t)(HANDLE, PULONG_PTR, PULONG_PTR);
    typedef BOOL (WINAPI *free_pfn_t)(HANDLE, PULONG_PTR, PULONG_PTR);
    typedef BOOL (WINAPI *map_pfn_t)(PVOID, ULONG_PTR, PULONG_PTR);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    alloc_pfn_t pAlloc = (alloc_pfn_t)(void *)GetProcAddress(k32, "AllocateUserPhysicalPages");
    free_pfn_t pFree = (free_pfn_t)(void *)GetProcAddress(k32, "FreeUserPhysicalPages");
    map_pfn_t pMap = (map_pfn_t)(void *)GetProcAddress(k32, "MapUserPhysicalPages");
    CHECK(pAlloc && pFree && pMap, "H12K-9: AWE exports missing");
    if (!pAlloc || !pFree || !pMap) return;

    ULONG_PTR pfn = 0, cnt = 1;
    CHECK(pAlloc(GetCurrentProcess(), &cnt, &pfn) && cnt == 1,
          "H12K-9: AllocateUserPhysicalPages failed err=%lu", (unsigned long)GetLastError());
    if (cnt != 1) return;

    /* Committed MEM_PHYSICAL | MEM_LARGE_PAGES allocation (64 KiB) with non-zero awe_gen G */
    BYTE *a1 = (BYTE *)VirtualAlloc(NULL, 65536,
                                    MEM_RESERVE | MEM_COMMIT | MEM_PHYSICAL | MEM_LARGE_PAGES,
                                    PAGE_READWRITE);
    CHECK(a1 != NULL, "H12K-9: VirtualAlloc(MEM_PHYSICAL|MEM_LARGE_PAGES) failed err=%lu",
          (unsigned long)GetLastError());
    if (!a1) { pFree(GetCurrentProcess(), &cnt, &pfn); return; }

    /* Step 1: single-node split into [a1, a1+4K) RWX and [a1+4K, a1+64K) RW */
    DWORD old = 0;
    CHECK(VirtualProtect(a1, 4096, PAGE_EXECUTE_READWRITE, &old),
          "H12K-9: VirtualProtect step1 failed err=%lu", (unsigned long)GetLastError());
    /* Step 2: multi-region protect [a1, a1+8K) RO -> invokes region_set() which splits [a1+4K, a1+64K)
     * into [a1+4K, a1+8K) RO and [a1+8K, a1+64K) RW. Without H12K-9 fix, [a1+8K, a1+64K) gets awe_gen = 0! */
    CHECK(VirtualProtect(a1, 8192, PAGE_READONLY, &old),
          "H12K-9: VirtualProtect step2 failed err=%lu", (unsigned long)GetLastError());

    /* Step 3: map pfn at a1+8K; records v2p[a1+8K].gen = region(a1+8K).awe_gen (0 if buggy, G if fixed) */
    CHECK(pMap(a1 + 8192, 1, &pfn), "H12K-9: MapUserPhysicalPages(a1+8K) failed err=%lu",
          (unsigned long)GetLastError());
    *(volatile DWORD *)(a1 + 8192) = 0xCAFEBABEu;

    /* Step 4: release a1 -> tt_awe_on_virtual_free(a1, 65536, G). If v2p[a1+8K].gen was 0, it is NOT erased! */
    CHECK(VirtualFree(a1, 0, MEM_RELEASE), "H12K-9: VirtualFree(a1) failed err=%lu",
          (unsigned long)GetLastError());

    /* Step 5: reallocate a fresh AWE region at the SAME address a1 and write a canary at a2+8K */
    BYTE *a2 = (BYTE *)VirtualAlloc(a1, 65536,
                                    MEM_RESERVE | MEM_COMMIT | MEM_PHYSICAL | MEM_LARGE_PAGES,
                                    PAGE_READWRITE);
    CHECK(a2 == a1, "H12K-9: VirtualAlloc(a1) re-alloc got %p want %p err=%lu",
          (void *)a2, (void *)a1, (unsigned long)GetLastError());
    if (a2) {
        *(volatile DWORD *)(a2 + 8192) = 0x11223344u;
        /* Step 6: free the old pfn. If v2p[a1+8K] leaked from a1, NtFreeUserPhysicalPages unmaps a2+8K to PROT_NONE! */
        ULONG_PTR fcnt = 1;
        CHECK(pFree(GetCurrentProcess(), &fcnt, &pfn) && fcnt == 1,
              "H12K-9: FreeUserPhysicalPages failed err=%lu", (unsigned long)GetLastError());

        /* Probe a2+8K under VEH: must NOT fault and must still hold 0x11223344 */
        g_veh_hit = 0; g_veh_code = 0; g_veh_target = a2 + 8192;
        PVOID vh = AddVectoredExceptionHandler(1, h12k9_veh);
        DWORD got = *(volatile DWORD *)(a2 + 8192);
        RemoveVectoredExceptionHandler(vh);
        g_veh_target = NULL;
        CHECK(!g_veh_hit && got == 0x11223344u,
              "H12K-9: stale AWE v2p entry corrupted a2+8K (faulted=%d code=%#lx got=%#lx)",
              g_veh_hit, (unsigned long)g_veh_code, (unsigned long)got);
        VirtualFree(a2, 0, MEM_RELEASE);
    } else {
        ULONG_PTR fcnt = 1;
        pFree(GetCurrentProcess(), &fcnt, &pfn);
    }
}

/* H12K-12: export directory edge cases */
static void test_h12k12_exports(void)
{
    typedef DWORD (WINAPI *ret_fn)(void);
    BYTE buf[0x3000];
    char path[MAX_PATH];

    /* 12a: ordinal-only DLL (NumberOfNames == 0) with out-of-range AddressOfNames / AddressOfNameOrdinals */
    init_min_pe(buf, sizeof buf);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + 0x80);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x100;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(buf + 0x2000);
    ed->Base = 5;
    ed->NumberOfFunctions = 1;
    ed->NumberOfNames = 0;
    ed->AddressOfFunctions = 0x2040;
    ed->AddressOfNames = 0xDEADBEEFu;
    ed->AddressOfNameOrdinals = 0xDEADBEEFu;
    *(DWORD *)(buf + 0x2040) = 0x1000;

    if (write_temp_file("exp_ordonly", buf, sizeof buf, path, sizeof path)) {
        HMODULE h = LoadLibraryA(path);
        CHECK(h != NULL, "H12K-12a: LoadLibraryA failed err=%lu", (unsigned long)GetLastError());
        if (h) {
            FARPROC p = GetProcAddress(h, MAKEINTRESOURCEA(5));
            CHECK(p == (FARPROC)((BYTE *)h + 0x1000),
                  "H12K-12a: ordinal-only GetProcAddress(#5) got %p want %p", (void *)p, (void *)((BYTE *)h + 0x1000));
            if (p) CHECK(((ret_fn)(void *)p)() == 0x1337u, "H12K-12a: call failed");
            /* Name lookup on ordinal-only DLL must cleanly return NULL */
            CHECK(GetProcAddress(h, "nonexistent") == NULL, "H12K-12a: name lookup should be NULL");
            FreeLibrary(h);
        }
        DeleteFileA(path);
    } else {
        CHECK(0, "H12K-12a: write_temp_file failed");
    }

    /* 12b: oversized DataDirectory[DIR_EXPORT].Size (0xFFFFFFFF) with func RVA (0x1000) < export dir RVA (0x2000) */
    init_min_pe(buf, sizeof buf);
    nt = (IMAGE_NT_HEADERS *)(buf + 0x80);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0xFFFFFFFFu;
    ed = (IMAGE_EXPORT_DIRECTORY *)(buf + 0x2000);
    ed->Base = 1;
    ed->NumberOfFunctions = 1;
    ed->NumberOfNames = 1;
    ed->AddressOfFunctions = 0x2040;
    ed->AddressOfNames = 0x2048;
    ed->AddressOfNameOrdinals = 0x2050;
    *(DWORD *)(buf + 0x2040) = 0x1000;
    *(DWORD *)(buf + 0x2048) = 0x2060;
    *(WORD *)(buf + 0x2050) = 0;
    memcpy(buf + 0x2060, "fn_ok", 6);

    if (write_temp_file("exp_oversz", buf, sizeof buf, path, sizeof path)) {
        HMODULE h = LoadLibraryA(path);
        CHECK(h != NULL, "H12K-12b: LoadLibraryA failed err=%lu", (unsigned long)GetLastError());
        if (h) {
            FARPROC p1 = GetProcAddress(h, "fn_ok");
            FARPROC p2 = GetProcAddress(h, MAKEINTRESOURCEA(1));
            CHECK(p1 == (FARPROC)((BYTE *)h + 0x1000),
                  "H12K-12b: GetProcAddress(fn_ok) misclassified as forwarder? got %p", (void *)p1);
            CHECK(p2 == (FARPROC)((BYTE *)h + 0x1000),
                  "H12K-12b: GetProcAddress(#1) misclassified as forwarder? got %p", (void *)p2);
            if (p1) CHECK(((ret_fn)(void *)p1)() == 0x1337u, "H12K-12b: call failed");
            FreeLibrary(h);
        }
        DeleteFileA(path);
    } else {
        CHECK(0, "H12K-12b: write_temp_file failed");
    }

    /* 12c: wraparound Base = 0xFFFFFFFE, NumberOfFunctions = 4, query ordinal = 1 (1 - 0xFFFFFFFE == 3 < 4) */
    init_min_pe(buf, sizeof buf);
    nt = (IMAGE_NT_HEADERS *)(buf + 0x80);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x100;
    ed = (IMAGE_EXPORT_DIRECTORY *)(buf + 0x2000);
    ed->Base = 0xFFFFFFFEu;
    ed->NumberOfFunctions = 4;
    ed->NumberOfNames = 0;
    ed->AddressOfFunctions = 0x2040;
    for (int i = 0; i < 4; i++) *(DWORD *)(buf + 0x2040 + i * 4) = 0x1000;

    if (write_temp_file("exp_basewrap", buf, sizeof buf, path, sizeof path)) {
        HMODULE h = LoadLibraryA(path);
        CHECK(h != NULL, "H12K-12c: LoadLibraryA failed err=%lu", (unsigned long)GetLastError());
        if (h) {
            SetLastError(0);
            FARPROC p = GetProcAddress(h, MAKEINTRESOURCEA(1));
            CHECK(p == NULL && GetLastError() == ERROR_INVALID_ORDINAL,
                  "H12K-12c: ordinal wraparound resolved %p err=%lu (want NULL/182)",
                  (void *)p, (unsigned long)GetLastError());
            FreeLibrary(h);
        }
        DeleteFileA(path);
    } else {
        CHECK(0, "H12K-12c: write_temp_file failed");
    }
}

/* H12K-19: IsApiSetImplemented probes guest string safely */
static volatile int g_iasi_fault = 0;
static LONG CALLBACK iasi_veh(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    g_iasi_fault = 1;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h12k19_is_apiset_implemented(void)
{
    typedef BOOL (WINAPI *iasi_fn)(const char *);
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = GetModuleHandleA("kernel32.dll");
    iasi_fn pIasi = kb ? (iasi_fn)(void *)GetProcAddress(kb, "IsApiSetImplemented") : NULL;
    CHECK(pIasi != NULL, "H12K-19: IsApiSetImplemented not found");
    if (!pIasi) return;

    CHECK(pIasi("api-ms-win-core-synch-l1-1-0") == TRUE, "H12K-19: valid contract returned FALSE");
    CHECK(pIasi("api-ms-win-core-synch-l1-1-0.dll") == FALSE, "H12K-19: .dll suffix should be FALSE");
    CHECK(pIasi(NULL) == FALSE, "H12K-19: NULL should be FALSE");

    /* Unmapped pointer and unterminated string abutting PAGE_NOACCESS page must return FALSE without faulting */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two != NULL, "H12K-19: VirtualAlloc failed");
    if (!two) return;
    DWORD old = 0;
    CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &old), "H12K-19: VirtualProtect PAGE_NOACCESS failed");
    /* Put "api-ms-win-core" right at the end of page 0 with NO NUL terminator before page 1 */
    const char *tail = "api-ms-win-core-synch";
    size_t tlen = strlen(tail);
    memcpy(two + 4096 - tlen, tail, tlen);

    g_iasi_fault = 0;
    PVOID vh = AddVectoredExceptionHandler(1, iasi_veh);
    BOOL r1 = pIasi((const char *)(uintptr_t)0x1234);
    BOOL r2 = pIasi((const char *)(two + 4096 - tlen));
    RemoveVectoredExceptionHandler(vh);
    VirtualFree(two, 0, MEM_RELEASE);

    CHECK(!g_iasi_fault && r1 == FALSE && r2 == FALSE,
          "H12K-19: bad/unterminated pointer faulted=%d r1=%d r2=%d", g_iasi_fault, r1, r2);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "noexec") == 0) {
        test_h12k1_imgcache("noexec");
        if (g_fail) return 1;
        printf("TEST_H12_W4B_NOEXEC OK\n");
        return 0;
    }

    test_h12k1_imgcache("mapfail");

    char res_path[MAX_PATH] = "";
    HMODULE hRes = load_res_dll(res_path, sizeof res_path);
    CHECK(hRes != NULL, "load_res_dll failed err=%lu", (unsigned long)GetLastError());
    if (hRes) {
        test_h12k5_enum_res_a(hRes);
        test_h12k13_res_snapshot(hRes);
        FreeLibrary(hRes);
    }
    if (res_path[0]) DeleteFileA(res_path);

    test_h12k9_awe_gen();
    test_h12k12_exports();
    test_h12k19_is_apiset_implemented();

    if (g_fail) {
        fprintf(stderr, "TEST_H12_W4B_LDR_VM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H12_W4B_LDR_VM_1440 OK\n");
    return 0;
}
