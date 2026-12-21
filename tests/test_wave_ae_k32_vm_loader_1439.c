/*
 * Wave AE (1439) regression test:
 *  1. SystemFunction036 / ProcessPrng into untouched .bss / .data PAGE_WRITECOPY buffers (+ PAGE_READONLY/NOACCESS fail)
 *  2. NtMapViewOfSection SEC_IMAGE DYNAMIC_BASE occupied-base in-kernel relocation (STATUS_SUCCESS + ImageBase + .reloc)
 *     vs second simultaneous view (STATUS_IMAGE_NOT_AT_BASE) vs non-DYNAMIC_BASE (STATUS_IMAGE_NOT_AT_BASE unrelocated)
 *  3. NtLoadKey3 extended-parameter handle validation (trust key / event / token) before SeRestorePrivilege (incl. UAC)
 *  4. NtMakePermanentObject privilege check & pseudo-handle STATUS_OBJECT_TYPE_MISMATCH
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Never touched before SystemFunction036 / ProcessPrng so pages stay armed PAGE_WRITECOPY. */
static unsigned char g_cow_bss[8192] __attribute__((aligned(4096)));
static unsigned char g_cow_data[4096] __attribute__((aligned(4096))) = { 0xA5, 0x5A, 0x3C, 0xC3 };

static void test_rng_cow(void)
{
    typedef BOOLEAN (WINAPI *sf036_t)(void *, ULONG);
    typedef BOOL (WINAPI *pprng_t)(BYTE *, SIZE_T);
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE bcp = LoadLibraryA("bcryptprimitives.dll");
    sf036_t pSF036 = adv ? (sf036_t)(void *)GetProcAddress(adv, "SystemFunction036") : NULL;
    pprng_t pPrng = bcp ? (pprng_t)(void *)GetProcAddress(bcp, "ProcessPrng") : NULL;
    CHECK(pSF036 != NULL, "resolved SystemFunction036");
    CHECK(pPrng != NULL, "resolved ProcessPrng");
    if (!pSF036 || !pPrng) return;

    CHECK(pSF036(g_cow_bss, sizeof(g_cow_bss)) == TRUE, "SystemFunction036 into untouched .bss CoW pages");
    int nz0 = 0, nz1 = 0;
    for (int i = 0; i < 4096; i++) if (g_cow_bss[i]) { nz0 = 1; break; }
    for (int i = 4096; i < 8192; i++) if (g_cow_bss[i]) { nz1 = 1; break; }
    CHECK(nz0 && nz1, "SystemFunction036 wrote random data to both .bss pages");

    CHECK(pSF036(g_cow_data, sizeof(g_cow_data)) == TRUE, "SystemFunction036 into untouched .data CoW page");
    int changed = (g_cow_data[0] != 0xA5 || g_cow_data[1] != 0x5A || g_cow_data[2] != 0x3C || g_cow_data[3] != 0xC3);
    CHECK(changed, "SystemFunction036 overwrote .data page");
    CHECK(pPrng(g_cow_data, 64) == TRUE, "bcryptprimitives!ProcessPrng into writable page");

    /* Truly unwritable pages must still fail cleanly with FALSE. */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc for RO/NOACCESS checks");
    if (ro) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");
        CHECK(VirtualProtect(ro + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
        CHECK(pSF036(ro, 64) == FALSE, "SystemFunction036 on PAGE_READONLY returns FALSE");
        CHECK(pPrng(ro, 64) == FALSE, "ProcessPrng on PAGE_READONLY returns FALSE");
        CHECK(pSF036(ro + 4096, 64) == FALSE, "SystemFunction036 on PAGE_NOACCESS returns FALSE");
        CHECK(pSF036(NULL, 16) == FALSE, "SystemFunction036 on NULL returns FALSE");
        CHECK(pSF036(NULL, 0) == TRUE, "SystemFunction036 zero length returns TRUE");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Writable/CoW page crossing into PAGE_READONLY page must fail with FALSE (no infinite retry). */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (pair) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pair + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect second page RO");
        CHECK(pSF036(pair + 4096 - 16, 32) == FALSE, "SystemFunction036 crossing RW->RO returns FALSE");
        VirtualFree(pair, 0, MEM_RELEASE);
    }
}

static void test_sec_image_dynamic_base_case(int dyn_base, int is_dll)
{
    typedef NTSTATUS (WINAPI *map_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *unmap_t)(HANDLE, PVOID);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    map_t pMap = (map_t)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    unmap_t pUnmap = (unmap_t)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pMap && pUnmap, "resolved NtMapViewOfSection/NtUnmapViewOfSection");
    if (!pMap || !pUnmap) return;

    char tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(path, sizeof path, "%swave_ae_%lu_%d_%d.dll", tmp, (unsigned long)GetCurrentProcessId(), dyn_base, is_dll);

    const ULONG_PTR pref_base = (ULONG_PTR)(sizeof(void *) == 8 ? 0x123400000ULL : 0x12340000U);
    const WORD rel_type = sizeof(void *) == 8 ? IMAGE_REL_BASED_DIR64 : IMAGE_REL_BASED_HIGHLOW;
    const DWORD page_sz = 0x1000;
    const DWORD sec_rva = page_sz;
    const DWORD ptr_off = 0x100;
    const DWORD tgt_off = 0x200;
    const DWORD rel_off = 0x400;

    BYTE *buf = (BYTE *)calloc(1, 0x2000);
    CHECK(buf != NULL, "calloc PE buffer");
    if (!buf) return;

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = sizeof(*dos);

    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    nth->Signature = IMAGE_NT_SIGNATURE;
    nth->FileHeader.Machine = sizeof(void *) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    nth->FileHeader.NumberOfSections = 1;
    nth->FileHeader.SizeOfOptionalHeader = sizeof(nth->OptionalHeader);
    nth->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | (is_dll ? IMAGE_FILE_DLL : 0);
    nth->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nth->OptionalHeader.ImageBase = pref_base;
    nth->OptionalHeader.SectionAlignment = page_sz;
    nth->OptionalHeader.FileAlignment = 0x200;
    nth->OptionalHeader.MajorOperatingSystemVersion = 6;
    nth->OptionalHeader.MajorSubsystemVersion = 6;
    nth->OptionalHeader.SizeOfImage = sec_rva + page_sz;
    nth->OptionalHeader.SizeOfHeaders = 0x200;
    nth->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nth->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_NX_COMPAT |
                                             (dyn_base ? IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE : 0);
    nth->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    struct { DWORD page, size; WORD e[2]; } blk = { sec_rva, 12, { (WORD)((rel_type << 12) | ptr_off), 0 } };
    nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = sec_rva + rel_off;
    nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = sizeof(blk);

    IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nth);
    memcpy(sh->Name, ".data", 5);
    sh->Misc.VirtualSize = page_sz;
    sh->VirtualAddress = sec_rva;
    sh->SizeOfRawData = page_sz;
    sh->PointerToRawData = 0x200;
    sh->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    ULONG_PTR raw_ptr = pref_base + sec_rva + tgt_off;
    memcpy(buf + 0x200 + ptr_off, &raw_ptr, sizeof(raw_ptr));
    memcpy(buf + 0x200 + rel_off, &blk, sizeof(blk));

    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp PE %s", path);
    DWORD wr = 0;
    CHECK(WriteFile(hf, buf, 0x200 + page_sz, &wr, NULL) && wr == 0x200 + page_sz, "write temp PE");
    CloseHandle(hf);
    free(buf);

    hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "reopen temp PE");
    HANDLE sec = CreateFileMappingA(hf, NULL, SEC_IMAGE | PAGE_READONLY, 0, 0, NULL);
    CloseHandle(hf);
    CHECK(sec != NULL, "CreateFileMappingA(SEC_IMAGE) dyn=%d dll=%d", dyn_base, is_dll);

    /* Occupy preferred ImageBase so mapping must relocate. */
    void *blocker = VirtualAlloc((void *)pref_base, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *mod = NULL;
    SIZE_T sz = 0;
    LARGE_INTEGER off;
    off.QuadPart = 0;
    NTSTATUS st = pMap(sec, GetCurrentProcess(), &mod, 0, 0, &off, &sz, 1, 0, PAGE_READONLY);
    NTSTATUS want_st = dyn_base ? (NTSTATUS)0 : (NTSTATUS)0x40000003u;
    CHECK(st == want_st, "dyn=%d dll=%d NtMapViewOfSection st=0x%08lx want=0x%08lx",
          dyn_base, is_dll, (unsigned long)st, (unsigned long)want_st);
    CHECK(mod != NULL && (ULONG_PTR)mod != pref_base, "dyn=%d dll=%d mapped away from pref_base (mod=%p)", dyn_base, is_dll, mod);

    if (mod) {
        const IMAGE_DOS_HEADER *mdos = (const IMAGE_DOS_HEADER *)mod;
        const IMAGE_NT_HEADERS *mnt = (const IMAGE_NT_HEADERS *)((const BYTE *)mod + mdos->e_lfanew);
        ULONG_PTR got_ptr = 0;
        memcpy(&got_ptr, (const BYTE *)mod + sec_rva + ptr_off, sizeof(got_ptr));
        if (dyn_base) {
            CHECK((ULONG_PTR)mnt->OptionalHeader.ImageBase == (ULONG_PTR)mod,
                  "dyn=%d dll=%d ImageBase updated to mod (%p vs %p)", dyn_base, is_dll,
                  (void *)(ULONG_PTR)mnt->OptionalHeader.ImageBase, mod);
            CHECK(got_ptr == (ULONG_PTR)mod + sec_rva + tgt_off,
                  "dyn=%d dll=%d .reloc applied (got=%p want=%p)", dyn_base, is_dll,
                  (void *)got_ptr, (void *)((ULONG_PTR)mod + sec_rva + tgt_off));

            /* Second simultaneous view of the same DYNAMIC_BASE section collides with view 1 -> STATUS_IMAGE_NOT_AT_BASE */
            void *mod2 = NULL;
            SIZE_T sz2 = 0;
            NTSTATUS st2 = pMap(sec, GetCurrentProcess(), &mod2, 0, 0, &off, &sz2, 1, 0, PAGE_READONLY);
            CHECK(st2 == (NTSTATUS)0x40000003u, "second simultaneous DYNAMIC_BASE view returns STATUS_IMAGE_NOT_AT_BASE (got 0x%08lx)", (unsigned long)st2);
            CHECK(mod2 != NULL && mod2 != mod, "second view at distinct address");
            if (mod2) {
                const IMAGE_NT_HEADERS *mnt2 = (const IMAGE_NT_HEADERS *)((const BYTE *)mod2 + ((const IMAGE_DOS_HEADER *)mod2)->e_lfanew);
                ULONG_PTR got_ptr2 = 0;
                memcpy(&got_ptr2, (const BYTE *)mod2 + sec_rva + ptr_off, sizeof(got_ptr2));
                CHECK((ULONG_PTR)mnt2->OptionalHeader.ImageBase == (ULONG_PTR)mod, "second view keeps section prototype ImageBase");
                CHECK(got_ptr2 == (ULONG_PTR)mod + sec_rva + tgt_off, "second view keeps section prototype relocs");
                CHECK(pUnmap(GetCurrentProcess(), mod2) == 0, "unmap second view");
            }
        } else {
            CHECK((ULONG_PTR)mnt->OptionalHeader.ImageBase == pref_base,
                  "non-DYNAMIC_BASE ImageBase untouched");
            CHECK(got_ptr == raw_ptr,
                  "non-DYNAMIC_BASE .reloc NOT applied (got=%p want=%p)", (void *)got_ptr, (void *)raw_ptr);
        }
        CHECK(pUnmap(GetCurrentProcess(), mod) == 0, "unmap view");
    }

    if (sec) CloseHandle(sec);
    if (blocker) VirtualFree(blocker, 0, MEM_RELEASE);
    DeleteFileA(path);
}

/* Review follow-up: self-overlapping .reloc rejected atomically (earlier target + ImageBase untouched)
 * AND sec_reloc_base rolled back so a subsequent map after freeing pref_base lands at pref_base (STATUS_SUCCESS). */
static void test_sec_image_invalid_reloc_rollback(void)
{
    typedef NTSTATUS (WINAPI *map_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *unmap_t)(HANDLE, PVOID);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    map_t pMap = (map_t)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    unmap_t pUnmap = (unmap_t)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pMap && pUnmap, "resolved NtMapViewOfSection/NtUnmapViewOfSection");
    if (!pMap || !pUnmap) return;

    char tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(path, sizeof path, "%swave_ae_badreloc_%lu.dll", tmp, (unsigned long)GetCurrentProcessId());

    const ULONG_PTR pref_base = (ULONG_PTR)(sizeof(void *) == 8 ? 0x123500000ULL : 0x12350000U);
    const WORD rel_type = sizeof(void *) == 8 ? IMAGE_REL_BASED_DIR64 : IMAGE_REL_BASED_HIGHLOW;
    const DWORD page_sz = 0x1000;
    const DWORD sec_rva = page_sz;
    const DWORD ptr_off = 0x100;
    const DWORD tgt_off = 0x200;
    const DWORD rel_off = 0x400;

    BYTE *buf = (BYTE *)calloc(1, 0x2000);
    CHECK(buf != NULL, "calloc bad-reloc PE buffer");
    if (!buf) return;

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = sizeof(*dos);

    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    nth->Signature = IMAGE_NT_SIGNATURE;
    nth->FileHeader.Machine = sizeof(void *) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    nth->FileHeader.NumberOfSections = 1;
    nth->FileHeader.SizeOfOptionalHeader = sizeof(nth->OptionalHeader);
    nth->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nth->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nth->OptionalHeader.ImageBase = pref_base;
    nth->OptionalHeader.SectionAlignment = page_sz;
    nth->OptionalHeader.FileAlignment = 0x200;
    nth->OptionalHeader.MajorOperatingSystemVersion = 6;
    nth->OptionalHeader.MajorSubsystemVersion = 6;
    nth->OptionalHeader.SizeOfImage = sec_rva + page_sz;
    nth->OptionalHeader.SizeOfHeaders = 0x200;
    nth->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nth->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_NX_COMPAT | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    nth->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    /* Entry 0 targets ptr_off (valid); Entry 1 targets rel_off (self-overlapping inside .reloc!). */
    struct { DWORD page, size; WORD e[2]; } blk = {
        sec_rva, 12,
        { (WORD)((rel_type << 12) | ptr_off), (WORD)((rel_type << 12) | rel_off) }
    };
    nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = sec_rva + rel_off;
    nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = sizeof(blk);

    IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nth);
    memcpy(sh->Name, ".data", 5);
    sh->Misc.VirtualSize = page_sz;
    sh->VirtualAddress = sec_rva;
    sh->SizeOfRawData = page_sz;
    sh->PointerToRawData = 0x200;
    sh->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    ULONG_PTR raw_ptr = pref_base + sec_rva + tgt_off;
    memcpy(buf + 0x200 + ptr_off, &raw_ptr, sizeof(raw_ptr));
    memcpy(buf + 0x200 + rel_off, &blk, sizeof(blk));

    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create bad-reloc PE");
    DWORD wr = 0;
    CHECK(WriteFile(hf, buf, 0x200 + page_sz, &wr, NULL) && wr == 0x200 + page_sz, "write bad-reloc PE");
    CloseHandle(hf);
    free(buf);

    hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE sec = CreateFileMappingA(hf, NULL, SEC_IMAGE | PAGE_READONLY, 0, 0, NULL);
    CloseHandle(hf);
    CHECK(sec != NULL, "CreateFileMappingA bad-reloc SEC_IMAGE");

    void *blocker = VirtualAlloc((void *)pref_base, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blocker == (void *)pref_base, "occupy pref_base %p", (void *)pref_base);

    void *mod = NULL;
    SIZE_T sz = 0;
    LARGE_INTEGER off;
    off.QuadPart = 0;
    NTSTATUS st = pMap(sec, GetCurrentProcess(), &mod, 0, 0, &off, &sz, 1, 0, PAGE_READONLY);
    CHECK(st == (NTSTATUS)0x40000003u, "self-overlapping .reloc -> STATUS_IMAGE_NOT_AT_BASE (got 0x%08lx)", (unsigned long)st);
    CHECK(mod != NULL && (ULONG_PTR)mod != pref_base, "bad-reloc view mapped away from pref_base");
    if (mod) {
        const IMAGE_NT_HEADERS *mnt = (const IMAGE_NT_HEADERS *)((const BYTE *)mod + ((const IMAGE_DOS_HEADER *)mod)->e_lfanew);
        ULONG_PTR got_ptr = 0;
        memcpy(&got_ptr, (const BYTE *)mod + sec_rva + ptr_off, sizeof(got_ptr));
        CHECK((ULONG_PTR)mnt->OptionalHeader.ImageBase == pref_base, "self-overlapping .reloc leaves ImageBase untouched");
        CHECK(got_ptr == raw_ptr, "self-overlapping .reloc leaves earlier target untouched (got=%p want=%p)", (void *)got_ptr, (void *)raw_ptr);
        CHECK(pUnmap(GetCurrentProcess(), mod) == 0, "unmap bad-reloc view 1");
    }

    if (blocker) VirtualFree(blocker, 0, MEM_RELEASE);

    /* Second map after releasing blocker must land at pref_base with STATUS_SUCCESS (sec_reloc_base rolled back). */
    void *mod2 = NULL;
    SIZE_T sz2 = 0;
    NTSTATUS st2 = pMap(sec, GetCurrentProcess(), &mod2, 0, 0, &off, &sz2, 1, 0, PAGE_READONLY);
    CHECK(st2 == 0, "second map after failed reloc rollback -> STATUS_SUCCESS (got 0x%08lx)", (unsigned long)st2);
    CHECK((ULONG_PTR)mod2 == pref_base, "second map lands at preferred ImageBase (%p vs %p)", mod2, (void *)pref_base);
    if (mod2) CHECK(pUnmap(GetCurrentProcess(), mod2) == 0, "unmap bad-reloc view 2");

    if (sec) CloseHandle(sec);
    DeleteFileA(path);
}

typedef struct {
    ULONG64 Type;
    HANDLE  Handle;
#ifndef _WIN64
    ULONG   Pad;
#endif
} CM_EXT_PARAM_AE;

static void test_ntloadkey3_and_permanent(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *loadkey3_t)(OBJECT_ATTRIBUTES *, OBJECT_ATTRIBUTES *, ULONG, CM_EXT_PARAM_AE *, ULONG, ACCESS_MASK, HANDLE *, void *);
    typedef NTSTATUS (WINAPI *cdir_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (WINAPI *mperm_t)(HANDLE);
    loadkey3_t pL3 = (loadkey3_t)(void *)GetProcAddress(nt, "NtLoadKey3");
    cdir_t pCDir = (cdir_t)(void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    mperm_t pMakePerm = (mperm_t)(void *)GetProcAddress(nt, "NtMakePermanentObject");
    CHECK(pL3 && pCDir && pMakePerm, "resolved NtLoadKey3 / NtCreateDirectoryObject / NtMakePermanentObject");
    if (!pL3 || !pCDir || !pMakePerm) return;

    WCHAR tgt_s[] = L"\\Registry\\Machine\\WaveAEHive";
    WCHAR src_s[] = L"\\??\\C:\\wave_ae_nonexistent.hiv";
    UNICODE_STRING us_tgt = { (USHORT)(wcslen(tgt_s) * 2), (USHORT)(wcslen(tgt_s) * 2 + 2), tgt_s };
    UNICODE_STRING us_src = { (USHORT)(wcslen(src_s) * 2), (USHORT)(wcslen(src_s) * 2 + 2), src_s };
    OBJECT_ATTRIBUTES oa_tgt, oa_src;
    InitializeObjectAttributes(&oa_tgt, &us_tgt, OBJ_CASE_INSENSITIVE, NULL, NULL);
    InitializeObjectAttributes(&oa_src, &us_src, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    HANDLE root = NULL;
    CM_EXT_PARAM_AE ext[2];

    /* Trust key pseudo-handle must return STATUS_OBJECT_TYPE_MISMATCH even under TITANIA_UAC=1 */
    memset(ext, 0, sizeof ext);
    ext[0].Type = 2; ext[0].Handle = ev;
    ext[1].Type = 1; ext[1].Handle = (HANDLE)(LONG_PTR)-1;
    NTSTATUS st = pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL);
    CHECK(st == (NTSTATUS)0xC0000024u, "NtLoadKey3 trust pseudo-handle -> STATUS_OBJECT_TYPE_MISMATCH (got 0x%08lx)", (unsigned long)st);

    /* Event pseudo-handle must also return STATUS_OBJECT_TYPE_MISMATCH before privilege check */
    memset(ext, 0, sizeof ext);
    ext[0].Type = 2; ext[0].Handle = (HANDLE)(LONG_PTR)-1;
    st = pL3(&oa_tgt, &oa_src, 0, ext, 1, KEY_READ, &root, NULL);
    CHECK(st == (NTSTATUS)0xC0000024u, "NtLoadKey3 event pseudo-handle -> STATUS_OBJECT_TYPE_MISMATCH (got 0x%08lx)", (unsigned long)st);

    /* Token wrong type / thread token (-5) */
    memset(ext, 0, sizeof ext);
    ext[0].Type = 2; ext[0].Handle = ev;
    ext[1].Type = 3; ext[1].Handle = ev;
    st = pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL);
    CHECK(st == (NTSTATUS)0xC0000024u, "NtLoadKey3 non-token -> STATUS_OBJECT_TYPE_MISMATCH (got 0x%08lx)", (unsigned long)st);

    ext[1].Handle = (HANDLE)(LONG_PTR)-5;
    st = pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL);
    CHECK(st == (NTSTATUS)0xC000007Cu, "NtLoadKey3 -5 thread token -> STATUS_NO_TOKEN (got 0x%08lx)", (unsigned long)st);

    /* Structural validation (bad Type) still precedes handle checks */
    memset(ext, 0, sizeof ext);
    ext[0].Type = 1; ext[0].Handle = (HANDLE)(LONG_PTR)-1;
    ext[1].Type = 4; ext[1].Handle = NULL;
    st = pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL);
    CHECK(st == (NTSTATUS)0xC000000Du, "NtLoadKey3 bad type wins before handle checks (got 0x%08lx)", (unsigned long)st);

    CloseHandle(ev);

    /* NtMakePermanentObject pseudo-handle & privilege parity */
    CHECK(pMakePerm((HANDLE)(LONG_PTR)-1) == (NTSTATUS)0xC0000024u, "NtMakePermanentObject(-1) -> STATUS_OBJECT_TYPE_MISMATCH");
    WCHAR dname[64];
    swprintf(dname, 64, L"\\WaveAEDir_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING dus = { (USHORT)(wcslen(dname) * 2), (USHORT)(wcslen(dname) * 2 + 2), dname };
    OBJECT_ATTRIBUTES doa;
    InitializeObjectAttributes(&doa, &dus, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE hdir = NULL;
    CHECK(pCDir(&hdir, 0xF000F, &doa) == 0 && hdir != NULL, "NtCreateDirectoryObject");
    if (hdir) {
        CHECK(pMakePerm(hdir) == (NTSTATUS)0xC0000061u, "NtMakePermanentObject requires SeCreatePermanentPrivilege");
        CloseHandle(hdir);
    }
}

int main(void)
{
    test_rng_cow();
    test_sec_image_dynamic_base_case(1, 1);
    test_sec_image_dynamic_base_case(1, 0);
    test_sec_image_dynamic_base_case(0, 1);
    test_sec_image_invalid_reloc_rollback();
    test_ntloadkey3_and_permanent();
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_AE_K32_VM_LOADER_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AE_K32_VM_LOADER_1439 OK\n");
    return 0;
}
