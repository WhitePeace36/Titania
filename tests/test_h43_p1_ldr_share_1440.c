/* Regression tests for Bug Hunt 43 P1/P2 in loader_api, loader_image, loader_builtin, share:
 * - H43-PLU-03: load_datafile safe PE peek under tt_loader_lock & off-lock search,
 *               module_handle_ex_slow/chained tt_poke fail + refcount rollback,
 *               ResolveDelayLoadedAPI fault-safe thunk/slot handling,
 *               EnumResourceLanguagesW callback PAGE_NOACCESS mid-enumeration
 * - H43-PLU-10: share.cpp e->tags >= 16 O(1) index & doc/lnk prefix scan
 * - H43-PLU-11: tt::KeepErrno preservation across loader_api, loader_image, loader_builtin, share
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD attrs;
    DWORD dll_name;
    DWORD module_handle;
    DWORD iat;
    DWORD int_;
    DWORD bound_iat;
    DWORD unload_iat;
    DWORD timestamp;
} DELAY_DESC;

typedef void *(WINAPI *resolve_delay_fn)(void *, const DELAY_DESC *, void *, void *, void **, ULONG);

/* 1. H43-PLU-03: EnumResourceLanguagesW callback protects resource page PAGE_NOACCESS mid-enum */
static int g_lang_cb_count = 0;
static void *g_rsrc_page_to_protect = NULL;

static BOOL CALLBACK enum_lang_noaccess_cb(HMODULE h, LPCWSTR type, LPCWSTR name, WORD lang, LONG_PTR lp)
{
    (void)h; (void)type; (void)name; (void)lp;
    g_lang_cb_count++;
    if (g_lang_cb_count == 1 && g_rsrc_page_to_protect) {
        DWORD old = 0;
        VirtualProtect(g_rsrc_page_to_protect, 0x1000, PAGE_NOACCESS, &old);
    }
    return TRUE;
}

static void test_enum_langs_toctou(void)
{
    /* Build a minimal in-memory PE with 2 pages: [0x0000..0x0FFF] headers, [0x1000..0x1FFF] .rsrc */
    uint8_t *img = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(img != NULL, "VirtualAlloc PE failed");
    if (!img) return;
    memset(img, 0, 0x2000);

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x400;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".rsrc", 5);
    sec->Misc.VirtualSize = 0x1000;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x400;
    sec->PointerToRawData = 0x400;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    /* Resource tree at RVA 0x1000:
     *   0x000: Type dir (1 id entry: type 10 -> dir at 0x040)
     *   0x040: Name dir (1 id entry: name 1  -> dir at 0x080)
     *   0x080: Lang dir (2 id entries: 0x0409 -> data 0x100, 0x0407 -> data 0x110)
     */
    uint8_t *r = img + 0x1000;
    IMAGE_RESOURCE_DIRECTORY *d_type = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x000);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e_type = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d_type + 1);
    d_type->NumberOfIdEntries = 1;
    e_type[0].Id = 10;
    e_type[0].OffsetToData = 0x80000000u | 0x040u;

    IMAGE_RESOURCE_DIRECTORY *d_name = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x040);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e_name = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d_name + 1);
    d_name->NumberOfIdEntries = 1;
    e_name[0].Id = 1;
    e_name[0].OffsetToData = 0x80000000u | 0x080u;

    IMAGE_RESOURCE_DIRECTORY *d_lang = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x080);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e_lang = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d_lang + 1);
    d_lang->NumberOfIdEntries = 2;
    e_lang[0].Id = 0x0409;
    e_lang[0].OffsetToData = 0x100;
    e_lang[1].Id = 0x0407;
    e_lang[1].OffsetToData = 0x110;

    IMAGE_RESOURCE_DATA_ENTRY *de0 = (IMAGE_RESOURCE_DATA_ENTRY *)(r + 0x100);
    de0->OffsetToData = 0x1200; de0->Size = 4;
    IMAGE_RESOURCE_DATA_ENTRY *de1 = (IMAGE_RESOURCE_DATA_ENTRY *)(r + 0x110);
    de1->OffsetToData = 0x1204; de1->Size = 4;

    g_lang_cb_count = 0;
    g_rsrc_page_to_protect = img + 0x1000;
    SetLastError(0);
    BOOL ok = EnumResourceLanguagesW((HMODULE)img, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(1), enum_lang_noaccess_cb, 0);
    DWORD err = GetLastError();
    CHECK(!ok, "EnumResourceLanguagesW should fail after PAGE_NOACCESS");
    CHECK(err == ERROR_NOACCESS, "EnumResourceLanguagesW err=%lu want ERROR_NOACCESS", err);
    CHECK(g_lang_cb_count == 1, "EnumResourceLanguagesW cb_count=%d want 1", g_lang_cb_count);

    DWORD old = 0;
    VirtualProtect(img + 0x1000, 0x1000, PAGE_READWRITE, &old);
    VirtualFree(img, 0, MEM_RELEASE);
}

/* 2. H43-PLU-03: GetModuleHandleExA/W RO out pointer and NOACCESS name */
static void test_gmhex_faults(void)
{
    void *ro = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc ro/na failed");
    if (!ro || !na) return;
    DWORD old = 0;
    CHECK(VirtualProtect(ro, 0x1000, PAGE_READONLY, &old), "VirtualProtect RO failed");

    SetLastError(0);
    CHECK(!GetModuleHandleExA(0, "kernel32.dll", (HMODULE *)ro) && GetLastError() == ERROR_NOACCESS,
          "GMHExA(0, RO out) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetModuleHandleExW(0, L"kernel32.dll", (HMODULE *)ro) && GetLastError() == ERROR_NOACCESS,
          "GMHExW(0, RO out) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN, "kernel32.dll", (HMODULE *)ro) && GetLastError() == ERROR_NOACCESS,
          "GMHExA(PIN, RO out) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)&GetModuleHandleExA, (HMODULE *)ro) && GetLastError() == ERROR_NOACCESS,
          "GMHExA(FROM_ADDRESS, RO out) err=%lu", GetLastError());

    HMODULE h = (HMODULE)(uintptr_t)0x1234;
    SetLastError(0);
    CHECK(!GetModuleHandleExA(0, (LPCSTR)na, &h) && GetLastError() == ERROR_NOACCESS && h == NULL,
          "GMHExA(NA name) err=%lu h=%p", GetLastError(), (void *)h);
    h = (HMODULE)(uintptr_t)0x1234;
    SetLastError(0);
    CHECK(!GetModuleHandleExW(0, (LPCWSTR)na, &h) && GetLastError() == ERROR_NOACCESS && h == NULL,
          "GMHExW(NA name) err=%lu h=%p", GetLastError(), (void *)h);

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* 3. H43-PLU-03: load_datafile with builtin header PAGE_NOACCESS + off-lock search + KeepErrno */
static void test_load_datafile_safe_and_dirs(void)
{
    /* Protect a loaded builtin's PE header page NOACCESS briefly and call LOAD_LIBRARY_AS_DATAFILE */
    HMODULE hver = LoadLibraryA("version.dll");
    CHECK(hver != NULL, "LoadLibraryA(version.dll) failed");
    if (hver) {
        DWORD old = 0;
        if (VirtualProtect((void *)hver, 0x1000, PAGE_NOACCESS, &old)) {
            errno = 123;
            HMODULE df = LoadLibraryExA("version.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
            CHECK(errno == 123, "load_datafile clobbered errno=%d", errno);
            DWORD old2 = 0;
            VirtualProtect((void *)hver, 0x1000, old, &old2);
            if (df) FreeLibrary(df);
        }
        FreeLibrary(hver);
    }

    /* Off-lock search in SetDllDirectory / AddDllDirectory for LOAD_LIBRARY_AS_DATAFILE */
    char tmpdir[MAX_PATH], subdir[MAX_PATH], dst[MAX_PATH], self[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmpdir, tmpdir) > 0, "GetTempPathA failed");
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) > 0, "GetModuleFileNameA failed");
    snprintf(subdir, sizeof subdir, "%sh43_df_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(subdir, NULL);
    snprintf(dst, sizeof dst, "%s\\h43_probe_df.dll", subdir);
    CHECK(CopyFileA(self, dst, FALSE), "CopyFileA failed err=%lu", GetLastError());

    CHECK(SetDllDirectoryA(subdir), "SetDllDirectoryA failed");
    errno = 123;
    HMODULE df1 = LoadLibraryExA("h43_probe_df", NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(df1 != NULL, "LoadLibraryExA(SetDllDirectory bare) failed err=%lu", GetLastError());
    CHECK(errno == 123, "LoadLibraryExA(SetDllDirectory) clobbered errno=%d", errno);
    if (df1) FreeLibrary(df1);
    SetDllDirectoryA(NULL);

    /* SetDllDirectoryA("") must suppress CWD search for bare datafile, while SetDllDirectoryA(NULL) restores it */
    char old_cwd[MAX_PATH];
    if (GetCurrentDirectoryA(sizeof old_cwd, old_cwd) > 0 && SetCurrentDirectoryA(subdir)) {
        CHECK(SetDllDirectoryA(""), "SetDllDirectoryA(\"\") failed");
        errno = 123;
        HMODULE df_empty = LoadLibraryExA("h43_probe_df.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(df_empty == NULL, "LoadLibraryExA(CWD bare with SetDllDirectory(\"\")) should fail");
        CHECK(errno == 123, "LoadLibraryExA(SetDllDirectory(\"\")) clobbered errno=%d", errno);
        if (df_empty) FreeLibrary(df_empty);

        CHECK(SetDllDirectoryA(NULL), "SetDllDirectoryA(NULL) failed");
        errno = 123;
        HMODULE df_cwd = LoadLibraryExA("h43_probe_df.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(df_cwd != NULL, "LoadLibraryExA(CWD bare with SetDllDirectory(NULL)) failed err=%lu", GetLastError());
        CHECK(errno == 123, "LoadLibraryExA(CWD bare) clobbered errno=%d", errno);
        if (df_cwd) FreeLibrary(df_cwd);
        SetCurrentDirectoryA(old_cwd);
    }

    WCHAR wsubdir[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, subdir, -1, wsubdir, MAX_PATH);
    DLL_DIRECTORY_COOKIE cookie = AddDllDirectory(wsubdir);
    CHECK(cookie != NULL, "AddDllDirectory failed err=%lu", GetLastError());
    if (cookie) {
        errno = 123;
        HMODULE df2 = LoadLibraryExA("h43_probe_df.dll", NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_SEARCH_USER_DIRS);
        CHECK(df2 != NULL, "LoadLibraryExA(AddDllDirectory bare) failed err=%lu", GetLastError());
        CHECK(errno == 123, "LoadLibraryExA(AddDllDirectory) clobbered errno=%d", errno);
        if (df2) FreeLibrary(df2);
        RemoveDllDirectory(cookie);
    }

    DeleteFileA(dst);
    RemoveDirectoryA(subdir);
}

/* 4. H43-PLU-03: ResolveDelayLoadedAPI fault-safe thunk/slot handling */
static void test_resolve_delay_loaded(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    resolve_delay_fn fn = (resolve_delay_fn)GetProcAddress(k32, "ResolveDelayLoadedAPI");
    if (!fn) fn = (resolve_delay_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrResolveDelayLoadedAPI");
    CHECK(fn != NULL, "ResolveDelayLoadedAPI not found");
    if (!fn) return;

    uint8_t *blk = (uint8_t *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(blk != NULL, "VirtualAlloc delay block failed");
    if (!blk) return;
    memset(blk, 0, 0x2000);
    blk[0] = 'M'; blk[1] = 'Z';

    /* Layout inside blk:
     *   0x0100: DELAY_DESC
     *   0x0200: dll name "kernel32.dll"
     *   0x0240: IMAGE_IMPORT_BY_NAME { 0, "GetCurrentProcessId" }
     *   0x0300: INT[1] -> RVA 0x0240
     *   0x0400: IAT[1] -> thunk slot
     *   0x1000: module_handle slot on separate page (can be protected PAGE_READONLY)
     */
    strcpy((char *)(blk + 0x200), "kernel32.dll");
    *(WORD *)(blk + 0x240) = 0;
    strcpy((char *)(blk + 0x242), "GetCurrentProcessId");
    *(ULONG_PTR *)(blk + 0x300) = 0x240;

    DELAY_DESC *desc = (DELAY_DESC *)(blk + 0x100);
    desc->attrs = 1;
    desc->dll_name = 0x200;
    desc->module_handle = 0x1000;
    desc->iat = 0x400;
    desc->int_ = 0x300;

    void **thunk = (void **)(blk + 0x400);
    HMODULE *slot = (HMODULE *)(blk + 0x1000);

    /* Case A: slot on PAGE_READONLY page -> rejected cleanly (NULL), no host crash */
    DWORD old = 0;
    CHECK(VirtualProtect(blk + 0x1000, 0x1000, PAGE_READONLY, &old), "VirtualProtect slot RO failed");
    void *r0 = fn(blk, desc, NULL, NULL, thunk, 0);
    CHECK(r0 == NULL, "ResolveDelayLoadedAPI with RO slot should return NULL, got %p", r0);
    VirtualProtect(blk + 0x1000, 0x1000, PAGE_READWRITE, &old);

    /* Case B: writable slot -> resolves kernel32!GetCurrentProcessId and populates slot + thunk */
    void *r1 = fn(blk, desc, NULL, NULL, thunk, 0);
    void *want = (void *)GetProcAddress(k32, "GetCurrentProcessId");
    CHECK(r1 == want && *slot == k32 && *thunk == want,
          "ResolveDelayLoadedAPI valid failed: r1=%p want=%p slot=%p thunk=%p", r1, want, (void *)*slot, *thunk);

    VirtualFree(blk, 0, MEM_RELEASE);
}

/* 5. H43-PLU-10 + H43-PLU-11: share.cpp e->tags >= 16 O(1) index + doc/lnk + KeepErrno */
static void test_share_tags_and_errno(void)
{
    WCHAR tmpdir[MAX_PATH], path1[MAX_PATH], path2[MAX_PATH], path3[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW failed");
    DWORD pid = GetCurrentProcessId();
    swprintf(path1, MAX_PATH, L"%sh43_share_%lu_a.tmp", tmpdir, (unsigned long)pid);
    swprintf(path2, MAX_PATH, L"%sh43_share_%lu_b.tmp", tmpdir, (unsigned long)pid);
    swprintf(path3, MAX_PATH, L"%sh43_share_%lu_c.tmp", tmpdir, (unsigned long)pid);
    DeleteFileW(path1); DeleteFileW(path2); DeleteFileW(path3);

    /* Open 48 simultaneous DELETE_ON_CLOSE handles on the same inode to exercise e->tags >= 16 hash index */
    enum { NH = 48 };
    HANDLE hs[NH];
    for (int i = 0; i < NH; i++) {
        errno = 123;
        hs[i] = CreateFileW(path1, GENERIC_READ | GENERIC_WRITE | DELETE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, i == 0 ? CREATE_ALWAYS : OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hs[i] != INVALID_HANDLE_VALUE, "CreateFileW[%d] failed err=%lu", i, GetLastError());
        CHECK(errno == 123, "CreateFileW[%d] clobbered errno=%d", i, errno);
    }

    /* Hard link exercises tt_share_link + tt_share_two_names + lnk prefix scan */
    CHECK(CreateHardLinkW(path2, path1, NULL), "CreateHardLinkW failed err=%lu", GetLastError());

    /* Map + Unmap exercises tt_share_map + tt_share_unmap KeepErrno */
    DWORD wr = 0;
    WriteFile(hs[0], "hello-h43", 9, &wr, NULL);
    HANDLE fm = CreateFileMappingW(hs[0], NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(fm != NULL, "CreateFileMappingW failed err=%lu", GetLastError());
    if (fm) {
        void *v = MapViewOfFile(fm, FILE_MAP_READ, 0, 0, 0);
        CHECK(v != NULL, "MapViewOfFile failed err=%lu", GetLastError());
        if (v) {
            errno = 123;
            CHECK(UnmapViewOfFile(v) && errno == 123, "UnmapViewOfFile (tt_share_unmap) clobbered errno=%d", errno);
        }
        CloseHandle(fm);
    }

    /* Close handles in scrambled order (middle, front, back) to stress tag_pop swap-and-pop + tag_idx updates */
    for (int i = NH / 2; i < NH; i++) {
        CHECK(CloseHandle(hs[i]), "CloseHandle[%d] failed err=%lu", i, GetLastError());
    }
    for (int i = 0; i < NH / 2; i++) {
        CHECK(CloseHandle(hs[i]), "CloseHandle[%d] failed err=%lu", i, GetLastError());
    }

    /* path1 was DELETE_ON_CLOSE and should now be gone; path2 still exists */
    CHECK(GetFileAttributesW(path1) == INVALID_FILE_ATTRIBUTES, "path1 should be deleted on last close");
    CHECK(GetFileAttributesW(path2) != INVALID_FILE_ATTRIBUTES, "path2 hardlink should still exist");

    /* Rename + Delete + loader_api KeepErrno checks */
    CHECK(MoveFileExW(path2, path3, MOVEFILE_REPLACE_EXISTING), "MoveFileExW failed err=%lu", GetLastError());
    CHECK(DeleteFileW(path3), "DeleteFileW failed err=%lu", GetLastError());

    errno = 123;
    HMODULE miss1 = LoadLibraryExA("nonexistent_h43_1440_df.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(miss1 == NULL && errno == 123, "LoadLibraryExA(missing datafile) clobbered errno=%d", errno);
    errno = 123;
    HMODULE miss3 = GetModuleHandleA("C:\\nonexistent_h43_dir\\nope.dll");
    CHECK(miss3 == NULL && errno == 123, "GetModuleHandleA(missing path) clobbered errno=%d", errno);

    /* Normal file CloseHandle (non-DOC) exercises tt_share_close KeepErrno cleanly */
    HANDLE hplain = CreateFileW(path1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hplain != INVALID_HANDLE_VALUE, "CreateFileW plain failed");
    if (hplain != INVALID_HANDLE_VALUE) {
        errno = 123;
        CHECK(CloseHandle(hplain) && errno == 123, "CloseHandle(plain) clobbered errno=%d", errno);
        DeleteFileW(path1);
    }
}

int main(void)
{
    test_enum_langs_toctou();
    test_gmhex_faults();
    test_load_datafile_safe_and_dirs();
    test_resolve_delay_loaded();
    test_share_tags_and_errno();
    if (g_fail) {
        fprintf(stderr, "TEST_H43_P1_LDR_SHARE_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H43_P1_LDR_SHARE_1440 OK\n");
    return 0;
}
