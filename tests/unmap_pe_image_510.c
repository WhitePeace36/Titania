/* Topic 510: UnmapViewOfFile(Ex)/UnmapViewOfFile2 & NtUnmapViewOfSection(Ex) support for
 * loaded native PE MEM_IMAGE regions (Call of Duty: Black Ops Cold War Arxan/Blizzard
 * self-remapping pattern) + sibling audit (interior addresses, SEC_NO_CHANGE, FreeLibrary
 * safety after unmap/remap, builtin protection, MEM_PRIVATE & VirtualFree rejections). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtCreateSection_t)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtMapViewOfSection_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSectionEx_t)(HANDLE, void *, ULONG);
typedef NTSTATUS (WINAPI *pNtProtectVirtualMemory_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
typedef BOOL (WINAPI *pUnmapViewOfFileEx_t)(void *, ULONG);
typedef BOOL (WINAPI *pUnmapViewOfFile2_t)(HANDLE, void *, ULONG);
typedef int (*dep_value_fn)(void);

#ifndef SEC_NO_CHANGE
#define SEC_NO_CHANGE 0x00400000UL
#endif
#ifndef STATUS_NOT_MAPPED_VIEW
#define STATUS_NOT_MAPPED_VIEW ((NTSTATUS)0xC0000019)
#endif
#ifndef STATUS_INVALID_PAGE_PROTECTION
#define STATUS_INVALID_PAGE_PROTECTION ((NTSTATUS)0xC0000045)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)
#endif

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static pNtCreateSection_t pNtCreateSection;
static pNtMapViewOfSection_t pNtMapViewOfSection;
static pNtUnmapViewOfSection_t pNtUnmapViewOfSection;
static pNtUnmapViewOfSectionEx_t pNtUnmapViewOfSectionEx;
static pNtProtectVirtualMemory_t pNtProtectVirtualMemory;
static pUnmapViewOfFileEx_t pUnmapViewOfFileEx;
static pUnmapViewOfFile2_t pUnmapViewOfFile2;

static BOOL copy_test_dll(const WCHAR *dst_name, WCHAR *out_path, DWORD out_cap)
{
    WCHAR dir[MAX_PATH], src[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, dir, MAX_PATH);
    if (!n || n >= MAX_PATH) return FALSE;
    WCHAR *sl = wcsrchr(dir, L'\\');
    if (!sl) sl = wcsrchr(dir, L'/');
    if (sl) sl[1] = 0;
    else dir[0] = 0;
    _snwprintf(src, MAX_PATH, L"%sunload_dep.dll", dir);
    src[MAX_PATH - 1] = 0;
    WCHAR tmp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp)) return FALSE;
    _snwprintf(out_path, out_cap, L"%s%s", tmp, dst_name);
    out_path[out_cap - 1] = 0;
    return CopyFileW(src, out_path, FALSE);
}

static SIZE_T pe_image_span(HMODULE mod)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    return (SIZE_T)((nt->OptionalHeader.SizeOfImage + 0xFFFu) & ~0xFFFu);
}

static BOOL copy_image_to_section(HANDLE sec, const void *base, SIZE_T img_size)
{
    void *tmp = NULL;
    SIZE_T vsz = img_size;
    NTSTATUS st = pNtMapViewOfSection(sec, GetCurrentProcess(), &tmp, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READWRITE);
    if (st != 0 || !tmp) return FALSE;
    memcpy(tmp, base, img_size);
    NTSTATUS ust = pNtUnmapViewOfSection(GetCurrentProcess(), tmp);
    return ust == 0;
}

/* Test 1: Exact Arxan/Blizzard self-remap via NtUnmapViewOfSection (interior & base) + SEC_NO_CHANGE */
static void test_nt_unmap_and_remap(void)
{
    HANDLE self = GetCurrentProcess();
    WCHAR path[MAX_PATH], fname[64];
    _snwprintf(fname, 64, L"unmap510_t1_%lu.dll", (unsigned long)GetCurrentProcessId());
    CHECK(copy_test_dll(fname, path, MAX_PATH), "copy t1 dll");

    SetEnvironmentVariableA("TT_UNLOAD_DEP", "");
    HMODULE h = LoadLibraryW(path);
    CHECK(h != NULL, "LoadLibraryW t1 gle=%lu", GetLastError());
    if (!h) { DeleteFileW(path); return; }

    BYTE *base = (BYTE *)h;
    SIZE_T img_size = pe_image_span(h);
    CHECK(img_size >= 0x2000, "t1 img_size=%#zx", (size_t)img_size);

    /* Verify initial MEM_IMAGE layout and split a sub-region with VirtualProtect to test multi-region cleanup */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && mbi.AllocationBase == base,
          "t1 initial VirtualQuery state=%#lx type=%#lx ab=%p", mbi.State, mbi.Type, mbi.AllocationBase);
    DWORD oldp = 0;
    CHECK(VirtualProtect(base, 0x1000, PAGE_READWRITE, &oldp), "t1 VirtualProtect header gle=%lu", GetLastError());
    CHECK(VirtualProtect(base, 0x1000, oldp, &oldp), "t1 VirtualProtect restore gle=%lu", GetLastError());

    /* Copy entire PE image into a pagefile-backed RWX section */
    HANDLE sec = NULL;
    LARGE_INTEGER max_sz;
    max_sz.QuadPart = (LONGLONG)img_size;
    NTSTATUS st = pNtCreateSection(&sec, SECTION_ALL_ACCESS, NULL, &max_sz, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == 0 && sec != NULL, "t1 NtCreateSection st=%#lx", (unsigned long)st);
    CHECK(copy_image_to_section(sec, base, img_size), "t1 copy image to section");

    /* Unmap using an INTERIOR address (base + 0x1000) */
    st = pNtUnmapViewOfSection(self, base + 0x1000);
    CHECK(st == 0, "t1 NtUnmapViewOfSection(interior) st=%#lx", (unsigned long)st);

    /* Entire image allocation must now be MEM_FREE */
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_FREE,
          "t1 base MEM_FREE after unmap state=%#lx type=%#lx", mbi.State, mbi.Type);
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base + 0x1000, &mbi, sizeof mbi) && mbi.State == MEM_FREE,
          "t1 interior MEM_FREE after unmap state=%#lx type=%#lx", mbi.State, mbi.Type);

    /* Second unmap must fail with STATUS_NOT_MAPPED_VIEW */
    st = pNtUnmapViewOfSection(self, base);
    CHECK(st == STATUS_NOT_MAPPED_VIEW, "t1 double unmap st=%#lx", (unsigned long)st);

    /* Remap at the EXACT original ImageBase with SEC_NO_CHANGE */
    void *map_base = base;
    SIZE_T view_sz = img_size;
    st = pNtMapViewOfSection(sec, self, &map_base, 0, 0, NULL, &view_sz, 2 /* ViewUnmap */, SEC_NO_CHANGE, PAGE_EXECUTE_READWRITE);
    CHECK(st == 0 && map_base == base && view_sz == img_size,
          "t1 NtMapViewOfSection(SEC_NO_CHANGE) st=%#lx base=%p want=%p sz=%#zx",
          (unsigned long)st, map_base, base, (size_t)view_sz);

    /* Verify VirtualQuery sees MEM_MAPPED at exact base */
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Type == MEM_MAPPED &&
          mbi.AllocationBase == base && mbi.Protect == PAGE_EXECUTE_READWRITE,
          "t1 remapped VirtualQuery state=%#lx type=%#lx prot=%#lx", mbi.State, mbi.Type, mbi.Protect);

    /* PEB->Ldr entry must stay intact: GetModuleHandleW + GetProcAddress + execution work! */
    CHECK(GetModuleHandleW(fname) == h, "t1 GetModuleHandleW after remap got=%p want=%p",
          (void *)GetModuleHandleW(fname), (void *)h);
    dep_value_fn fn = (dep_value_fn)(void *)GetProcAddress(h, "dep_value");
    CHECK(fn != NULL && (BYTE *)(void *)fn >= base && (BYTE *)(void *)fn < base + img_size,
          "t1 GetProcAddress dep_value=%p", (void *)fn);
    if (fn) CHECK(fn() == 7, "t1 dep_value() == 7");

    /* SEC_NO_CHANGE must block both VirtualProtect and NtProtectVirtualMemory */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualProtect(base, 0x1000, PAGE_READWRITE, &oldp) &&
          (GetLastError() == ERROR_INVALID_PARAMETER || GetLastError() == ERROR_ACCESS_DENIED),
          "t1 VirtualProtect on SEC_NO_CHANGE gle=%lu", GetLastError());
    void *pb = base;
    SIZE_T ps = 0x1000;
    ULONG nold = 0;
    st = pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READWRITE, &nold);
    CHECK(st == STATUS_INVALID_PAGE_PROTECTION, "t1 NtProtectVirtualMemory on SEC_NO_CHANGE st=%#lx", (unsigned long)st);

    /* Unmap the SEC_NO_CHANGE view by base address, remap again, then verify FreeLibrary detaches and unmaps cleanly */
    st = pNtUnmapViewOfSection(self, base);
    CHECK(st == 0, "t1 unmap SEC_NO_CHANGE view st=%#lx", (unsigned long)st);
    map_base = base; view_sz = img_size;
    st = pNtMapViewOfSection(sec, self, &map_base, 0, 0, NULL, &view_sz, 2, SEC_NO_CHANGE, PAGE_EXECUTE_READWRITE);
    CHECK(st == 0 && map_base == base, "t1 second remap st=%#lx", (unsigned long)st);

    SetEnvironmentVariableA("TT_UNLOAD_DEP", "");
    CHECK(FreeLibrary(h), "t1 FreeLibrary after remap gle=%lu", GetLastError());
    char envbuf[32] = "";
    GetEnvironmentVariableA("TT_UNLOAD_DEP", envbuf, sizeof envbuf);
    CHECK(strcmp(envbuf, "detached") == 0, "t1 DllMain detach env='%s'", envbuf);
    CHECK(GetModuleHandleW(fname) == NULL, "t1 GetModuleHandleW NULL after FreeLibrary");
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_FREE,
          "t1 MEM_FREE after FreeLibrary state=%#lx", mbi.State);

    CloseHandle(sec);
    DeleteFileW(path);
}

/* Test 2: Same flow via UnmapViewOfFile(base), UnmapViewOfFile(interior), UnmapViewOfFileEx, UnmapViewOfFile2 */
static void test_win32_unmap_and_remap(void)
{
    HANDLE self = GetCurrentProcess();
    WCHAR path_a[MAX_PATH], fname_a[64];
    _snwprintf(fname_a, 64, L"unmap510_t2a_%lu.dll", (unsigned long)GetCurrentProcessId());
    CHECK(copy_test_dll(fname_a, path_a, MAX_PATH), "copy t2a dll");

    HMODULE h = LoadLibraryW(path_a);
    CHECK(h != NULL, "LoadLibraryW t2a gle=%lu", GetLastError());
    if (h) {
        BYTE *base = (BYTE *)h;
        SIZE_T img_size = pe_image_span(h);

        /* Section created with SEC_COMMIT | SEC_NO_CHANGE, mapped via MapViewOfFileEx */
        HANDLE sec = NULL;
        LARGE_INTEGER max_sz;
        max_sz.QuadPart = (LONGLONG)img_size;
        NTSTATUS st = pNtCreateSection(&sec, SECTION_ALL_ACCESS, NULL, &max_sz, PAGE_EXECUTE_READWRITE, SEC_COMMIT | SEC_NO_CHANGE, NULL);
        CHECK(st == 0 && sec != NULL, "t2a NtCreateSection(SEC_NO_CHANGE) st=%#lx", (unsigned long)st);
        CHECK(copy_image_to_section(sec, base, img_size), "t2a copy image");

        /* UnmapViewOfFile on loaded PE base */
        CHECK(UnmapViewOfFile(base), "t2a UnmapViewOfFile(base) gle=%lu", GetLastError());
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_FREE, "t2a MEM_FREE after UnmapViewOfFile");

        /* Remap via MapViewOfFileEx at exact base */
        void *rv = MapViewOfFileEx(sec, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, img_size, base);
        CHECK(rv == base, "t2a MapViewOfFileEx rv=%p want=%p gle=%lu", rv, base, GetLastError());
        dep_value_fn fn = (dep_value_fn)(void *)GetProcAddress(h, "dep_value");
        CHECK(fn && fn() == 7, "t2a dep_value() == 7 after MapViewOfFileEx remap");
        CHECK(GetModuleHandleW(fname_a) == h, "t2a GetModuleHandleW intact");

        /* SEC_NO_CHANGE on section object must be enforced even through MapViewOfFileEx */
        DWORD oldp = 0;
        CHECK(!VirtualProtect(base, 0x1000, PAGE_READWRITE, &oldp), "t2a VirtualProtect blocked on SEC_NO_CHANGE section");

        /* UnmapViewOfFile with interior address on MEM_MAPPED view */
        CHECK(UnmapViewOfFile(base + 0x1000), "t2a UnmapViewOfFile(interior MEM_MAPPED) gle=%lu", GetLastError());
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_FREE, "t2a MEM_FREE after interior unmap");

        /* FreeLibrary after unmap (leaving MEM_FREE) must not crash or double-unmap */
        CHECK(FreeLibrary(h), "t2a FreeLibrary on already-unmapped MEM_FREE DLL gle=%lu", GetLastError());
        CHECK(GetModuleHandleW(fname_a) == NULL, "t2a module unlinked after FreeLibrary");
        CloseHandle(sec);
    }
    DeleteFileW(path_a);

    /* UnmapViewOfFile with interior address directly on a loaded native PE MEM_IMAGE */
    WCHAR path_b[MAX_PATH], fname_b[64];
    _snwprintf(fname_b, 64, L"unmap510_t2b_%lu.dll", (unsigned long)GetCurrentProcessId());
    CHECK(copy_test_dll(fname_b, path_b, MAX_PATH), "copy t2b dll");
    HMODULE hb = LoadLibraryW(path_b);
    CHECK(hb != NULL, "LoadLibraryW t2b");
    if (hb) {
        BYTE *base = (BYTE *)hb;
        if (pUnmapViewOfFileEx) {
            SetLastError(0xdeadbeef);
            CHECK(!pUnmapViewOfFileEx(base, 0x4) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "t2b UnmapViewOfFileEx invalid flag gle=%lu", GetLastError());
            SetLastError(0xdeadbeef);
            CHECK(!pUnmapViewOfFileEx(base, 0x2 /* MEM_PRESERVE_PLACEHOLDER: not in a placeholder */) && GetLastError() == ERROR_INVALID_ADDRESS,
                  "t2b UnmapViewOfFileEx preserve placeholder gle=%lu", GetLastError());
        }
        CHECK(UnmapViewOfFile(base + 0x1000), "t2b UnmapViewOfFile(interior PE image) gle=%lu", GetLastError());
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_FREE, "t2b MEM_FREE after interior UnmapViewOfFile");
        CHECK(FreeLibrary(hb), "t2b FreeLibrary after unmap");
    }
    DeleteFileW(path_b);

    /* UnmapViewOfFile2 with interior address directly on a loaded native PE MEM_IMAGE */
    if (pUnmapViewOfFile2) {
        WCHAR path_c[MAX_PATH], fname_c[64];
        _snwprintf(fname_c, 64, L"unmap510_t2c_%lu.dll", (unsigned long)GetCurrentProcessId());
        CHECK(copy_test_dll(fname_c, path_c, MAX_PATH), "copy t2c dll");
        HMODULE hc = LoadLibraryW(path_c);
        CHECK(hc != NULL, "LoadLibraryW t2c");
        if (hc) {
            BYTE *base = (BYTE *)hc;
            SetLastError(0xdeadbeef);
            CHECK(!pUnmapViewOfFile2(self, base, 0x2) && GetLastError() == ERROR_INVALID_ADDRESS,
                  "t2c UnmapViewOfFile2 preserve placeholder gle=%lu", GetLastError());
            CHECK(pUnmapViewOfFile2(self, base + 0x1000, 0), "t2c UnmapViewOfFile2(interior PE) gle=%lu", GetLastError());
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(base, &mbi, sizeof mbi) && mbi.State == MEM_FREE, "t2c MEM_FREE after UnmapViewOfFile2");
            CHECK(FreeLibrary(hc), "t2c FreeLibrary after unmap");
        }
        DeleteFileW(path_c);
    }
}

/* Test 3: Negative tests (MEM_PRIVATE, VirtualFree on PE image, builtin protection, FreeLibrary vs unrelated VA reuse, SEC_IMAGE interior) */
static void test_negative_and_safety(void)
{
    HANDLE self = GetCurrentProcess();

    /* 3a: MEM_PRIVATE must still fail for both NtUnmapViewOfSection and UnmapViewOfFile (base & interior) */
    BYTE *priv = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(priv != NULL, "t3a VirtualAlloc");
    if (priv) {
        *(DWORD *)priv = 0x12345678u;
        CHECK(pNtUnmapViewOfSection(self, priv) == STATUS_NOT_MAPPED_VIEW, "t3a NtUnmapViewOfSection(MEM_PRIVATE base)");
        CHECK(pNtUnmapViewOfSection(self, priv + 0x1000) == STATUS_NOT_MAPPED_VIEW, "t3a NtUnmapViewOfSection(MEM_PRIVATE interior)");
        SetLastError(0xdeadbeef);
        CHECK(!UnmapViewOfFile(priv) && GetLastError() == ERROR_INVALID_ADDRESS, "t3a UnmapViewOfFile(MEM_PRIVATE base) gle=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!UnmapViewOfFile(priv + 0x1000) && GetLastError() == ERROR_INVALID_ADDRESS, "t3a UnmapViewOfFile(MEM_PRIVATE interior) gle=%lu", GetLastError());
        CHECK(*(DWORD *)priv == 0x12345678u, "t3a MEM_PRIVATE data intact");
        CHECK(VirtualFree(priv, 0, MEM_RELEASE), "t3a VirtualFree");
    }

    /* 3b: Builtin synthetic DLLs (ntdll, kernel32) must NEVER be unmapped */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    CHECK(hnt && hk32, "t3b ntdll/kernel32 handles");
    CHECK(pNtUnmapViewOfSection(self, hnt) == STATUS_NOT_MAPPED_VIEW, "t3b refuse unmap builtin ntdll");
    SetLastError(0xdeadbeef);
    CHECK(!UnmapViewOfFile(hk32) && GetLastError() == ERROR_INVALID_ADDRESS, "t3b refuse unmap builtin kernel32 gle=%lu", GetLastError());
    CHECK(GetModuleHandleA("ntdll.dll") == hnt && GetModuleHandleA("kernel32.dll") == hk32, "t3b builtins intact");

    /* 3c: VirtualFree on a loaded native PE image must still fail; FreeLibrary after unmap + VirtualAlloc reuse must NOT touch MEM_PRIVATE */
    WCHAR path[MAX_PATH], fname[64];
    _snwprintf(fname, 64, L"unmap510_t3_%lu.dll", (unsigned long)GetCurrentProcessId());
    CHECK(copy_test_dll(fname, path, MAX_PATH), "copy t3 dll");
    HMODULE h = LoadLibraryW(path);
    CHECK(h != NULL, "LoadLibraryW t3");
    if (h) {
        BYTE *base = (BYTE *)h;
        SetLastError(0xdeadbeef);
        CHECK(!VirtualFree(base, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER,
              "t3c VirtualFree(PE base, MEM_RELEASE) gle=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!VirtualFree(base + 0x1000, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER,
              "t3c VirtualFree(PE interior, MEM_RELEASE) gle=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!VirtualFree(base, 0x1000, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER,
              "t3c VirtualFree(PE base, MEM_DECOMMIT) gle=%lu", GetLastError());

        /* Still callable after rejected VirtualFree */
        dep_value_fn fn = (dep_value_fn)(void *)GetProcAddress(h, "dep_value");
        CHECK(fn && fn() == 7, "t3c DLL still callable after VirtualFree rejections");

        /* Unmap original PE image, then place an unrelated MEM_PRIVATE allocation at exact base */
        CHECK(pNtUnmapViewOfSection(self, base) == 0, "t3c unmap PE image");
        BYTE *reuse = (BYTE *)VirtualAlloc(base, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(reuse == base, "t3c VirtualAlloc at freed PE base reuse=%p want=%p gle=%lu", reuse, base, GetLastError());
        if (reuse) {
            *(DWORD *)reuse = 0xCAFEBABEu;
            /* FreeLibrary must unlink the module WITHOUT crashing or unmapping the unrelated MEM_PRIVATE block! */
            CHECK(FreeLibrary(h), "t3c FreeLibrary with MEM_PRIVATE at old base");
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof mbi);
            CHECK(VirtualQuery(reuse, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.AllocationBase == reuse,
                  "t3c MEM_PRIVATE intact after FreeLibrary state=%#lx type=%#lx", mbi.State, mbi.Type);
            CHECK(*(DWORD *)reuse == 0xCAFEBABEu, "t3c MEM_PRIVATE contents intact after FreeLibrary");
            CHECK(VirtualFree(reuse, 0, MEM_RELEASE), "t3c cleanup VirtualFree");
        } else {
            FreeLibrary(h);
        }

        /* 3d: SEC_IMAGE view interior unmap + SEC_IMAGE|SEC_NO_CHANGE VirtualAlloc(MEM_COMMIT) block */
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "t3d open dll for SEC_IMAGE");
        if (f != INVALID_HANDLE_VALUE) {
            HANDLE fm = NULL;
            NTSTATUS st = pNtCreateSection(&fm, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE | SEC_NO_CHANGE, f);
            CloseHandle(f);
            CHECK(st == 0 && fm != NULL, "t3d NtCreateSection(SEC_IMAGE|SEC_NO_CHANGE) st=%#lx", (unsigned long)st);
            if (fm) {
                BYTE *iv = (BYTE *)MapViewOfFile(fm, FILE_MAP_READ, 0, 0, 0);
                CHECK(iv != NULL, "t3d MapViewOfFile(SEC_IMAGE|SEC_NO_CHANGE)");
                if (iv) {
                    DWORD oldp = 0;
                    CHECK(!VirtualProtect(iv, 0x1000, PAGE_READWRITE, &oldp), "t3d VirtualProtect blocked on SEC_IMAGE|SEC_NO_CHANGE");
                    SetLastError(0xdeadbeef);
                    /* an image view refuses every commit with ERROR_ACCESS_DENIED (Wine kernel32 virtual.c
                       test_mapping(SEC_IMAGE) "VirtualAlloc should fail" row; 2a7a18c6) */
                    CHECK(VirtualAlloc(iv, 0x1000, MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                          "t3d VirtualAlloc(MEM_COMMIT) blocked on SEC_IMAGE|SEC_NO_CHANGE gle=%lu", GetLastError());
                    CHECK(UnmapViewOfFile(iv + 0x1000), "t3d UnmapViewOfFile(SEC_IMAGE interior) gle=%lu", GetLastError());
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof mbi);
                    CHECK(VirtualQuery(iv, &mbi, sizeof mbi) && mbi.State == MEM_FREE, "t3d SEC_IMAGE MEM_FREE after interior unmap");
                }
                CloseHandle(fm);
            }
        }
    }
    DeleteFileW(path);

    /* 3e: FreeLibrary fault-safety when import-table pages are marked PAGE_NOACCESS */
    {
        WCHAR path_e[MAX_PATH], fname_e[64];
        _snwprintf(fname_e, 64, L"unmap510_t3e_%lu.dll", (unsigned long)GetCurrentProcessId());
        CHECK(copy_test_dll(fname_e, path_e, MAX_PATH), "copy t3e dll");
        HMODULE he = LoadLibraryW(path_e);
        CHECK(he != NULL, "LoadLibraryW t3e");
        if (he) {
            BYTE *b = (BYTE *)he;
            SIZE_T img_size = pe_image_span(he);
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
            DWORD ep_rva = nt->OptionalHeader.AddressOfEntryPoint;
            DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            HANDLE sec = NULL;
            LARGE_INTEGER max_sz;
            max_sz.QuadPart = (LONGLONG)img_size;
            NTSTATUS st = pNtCreateSection(&sec, SECTION_ALL_ACCESS, NULL, &max_sz, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
            CHECK(st == 0 && sec != NULL, "t3e NtCreateSection st=%#lx", (unsigned long)st);
            if (sec) {
                CHECK(copy_image_to_section(sec, b, img_size), "t3e copy image");
                CHECK(pNtUnmapViewOfSection(self, b) == 0, "t3e unmap");
                void *mb = b; SIZE_T vsz = img_size;
                st = pNtMapViewOfSection(sec, self, &mb, 0, 0, NULL, &vsz, 2, 0, PAGE_EXECUTE_READWRITE);
                CHECK(st == 0 && mb == b, "t3e remap st=%#lx", (unsigned long)st);
                if (st == 0 && mb == b) {
                    /* Patch remapped DllMain & TLS callback list to return without touching IAT,
                     * then mark the import-table page PAGE_NOACCESS so unload_module exercises fault-safe import walk. */
                    DWORD tls_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
                    if (tls_rva && tls_rva + sizeof(IMAGE_TLS_DIRECTORY) <= img_size) {
                        IMAGE_TLS_DIRECTORY *td = (IMAGE_TLS_DIRECTORY *)(b + tls_rva);
                        if (td->AddressOfCallBacks >= (ULONG_PTR)b &&
                            td->AddressOfCallBacks + sizeof(ULONG_PTR) <= (ULONG_PTR)(b + img_size))
                            *(ULONG_PTR *)td->AddressOfCallBacks = 0;
                    }
                    if (ep_rva && ep_rva + 8 <= img_size) {
#ifdef _WIN64
                        static const BYTE stub[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
#else
                        static const BYTE stub[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };
#endif
                        memcpy(b + ep_rva, stub, sizeof stub);
                    }
                    DWORD oldp = 0;
                    if (imp_rva && (imp_rva & ~0xFFFu) != (ep_rva & ~0xFFFu)) {
                        CHECK(VirtualProtect(b + (imp_rva & ~0xFFFu), 0x1000, PAGE_NOACCESS, &oldp),
                              "t3e mark import page PAGE_NOACCESS gle=%lu", GetLastError());
                    }
                }
                CloseHandle(sec);
            }
            CHECK(FreeLibrary(he), "t3e FreeLibrary with PAGE_NOACCESS import table must not crash");
            CHECK(GetModuleHandleW(fname_e) == NULL, "t3e module unlinked");
        }
        DeleteFileW(path_e);
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pNtCreateSection = (pNtCreateSection_t)(void *)GetProcAddress(ntdll, "NtCreateSection");
    pNtMapViewOfSection = (pNtMapViewOfSection_t)(void *)GetProcAddress(ntdll, "NtMapViewOfSection");
    pNtUnmapViewOfSection = (pNtUnmapViewOfSection_t)(void *)GetProcAddress(ntdll, "NtUnmapViewOfSection");
    pNtUnmapViewOfSectionEx = (pNtUnmapViewOfSectionEx_t)(void *)GetProcAddress(ntdll, "NtUnmapViewOfSectionEx");
    pNtProtectVirtualMemory = (pNtProtectVirtualMemory_t)(void *)GetProcAddress(ntdll, "NtProtectVirtualMemory");
    pUnmapViewOfFileEx = (pUnmapViewOfFileEx_t)(void *)GetProcAddress(k32, "UnmapViewOfFileEx");
    pUnmapViewOfFile2 = kb ? (pUnmapViewOfFile2_t)(void *)GetProcAddress(kb, "UnmapViewOfFile2") : NULL;
    CHECK(pNtCreateSection && pNtMapViewOfSection && pNtUnmapViewOfSection && pNtUnmapViewOfSectionEx && pNtProtectVirtualMemory,
          "resolved ntdll section/VM APIs");
    if (!pNtCreateSection || !pNtMapViewOfSection || !pNtUnmapViewOfSection || !pNtUnmapViewOfSectionEx || !pNtProtectVirtualMemory)
        return 1;

    test_nt_unmap_and_remap();
    test_win32_unmap_and_remap();
    test_negative_and_safety();

    printf("unmap_pe_image_510: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("UNMAP_PE_IMAGE_510 OK\n");
    return g_fail ? 1 : 0;
}
