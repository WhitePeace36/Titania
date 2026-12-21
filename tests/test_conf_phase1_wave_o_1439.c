/*
 * Wave O (1439): Win11 10.0.26100 conformance burn-down for kernel32:loader and wintypes. Pins on x86_64 and i386:
 *   1. An image whose SizeOfHeaders reaches past the end of its file loads (the rest of the headers reads as
 *      zeros), also as LOAD_LIBRARY_AS_IMAGE_RESOURCE (kernel32:loader 1118: upack-style images).
 *   2. LdrLoadDll of a file without a PE signature returns NtCreateSection's status (NOT_MZ, NE_FORMAT, WIN_16,
 *      PROTECT) instead of STATUS_INVALID_IMAGE_FORMAT; LoadLibrary's last error stays ERROR_BAD_EXE_FORMAT
 *      (kernel32:loader 710).
 *   3. x86_64: a PE32 image without code (or IL-only, not 32BITREQUIRED) loads in a 64-bit process, also when
 *      its sections reach past the unrounded SizeOfImage or it has no data directories; one with code or
 *      32BITREQUIRED fails with ERROR_BAD_EXE_FORMAT (kernel32:loader 1437-1462).
 *   4. i386 (WOW64): the DLL search passes over an x86-64 image to the next directory; one found nowhere else
 *      still fails as a bad image (kernel32:loader 710/715). NtCreateSection(SEC_IMAGE) refuses an ARM64 PE32+
 *      image (STATUS_INVALID_IMAGE_FORMAT) and maps an x86-64 one (kernel32:loader 1295).
 *   5. RoResolveNamespace answers C:\Windows\SysNative\WinMetadata in a 32-bit process (wintypes.c:1217).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); g_fails++; } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
static NTSTATUS_ (WINAPI *pLdrLoadDll)(const WCHAR *, ULONG *, const UNICODE_STRING_ *, HMODULE *);
static NTSTATUS_ (WINAPI *pLdrUnloadDll)(HMODULE);
static NTSTATUS_ (WINAPI *pLdrRegisterDllNotification)(ULONG, void (WINAPI *)(ULONG, const void *, void *), void *, void **);
static NTSTATUS_ (WINAPI *pLdrUnregisterDllNotification)(void *);
static NTSTATUS_ (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
static NTSTATUS_ (WINAPI *pRtlGetLastNtStatus)(void);

static char tmpdir[MAX_PATH];

static BOOL put_file(const char *path, const void *p, DWORD n)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, p, n, &wr, NULL) && wr == n;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}

/* a one-section DLL: DOS header, NT headers of the given width at 0x40, the section (VA 0x1000, raw 0x200 at 0x200) */
static DWORD build_pe(BYTE *buf, BOOL pe64, WORD machine, DWORD size_of_code, DWORD entry, DWORD sec_chars, DWORD cor_flags)
{
    memset(buf, 0, 0x400);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x40;
    *(DWORD *)(buf + 0x40) = IMAGE_NT_SIGNATURE;
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(buf + 0x44);
    fh->Machine = machine; fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = pe64 ? sizeof(IMAGE_OPTIONAL_HEADER64) : sizeof(IMAGE_OPTIONAL_HEADER32);
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    IMAGE_DATA_DIRECTORY *dd;
    if (pe64) {
        IMAGE_OPTIONAL_HEADER64 *o = (IMAGE_OPTIONAL_HEADER64 *)(fh + 1);
        o->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC; o->SizeOfCode = size_of_code; o->AddressOfEntryPoint = entry;
        o->ImageBase = 0x180000000ULL; o->SectionAlignment = 0x1000; o->FileAlignment = 0x200;
        o->MajorOperatingSystemVersion = 6; o->MajorSubsystemVersion = 6; o->SizeOfImage = 0x2000; o->SizeOfHeaders = 0x200;
        o->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI; o->DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
        o->SizeOfStackReserve = o->SizeOfHeapReserve = 0x100000; o->SizeOfStackCommit = o->SizeOfHeapCommit = 0x1000;
        o->NumberOfRvaAndSizes = 16; dd = o->DataDirectory;
    } else {
        IMAGE_OPTIONAL_HEADER32 *o = (IMAGE_OPTIONAL_HEADER32 *)(fh + 1);
        o->Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC; o->SizeOfCode = size_of_code; o->AddressOfEntryPoint = entry;
        o->ImageBase = 0x10000000; o->SectionAlignment = 0x1000; o->FileAlignment = 0x200;
        o->MajorOperatingSystemVersion = 6; o->MajorSubsystemVersion = 6; o->SizeOfImage = 0x2000; o->SizeOfHeaders = 0x200;
        o->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI; o->DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
        o->SizeOfStackReserve = o->SizeOfHeapReserve = 0x100000; o->SizeOfStackCommit = o->SizeOfHeapCommit = 0x1000;
        o->NumberOfRvaAndSizes = 16; dd = o->DataDirectory;
    }
    IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER *)((BYTE *)(fh + 1) + fh->SizeOfOptionalHeader);
    memcpy(s->Name, ".text", 5);
    s->Misc.VirtualSize = 0x1000; s->VirtualAddress = 0x1000; s->SizeOfRawData = 0x200; s->PointerToRawData = 0x200;
    s->Characteristics = sec_chars;
    if (cor_flags) {   /* IMAGE_COR20_HEADER at the section's start */
        DWORD *cor = (DWORD *)(buf + 0x200);
        cor[0] = 72; cor[1] = 2 | (5 << 16); cor[4] = cor_flags;
        dd[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress = 0x1000;
        dd[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size = 72;
    } else memcpy(buf + 0x200, "section data", 13);
    return 0x400;
}
static IMAGE_OPTIONAL_HEADER32 *opt32(BYTE *buf) { return (IMAGE_OPTIONAL_HEADER32 *)(buf + 0x40 + 4 + sizeof(IMAGE_FILE_HEADER)); }
static IMAGE_OPTIONAL_HEADER64 *opt64(BYTE *buf) { return (IMAGE_OPTIONAL_HEADER64 *)(buf + 0x40 + 4 + sizeof(IMAGE_FILE_HEADER)); }
#ifdef _WIN64
#define NATIVE_PE64 TRUE
#define NATIVE_MACHINE IMAGE_FILE_MACHINE_AMD64
#else
#define NATIVE_PE64 FALSE
#define NATIVE_MACHINE IMAGE_FILE_MACHINE_I386
#endif

/* 1. SizeOfHeaders past the end of the file */
static void test_headers_past_eof(void)
{
    char path[MAX_PATH];
    BYTE buf[0x400];
    snprintf(path, sizeof path, "%sconf1439o_hdr.dll", tmpdir);
    DWORD n = build_pe(buf, NATIVE_PE64, NATIVE_MACHINE, 0, 0, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, 0);
    if (NATIVE_PE64) { opt64(buf)->SizeOfHeaders = 0x1000; opt64(buf)->SizeOfImage = 0x1f00; }
    else { opt32(buf)->SizeOfHeaders = 0x1000; opt32(buf)->SizeOfImage = 0x1f00; }
    CHECK(put_file(path, buf, n), "write %s", path);
    SetLastError(0xdeadbeef);
    HMODULE hm = LoadLibraryA(path);
    CHECK(hm != NULL, "SizeOfHeaders past EOF: LoadLibrary failed err %lu", GetLastError());
    if (hm) {
        CHECK(!memcmp(hm, buf, 0x100), "headers not mapped");
        CHECK(((BYTE *)hm)[0x800] == 0 && ((BYTE *)hm)[0xfff] == 0, "header bytes past EOF not zero");
        CHECK(!memcmp((BYTE *)hm + 0x1000, "section data", 13), "section data missing");
        FreeLibrary(hm);
    }
    HMODULE hr = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(hr != NULL, "SizeOfHeaders past EOF: IMAGE_RESOURCE failed err %lu", GetLastError());
    if (hr) {
        CHECK(((ULONG_PTR)hr & 3) == 2, "image resource handle %p", hr);
        CHECK(((BYTE *)((ULONG_PTR)hr & ~(ULONG_PTR)3))[0x800] == 0, "resource header bytes past EOF not zero");
        FreeLibrary(hr);
    }
    DeleteFileA(path);
}

/* 2. LdrLoadDll returns the image's NtCreateSection status */
static NTSTATUS_ section_status(const char *path)
{
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL), s = NULL;
    NTSTATUS_ st = pNtCreateSection(&s, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL, PAGE_READONLY, SEC_IMAGE, f);
    if (s) CloseHandle(s);
    CloseHandle(f);
    return st;
}
static void check_bad_image(const char *what, const void *data, DWORD n, NTSTATUS_ want)
{
    char path[MAX_PATH];
    WCHAR wpath[MAX_PATH];
    snprintf(path, sizeof path, "%sconf1439o_bad.dll", tmpdir);
    CHECK(put_file(path, data, n), "write %s", path);
    MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    NTSTATUS_ sec = section_status(path);
    CHECK(sec == want, "%s: NtCreateSection 0x%lx, want 0x%lx", what, (unsigned long)sec, (unsigned long)want);
    UNICODE_STRING_ us = { (USHORT)(wcslen(wpath) * 2), (USHORT)(wcslen(wpath) * 2 + 2), wpath };
    HMODULE m = NULL;
    NTSTATUS_ st = pLdrLoadDll(NULL, NULL, &us, &m);
    CHECK(st == want && !m, "%s: LdrLoadDll 0x%lx (%p), want 0x%lx", what, (unsigned long)st, m, (unsigned long)want);
    SetLastError(0xdeadbeef);
    HMODULE h = LoadLibraryA(path);
    DWORD e = GetLastError();
    CHECK(!h && e == ERROR_BAD_EXE_FORMAT, "%s: LoadLibrary %p err %lu", what, h, e);
    CHECK(pRtlGetLastNtStatus() == want, "%s: last NT status 0x%lx", what, (unsigned long)pRtlGetLastNtStatus());
    DeleteFileA(path);
}
static int g_nested_notif_fired = 0;
static char g_nested_not_mz_path[MAX_PATH];
static void WINAPI nested_dll_notif(ULONG reason, const void *data, void *ctx)
{
    (void)data; (void)ctx;
    if (reason == 1 && !g_nested_notif_fired) {
        g_nested_notif_fired = 1;
        HMODULE bad = LoadLibraryA(g_nested_not_mz_path);
        CHECK(!bad && GetLastError() == ERROR_BAD_EXE_FORMAT, "nested not_mz LoadLibrary: %p err %lu", bad, GetLastError());
    }
}

static void test_ldr_status_isolation(void)
{
    char not_mz[MAX_PATH], dep_path[MAX_PATH], outer_path[MAX_PATH];
    WCHAR wpath[MAX_PATH];
    BYTE f[0x100];
    memset(f, 0, sizeof f); f[0] = 'X'; f[1] = 'Y';
    snprintf(not_mz, sizeof not_mz, "%sconf1439o_notmz_iso.dll", tmpdir);
    CHECK(put_file(not_mz, f, sizeof f), "write %s", not_mz);

    /* Sequential: not_mz sets load_init_status, then LdrLoadDll(L"") must return STATUS_INVALID_PARAMETER (0xC000000D) */
    MultiByteToWideChar(CP_ACP, 0, not_mz, -1, wpath, MAX_PATH);
    UNICODE_STRING_ us_bad = { (USHORT)(wcslen(wpath) * 2), (USHORT)(wcslen(wpath) * 2 + 2), wpath };
    HMODULE m = NULL;
    NTSTATUS_ st = pLdrLoadDll(NULL, NULL, &us_bad, &m);
    CHECK(st == (NTSTATUS_)0xC000012F && !m, "seq not_mz: 0x%lx", (unsigned long)st);
    WCHAR empty[] = L"";
    UNICODE_STRING_ us_empty = { 0, 2, empty };
    m = NULL;
    st = pLdrLoadDll(NULL, NULL, &us_empty, &m);
    CHECK(st == (NTSTATUS_)0xC000000D && !m, "seq LdrLoadDll(L\"\") after not_mz: 0x%lx (want 0xC000000D)", (unsigned long)st);

    /* Nested: outer DLL imports valid dep (fires LdrRegisterDllNotification -> nested LoadLibrary(not_mz))
     * then imports a missing DLL -> outer LdrLoadDll must return STATUS_DLL_NOT_FOUND (0xC0000135), not 0xC000012F. */
    BYTE dep[0x400], outer[0x400];
    DWORD dep_n = build_pe(dep, NATIVE_PE64, NATIVE_MACHINE, 0, 0, IMAGE_SCN_MEM_READ, 0);
    snprintf(dep_path, sizeof dep_path, "%sconf1439o_dep.dll", tmpdir);
    CHECK(put_file(dep_path, dep, dep_n), "write %s", dep_path);

    DWORD outer_n = build_pe(outer, NATIVE_PE64, NATIVE_MACHINE, 0, 0, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, 0);
    /* Build 2 import descriptors in .text (RVA 0x1000 -> file offset 0x200) */
    memset(outer + 0x200, 0, 0x200);
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(outer + 0x200);
    /* Descriptor 0: conf1439o_dep.dll (no thunks needed to trigger DLL load + notification; empty ILT/IAT at +0x80) */
    strcpy((char *)outer + 0x290, "conf1439o_dep.dll");
    imp[0].OriginalFirstThunk = 0x1080;
    imp[0].FirstThunk = 0x1080;
    imp[0].Name = 0x1090;
    /* Descriptor 1: missing DLL */
    strcpy((char *)outer + 0x2C0, "conf1439o_missing_xyz.dll");
    imp[1].OriginalFirstThunk = 0x1080;
    imp[1].FirstThunk = 0x1080;
    imp[1].Name = 0x10C0;
    if (NATIVE_PE64) {
        opt64(outer)->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1000;
        opt64(outer)->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 3 * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    } else {
        opt32(outer)->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1000;
        opt32(outer)->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 3 * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    snprintf(outer_path, sizeof outer_path, "%sconf1439o_outer.dll", tmpdir);
    CHECK(put_file(outer_path, outer, outer_n), "write %s", outer_path);

    CHECK(pLdrRegisterDllNotification && pLdrUnregisterDllNotification, "LdrRegisterDllNotification missing");
    if (pLdrRegisterDllNotification && pLdrUnregisterDllNotification) {
        void *cookie = NULL;
        g_nested_notif_fired = 0;
        snprintf(g_nested_not_mz_path, sizeof g_nested_not_mz_path, "%s", not_mz);
        CHECK(pLdrRegisterDllNotification(0, nested_dll_notif, NULL, &cookie) == 0 && cookie, "LdrRegisterDllNotification failed");
        WCHAR wouter[MAX_PATH], wdir[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, outer_path, -1, wouter, MAX_PATH);
        MultiByteToWideChar(CP_ACP, 0, tmpdir, -1, wdir, MAX_PATH);
        UNICODE_STRING_ us_outer = { (USHORT)(wcslen(wouter) * 2), (USHORT)(wcslen(wouter) * 2 + 2), wouter };
        m = NULL;
        st = pLdrLoadDll(wdir, NULL, &us_outer, &m);
        pLdrUnregisterDllNotification(cookie);
        CHECK(g_nested_notif_fired == 1, "nested LdrRegisterDllNotification callback did not fire");
        CHECK(st == (NTSTATUS_)0xC0000135 && !m, "outer LdrLoadDll clobbered by nested not_mz: 0x%lx (want 0xC0000135)", (unsigned long)st);
    }
    DeleteFileA(outer_path);
    DeleteFileA(dep_path);
    DeleteFileA(not_mz);
}

static void test_ldr_status(void)
{
    BYTE f[0x100];
    memset(f, 0, sizeof f); f[0] = 'X'; f[1] = 'Y';
    check_bad_image("not MZ", f, sizeof f, (NTSTATUS_)0xC000012F);
    memset(f, 0, sizeof f); f[0] = 'M'; f[1] = 'Z'; *(DWORD *)(f + 0x3c) = 0x40; f[0x40] = 'N'; f[0x41] = 'E';
    check_bad_image("NE", f, sizeof f, (NTSTATUS_)0xC000011B);
    f[0x40 + 0x36] = 2;
    check_bad_image("NE exetyp 2", f, sizeof f, (NTSTATUS_)0xC0000131);
    f[0x40 + 0x36] = 5;
    check_bad_image("NE exetyp 5", f, sizeof f, (NTSTATUS_)0xC0000130);
    memset(f + 0x40, 0, 0x40); *(DWORD *)(f + 0x40) = 0xdeadbeef;
    check_bad_image("bad signature", f, sizeof f, (NTSTATUS_)0xC0000130);
    *(DWORD *)(f + 0x3c) = 0x98760000;
    check_bad_image("e_lfanew past EOF", f, sizeof f, (NTSTATUS_)0xC0000130);
    check_bad_image("truncated MZ header", "MZ", 2, (NTSTATUS_)0xC0000130);
    memset(f, 0, sizeof f); f[0] = 'M'; f[1] = 'Z'; *(DWORD *)(f + 0x3c) = 0x40;
    memcpy(f + 0x40, "PE\0\0", 4);
    check_bad_image("truncated PE header", f, 0x50, (NTSTATUS_)0xC000007B);
    /* a PE image of another machine keeps STATUS_INVALID_IMAGE_FORMAT */
    BYTE pe[0x400];
    DWORD n = build_pe(pe, NATIVE_PE64, 0xdead, 0, 0, IMAGE_SCN_MEM_READ, 0);
    char path[MAX_PATH];
    WCHAR wpath[MAX_PATH];
    snprintf(path, sizeof path, "%sconf1439o_mach.dll", tmpdir);
    CHECK(put_file(path, pe, n), "write %s", path);
    MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    UNICODE_STRING_ us = { (USHORT)(wcslen(wpath) * 2), (USHORT)(wcslen(wpath) * 2 + 2), wpath };
    HMODULE m = NULL;
    NTSTATUS_ st = pLdrLoadDll(NULL, NULL, &us, &m);
    CHECK(st == (NTSTATUS_)0xC000007B, "foreign machine: LdrLoadDll 0x%lx", (unsigned long)st);
    DeleteFileA(path);
}

#ifdef _WIN64
/* 3. PE32 images a 64-bit process maps */
static HMODULE load32(BYTE *pe, DWORD n, DWORD *err)
{
    char path[MAX_PATH];
    snprintf(path, sizeof path, "%sconf1439o_pe32.dll", tmpdir);
    CHECK(put_file(path, pe, n), "write %s", path);
    SetLastError(0xdeadbeef);
    HMODULE m = LoadLibraryExA(path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    *err = GetLastError();
    return m;
}
static void test_pe32_in_64bit(void)
{
    BYTE pe[0x400];
    DWORD err, n;
    HMODULE m;
    /* no code, no data directories, a section past the unrounded SizeOfImage */
    n = build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0, 0, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ, 0);
    opt32(pe)->NumberOfRvaAndSizes = 0; opt32(pe)->SizeOfImage = 0x1800;
    m = load32(pe, n, &err);
    CHECK(m != NULL, "PE32 without code: err %lu", err);
    if (m) {
        IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)((BYTE *)m + ((IMAGE_DOS_HEADER *)m)->e_lfanew);
        CHECK(nt->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 && nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC,
              "PE32 without code mapped as machine %#x magic %#x", nt->FileHeader.Machine, nt->OptionalHeader.Magic);
        CHECK(!memcmp((BYTE *)m + 0x1000, "section data", 13), "PE32 section data missing");
        FreeLibrary(m);
    }
    /* IL-only with code: loads; 32BITREQUIRED: refused */
    n = build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0x1000, 0x1000, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, 1);
    m = load32(pe, n, &err);
    CHECK(m != NULL, "IL-only PE32 with code: err %lu", err);
    if (m) FreeLibrary(m);
    n = build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0x1000, 0, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ, 3);
    m = load32(pe, n, &err);
    CHECK(!m && err == ERROR_BAD_EXE_FORMAT, "IL-only 32BITREQUIRED: %p err %lu", m, err);
    if (m) FreeLibrary(m);
    /* COM descriptor smaller than 72 bytes must be ignored (not treated as IL-only) */
    n = build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0x1000, 0x1000, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, 1);
    opt32(pe)->DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size = 32;
    m = load32(pe, n, &err);
    CHECK(!m && err == ERROR_BAD_EXE_FORMAT, "PE32 with truncated COM dir Size=32: %p err %lu", m, err);
    if (m) FreeLibrary(m);
    /* native code: refused (SizeOfCode, entry point, executable section) */
    n = build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0x1000, 0, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ, 0);
    m = load32(pe, n, &err);
    CHECK(!m && err == ERROR_BAD_EXE_FORMAT, "PE32 with SizeOfCode: %p err %lu", m, err);
    if (m) FreeLibrary(m);
    n = build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0, 0x1000, IMAGE_SCN_MEM_READ, 0);
    m = load32(pe, n, &err);
    CHECK(!m && err == ERROR_BAD_EXE_FORMAT, "PE32 with entry point: %p err %lu", m, err);
    if (m) FreeLibrary(m);
    n = build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0, 0, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, 0);
    m = load32(pe, n, &err);
    CHECK(!m && err == ERROR_BAD_EXE_FORMAT, "PE32 with executable section: %p err %lu", m, err);
    if (m) FreeLibrary(m);
    char path[MAX_PATH];
    snprintf(path, sizeof path, "%sconf1439o_pe32.dll", tmpdir);
    DeleteFileA(path);
}
#else
/* 4. WOW64 search passes over an x86-64 image */
static void test_wow64_search(void)
{
    char a[MAX_PATH], b[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH];
    WCHAR load_path[2 * MAX_PATH + 2], wfb[MAX_PATH], got[MAX_PATH];
    BYTE pe[0x400];
    snprintf(a, sizeof a, "%sconf1439o_a", tmpdir); snprintf(b, sizeof b, "%sconf1439o_b", tmpdir);
    CreateDirectoryA(a, NULL); CreateDirectoryA(b, NULL);
    snprintf(fa, sizeof fa, "%s\\conf1439w.dll", a); snprintf(fb, sizeof fb, "%s\\conf1439w.dll", b);
    CHECK(put_file(fa, pe, build_pe(pe, TRUE, IMAGE_FILE_MACHINE_AMD64, 0x1000, 0, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, 0)), "write %s", fa);
    CHECK(put_file(fb, pe, build_pe(pe, FALSE, IMAGE_FILE_MACHINE_I386, 0, 0, IMAGE_SCN_MEM_READ, 0)), "write %s", fb);
    char lp[2 * MAX_PATH + 2];
    snprintf(lp, sizeof lp, "%s;%s", a, b);
    MultiByteToWideChar(CP_ACP, 0, lp, -1, load_path, sizeof load_path / sizeof *load_path);
    MultiByteToWideChar(CP_ACP, 0, fb, -1, wfb, MAX_PATH);
    WCHAR name[] = L"conf1439w.dll";
    UNICODE_STRING_ us = { sizeof name - 2, sizeof name, name };
    HMODULE m = NULL;
    NTSTATUS_ st = pLdrLoadDll(load_path, NULL, &us, &m);
    CHECK(st == 0 && m, "WOW64 search: LdrLoadDll 0x%lx", (unsigned long)st);
    if (m) {
        GetModuleFileNameW(m, got, MAX_PATH);
        CHECK(!lstrcmpiW(got, wfb), "WOW64 search loaded %ls, want %ls", got, wfb);
        pLdrUnloadDll(m);
    }
    DeleteFileA(fb);
    m = NULL;
    st = pLdrLoadDll(load_path, NULL, &us, &m);
    CHECK(st == (NTSTATUS_)0xC000007B && !m, "only an x86-64 image: LdrLoadDll 0x%lx", (unsigned long)st);
    DeleteFileA(fa);
    RemoveDirectoryA(a); RemoveDirectoryA(b);
    /* SEC_IMAGE of PE32+ images in a 32-bit process: x86-64 maps, ARM64 does not */
    char fp[MAX_PATH];
    snprintf(fp, sizeof fp, "%sconf1439o_pe64.dll", tmpdir);
    CHECK(put_file(fp, pe, build_pe(pe, TRUE, IMAGE_FILE_MACHINE_AMD64, 0x1000, 0, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, 0)), "write %s", fp);
    st = section_status(fp);
    CHECK(st == 0, "WOW64 SEC_IMAGE x86-64 PE32+: 0x%lx", (unsigned long)st);
    CHECK(put_file(fp, pe, build_pe(pe, TRUE, 0xAA64 /* ARM64 */, 0x1000, 0, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, 0)), "write %s", fp);
    st = section_status(fp);
    CHECK(st == (NTSTATUS_)0xC000007B, "WOW64 SEC_IMAGE ARM64 PE32+: 0x%lx", (unsigned long)st);
    DeleteFileA(fp);
}
#endif

/* 5. RoResolveNamespace's default metadata directory */
static void test_winmd_dir(void)
{
    HMODULE wt = LoadLibraryA("wintypes.dll"), cb = LoadLibraryA("combase.dll");
    HRESULT (WINAPI *pRoResolveNamespace)(void *, void *, DWORD, void *, DWORD *, void ***, DWORD *, void ***) =
        (void *)GetProcAddress(wt, "RoResolveNamespace");
    HRESULT (WINAPI *pWindowsCreateString)(const WCHAR *, UINT32, void **) = (void *)GetProcAddress(cb, "WindowsCreateString");
    const WCHAR *(WINAPI *pWindowsGetStringRawBuffer)(void *, UINT32 *) = (void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    HRESULT (WINAPI *pWindowsDeleteString)(void *) = (void *)GetProcAddress(cb, "WindowsDeleteString");
    void (WINAPI *pCoTaskMemFree)(void *) = (void *)GetProcAddress(cb, "CoTaskMemFree");
    CHECK(pRoResolveNamespace && pWindowsCreateString && pWindowsGetStringRawBuffer && pWindowsDeleteString && pCoTaskMemFree, "wintypes/combase exports");
    if (!pRoResolveNamespace || !pWindowsCreateString || !pWindowsGetStringRawBuffer || !pWindowsDeleteString || !pCoTaskMemFree) return;
    void *name = NULL, **paths = NULL;
    DWORD count = 0;
    pWindowsCreateString(L"Windows.Foundation", 18, &name);
    HRESULT hr = pRoResolveNamespace(name, NULL, 0, NULL, &count, &paths, NULL, NULL);
    CHECK(hr == S_OK && count == 1, "RoResolveNamespace hr %#lx count %lu", hr, count);
#ifdef _WIN64
    const WCHAR *want = L"C:\\Windows\\System32\\WinMetadata\\Windows.Foundation.winmd";
#else
    const WCHAR *want = L"C:\\Windows\\SysNative\\WinMetadata\\Windows.Foundation.winmd";
#endif
    if (hr == S_OK && count) {
        const WCHAR *s = pWindowsGetStringRawBuffer(paths[0], NULL);
        CHECK(s && !lstrcmpiW(s, want), "RoResolveNamespace path %ls, want %ls", s ? s : L"(null)", want);
        for (DWORD i = 0; i < count; i++) pWindowsDeleteString(paths[i]);
        pCoTaskMemFree(paths);
    }
    pWindowsDeleteString(name);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pLdrLoadDll = (void *)GetProcAddress(nt, "LdrLoadDll");
    pLdrUnloadDll = (void *)GetProcAddress(nt, "LdrUnloadDll");
    pLdrRegisterDllNotification = (void *)GetProcAddress(nt, "LdrRegisterDllNotification");
    pLdrUnregisterDllNotification = (void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
    pNtCreateSection = (void *)GetProcAddress(nt, "NtCreateSection");
    pRtlGetLastNtStatus = (void *)GetProcAddress(nt, "RtlGetLastNtStatus");
    GetTempPathA(MAX_PATH, tmpdir);
    SetErrorMode(SEM_FAILCRITICALERRORS);
    test_headers_past_eof();
    test_ldr_status();
    test_ldr_status_isolation();
#ifdef _WIN64
    test_pe32_in_64bit();
#else
    test_wow64_search();
#endif
    test_winmd_dir();
    if (g_fails) { printf("TEST_CONF_PHASE1_WAVE_O_1439 FAILED (%d)\n", g_fails); return 1; }
    printf("TEST_CONF_PHASE1_WAVE_O_1439 OK\n");
    return 0;
}
