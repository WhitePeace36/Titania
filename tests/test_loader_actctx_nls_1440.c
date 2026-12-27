/*
 * Regression tests for B27-LOADER-ACTCTX-NLS + H7P-15:
 *   - H7P-15:  ntdll_ldr map_regular_file_handle bounded read (no SIGBUS on concurrent truncation)
 *   - ACX-2:   QueryActCtxW IS_HMODULE / IS_ADDRESS + EntryPointActivationContext (resource 2)
 *   - ACX-12:  program.exe.local redirection (file & folder, no-manifest only, version.dll, not KnownDLLs)
 *   - KL-28:   wine_get_dos_file_name / wine_unix_to_nt_file_name trailing-dot & i386 Sysnative round-trip
 *   - KL-29:   AddDllDirectory / LdrGetDllPath & SxS RtlDosApplyFileIsolationRedirection_Ustr trailing-dot round-trip
 *   - NLS2-2:  MUI <language>\name.mui resource lookup, LoadResource/SizeofResource, 15100->15105, non-MUI ignored
 *   - NLS2-3:  SetLocaleInfo -> GetDateFormatEx/GetTimeFormatEx/EnumDateFormats + HKCU\Control Panel\International persistence
 *   - NLS2-4:  All 140 Win11 valid code pages (GB18030 surrogate pairs, ISO-2022/HZ flags, EUC/Johab/EBCDIC/Mac/ISCII)
 *   - GFX-22:  Load-time dcomp.dll import installs DXGI CreateSwapChainForComposition hook at startup
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* Force load-time import of dcomp.dll for GFX-22 without calling it before testing DXGI */
__declspec(dllimport) HRESULT WINAPI DCompositionCreateDevice(void *dxgiDevice, REFIID iid, void **dcompDevice);

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); g_fails++; } } while (0)

static WCHAR g_tmp[MAX_PATH];

static void remove_tree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH + 8];
    WIN32_FIND_DATAW fd;
    wsprintfW(pat, L"%ls\\*", dir);
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!lstrcmpW(fd.cFileName, L".") || !lstrcmpW(fd.cFileName, L"..")) continue;
            WCHAR sub[MAX_PATH + 8];
            wsprintfW(sub, L"%ls\\%ls", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_tree_w(sub);
            else DeleteFileW(sub);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}

static BOOL write_all_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = (!len || (WriteFile(f, data, len, &wr, NULL) && wr == len));
    CloseHandle(f);
    return ok;
}

static uint32_t calc_pe_checksum(const uint8_t *buf, size_t len, size_t csum_off)
{
    uint64_t sum = 0;
    for (size_t i = 0; i < len; i += 2) {
        if (i == csum_off || i == csum_off + 2) continue;
        uint16_t w = buf[i];
        if (i + 1 < len) w |= (uint16_t)buf[i + 1] << 8;
        sum += w;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint32_t)(sum + len);
}

/*
 * Build a minimal valid PE DLL (matching current arch: PE32+ on x64, PE32 on i386)
 * with optional .rsrc section content (`rsrc_data`, `rsrc_len`) and optional padding.
 * The DLL has AddressOfEntryPoint = 0 (no DllMain needed) unless `with_ep` is set.
 */
static BOOL write_min_dll_w(const WCHAR *path, const uint8_t *rsrc_data, DWORD rsrc_len, DWORD extra_pad)
{
    const DWORD hdr_size = 0x200;
    const DWORD rsrc_raw = rsrc_len ? ((rsrc_len + 0x1FFu) & ~0x1FFu) : 0;
    const DWORD pad_raw = extra_pad ? ((extra_pad + 0x1FFu) & ~0x1FFu) : 0;
    const DWORD total = hdr_size + rsrc_raw + pad_raw;
    uint8_t *b = (uint8_t *)calloc(1, total);
    if (!b) return FALSE;

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000UL;
#endif
    int nsec = (rsrc_raw ? 1 : 0) + (pad_raw ? 1 : 0);
    if (!nsec) nsec = 1; /* at least one dummy section so SizeOfImage >= 0x2000 */
    nt->FileHeader.NumberOfSections = (WORD)nsec;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL
#ifndef _WIN64
        | IMAGE_FILE_32BIT_MACHINE
#endif
        ;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfHeaders = hdr_size;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    DWORD cur_rva = 0x1000;
    DWORD cur_off = hdr_size;
    int si = 0;
    if (rsrc_raw) {
        memcpy(sec[si].Name, ".rsrc", 5);
        sec[si].Misc.VirtualSize = rsrc_len;
        sec[si].VirtualAddress = cur_rva;
        sec[si].SizeOfRawData = rsrc_raw;
        sec[si].PointerToRawData = cur_off;
        sec[si].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        memcpy(b + cur_off, rsrc_data, rsrc_len);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = cur_rva;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = rsrc_len;
        cur_rva += (rsrc_len + 0xFFFu) & ~0xFFFu;
        cur_off += rsrc_raw;
        si++;
    }
    if (pad_raw) {
        memcpy(sec[si].Name, ".data", 5);
        sec[si].Misc.VirtualSize = pad_raw;
        sec[si].VirtualAddress = cur_rva;
        sec[si].SizeOfRawData = pad_raw;
        sec[si].PointerToRawData = cur_off;
        sec[si].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        cur_rva += (pad_raw + 0xFFFu) & ~0xFFFu;
        cur_off += pad_raw;
        si++;
    }
    if (si == 0) {
        memcpy(sec[0].Name, ".rdata", 6);
        sec[0].Misc.VirtualSize = 0x100;
        sec[0].VirtualAddress = cur_rva;
        sec[0].SizeOfRawData = 0;
        sec[0].PointerToRawData = 0;
        sec[0].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        cur_rva += 0x1000;
    }
    nt->OptionalHeader.SizeOfImage = cur_rva;

    size_t csum_off = (size_t)((uint8_t *)&nt->OptionalHeader.CheckSum - b);
    nt->OptionalHeader.CheckSum = calc_pe_checksum(b, total, csum_off);
    BOOL ok = write_all_w(path, b, total);
    free(b);
    return ok;
}

/* Build a single-entry .rsrc blob at RVA 0x1000 for integer (type_id, name_id, lang_id) */
static DWORD build_single_rsrc(uint8_t *buf, DWORD cap, WORD type_id, WORD name_id, WORD lang_id,
                               const void *payload, DWORD plen)
{
    /* 3 directories (16+8 = 24 bytes each) + 1 data entry (16 bytes) = 88 bytes, payload at 0x60 */
    if (0x60 + plen > cap) return 0;
    memset(buf, 0, 0x60);
    IMAGE_RESOURCE_DIRECTORY *d0 = (IMAGE_RESOURCE_DIRECTORY *)(buf + 0x00);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e0 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d0 + 1);
    d0->NumberOfIdEntries = 1;
    e0->Id = type_id;
    e0->DataIsDirectory = 1;
    e0->OffsetToDirectory = 0x18;

    IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(buf + 0x18);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d1 + 1);
    d1->NumberOfIdEntries = 1;
    e1->Id = name_id;
    e1->DataIsDirectory = 1;
    e1->OffsetToDirectory = 0x30;

    IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(buf + 0x30);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d2 + 1);
    d2->NumberOfIdEntries = 1;
    e2->Id = lang_id;
    e2->OffsetToData = 0x48;

    IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(buf + 0x48);
    de->OffsetToData = 0x1000 + 0x60;
    de->Size = plen;
    memcpy(buf + 0x60, payload, plen);
    return 0x60 + plen;
}

/* ================================================================== 1. H7P-15: ntdll_ldr SIGBUS */

typedef NTSTATUS (WINAPI *LdrVerifyImageMatchesChecksumEx_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *RtlComputeImportTableHash_t)(HANDLE, char *, ULONG);

struct h7p15_ctx {
    WCHAR path[MAX_PATH];
    uint8_t *orig;
    DWORD orig_len;
    volatile LONG stop;
};

static DWORD WINAPI h7p15_trunc_thread(void *arg)
{
    struct h7p15_ctx *c = (struct h7p15_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE f = CreateFileW(c->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            SetEndOfFile(f);
            DWORD wr = 0;
            WriteFile(f, c->orig, c->orig_len, &wr, NULL);
            CloseHandle(f);
        }
    }
    return 0;
}

static void test_h7p15_sigbus(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    LdrVerifyImageMatchesChecksumEx_t pVerify = (LdrVerifyImageMatchesChecksumEx_t)GetProcAddress(ntdll, "LdrVerifyImageMatchesChecksumEx");
    RtlComputeImportTableHash_t pHash = (RtlComputeImportTableHash_t)GetProcAddress(ntdll, "RtlComputeImportTableHash");
    CHECK(pVerify != NULL && pHash != NULL, "H7P-15: ntdll exports missing");
    if (!pVerify || !pHash) return;

    WCHAR pe_path[MAX_PATH];
    wsprintfW(pe_path, L"%ls\\h7p15_big.dll", g_tmp);
    /* 1 MiB PE file: large enough for checksum loop to overlap concurrent truncation */
    CHECK(write_min_dll_w(pe_path, NULL, 0, 1024 * 1024), "H7P-15: write_min_dll_w");

    HANDLE f = CreateFileW(pe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "H7P-15: open PE (%lu)", GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    /* Verify intact checksum succeeds and preserves file seek pointer */
    struct {
        ULONG Size;
        ULONG Flags;
        struct {
            void (WINAPI *ImportCallbackRoutine)(void *, const char *);
            void *ImportCallbackParameter;
        } CallbackInfo;
        struct {
            HANDLE SectionHandle;
            DWORD DesiredAccess;
            void *ObjA;
            ULONG SectionPageProtection;
            ULONG AllocationAttributes;
        } SectionInfo;
        USHORT ImageCharacteristics;
    } info;
    memset(&info, 0, sizeof info);
    info.Size = sizeof(info);
    CHECK(sizeof(info) == (sizeof(void *) == 8 ? 0x40u : 0x28u), "H7P-15: LDR_VERIFY_IMAGE_INFO size=%u", (unsigned)sizeof(info));
    CHECK(SetFilePointer(f, 17, NULL, FILE_BEGIN) == 17, "H7P-15: SetFilePointer");
    NTSTATUS st = pVerify(f, &info);
    CHECK(st == 0, "H7P-15: intact LdrVerifyImageMatchesChecksumEx -> 0x%08lx", (unsigned long)st);
    CHECK((info.ImageCharacteristics & (IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL)) ==
          (IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL),
          "H7P-15: ImageCharacteristics=0x%x", info.ImageCharacteristics);
    DWORD pos = SetFilePointer(f, 0, NULL, FILE_CURRENT);
    CHECK(pos == 17, "H7P-15: file pointer moved from 17 to %lu", (unsigned long)pos);

    /* Read original bytes for trunc/restore racer */
    DWORD orig_len = GetFileSize(f, NULL);
    uint8_t *orig = (uint8_t *)malloc(orig_len);
    DWORD rd = 0;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    ReadFile(f, orig, orig_len, &rd, NULL);

    struct h7p15_ctx ctx;
    lstrcpyW(ctx.path, pe_path);
    ctx.orig = orig;
    ctx.orig_len = orig_len;
    ctx.stop = 0;
    HANDLE th = CreateThread(NULL, 0, h7p15_trunc_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "H7P-15: CreateThread");

    char hash16[16];
    for (int i = 0; i < 80; i++) {
        pVerify(f, &info);
        pHash(f, hash16, 1);
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CloseHandle(f);
    free(orig);
    printf("  H7P-15 ok\n");
}

/* ================================================================== 2. ACX-2: QueryActCtxW IS_HMODULE / IS_ADDRESS */

static void *find_ldr_ep_actctx(HMODULE mod)
{
    /* Walk PEB->Ldr->InLoadOrderModuleList */
#ifdef _WIN64
    uint8_t *peb = (uint8_t *)__readgsqword(0x60);
    uint8_t *ldr = *(uint8_t **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10);
    const size_t off_base = 0x30, off_ep_ctx = 0x88;
#else
    uint8_t *peb = (uint8_t *)__readfsdword(0x30);
    uint8_t *ldr = *(uint8_t **)(peb + 0x0C);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x0C);
    const size_t off_base = 0x18, off_ep_ctx = 0x48;
#endif
    for (LIST_ENTRY *e = head->Flink; e && e != head; e = e->Flink) {
        uint8_t *ent = (uint8_t *)e;
        if (*(void **)(ent + off_base) == (void *)mod)
            return *(void **)(ent + off_ep_ctx);
    }
    return NULL;
}

static void test_acx2_query_hmod_addr(void)
{
    WCHAR dir[MAX_PATH], p_res2[MAX_PATH], p_res1[MAX_PATH], p_noman[MAX_PATH], p_side[MAX_PATH];
    wsprintfW(dir, L"%ls\\acx2", g_tmp);
    CreateDirectoryW(dir, NULL);
    wsprintfW(p_res2, L"%ls\\dll_res2.dll", dir);
    wsprintfW(p_res1, L"%ls\\dll_res1.dll", dir);
    wsprintfW(p_noman, L"%ls\\dll_noman.dll", dir);
    wsprintfW(p_side, L"%ls\\priv_side_acx2.dll", dir);

    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Test.Acx2.Dll\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
        "<file name=\"priv_side_acx2.dll\"/>"
        "</assembly>";
    uint8_t rsrc[1024];
    DWORD rlen2 = build_single_rsrc(rsrc, sizeof rsrc, 24 /* RT_MANIFEST */, 2, 0x0409, xml, (DWORD)strlen(xml));
    CHECK(rlen2 && write_min_dll_w(p_res2, rsrc, rlen2, 0), "ACX-2: build dll_res2.dll");
    DWORD rlen1 = build_single_rsrc(rsrc, sizeof rsrc, 24 /* RT_MANIFEST */, 1, 0x0409, xml, (DWORD)strlen(xml));
    CHECK(rlen1 && write_min_dll_w(p_res1, rsrc, rlen1, 0), "ACX-2: build dll_res1.dll");
    CHECK(write_min_dll_w(p_noman, NULL, 0, 0), "ACX-2: build dll_noman.dll");
    CHECK(write_min_dll_w(p_side, NULL, 0, 0), "ACX-2: build priv_side_acx2.dll");

    HMODULE h2 = LoadLibraryW(p_res2);
    HMODULE h1 = LoadLibraryW(p_res1);
    HMODULE h0 = LoadLibraryW(p_noman);
    CHECK(h2 && h1 && h0, "ACX-2: LoadLibrary failed (%p %p %p, err=%lu)", h2, h1, h0, GetLastError());
    if (!h2 || !h1 || !h0) return;

    /* EntryPointActivationContext must be set for resource-2 DLL even without DllMain/TLS */
    void *ep_ctx = find_ldr_ep_actctx(h2);
    CHECK(ep_ctx != NULL, "ACX-2: EntryPointActivationContext is NULL for resource-2 DLL");
    CHECK(find_ldr_ep_actctx(h1) == NULL, "ACX-2: EntryPointActivationContext should be NULL for resource-1 DLL");

    /* QueryActCtxW(IS_HMODULE) and (IS_ADDRESS) on resource-2 DLL */
    DWORD qflags[2] = { QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS };
    void *qarg[2] = { (void *)h2, (void *)((uint8_t *)h2 + 0x10) };
    for (int i = 0; i < 2; i++) {
        ACTIVATION_CONTEXT_BASIC_INFORMATION bi;
        SIZE_T wr = 0;
        memset(&bi, 0xAA, sizeof bi);
        BOOL ok = QueryActCtxW(qflags[i], (HANDLE)qarg[i], NULL, ActivationContextBasicInformation, &bi, sizeof bi, &wr);
        CHECK(ok && bi.hActCtx != NULL, "ACX-2: class 1 flag=%#lx -> ok=%d hActCtx=%p err=%lu",
              (unsigned long)qflags[i], ok, bi.hActCtx, GetLastError());
        if (ok && bi.hActCtx) {
            /* Activating the returned context must resolve priv_side_acx2.dll */
            ULONG_PTR cookie = 0;
            CHECK(ActivateActCtx(bi.hActCtx, &cookie), "ACX-2: ActivateActCtx failed (%lu)", GetLastError());
            HMODULE hs = LoadLibraryW(L"priv_side_acx2.dll");
            CHECK(hs != NULL, "ACX-2: LoadLibrary(priv_side_acx2.dll) failed under DLL actctx (%lu)", GetLastError());
            if (hs) FreeLibrary(hs);
            if (cookie) DeactivateActCtx(0, cookie);
            ReleaseActCtx(bi.hActCtx);
        }

        BYTE det_buf[4096];
        memset(det_buf, 0, sizeof det_buf);
        ok = QueryActCtxW(qflags[i], (HANDLE)qarg[i], NULL, ActivationContextDetailedInformation, det_buf, sizeof det_buf, &wr);
        const ACTIVATION_CONTEXT_DETAILED_INFORMATION *det = (const ACTIVATION_CONTEXT_DETAILED_INFORMATION *)det_buf;
        CHECK(ok && det->ulAssemblyCount == 1 && det->ulRootManifestPathType == 2 && det->lpRootManifestPath &&
              wcsstr(det->lpRootManifestPath, L"dll_res2.dll") != NULL,
              "ACX-2: class 2 flag=%#lx -> ok=%d cnt=%lu type=%lu path=%ls",
              (unsigned long)qflags[i], ok, (unsigned long)det->ulAssemblyCount,
              (unsigned long)det->ulRootManifestPathType, det->lpRootManifestPath ? det->lpRootManifestPath : L"(null)");
    }

    /* Resource-1 DLL, no-manifest DLL, main exe, kernel32: must return empty context (all 0), NOT program's! */
    HMODULE empty_mods[4] = { h1, h0, GetModuleHandleW(NULL), GetModuleHandleW(L"kernel32.dll") };
    for (int i = 0; i < 4; i++) {
        ACTIVATION_CONTEXT_BASIC_INFORMATION bi;
        SIZE_T wr = 0;
        memset(&bi, 0xAA, sizeof bi);
        BOOL ok = QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, empty_mods[i], NULL,
                               ActivationContextBasicInformation, &bi, sizeof bi, &wr);
        CHECK(ok && bi.hActCtx == NULL, "ACX-2: empty mod[%d] class 1 -> ok=%d h=%p", i, ok, bi.hActCtx);

        BYTE det_buf[4096];
        memset(det_buf, 0x55, sizeof det_buf);
        ok = QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_HMODULE, empty_mods[i], NULL,
                          ActivationContextDetailedInformation, det_buf, sizeof det_buf, &wr);
        const ACTIVATION_CONTEXT_DETAILED_INFORMATION *det = (const ACTIVATION_CONTEXT_DETAILED_INFORMATION *)det_buf;
        CHECK(ok && det->ulAssemblyCount == 0 && det->ulRootManifestPathType == 0 && det->lpRootManifestPath == NULL,
              "ACX-2: empty mod[%d] class 2 not zeroed (ok=%d cnt=%lu type=%lu)", i, ok,
              (unsigned long)det->ulAssemblyCount, (unsigned long)det->ulRootManifestPathType);
    }

    FreeLibrary(h0);
    FreeLibrary(h1);
    FreeLibrary(h2);
    printf("  ACX-2 ok\n");
}

/* ================================================================== 3. ACX-12: program.exe.local */

static int run_child_w(const WCHAR *exe, const WCHAR *args)
{
    WCHAR cmd[1024];
    wsprintfW(cmd, L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -1;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static int acx12_child(const WCHAR *far_dll, const WCHAR *expect_substr, const WCHAR *test_ver)
{
    HMODULE h = LoadLibraryW(far_dll);
    if (!h) { printf("FAIL acx12 child LoadLibrary(%ls) err=%lu\n", far_dll, GetLastError()); return 2; }
    WCHAR got[MAX_PATH] = { 0 };
    GetModuleFileNameW(h, got, MAX_PATH);
    FreeLibrary(h);
    /* Case-insensitive substring match */
    WCHAR low_got[MAX_PATH], low_exp[MAX_PATH];
    lstrcpyW(low_got, got); CharLowerW(low_got);
    lstrcpyW(low_exp, expect_substr); CharLowerW(low_exp);
    if (!wcsstr(low_got, low_exp)) {
        printf("FAIL acx12 child: loaded '%ls', expected substr '%ls'\n", got, expect_substr);
        return 3;
    }
    if (test_ver && test_ver[0] == L'1') {
        HMODULE hv = LoadLibraryW(L"version.dll");
        if (!hv) { printf("FAIL acx12 child LoadLibrary(version.dll) err=%lu\n", GetLastError()); return 4; }
        WCHAR vgot[MAX_PATH] = { 0 };
        GetModuleFileNameW(hv, vgot, MAX_PATH);
        FreeLibrary(hv);
        CharLowerW(vgot);
        if (!wcsstr(vgot, L".exe.local\\version.dll")) {
            printf("FAIL acx12 child version.dll: loaded '%ls'\n", vgot);
            return 5;
        }
        /* Finding #5: bare name without .dll ("version") must also redirect to .exe.local\version.dll */
        HMODULE hv2 = LoadLibraryW(L"version");
        if (!hv2) { printf("FAIL acx12 child LoadLibrary(version) err=%lu\n", GetLastError()); return 7; }
        WCHAR vgot2[MAX_PATH] = { 0 };
        GetModuleFileNameW(hv2, vgot2, MAX_PATH);
        FreeLibrary(hv2);
        CharLowerW(vgot2);
        if (!wcsstr(vgot2, L".exe.local\\version.dll")) {
            printf("FAIL acx12 child version (no ext): loaded '%ls'\n", vgot2);
            return 8;
        }
        /* KnownDLL kernel32.dll must NOT be redirected even if present in .local */
        HMODULE hk = LoadLibraryW(L"kernel32.dll");
        WCHAR kgot[MAX_PATH] = { 0 };
        GetModuleFileNameW(hk, kgot, MAX_PATH);
        CharLowerW(kgot);
        if (wcsstr(kgot, L".exe.local")) {
            printf("FAIL acx12 child kernel32 redirected to '%ls'\n", kgot);
            return 6;
        }
    }
    return 0;
}

static void test_acx12_dot_local(void)
{
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);

    WCHAR far_dir[MAX_PATH], far_dll[MAX_PATH], far_only[MAX_PATH];
    wsprintfW(far_dir, L"%ls\\acx12_far", g_tmp);
    CreateDirectoryW(far_dir, NULL);
    wsprintfW(far_dll, L"%ls\\loc_target.dll", far_dir);
    wsprintfW(far_only, L"%ls\\loc_only_far.dll", far_dir);
    CHECK(write_min_dll_w(far_dll, NULL, 0, 0), "ACX-12: far_dll");
    CHECK(write_min_dll_w(far_only, NULL, 0, 0), "ACX-12: far_only");

    /* Case 1: no manifest + app.exe.local file -> redirects full path to <app_dir>\loc_target.dll */
    WCHAR d1[MAX_PATH], exe1[MAX_PATH], loc1[MAX_PATH], dll1[MAX_PATH], args[1024];
    wsprintfW(d1, L"%ls\\acx12_c1", g_tmp); CreateDirectoryW(d1, NULL);
    wsprintfW(exe1, L"%ls\\app1.exe", d1);
    wsprintfW(loc1, L"%ls\\app1.exe.local", d1);
    wsprintfW(dll1, L"%ls\\loc_target.dll", d1);
    CHECK(CopyFileW(self, exe1, FALSE), "ACX-12 c1 copy exe");
    CHECK(write_all_w(loc1, "", 0), "ACX-12 c1 .local file");
    CHECK(write_min_dll_w(dll1, NULL, 0, 0), "ACX-12 c1 local dll");
    wsprintfW(args, L"acx12_child \"%ls\" \"\\acx12_c1\\loc_target.dll\" 0", far_dll);
    CHECK(run_child_w(exe1, args) == 0, "ACX-12 c1 (.local file) failed");
    /* Missing locally -> falls back to far path */
    wsprintfW(args, L"acx12_child \"%ls\" \"\\acx12_far\\loc_only_far.dll\" 0", far_only);
    CHECK(run_child_w(exe1, args) == 0, "ACX-12 c1 fallback to far failed");

    /* Case 2: no manifest + app.exe.local folder containing loc_target.dll, version.dll, kernel32.dll, plus subdir dir_shadow.dll */
    WCHAR d2[MAX_PATH], exe2[MAX_PATH], loc2[MAX_PATH], ldll2[MAX_PATH], lver2[MAX_PATH], lk32[MAX_PATH];
    WCHAR far_sh[MAX_PATH], ldir_sh[MAX_PATH];
    wsprintfW(far_sh, L"%ls\\dir_shadow.dll", far_dir);
    CHECK(write_min_dll_w(far_sh, NULL, 0, 0), "ACX-12 c2 far dir_shadow.dll");
    wsprintfW(d2, L"%ls\\acx12_c2", g_tmp); CreateDirectoryW(d2, NULL);
    wsprintfW(exe2, L"%ls\\app2.exe", d2);
    wsprintfW(loc2, L"%ls\\app2.exe.Local", d2); CreateDirectoryW(loc2, NULL);
    wsprintfW(ldll2, L"%ls\\loc_target.dll", loc2);
    wsprintfW(lver2, L"%ls\\version.dll", loc2);
    wsprintfW(lk32, L"%ls\\kernel32.dll", loc2);
    wsprintfW(ldir_sh, L"%ls\\dir_shadow.dll", loc2); CreateDirectoryW(ldir_sh, NULL);
    CHECK(CopyFileW(self, exe2, FALSE), "ACX-12 c2 copy exe");
    CHECK(write_min_dll_w(ldll2, NULL, 0, 0), "ACX-12 c2 .Local dll");
    CHECK(write_min_dll_w(lver2, NULL, 0, 0), "ACX-12 c2 .Local version.dll");
    CHECK(write_min_dll_w(lk32, NULL, 0, 0), "ACX-12 c2 .Local kernel32.dll");
    wsprintfW(args, L"acx12_child \"%ls\" \"\\app2.exe.local\\loc_target.dll\" 1", far_dll);
    CHECK(run_child_w(exe2, args) == 0, "ACX-12 c2 (.Local folder + version/version.dll + !kernel32) failed");
    /* Finding #5: subdirectory <exe>.Local\dir_shadow.dll must NOT shadow the real far_sh DLL */
    wsprintfW(args, L"acx12_child \"%ls\" \"\\acx12_far\\dir_shadow.dll\" 0", far_sh);
    CHECK(run_child_w(exe2, args) == 0, "ACX-12 c2 (subdir in .Local must not shadow real DLL) failed");

    /* Case 3: WITH app.exe.manifest + app.exe.local folder -> NO redirection */
    WCHAR d3[MAX_PATH], exe3[MAX_PATH], loc3[MAX_PATH], ldll3[MAX_PATH], man3[MAX_PATH];
    wsprintfW(d3, L"%ls\\acx12_c3", g_tmp); CreateDirectoryW(d3, NULL);
    wsprintfW(exe3, L"%ls\\app3.exe", d3);
    wsprintfW(loc3, L"%ls\\app3.exe.Local", d3); CreateDirectoryW(loc3, NULL);
    wsprintfW(ldll3, L"%ls\\loc_target.dll", loc3);
    wsprintfW(man3, L"%ls\\app3.exe.manifest", d3);
    const char *mxml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Test.Acx12.App3\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
        "</assembly>";
    CHECK(CopyFileW(self, exe3, FALSE), "ACX-12 c3 copy exe");
    CHECK(write_min_dll_w(ldll3, NULL, 0, 0), "ACX-12 c3 .Local dll");
    CHECK(write_all_w(man3, mxml, (DWORD)strlen(mxml)), "ACX-12 c3 manifest");
    wsprintfW(args, L"acx12_child \"%ls\" \"\\acx12_far\\loc_target.dll\" 0", far_dll);
    CHECK(run_child_w(exe3, args) == 0, "ACX-12 c3 (with manifest -> no redirect) failed");

    printf("  ACX-12 ok\n");
}

/* ================================================================== 4. KL-28 & KL-29: path round-trip */

typedef char *(__cdecl *wine_get_unix_file_name_t)(LPCWSTR);
typedef LPWSTR (__cdecl *wine_get_dos_file_name_t)(LPCSTR);
typedef NTSTATUS (WINAPI *wine_unix_to_nt_file_name_t)(LPCSTR, LPWSTR, DWORD *);
typedef PVOID (WINAPI *AddDllDirectory_t)(PCWSTR);
typedef BOOL (WINAPI *RemoveDllDirectory_t)(PVOID);
typedef NTSTATUS (WINAPI *LdrGetDllPath_t)(PCWSTR, ULONG, PWSTR *, PWSTR *);
typedef NTSTATUS (WINAPI *RtlDosApplyFileIsolationRedirection_Ustr_t)(
    ULONG, const UNICODE_STRING *, const UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *,
    UNICODE_STRING **, ULONG *, SIZE_T *, SIZE_T *);

static void test_kl28_kl29_paths(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    wine_get_unix_file_name_t pGetUnix = (wine_get_unix_file_name_t)GetProcAddress(k32, "wine_get_unix_file_name");
    wine_get_dos_file_name_t pGetDos = (wine_get_dos_file_name_t)GetProcAddress(k32, "wine_get_dos_file_name");
    wine_unix_to_nt_file_name_t pUnixToNt = (wine_unix_to_nt_file_name_t)GetProcAddress(ntdll, "wine_unix_to_nt_file_name");
    CHECK(pGetUnix && pGetDos && pUnixToNt, "KL-28: Wine path exports missing");
    if (!pGetUnix || !pGetDos || !pUnixToNt) return;

    /* Create \\?\<tmp>\R.E.M.\probe.txt (directory name ends with a dot!) */
    WCHAR rem_dir[MAX_PATH + 16], rem_file[MAX_PATH + 32], rem_dll[MAX_PATH + 32];
    wsprintfW(rem_dir, L"\\\\?\\%ls\\R.E.M.", g_tmp);
    CHECK(CreateDirectoryW(rem_dir, NULL), "KL-28: CreateDirectory R.E.M. (%lu)", GetLastError());
    wsprintfW(rem_file, L"%ls\\probe.txt", rem_dir);
    CHECK(write_all_w(rem_file, "KL28OK", 6), "KL-28: write probe.txt");
    wsprintfW(rem_dll, L"%ls\\rem_kl29.dll", rem_dir);
    CHECK(write_min_dll_w(rem_dll, NULL, 0, 0), "KL-29: write rem_kl29.dll");

    /* KL-28: wine_get_dos_file_name must return \\?\ form so re-opening hits R.E.M.\probe.txt */
    char *u = pGetUnix(rem_file);
    CHECK(u != NULL, "KL-28: wine_get_unix_file_name failed (%lu)", GetLastError());
    if (u) {
        WCHAR *dos = pGetDos(u);
        CHECK(dos != NULL && wcsncmp(dos, L"\\\\?\\", 4) == 0,
              "KL-28: wine_get_dos_file_name(%s) = '%ls' (expected \\\\?\\ prefix)", u, dos ? dos : L"(null)");
        if (dos) {
            HANDLE f = CreateFileW(dos, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            char buf[16] = { 0 };
            DWORD rd = 0;
            BOOL ok = (f != INVALID_HANDLE_VALUE) && ReadFile(f, buf, 6, &rd, NULL) && rd == 6 && !memcmp(buf, "KL28OK", 6);
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            CHECK(ok, "KL-28: re-opening wine_get_dos_file_name('%ls') failed (%lu)", dos, GetLastError());
            HeapFree(GetProcessHeap(), 0, dos);
        }
        /* wine_unix_to_nt_file_name must preserve trailing dot in \??\ form */
        WCHAR ntbuf[512];
        DWORD ntsz = 512;
        NTSTATUS st = pUnixToNt(u, ntbuf, &ntsz);
        CHECK(st == 0 && wcsstr(ntbuf, L"R.E.M.") != NULL,
              "KL-28: wine_unix_to_nt_file_name -> 0x%08lx '%ls'", (unsigned long)st, st == 0 ? ntbuf : L"");
        HeapFree(GetProcessHeap(), 0, u);
    }

#ifndef _WIN64
    /* KL-28 i386: host path in real 64-bit system32 must convert to Sysnative, NOT system32 (-> SysWOW64)! */
    char *sys64_u = pGetUnix(L"C:\\windows\\Sysnative\\kernel32.dll");
    CHECK(sys64_u != NULL, "KL-28 i386: Sysnative unix path (%lu)", GetLastError());
    if (sys64_u) {
        WCHAR *dos = pGetDos(sys64_u);
        CHECK(dos != NULL, "KL-28 i386: wine_get_dos_file_name(sys64) NULL");
        if (dos) {
            WCHAR low[MAX_PATH];
            lstrcpynW(low, dos, MAX_PATH);
            CharLowerW(low);
            CHECK(wcsstr(low, L"\\sysnative\\") != NULL,
                  "KL-28 i386: wine_get_dos_file_name(system32)='%ls' (expected Sysnative)", dos);
            HeapFree(GetProcessHeap(), 0, dos);
        }
        WCHAR ntbuf[512];
        DWORD ntsz = 512;
        NTSTATUS st = pUnixToNt(sys64_u, ntbuf, &ntsz);
        CHECK(st == 0, "KL-28 i386: wine_unix_to_nt_file_name(sys64) -> 0x%08lx", (unsigned long)st);
        if (st == 0) {
            CharLowerW(ntbuf);
            CHECK(wcsstr(ntbuf, L"\\sysnative\\") != NULL,
                  "KL-28 i386: wine_unix_to_nt_file_name(system32)='%ls' (expected Sysnative)", ntbuf);
        }
        HeapFree(GetProcessHeap(), 0, sys64_u);
    }
#endif

    /* KL-29: AddDllDirectory(R.E.M.) -> LdrGetDllPath must keep \\?\ so R.E.M. is not truncated */
    AddDllDirectory_t pAddDir = (AddDllDirectory_t)GetProcAddress(k32, "AddDllDirectory");
    RemoveDllDirectory_t pRemDir = (RemoveDllDirectory_t)GetProcAddress(k32, "RemoveDllDirectory");
    LdrGetDllPath_t pGetDllPath = (LdrGetDllPath_t)GetProcAddress(ntdll, "LdrGetDllPath");
    if (pAddDir && pRemDir && pGetDllPath) {
        PVOID ck = pAddDir(rem_dir);
        CHECK(ck != NULL, "KL-29: AddDllDirectory(R.E.M.) failed (%lu)", GetLastError());
        if (ck) {
            PWSTR dpath = NULL;
            NTSTATUS st = pGetDllPath(NULL, LOAD_LIBRARY_SEARCH_USER_DIRS, &dpath, NULL);
            CHECK(st == 0 && dpath != NULL && wcsstr(dpath, L"\\\\?\\") != NULL && wcsstr(dpath, L"R.E.M.") != NULL,
                  "KL-29: LdrGetDllPath = '%ls' (expected \\\\?\\...R.E.M.)", dpath ? dpath : L"(null)");
            if (dpath) HeapFree(GetProcessHeap(), 0, dpath);
            pRemDir(ck);
        }
    }

    /* KL-29: SxS manifest in R.E.M. -> RtlDosApplyFileIsolationRedirection_Ustr must return \\?\ path */
    WCHAR rem_man[MAX_PATH + 32];
    wsprintfW(rem_man, L"%ls\\rem.manifest", rem_dir);
    const char *mxml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Test.KL29.Rem\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
        "<file name=\"rem_kl29.dll\"/>"
        "</assembly>";
    CHECK(write_all_w(rem_man, mxml, (DWORD)strlen(mxml)), "KL-29: write rem.manifest");
    ACTCTXW ac = { sizeof ac };
    ac.lpSource = rem_man;
    HANDLE hact = CreateActCtxW(&ac);
    CHECK(hact != INVALID_HANDLE_VALUE, "KL-29: CreateActCtxW(R.E.M.) failed (%lu)", GetLastError());
    if (hact != INVALID_HANDLE_VALUE) {
        ULONG_PTR cookie = 0;
        if (ActivateActCtx(hact, &cookie)) {
            RtlDosApplyFileIsolationRedirection_Ustr_t pIso =
                (RtlDosApplyFileIsolationRedirection_Ustr_t)GetProcAddress(ntdll, "RtlDosApplyFileIsolationRedirection_Ustr");
            if (pIso) {
                WCHAR q[] = L"rem_kl29.dll";
                UNICODE_STRING orig = { (USHORT)(lstrlenW(q) * 2), (USHORT)((lstrlenW(q) + 1) * 2), q };
                WCHAR sbuf[512];
                UNICODE_STRING sstr = { 0, sizeof sbuf, sbuf };
                UNICODE_STRING *out = NULL;
                NTSTATUS st = pIso(1, &orig, NULL, &sstr, NULL, &out, NULL, NULL, NULL);
                CHECK(st == 0 && out && out->Buffer && wcsncmp(out->Buffer, L"\\\\?\\", 4) == 0,
                      "KL-29: RtlDosApplyFileIsolationRedirection_Ustr -> 0x%08lx '%ls'",
                      (unsigned long)st, (st == 0 && out && out->Buffer) ? out->Buffer : L"");
                if (st == 0 && out && out->Buffer) {
                    HMODULE hm = LoadLibraryW(out->Buffer);
                    CHECK(hm != NULL, "KL-29: LoadLibrary('%ls') failed (%lu)", out->Buffer, GetLastError());
                    if (hm) FreeLibrary(hm);
                }
            }
            DeactivateActCtx(0, cookie);
        }
        ReleaseActCtx(hact);
    }

    DeleteFileW(rem_man);
    DeleteFileW(rem_dll);
    DeleteFileW(rem_file);
    RemoveDirectoryW(rem_dir);
    printf("  KL-28/29 ok\n");
}

/* ================================================================== 5. NLS2-2: MUI satellite resources */

/* Build a 192-byte Win11 MUI RC_CONFIG resource (matching RUN23 sweep360) */
static void make_mui_config(uint8_t out[192], const WCHAR *lang_name)
{
    memset(out, 0, 192);
    uint32_t *u = (uint32_t *)out;
    u[0x00 / 4] = 0xFECDFECDu; /* signature */
    u[0x04 / 4] = 192u;        /* size */
    u[0x08 / 4] = 0x00010000u; /* version */
    u[0x10 / 4] = 0x00000022u; /* fileType */
    u[0x54 / 4] = 0x88u; u[0x58 / 4] = 0x0Eu; /* main name types ("MUI\0\0") */
    u[0x5C / 4] = 0x98u; u[0x60 / 4] = 0x18u; /* main ID types */
    u[0x74 / 4] = 0xB0u; u[0x78 / 4] = (DWORD)((lstrlenW(lang_name) + 1) * 2); /* language / fallback */
    memcpy(out + 0x88, L"MUI", 8);
    uint32_t ids[6] = { 4, 5, 6, 10, 11, 16 };
    memcpy(out + 0x98, ids, sizeof ids);
    memcpy(out + 0xB0, lang_name, (lstrlenW(lang_name) + 1) * 2);
}

/* Build .rsrc with named type "MUI" (#1, lang 0x0409) plus optional RT_RCDATA (#100) and RT_STRING (#1) */
static DWORD build_mui_rsrc(uint8_t *buf, DWORD cap, BOOL with_mui, const WCHAR *mui_lang,
                            const char *rcdata, WORD lang_id, const WCHAR *str1)
{
    /* Layout at RVA 0x1000:
     * Keep simple fixed offsets inside 2048 bytes:
     *   0x000: Root dir (up to 3 types: optional named "MUI", optional ID 6 RT_STRING, optional ID 10 RT_RCDATA)
     *   0x080: Type name "MUI" (WORD len=3 + WCHAR[3])
     *   0x100: Level-1 + Level-2 dirs + Data entries
     *   0x300: Payloads
     */
    if (cap < 0x800) return 0;
    memset(buf, 0, 0x800);
    int n_named = with_mui ? 1 : 0;
    int n_id = (str1 ? 1 : 0) + (rcdata ? 1 : 0);

    IMAGE_RESOURCE_DIRECTORY *root = (IMAGE_RESOURCE_DIRECTORY *)buf;
    root->NumberOfNamedEntries = (WORD)n_named;
    root->NumberOfIdEntries = (WORD)n_id;
    IMAGE_RESOURCE_DIRECTORY_ENTRY *re = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(root + 1);

    DWORD dir_cur = 0x100;
    DWORD pay_cur = 0x300;
    int ri = 0;

    if (with_mui) {
        WORD *nm = (WORD *)(buf + 0x80);
        nm[0] = 3; nm[1] = L'M'; nm[2] = L'U'; nm[3] = L'I';
        re[ri].NameIsString = 1;
        re[ri].NameOffset = 0x80;
        re[ri].DataIsDirectory = 1;
        re[ri].OffsetToDirectory = dir_cur;
        ri++;

        IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(buf + dir_cur);
        IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d1 + 1);
        d1->NumberOfIdEntries = 1;
        e1->Id = 1;
        e1->DataIsDirectory = 1;
        e1->OffsetToDirectory = dir_cur + 0x18;

        IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(buf + dir_cur + 0x18);
        IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d2 + 1);
        d2->NumberOfIdEntries = 1;
        e2->Id = lang_id;
        e2->OffsetToData = dir_cur + 0x30;

        IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(buf + dir_cur + 0x30);
        de->OffsetToData = 0x1000 + pay_cur;
        de->Size = 192;
        make_mui_config(buf + pay_cur, mui_lang);
        dir_cur += 0x48;
        pay_cur += 0x100;
    }
    if (str1) {
        re[ri].Id = 6; /* RT_STRING */
        re[ri].DataIsDirectory = 1;
        re[ri].OffsetToDirectory = dir_cur;
        ri++;

        IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(buf + dir_cur);
        IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d1 + 1);
        d1->NumberOfIdEntries = 1;
        e1->Id = 1; /* bundle 1 -> string IDs 0..15 */
        e1->DataIsDirectory = 1;
        e1->OffsetToDirectory = dir_cur + 0x18;

        IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(buf + dir_cur + 0x18);
        IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d2 + 1);
        d2->NumberOfIdEntries = 1;
        e2->Id = lang_id;
        e2->OffsetToData = dir_cur + 0x30;

        /* String bundle: 16 length-prefixed UTF-16 strings; index 1 = str1 */
        WORD slen = (WORD)lstrlenW(str1);
        WORD *sb = (WORD *)(buf + pay_cur);
        sb[0] = 0; /* ID 0 empty */
        sb[1] = slen;
        memcpy(sb + 2, str1, slen * 2);
        DWORD sbytes = (DWORD)((2 + slen + 14) * 2);
        IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(buf + dir_cur + 0x30);
        de->OffsetToData = 0x1000 + pay_cur;
        de->Size = sbytes;
        dir_cur += 0x48;
        pay_cur += 0x100;
    }
    if (rcdata) {
        re[ri].Id = 10; /* RT_RCDATA */
        re[ri].DataIsDirectory = 1;
        re[ri].OffsetToDirectory = dir_cur;
        ri++;

        IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(buf + dir_cur);
        IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d1 + 1);
        d1->NumberOfIdEntries = 1;
        e1->Id = 100;
        e1->DataIsDirectory = 1;
        e1->OffsetToDirectory = dir_cur + 0x18;

        IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(buf + dir_cur + 0x18);
        IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d2 + 1);
        d2->NumberOfIdEntries = 1;
        e2->Id = lang_id;
        e2->OffsetToData = dir_cur + 0x30;

        DWORD rlen = (DWORD)strlen(rcdata);
        memcpy(buf + pay_cur, rcdata, rlen);
        IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(buf + dir_cur + 0x30);
        de->OffsetToData = 0x1000 + pay_cur;
        de->Size = rlen;
        dir_cur += 0x48;
        pay_cur += 0x100;
    }
    return pay_cur;
}

static void test_nls2_2_mui(void)
{
    WCHAR mdir[MAX_PATH], en_dir[MAX_PATH], fr_dir[MAX_PATH];
    WCHAR main_dll[MAX_PATH], en_mui[MAX_PATH], fr_mui[MAX_PATH];
    wsprintfW(mdir, L"%ls\\mui_test", g_tmp); CreateDirectoryW(mdir, NULL);
    wsprintfW(en_dir, L"%ls\\en-US", mdir); CreateDirectoryW(en_dir, NULL);
    wsprintfW(fr_dir, L"%ls\\fr-FR", mdir); CreateDirectoryW(fr_dir, NULL);
    wsprintfW(main_dll, L"%ls\\app_mui.dll", mdir);
    wsprintfW(en_mui, L"%ls\\app_mui.dll.mui", en_dir);
    wsprintfW(fr_mui, L"%ls\\app_mui.dll.mui", fr_dir);

    uint8_t rbuf[0x800];
    DWORD n0 = build_mui_rsrc(rbuf, sizeof rbuf, TRUE, L"en-US", NULL, 0x0409, NULL);
    CHECK(n0 && write_min_dll_w(main_dll, rbuf, n0, 0), "NLS2-2: write LN app_mui.dll");
    DWORD n1 = build_mui_rsrc(rbuf, sizeof rbuf, TRUE, L"en-US", "MUI_EN_OK", 0x0409, L"STR_EN_OK");
    CHECK(n1 && write_min_dll_w(en_mui, rbuf, n1, 0), "NLS2-2: write en-US satellite");
    /* fr-FR satellite WITHOUT a MUI resource: Win11 ignores it */
    DWORD n2 = build_mui_rsrc(rbuf, sizeof rbuf, FALSE, L"fr-FR", "MUI_FR_BAD", 0x040C, L"STR_FR_BAD");
    CHECK(n2 && write_min_dll_w(fr_mui, rbuf, n2, 0), "NLS2-2: write non-MUI fr-FR satellite");

    HMODULE h = LoadLibraryW(main_dll);
    CHECK(h != NULL, "NLS2-2: LoadLibrary(app_mui.dll) failed (%lu)", GetLastError());
    if (!h) return;

    /* FindResourceW(lang=0) must find RCDATA #100 in en-US\app_mui.dll.mui */
    HRSRC hr = FindResourceW(h, MAKEINTRESOURCEW(100), MAKEINTRESOURCEW(10));
    CHECK(hr != NULL, "NLS2-2: FindResourceW failed (%lu)", GetLastError());
    if (hr) {
        DWORD sz = SizeofResource(h, hr);
        HGLOBAL hg = LoadResource(h, hr);
        const char *p = hg ? (const char *)LockResource(hg) : NULL;
        CHECK(sz == 9 && p && !memcmp(p, "MUI_EN_OK", 9),
              "NLS2-2: satellite data mismatch (sz=%lu p=%p)", (unsigned long)sz, p);
    }

    /* LoadStringW must find string ID 1 in en-US satellite */
    WCHAR sbuf[64] = { 0 };
    int slen = LoadStringW(h, 1, sbuf, 64);
    CHECK(slen == 9 && !lstrcmpW(sbuf, L"STR_EN_OK"),
          "NLS2-2: LoadStringW -> len=%d '%ls' (err=%lu)", slen, sbuf, GetLastError());

    /* Missing language (de-DE 0x0407): 15100 first time, 15105 second time (Win11 RUN23 GI 4) */
    SetLastError(0);
    HRSRC hr_de1 = FindResourceExW(h, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(100), 0x0407);
    DWORD e1 = GetLastError();
    CHECK(hr_de1 == NULL && e1 == 15100, "NLS2-2: missing de-DE 1st -> hr=%p err=%lu (want 15100)", hr_de1, (unsigned long)e1);

    SetLastError(0);
    HRSRC hr_de2 = FindResourceExW(h, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(100), 0x0407);
    DWORD e2 = GetLastError();
    CHECK(hr_de2 == NULL && e2 == 15105, "NLS2-2: missing de-DE 2nd -> hr=%p err=%lu (want 15105)", hr_de2, (unsigned long)e2);

    /* Non-MUI fr-FR satellite must be ignored (15100 then 15105) */
    SetLastError(0);
    HRSRC hr_fr1 = FindResourceExW(h, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(100), 0x040C);
    DWORD efr1 = GetLastError();
    CHECK(hr_fr1 == NULL && efr1 == 15100, "NLS2-2: non-MUI fr-FR 1st -> hr=%p err=%lu (want 15100)", hr_fr1, (unsigned long)efr1);

    /* Finding #1: truncated 128-byte 0xFECDFECD MUI resource (< 0x84 MuiResHdr_) must be rejected without OOB */
    WCHAR trunc_dll[MAX_PATH], trunc_mui[MAX_PATH];
    wsprintfW(trunc_dll, L"%ls\\trunc_mui.dll", mdir);
    wsprintfW(trunc_mui, L"%ls\\trunc_mui.dll.mui", en_dir);
    uint8_t trbuf[0x800];
    DWORD tn0 = build_mui_rsrc(trbuf, sizeof trbuf, TRUE, L"en-US", NULL, 0x0409, NULL);
    /* Shrink the MUI resource data entry size from 192 to 128 (0x80 < 0x84) */
    IMAGE_RESOURCE_DATA_ENTRY *tde = (IMAGE_RESOURCE_DATA_ENTRY *)(trbuf + 0x100 + 0x30);
    tde->Size = 0x80;
    CHECK(tn0 && write_min_dll_w(trunc_dll, trbuf, tn0, 0), "NLS2-2: write trunc_mui.dll");
    CHECK(n1 && write_min_dll_w(trunc_mui, rbuf, n1, 0), "NLS2-2: write trunc_mui.dll.mui");
    /* Re-build en-US satellite payload with valid MUI + RCDATA #100 */
    n1 = build_mui_rsrc(rbuf, sizeof rbuf, TRUE, L"en-US", "MUI_EN_OK", 0x0409, L"STR_EN_OK");
    CHECK(n1 && write_min_dll_w(trunc_mui, rbuf, n1, 0), "NLS2-2: write trunc en-US satellite");
    HMODULE ht = LoadLibraryW(trunc_dll);
    CHECK(ht != NULL, "NLS2-2: LoadLibrary(trunc_mui.dll)");
    if (ht) {
        SetLastError(0);
        HRSRC htr = FindResourceW(ht, MAKEINTRESOURCEW(100), MAKEINTRESOURCEW(10));
        DWORD te = GetLastError();
        CHECK(htr == NULL && te != 15100 && te != 15105,
              "NLS2-2: 128-byte truncated MUI config must be ignored (hr=%p err=%lu)", htr, (unsigned long)te);
        FreeLibrary(ht);
    }

    FreeLibrary(h);
    printf("  NLS2-2 ok\n");
}

/* ================================================================== 6. NLS2-3: SetLocaleInfo + registry */

static int nls2_3_child(void)
{
    SYSTEMTIME st = { 2026, 12, 4, 24, 15, 4, 5, 0 };
    WCHAR d[64] = { 0 }, t[64] = { 0 }, dec[16] = { 0 };
    if (!GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &st, NULL, d, 64, NULL)) return 2;
    if (!GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &st, NULL, t, 64)) return 3;
    if (!GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, dec, 16)) return 4;
    if (lstrcmpW(d, L"2026#12#24") != 0) { printf("FAIL nls2_3 child date='%ls'\n", d); return 5; }
    if (lstrcmpW(t, L"15_04_05") != 0) { printf("FAIL nls2_3 child time='%ls'\n", t); return 6; }
    if (lstrcmpW(dec, L"@") != 0) { printf("FAIL nls2_3 child dec='%ls'\n", dec); return 7; }
    return 0;
}

static void test_nls2_3_locale_override(void)
{
    /* Save originals to restore cleanly */
    WCHAR orig_sd[64] = { 0 }, orig_tf[64] = { 0 }, orig_dec[16] = { 0 };
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SSHORTDATE, orig_sd, 64);
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STIMEFORMAT, orig_tf, 64);
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, orig_dec, 16);

    CHECK(SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SSHORTDATE, L"yyyy#MM#dd"), "NLS2-3: SetLocaleInfo SSHORTDATE");
    CHECK(SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STIMEFORMAT, L"HH_mm_ss"), "NLS2-3: SetLocaleInfo STIMEFORMAT");
    CHECK(SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, L"@"), "NLS2-3: SetLocaleInfo SDECIMAL");

    SYSTEMTIME st = { 2026, 12, 4, 24, 15, 4, 5, 0 };
    WCHAR d1[64] = { 0 }, d2[64] = { 0 }, t1[64] = { 0 }, t2[64] = { 0 };
    CHECK(GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &st, NULL, d1, 64, NULL) > 0 && !lstrcmpW(d1, L"2026#12#24"),
          "NLS2-3: GetDateFormatEx got '%ls' (want '2026#12#24')", d1);
    CHECK(GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, LOCALE_NOUSEROVERRIDE, &st, NULL, d2, 64, NULL) > 0 && wcschr(d2, L'#') == NULL,
          "NLS2-3: GetDateFormatEx(NOUSEROVERRIDE) got '%ls'", d2);
    CHECK(GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &st, NULL, t1, 64) > 0 && !lstrcmpW(t1, L"15_04_05"),
          "NLS2-3: GetTimeFormatEx got '%ls' (want '15_04_05')", t1);
    CHECK(GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, LOCALE_NOUSEROVERRIDE, &st, NULL, t2, 64) > 0 && wcschr(t2, L'_') == NULL,
          "NLS2-3: GetTimeFormatEx(NOUSEROVERRIDE) got '%ls'", t2);

    /* Registry persistence in HKCU\Control Panel\International */
    HKEY hk = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_READ, &hk) == 0,
          "NLS2-3: open HKCU\\Control Panel\\International");
    if (hk) {
        WCHAR rval[64] = { 0 };
        DWORD rsz = sizeof rval, rtype = 0;
        CHECK(RegQueryValueExW(hk, L"sShortDate", NULL, &rtype, (BYTE *)rval, &rsz) == 0 && !lstrcmpW(rval, L"yyyy#MM#dd"),
              "NLS2-3: reg sShortDate='%ls'", rval);
        rsz = sizeof rval;
        CHECK(RegQueryValueExW(hk, L"sTimeFormat", NULL, &rtype, (BYTE *)rval, &rsz) == 0 && !lstrcmpW(rval, L"HH_mm_ss"),
              "NLS2-3: reg sTimeFormat='%ls'", rval);
        rsz = sizeof rval;
        CHECK(RegQueryValueExW(hk, L"sDecimal", NULL, &rtype, (BYTE *)rval, &rsz) == 0 && !lstrcmpW(rval, L"@"),
              "NLS2-3: reg sDecimal='%ls'", rval);
        RegCloseKey(hk);
    }

    /* Fresh child process must read persisted HKCU\Control Panel\International overrides */
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    CHECK(run_child_w(self, L"nls2_3_child") == 0, "NLS2-3: child process did not read HKCU International overrides");

    /* Restore */
    if (orig_sd[0]) SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SSHORTDATE, orig_sd);
    if (orig_tf[0]) SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STIMEFORMAT, orig_tf);
    if (orig_dec[0]) SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, orig_dec);
    printf("  NLS2-3 ok\n");
}

/* ================================================================== 7. NLS2-4: Win11 140 valid code pages */

static void test_nls2_4_codepages(void)
{
    /* All 140 Win11 26100 valid code pages (RUN23 sweep361 q1440.pages.valid) */
    static const UINT win11_cps[] = {
        37, 437, 500, 708, 720, 737, 775, 850, 852, 855, 857, 858,
        860, 861, 862, 863, 864, 865, 866, 869, 870, 874, 875,
        932, 936, 949, 950, 1026, 1047,
        1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149,
        1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258, 1361,
        10000, 10001, 10002, 10003, 10004, 10005, 10006, 10007, 10008,
        10010, 10017, 10021, 10029, 10079, 10081, 10082,
        20000, 20001, 20002, 20003, 20004, 20005,
        20105, 20106, 20107, 20108, 20127, 20261, 20269,
        20273, 20277, 20278, 20280, 20284, 20285, 20290, 20297,
        20420, 20423, 20424, 20833, 20838, 20866, 20871, 20880, 20905, 20924,
        20932, 20936, 20949, 21025, 21027, 21866,
        28591, 28592, 28593, 28594, 28595, 28596, 28597, 28598, 28599, 28603, 28605, 38598,
        50220, 50221, 50222, 50225, 50227, 50229, 51949, 52936, 54936,
        55000, 55001, 55002, 55003, 55004,
        57002, 57003, 57004, 57005, 57006, 57007, 57008, 57009, 57010, 57011,
        65000, 65001
    };
    const int n_cps = (int)(sizeof(win11_cps) / sizeof(win11_cps[0]));
    CHECK(n_cps == 140, "NLS2-4: expected 140 code pages in list, got %d", n_cps);

    int invalid_cnt = 0;
    for (int i = 0; i < n_cps; i++) {
        UINT cp = win11_cps[i];
        CPINFOEXW ci;
        if (!IsValidCodePage(cp) || !GetCPInfoExW(cp, 0, &ci) || ci.CodePage != cp || ci.MaxCharSize == 0) {
            if (invalid_cnt < 10) printf("  NLS2-4 missing/bad cp=%u\n", cp);
            invalid_cnt++;
        }
    }
    CHECK(invalid_cnt == 0, "NLS2-4: %d of 140 Win11 code pages invalid or missing CPINFOEX", invalid_cnt);

    /* 54936 GB18030: MaxCharSize==4, BMP CJK + 4-byte supplementary surrogate pair U+1F600 */
    CPINFOEXW ci;
    CHECK(GetCPInfoExW(54936, 0, &ci) && ci.MaxCharSize == 4, "NLS2-4: 54936 MaxCharSize=%u", ci.MaxCharSize);
    const WCHAR gb_in[] = { L'A', 0x4E2D, 0xD83D, 0xDE00, 0 }; /* "A中😀" */
    char gb_mb[32] = { 0 };
    int gbl = WideCharToMultiByte(54936, 0, gb_in, 4, gb_mb, sizeof gb_mb, NULL, NULL);
    CHECK(gbl == 7, "NLS2-4: GB18030 encode len=%d (want 1+2+4=7, err=%lu)", gbl, GetLastError());
    WCHAR gb_out[16] = { 0 };
    int gbw = MultiByteToWideChar(54936, 0, gb_mb, gbl, gb_out, 16);
    CHECK(gbw == 4 && !memcmp(gb_out, gb_in, 4 * sizeof(WCHAR)),
          "NLS2-4: GB18030 round-trip failed (len=%d)", gbw);

    /* 50220 ISO-2022-JP: round-trip Japanese + non-zero flags -> ERROR_INVALID_FLAGS (1004) */
    const WCHAR jp_in[] = { L'H', L'i', 0x65E5, 0x672C, 0 };
    char jp_mb[32] = { 0 };
    int jpl = WideCharToMultiByte(50220, 0, jp_in, 4, jp_mb, sizeof jp_mb, NULL, NULL);
    CHECK(jpl > 4, "NLS2-4: 50220 encode len=%d (err=%lu)", jpl, GetLastError());
    WCHAR jp_out[16] = { 0 };
    int jpw = MultiByteToWideChar(50220, 0, jp_mb, jpl, jp_out, 16);
    CHECK(jpw == 4 && !memcmp(jp_out, jp_in, 4 * sizeof(WCHAR)), "NLS2-4: 50220 round-trip failed (len=%d)", jpw);
    SetLastError(0);
    CHECK(MultiByteToWideChar(50220, MB_ERR_INVALID_CHARS, jp_mb, jpl, jp_out, 16) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "NLS2-4: 50220 MB non-zero flags err=%lu (want 1004)", GetLastError());
    SetLastError(0);
    CHECK(WideCharToMultiByte(50220, WC_NO_BEST_FIT_CHARS, jp_in, 4, jp_mb, sizeof jp_mb, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "NLS2-4: 50220 WC non-zero flags err=%lu (want 1004)", GetLastError());

    /* 52936 HZ-GB2312: round-trip Chinese + non-zero flags -> 1004 */
    const WCHAR hz_in[] = { L'A', 0x4E2D, 0x6587, L'Z', 0 };
    char hz_mb[32] = { 0 };
    int hzl = WideCharToMultiByte(52936, 0, hz_in, 4, hz_mb, sizeof hz_mb, NULL, NULL);
    WCHAR hz_out[16] = { 0 };
    int hzw = hzl > 0 ? MultiByteToWideChar(52936, 0, hz_mb, hzl, hz_out, 16) : 0;
    CHECK(hzw == 4 && !memcmp(hz_out, hz_in, 4 * sizeof(WCHAR)), "NLS2-4: 52936 HZ round-trip failed (hzl=%d hzw=%d)", hzl, hzw);
    SetLastError(0);
    CHECK(MultiByteToWideChar(52936, MB_ERR_INVALID_CHARS, hz_mb, hzl > 0 ? hzl : 1, hz_out, 16) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "NLS2-4: 52936 MB flags err=%lu", GetLastError());

    /* 20932 EUC-JP, 1361 Johab, 51949 EUC-KR, 37 EBCDIC */
    const UINT rt_cps[] = { 20932, 20936, 20949, 51949, 1361, 37, 500, 1026, 1047, 1140, 10006, 10007, 10029, 20924, 38598, 57002 };
    for (int i = 0; i < (int)(sizeof(rt_cps) / sizeof(rt_cps[0])); i++) {
        UINT cp = rt_cps[i];
        const WCHAR ascii[] = L"Hello123";
        char mb[32] = { 0 };
        WCHAR back[16] = { 0 };
        int ml = WideCharToMultiByte(cp, 0, ascii, 8, mb, sizeof mb, NULL, NULL);
        int wl = ml > 0 ? MultiByteToWideChar(cp, 0, mb, ml, back, 16) : 0;
        CHECK(wl == 8 && !memcmp(back, ascii, 8 * sizeof(WCHAR)),
              "NLS2-4: cp %u ASCII round-trip failed (ml=%d wl=%d err=%lu)", cp, ml, wl, GetLastError());
        if (cp == 37) CHECK((unsigned char)mb[0] == 0xC8 && (unsigned char)mb[1] == 0x85,
                            "NLS2-4: EBCDIC 37 'He' = %02X %02X (want C8 85)", (unsigned char)mb[0], (unsigned char)mb[1]);
    }

    /* 1361 Johab Korean Hangul round-trip */
    const WCHAR kr_in[] = { 0xD55C, 0xAE00, 0 }; /* "한글" */
    char kr_mb[16] = { 0 };
    WCHAR kr_out[8] = { 0 };
    int krl = WideCharToMultiByte(1361, 0, kr_in, 2, kr_mb, sizeof kr_mb, NULL, NULL);
    int krw = krl > 0 ? MultiByteToWideChar(1361, 0, kr_mb, krl, kr_out, 8) : 0;
    CHECK(krl == 4 && krw == 2 && !memcmp(kr_out, kr_in, 4), "NLS2-4: 1361 Johab round-trip failed (%d/%d)", krl, krw);

    /* Finding #2: ISO-2022 (50220) and HZ (52936) unmappable char inside CJK shift mode must exit shift cleanly */
    const WCHAR iso_unmap[] = { 0x65E5, 0x00E9, L'A', 0 };
    char iso_mb[32] = { 0 };
    WCHAR iso_back[16] = { 0 };
    int iul = WideCharToMultiByte(50220, 0, iso_unmap, 3, iso_mb, sizeof iso_mb, NULL, NULL);
    int iuw = iul > 0 ? MultiByteToWideChar(50220, 0, iso_mb, iul, iso_back, 16) : 0;
    CHECK(iuw == 3 && iso_back[0] == 0x65E5 && iso_back[1] == L'?' && iso_back[2] == L'A',
          "NLS2-4: 50220 unmappable-after-CJK corrupted stream (iuw=%d: %04X %04X %04X)",
          iuw, iso_back[0], iso_back[1], iso_back[2]);

    const WCHAR hz_unmap[] = { 0x4E2D, 0x2603, L'A', 0 };
    char hzu_mb[32] = { 0 };
    WCHAR hzu_back[16] = { 0 };
    int hul = WideCharToMultiByte(52936, 0, hz_unmap, 3, hzu_mb, sizeof hzu_mb, NULL, NULL);
    int huw = hul > 0 ? MultiByteToWideChar(52936, 0, hzu_mb, hul, hzu_back, 16) : 0;
    CHECK(huw == 3 && hzu_back[0] == 0x4E2D && hzu_back[1] == L'?' && hzu_back[2] == L'A',
          "NLS2-4: 52936 HZ unmappable-after-CJK corrupted stream (huw=%d: %04X %04X %04X)",
          huw, hzu_back[0], hzu_back[1], hzu_back[2]);

    /* Finding #2: defchar="" ('\0') must emit NUL byte on ICU (37) and iconv (1361) code pages */
    const WCHAR dc_in[] = { L'A', 0x2603, L'B', 0 };
    char dc_mb[16];
    BOOL dc_used = FALSE;
    memset(dc_mb, 0x55, sizeof dc_mb);
    int dcl = WideCharToMultiByte(37, 0, dc_in, 3, dc_mb, sizeof dc_mb, "", &dc_used);
    CHECK(dcl == 3 && (unsigned char)dc_mb[0] == 0xC1 && dc_mb[1] == 0 && (unsigned char)dc_mb[2] == 0xC2 && dc_used,
          "NLS2-4: CP 37 defchar=\"\" -> len=%d bytes=%02X %02X %02X used=%d",
          dcl, (unsigned char)dc_mb[0], (unsigned char)dc_mb[1], (unsigned char)dc_mb[2], dc_used);
    dc_used = FALSE;
    memset(dc_mb, 0x55, sizeof dc_mb);
    dcl = WideCharToMultiByte(1361, 0, dc_in, 3, dc_mb, sizeof dc_mb, "", &dc_used);
    CHECK(dcl == 3 && dc_mb[0] == 'A' && dc_mb[1] == 0 && dc_mb[2] == 'B' && dc_used,
          "NLS2-4: CP 1361 defchar=\"\" -> len=%d bytes=%02X %02X %02X used=%d",
          dcl, (unsigned char)dc_mb[0], (unsigned char)dc_mb[1], (unsigned char)dc_mb[2], dc_used);

    printf("  NLS2-4 ok\n");
}

/* ================================================================== 8. GFX-22: load-time dcomp.dll import */

typedef HRESULT (WINAPI *CreateDXGIFactory1_t)(REFIID, void **);
typedef HRESULT (WINAPI *CreateSwapChainForComposition_t)(void *, void *, const void *, void *, void **);
typedef ULONG (WINAPI *Release_t)(void *);

static void test_gfx22_dcomp_import(int argc)
{
    static const GUID IID_IDXGIFactory2_ = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
    /* Force a real PE load-time import of dcomp.dll (never called at runtime, so no DComp device is created first!) */
    if (argc == 99999) {
        void *unused = NULL;
        DCompositionCreateDevice(NULL, &IID_IDXGIFactory2_, &unused);
    }
    CHECK(GetModuleHandleW(L"dcomp.dll") != NULL, "GFX-22: dcomp.dll not statically imported at load time");

    HMODULE dxgi = LoadLibraryW(L"dxgi.dll");
    CHECK(dxgi != NULL, "GFX-22: LoadLibrary(dxgi.dll) failed (%lu)", GetLastError());
    if (!dxgi) return;
    CreateDXGIFactory1_t pCreate = (CreateDXGIFactory1_t)GetProcAddress(dxgi, "CreateDXGIFactory1");
    CHECK(pCreate != NULL, "GFX-22: CreateDXGIFactory1 missing");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(&IID_IDXGIFactory2_, &fac);
    if (SUCCEEDED(hr) && fac) {
        void **vt = *(void ***)fac;
        CreateSwapChainForComposition_t pComp = (CreateSwapChainForComposition_t)vt[24];
        void *sc = NULL;
        HRESULT chr = pComp(fac, NULL, NULL, NULL, &sc);
        /* Unhooked DXVK returns E_NOTIMPL (0x80004001); hooked dcomp returns DXGI_ERROR_INVALID_CALL (0x887A0001) */
        CHECK(chr != (HRESULT)0x80004001L,
              "GFX-22: CreateSwapChainForComposition returned E_NOTIMPL (dcomp hook not installed on load-time import!)");
        ((Release_t)vt[2])(fac);
    } else {
        /* Headless with no Vulkan adapter: still check dxgi factory hook or note gracefully */
        printf("  GFX-22: CreateDXGIFactory1(IDXGIFactory2) -> 0x%08lx (no adapter)\n", (unsigned long)hr);
    }
    printf("  GFX-22 ok\n");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 5 && !strcmp(argv[1], "acx12_child")) {
        WCHAR a2[MAX_PATH], a3[MAX_PATH], a4[16];
        MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, a2, MAX_PATH);
        MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, a3, MAX_PATH);
        MultiByteToWideChar(CP_UTF8, 0, argv[4], -1, a4, 16);
        return acx12_child(a2, a3, a4);
    }
    if (argc >= 2 && !strcmp(argv[1], "nls2_3_child"))
        return nls2_3_child();

    WCHAR base_tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, base_tmp);
    wsprintfW(g_tmp, L"%lstt_1440_lan_%lu", base_tmp, GetCurrentProcessId());
    CreateDirectoryW(g_tmp, NULL);

    test_gfx22_dcomp_import(argc);
    test_acx2_query_hmod_addr();
    test_acx12_dot_local();
    test_kl28_kl29_paths();
    test_nls2_2_mui();
    test_nls2_3_locale_override();
    test_nls2_4_codepages();
    test_h7p15_sigbus();

    remove_tree_w(g_tmp);
    if (g_fails) {
        printf("TEST_LOADER_ACTCTX_NLS_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_LOADER_ACTCTX_NLS_1440 all OK\n");
    return 0;
}
