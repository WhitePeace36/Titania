/* Regression test for Bodycam Pass 23 (w1440-bodycam-p23):
 *  1. Full x64 EAT prologue sweep across ntdll.dll, kernel32.dll, and kernelbase.dll:
 *     every standard Win64 export thunk (plus nt_body RtlDispatchException) uses the
 *     24-byte non-sled Win64 shadow-space prologue (>=16B straight-line branch/RIP-rel/0F 1F-free,
 *     zero 48 8B C9 48 8B D2 sled), matching on-disk system32 images, while non-shadow-space
 *     leaves (RtlCaptureContext, __chkstk) preserve caller RAX/RFLAGS/stack.
 *  2. Valid .reloc section & DIR_BASERELOC on ntdll.dll, kernel32.dll, and kernelbase.dll
 *     (characteristics, alignment, relocation block walk, VirtualQuery, on-disk parity).
 *  3. Live functional tests (both x64 and i386): RtlCaptureContext, RtlAdd/RemoveVectoredExceptionHandler
 *     + live KiUserExceptionDispatcher -> RtlDispatchException fault dispatch, LoadLibraryW,
 *     VirtualProtect, CreateFileW, and x64 14-byte verbatim-copy detour relocation. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

typedef PVOID (WINAPI *pAddVeh_t)(ULONG, PVECTORED_EXCEPTION_HANDLER);
typedef ULONG (WINAPI *pRemVeh_t)(PVOID);
typedef BOOL (WINAPI *pVirtProt_t)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef HANDLE (WINAPI *pCreateFileW_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);

static DWORD rva_to_off(const BYTE *buf, DWORD size, const IMAGE_NT_HEADERS *nt, DWORD rva)
{
    if (rva < nt->OptionalHeader.SizeOfHeaders) return rva < size ? rva : (DWORD)-1;
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD va = sec[i].VirtualAddress;
        DWORD vsz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vsz) {
            DWORD delta = rva - va;
            if (delta < sec[i].SizeOfRawData && sec[i].PointerToRawData + delta < size)
                return sec[i].PointerToRawData + delta;
            return (DWORD)-1;
        }
    }
    return (DWORD)-1;
}

static BYTE *read_sys_dll(const char *dll, DWORD *out_sz)
{
    *out_sz = 0;
    char sysdir[MAX_PATH] = { 0 }, path[MAX_PATH + 64];
    UINT slen = GetSystemDirectoryA(sysdir, MAX_PATH);
    if (!slen || slen >= MAX_PATH - 32) return NULL;
    snprintf(path, sizeof path, "%s\\%s", sysdir, dll);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(f, NULL);
    if (sz == INVALID_FILE_SIZE || sz < 0x100 || sz > 32 * 1024 * 1024) { CloseHandle(f); return NULL; }
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) { CloseHandle(f); return NULL; }
    DWORD got = 0, n = 0;
    while (got < sz && ReadFile(f, buf + got, sz - got, &n, NULL) && n) got += n;
    CloseHandle(f);
    if (got != sz) { free(buf); return NULL; }
    *out_sz = sz;
    return buf;
}

static const BYTE *eat_find_disk(const BYTE *buf, DWORD size, const char *target, DWORD *out_avail)
{
    *out_avail = 0;
    if (size < sizeof(IMAGE_DOS_HEADER)) return NULL;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > size) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    DWORD ed_off = rva_to_off(buf, size, nt, dd->VirtualAddress);
    if (ed_off == (DWORD)-1 || ed_off + sizeof(IMAGE_EXPORT_DIRECTORY) > size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(buf + ed_off);
    DWORD names_off = rva_to_off(buf, size, nt, ed->AddressOfNames);
    DWORD ords_off = rva_to_off(buf, size, nt, ed->AddressOfNameOrdinals);
    DWORD funcs_off = rva_to_off(buf, size, nt, ed->AddressOfFunctions);
    if (names_off == (DWORD)-1 || ords_off == (DWORD)-1 || funcs_off == (DWORD)-1) return NULL;
    const DWORD *names = (const DWORD *)(buf + names_off);
    const WORD *ords = (const WORD *)(buf + ords_off);
    const DWORD *funcs = (const DWORD *)(buf + funcs_off);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        DWORD noff = rva_to_off(buf, size, nt, names[i]);
        if (noff != (DWORD)-1 && !strcmp((const char *)(buf + noff), target)) {
            if (ords[i] >= ed->NumberOfFunctions) return NULL;
            DWORD rva = funcs[ords[i]];
            if (rva >= dd->VirtualAddress && rva < dd->VirtualAddress + dd->Size) return NULL;
            DWORD foff = rva_to_off(buf, size, nt, rva);
            if (foff == (DWORD)-1) return NULL;
            *out_avail = size - foff;
            return buf + foff;
        }
    }
    return NULL;
}

static void check_reloc_section(HMODULE mod, const char *dll)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    const IMAGE_SECTION_HEADER *rsec = NULL;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (!memcmp(sec[i].Name, ".reloc", 7)) { rsec = &sec[i]; break; }
    }
    CHECK(rsec != NULL, "%s: missing .reloc section", dll);
    if (!rsec) return;
    CHECK(rsec->Characteristics == (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE | IMAGE_SCN_CNT_INITIALIZED_DATA),
          "%s .reloc chars=%#lx", dll, (unsigned long)rsec->Characteristics);
    CHECK((rsec->VirtualAddress & 0xFFFu) == 0 && rsec->SizeOfRawData >= 0x1000u &&
          (rsec->SizeOfRawData & 0xFFFu) == 0 &&
          rsec->VirtualAddress + rsec->SizeOfRawData <= nt->OptionalHeader.SizeOfImage,
          "%s .reloc bounds bad va=%#lx raw=%#lx soi=%#lx", dll,
          (unsigned long)rsec->VirtualAddress, (unsigned long)rsec->SizeOfRawData,
          (unsigned long)nt->OptionalHeader.SizeOfImage);
    IMAGE_DATA_DIRECTORY dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    CHECK(dd.VirtualAddress == rsec->VirtualAddress && dd.Size >= 12u &&
          dd.Size == rsec->Misc.VirtualSize && dd.Size <= rsec->SizeOfRawData,
          "%s DIR_BASERELOC va=%#lx sz=%#lx vsz=%#lx raw=%#lx", dll,
          (unsigned long)dd.VirtualAddress, (unsigned long)dd.Size,
          (unsigned long)rsec->Misc.VirtualSize, (unsigned long)rsec->SizeOfRawData);

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(b + rsec->VirtualAddress, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.Type == MEM_IMAGE && mbi.AllocationBase == (void *)mod && mbi.Protect == PAGE_READONLY,
          "%s .reloc VQ failed type=%#lx prot=%#lx", dll, (unsigned long)mbi.Type, (unsigned long)mbi.Protect);

    DWORD at = 0, blks = 0, bad = 0;
    while (at < dd.Size) {
        if (dd.Size - at < 8u) { bad++; break; }
        DWORD pg = 0, bsz = 0;
        memcpy(&pg, b + dd.VirtualAddress + at, 4);
        memcpy(&bsz, b + dd.VirtualAddress + at + 4, 4);
        if (!pg || pg >= nt->OptionalHeader.SizeOfImage || bsz < 8u || (bsz & 3u) || bsz > dd.Size - at) {
            bad++; break;
        }
        for (DWORD k = 8u; k + 2u <= bsz; k += 2u) {
            WORD e = 0;
            memcpy(&e, b + dd.VirtualAddress + at + k, 2);
            WORD ty = (WORD)(e >> 12);
#ifdef _WIN64
            if (ty != IMAGE_REL_BASED_ABSOLUTE) bad++;
#else
            if (ty != IMAGE_REL_BASED_ABSOLUTE && ty != IMAGE_REL_BASED_HIGHLOW) bad++;
#endif
        }
        blks++;
        at += bsz;
    }
    CHECK(!bad && blks >= 1 && at == dd.Size, "%s .reloc walk bad=%lu blks=%lu at=%lu/%lu",
          dll, (unsigned long)bad, (unsigned long)blks, (unsigned long)at, (unsigned long)dd.Size);

    /* Disk parity for .reloc */
    DWORD fsz = 0;
    BYTE *disk = read_sys_dll(dll, &fsz);
    CHECK(disk != NULL, "%s: read_sys_dll failed", dll);
    if (disk) {
        const IMAGE_NT_HEADERS *fnt = (const IMAGE_NT_HEADERS *)(disk + ((const IMAGE_DOS_HEADER *)disk)->e_lfanew);
        const IMAGE_SECTION_HEADER *fsec = IMAGE_FIRST_SECTION(fnt);
        const IMAGE_SECTION_HEADER *fr = NULL;
        for (WORD i = 0; i < fnt->FileHeader.NumberOfSections; i++)
            if (!memcmp(fsec[i].Name, ".reloc", 7)) { fr = &fsec[i]; break; }
        CHECK(fr != NULL && fr->VirtualAddress == rsec->VirtualAddress &&
              fr->SizeOfRawData == rsec->SizeOfRawData &&
              fr->PointerToRawData + fr->SizeOfRawData <= fsz &&
              memcmp(disk + fr->PointerToRawData, b + rsec->VirtualAddress, rsec->SizeOfRawData) == 0,
              "%s: disk .reloc mismatch", dll);
        free(disk);
    }
}

#ifdef _WIN64
static const BYTE k_win64_head[24] = {
    0x48, 0x89, 0x4C, 0x24, 0x08,       /* mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,       /* mov [rsp+0x10], rdx */
    0x4C, 0x89, 0x44, 0x24, 0x18,       /* mov [rsp+0x18], r8 */
    0x4C, 0x89, 0x4C, 0x24, 0x20,       /* mov [rsp+0x20], r9 */
    0x48, 0x8B, 0x04, 0x24,             /* mov rax, [rsp] */
};
static const BYTE k_sled[6] = { 0x48, 0x8B, 0xC9, 0x48, 0x8B, 0xD2 };

static int is_custom_or_leaf_export(const char *dll, const char *name)
{
    if (!strcmp(name, "RtlCaptureContext") || !strcmp(name, "__chkstk") || !strcmp(name, "_chkstk") ||
        !strcmp(name, "_alloca_probe") || !strcmp(name, "_alloca_probe_16") || !strcmp(name, "_alloca_probe_8"))
        return 1;
    if (!strcmp(dll, "ntdll.dll")) {
        return !strcmp(name, "RtlUserThreadStart") || !strcmp(name, "LdrInitializeThunk") ||
               !strcmp(name, "KiUserExceptionDispatcher") || !strcmp(name, "KiUserApcDispatcher") ||
               !strcmp(name, "KiUserCallbackDispatcher") || !strcmp(name, "DbgBreakPoint") ||
               !strcmp(name, "DbgUserBreakPoint") || !strcmp(name, "wine_nt_to_unix_file_name") ||
               !strcmp(name, "wine_server_call") || !strcmp(name, "__wine_unix_call");
    }
    if (!strcmp(dll, "kernel32.dll"))
        return !strcmp(name, "GetProcAddress") || !strcmp(name, "BaseThreadInitThunk") || !strcmp(name, "DebugBreak");
    if (!strcmp(dll, "kernelbase.dll"))
        return !strcmp(name, "DebugBreak");
    return 0;
}

static size_t verify_straightline_16(const char *label, const BYTE *p)
{
    if (!p) { CHECK(0, "%s: NULL", label); return 0; }
    CHECK(memcmp(p, k_sled, sizeof k_sled) != 0, "%s: has mov-reg-reg sled", label);
    for (size_t k = 0; k + 1 < 24; k++) {
        if (p[k] == 0x0F && p[k + 1] == 0x1F) {
            CHECK(0, "%s: 0F 1F at +%zu", label, k);
            return 0;
        }
    }
    size_t off = 0;
    while (off < 16) {
        size_t i = off;
        if ((p[i] & 0xF0) == 0x40) i++;
        BYTE op = p[i++];
        if ((op >= 0x70 && op <= 0x7F) || op == 0xEB || op == 0xE8 || op == 0xE9 ||
            op == 0xC2 || op == 0xC3 || op == 0xCC || op == 0xFF) {
            CHECK(0, "%s: branch/control opcode %#x at +%zu", label, op, off);
            return 0;
        }
        if (op == 0x89 || op == 0x8B) {
            BYTE modrm = p[i++];
            BYTE mod = (BYTE)(modrm >> 6), rm = (BYTE)(modrm & 7);
            if (mod == 0 && rm == 5) { CHECK(0, "%s: RIP-rel at +%zu", label, off); return 0; }
            if (mod != 3 && rm == 4) { BYTE sib = p[i++]; if (mod == 0 && (sib & 7) == 5) i += 4; }
            if (mod == 1) i += 1;
            else if (mod == 2) i += 4;
            off = i;
        } else {
            CHECK(0, "%s: unexpected op %#x at +%zu", label, op, off);
            return 0;
        }
    }
    return off;
}

static void sweep_core_eat_x64(HMODULE mod, const char *dll)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + ((const IMAGE_DOS_HEADER *)b)->e_lfanew);
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    DWORD text_lo = sec[0].VirtualAddress, text_hi = text_lo + sec[0].SizeOfRawData;
    IMAGE_DATA_DIRECTORY dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(b + dd.VirtualAddress);
    const DWORD *names = (const DWORD *)(b + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(b + ed->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(b + ed->AddressOfFunctions);

    DWORD checked = 0, bad_head = 0, bad_sled = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *en = (const char *)(b + names[i]);
        DWORD rva = funcs[ords[i]];
        if (rva >= dd.VirtualAddress && rva < dd.VirtualAddress + dd.Size) continue; /* forwarder */
        if (rva < text_lo || rva >= text_hi) continue;                               /* .data export */
        const BYTE *p = b + rva;
        if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) continue;  /* Nt/Zw syscall stub */
        if (is_custom_or_leaf_export(dll, en)) continue;
        checked++;
        if (memcmp(p, k_sled, sizeof k_sled) == 0) {
            if (bad_sled < 5) fprintf(stderr, "SLED %s!%s\n", dll, en);
            bad_sled++;
        }
        if (memcmp(p, k_win64_head, sizeof k_win64_head) != 0 ||
            !(p[24] == 0xE8 || (p[24] == 0xFF && p[25] == 0x25))) {
            if (bad_head < 5) fprintf(stderr, "HEAD %s!%s: %02x %02x %02x %02x @24=%02x %02x\n",
                                      dll, en, p[0], p[1], p[2], p[3], p[24], p[25]);
            bad_head++;
        }
    }
    CHECK(checked > 500 && bad_sled == 0 && bad_head == 0,
          "%s EAT sweep: checked=%lu bad_sled=%lu bad_head=%lu",
          dll, (unsigned long)checked, (unsigned long)bad_sled, (unsigned long)bad_head);
}

typedef struct { BYTE *target, *tramp; BYTE saved[24]; size_t len; DWORD oldp; } detour_t;
static int detour_on(detour_t *d, void *target, void *hook, size_t len, void **out_tramp)
{
    memset(d, 0, sizeof *d);
    d->target = (BYTE *)target; d->len = len;
    d->tramp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!d->tramp) return 0;
    memcpy(d->saved, d->target, len);
    memcpy(d->tramp, d->target, len);
    BYTE *res = d->target + len;
    d->tramp[len] = 0xFF; d->tramp[len + 1] = 0x25; memset(d->tramp + len + 2, 0, 4);
    memcpy(d->tramp + len + 6, &res, 8);
    FlushInstructionCache(GetCurrentProcess(), d->tramp, len + 14);
    *out_tramp = d->tramp;
    if (!VirtualProtect(d->target, len, PAGE_EXECUTE_READWRITE, &d->oldp)) {
        VirtualFree(d->tramp, 0, MEM_RELEASE); d->tramp = NULL; return 0;
    }
    BYTE patch[24]; memset(patch, 0x90, sizeof patch);
    patch[0] = 0xFF; patch[1] = 0x25; memset(patch + 2, 0, 4); memcpy(patch + 6, &hook, 8);
    memcpy(d->target, patch, len);
    FlushInstructionCache(GetCurrentProcess(), d->target, len);
    return 1;
}
static void detour_off(detour_t *d)
{
    if (!d->tramp) return;
    DWORD tmp = 0;
    memcpy(d->target, d->saved, d->len);
    FlushInstructionCache(GetCurrentProcess(), d->target, d->len);
    VirtualProtect(d->target, d->len, d->oldp, &tmp);
    VirtualFree(d->tramp, 0, MEM_RELEASE);
    d->tramp = NULL;
}

static pAddVeh_t g_tramp_addveh;
static pVirtProt_t g_tramp_vp;
static pCreateFileW_t g_tramp_cfw;
static volatile LONG g_hk_addveh, g_hk_vp, g_hk_cfw;
static PVOID WINAPI hk_addveh(ULONG first, PVECTORED_EXCEPTION_HANDLER h)
{ InterlockedIncrement(&g_hk_addveh); return g_tramp_addveh(first, h); }
static BOOL WINAPI hk_vp(LPVOID a, SIZE_T s, DWORD np, PDWORD op)
{ InterlockedIncrement(&g_hk_vp); return g_tramp_vp(a, s, np, op); }
static HANDLE WINAPI hk_cfw(LPCWSTR p, DWORD acc, DWORD sh, LPSECURITY_ATTRIBUTES sa, DWORD cd, DWORD fl, HANDLE tmpl)
{ InterlockedIncrement(&g_hk_cfw); return g_tramp_cfw(p, acc, sh, sa, cd, fl, tmpl); }
#endif

static volatile LONG g_veh_hits;
static volatile ULONG g_veh_code;
static LONG CALLBACK test_veh_handler(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE2323230u) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(nt && k32 && kb, "core DLL handles");
    if (!nt || !k32 || !kb) return 1;

    /* 1. .reloc section & DIR_BASERELOC on ntdll, kernel32, kernelbase */
    check_reloc_section(nt, "ntdll.dll");
    check_reloc_section(k32, "kernel32.dll");
    check_reloc_section(kb, "kernelbase.dll");

#ifdef _WIN64
    /* 2. Full x64 EAT sweep + named targets + RtlDispatchException + disk parity */
    sweep_core_eat_x64(nt, "ntdll.dll");
    sweep_core_eat_x64(k32, "kernel32.dll");
    sweep_core_eat_x64(kb, "kernelbase.dll");

    /* RtlDispatchException in nt_body (reached via KiUserExceptionDispatcher E8 rel32 at +0x29) */
    const BYTE *kued = (const BYTE *)(void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(kued && kued[0x29] == 0xE8, "KiUserExceptionDispatcher E8 call missing");
    if (kued && kued[0x29] == 0xE8) {
        int32_t rel = 0;
        memcpy(&rel, kued + 0x2A, 4);
        const BYTE *rtldisp = kued + 0x29 + 5 + rel;
        CHECK(memcmp(rtldisp, k_win64_head, sizeof k_win64_head) == 0 && rtldisp[24] == 0xFF && rtldisp[25] == 0x25,
              "RtlDispatchException nt_body prologue mismatch");
        CHECK(verify_straightline_16("ntdll!RtlDispatchException", rtldisp) >= 16, "RtlDispatchException straight-line");
    }

    static const struct { const char *dll; HMODULE mod; const char *sym; } key_syms[] = {
        { "ntdll.dll",      NULL, "RtlAddVectoredExceptionHandler" },
        { "ntdll.dll",      NULL, "RtlRemoveVectoredExceptionHandler" },
        { "ntdll.dll",      NULL, "RtlCreateUserThread" },
        { "ntdll.dll",      NULL, "RtlExitUserProcess" },
        { "ntdll.dll",      NULL, "LdrProcessInitializationComplete" },
        { "kernel32.dll",   NULL, "VirtualProtect" },
        { "kernel32.dll",   NULL, "LoadLibraryW" },
        { "kernel32.dll",   NULL, "CreateFileW" },
        { "kernelbase.dll", NULL, "VirtualProtect" },
        { "kernelbase.dll", NULL, "LoadLibraryW" },
        { "kernelbase.dll", NULL, "CreateFileW" },
    };
    DWORD nt_sz = 0, k32_sz = 0, kb_sz = 0;
    BYTE *nt_disk = read_sys_dll("ntdll.dll", &nt_sz);
    BYTE *k32_disk = read_sys_dll("kernel32.dll", &k32_sz);
    BYTE *kb_disk = read_sys_dll("kernelbase.dll", &kb_sz);
    CHECK(nt_disk && k32_disk && kb_disk, "read disk core DLLs");
    for (size_t i = 0; i < sizeof key_syms / sizeof key_syms[0]; i++) {
        HMODULE m = !strcmp(key_syms[i].dll, "ntdll.dll") ? nt :
                    !strcmp(key_syms[i].dll, "kernel32.dll") ? k32 : kb;
        const BYTE *disk = !strcmp(key_syms[i].dll, "ntdll.dll") ? nt_disk :
                           !strcmp(key_syms[i].dll, "kernel32.dll") ? k32_disk : kb_disk;
        DWORD dsz = !strcmp(key_syms[i].dll, "ntdll.dll") ? nt_sz :
                    !strcmp(key_syms[i].dll, "kernel32.dll") ? k32_sz : kb_sz;
        const BYTE *p = (const BYTE *)(void *)GetProcAddress(m, key_syms[i].sym);
        CHECK(p != NULL, "missing %s!%s", key_syms[i].dll, key_syms[i].sym);
        if (p) {
            CHECK(memcmp(p, k_win64_head, sizeof k_win64_head) == 0, "%s!%s head mismatch", key_syms[i].dll, key_syms[i].sym);
            CHECK(verify_straightline_16(key_syms[i].sym, p) >= 16, "%s!%s straight-line", key_syms[i].dll, key_syms[i].sym);
            if (disk) {
                DWORD avail = 0;
                const BYTE *dp = eat_find_disk(disk, dsz, key_syms[i].sym, &avail);
                CHECK(dp && avail >= 29 && memcmp(dp, p, 29) == 0, "%s!%s disk parity", key_syms[i].dll, key_syms[i].sym);
            }
        }
    }
    free(nt_disk); free(k32_disk); free(kb_disk);
#endif

    /* 3. Functional: RtlCaptureContext (preserves caller RAX/R10/R11 on x64, EAX/ECX/EDX on i386) */
    {
        void *rc_fn = (void *)GetProcAddress(nt, "RtlCaptureContext");
        CHECK(rc_fn != NULL, "RtlCaptureContext");
        if (rc_fn) {
            CONTEXT c;
            memset(&c, 0, sizeof c);
#ifdef _WIN64
            __asm__ __volatile__(
                "movq %0, %%rcx\n\t"
                "movabs $0x1122334455667788, %%rax\n\t"
                "movabs $0x99aabbccddeeff00, %%r10\n\t"
                "movabs $0x55aa55aa12345678, %%r11\n\t"
                "call *%1\n\t"
                : : "r"(&c), "r"(rc_fn)
                : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
            CHECK(c.Rax == 0x1122334455667788ULL && c.R10 == 0x99aabbccddeeff00ULL && c.R11 == 0x55aa55aa12345678ULL,
                  "RtlCaptureContext regs rax=%#llx r10=%#llx r11=%#llx",
                  (unsigned long long)c.Rax, (unsigned long long)c.R10, (unsigned long long)c.R11);
#else
            __asm__ __volatile__(
                "pushl %0\n\t"
                "movl $0x11223344, %%eax\n\t"
                "movl $0x55667788, %%ecx\n\t"
                "movl $0x99aabbcc, %%edx\n\t"
                "call *%1\n\t"
                : : "r"(&c), "r"(rc_fn)
                : "eax", "ecx", "edx", "cc", "memory");
            CHECK(c.Eax == 0x11223344u && c.Ecx == 0x55667788u && c.Edx == 0x99aabbccu,
                  "RtlCaptureContext32 regs eax=%#lx", (unsigned long)c.Eax);
#endif
        }
    }

    /* 4. Functional: RtlAddVectoredExceptionHandler + RaiseException (KiUserExceptionDispatcher -> RtlDispatchException) */
    {
        pAddVeh_t pAdd = (pAddVeh_t)(void *)GetProcAddress(nt, "RtlAddVectoredExceptionHandler");
        pRemVeh_t pRem = (pRemVeh_t)(void *)GetProcAddress(nt, "RtlRemoveVectoredExceptionHandler");
        CHECK(pAdd && pRem, "RtlAdd/RemoveVectoredExceptionHandler");
        if (pAdd && pRem) {
            PVOID h = pAdd(1, test_veh_handler);
            CHECK(h != NULL, "RtlAddVectoredExceptionHandler returned NULL");
            if (h) {
                g_veh_hits = 0; g_veh_code = 0;
                RaiseException(0xE2323230u, 0, 0, NULL);
                CHECK(g_veh_hits == 1 && g_veh_code == 0xE2323230u,
                      "VEH/RtlDispatchException hits=%ld code=%#lx", g_veh_hits, (unsigned long)g_veh_code);
                CHECK(pRem(h) != 0, "RtlRemoveVectoredExceptionHandler failed");
            }
        }
    }

    /* 5. Functional: LoadLibraryW, VirtualProtect, CreateFileW */
    {
        HMODULE ver = LoadLibraryW(L"version.dll");
        CHECK(ver != NULL, "LoadLibraryW(version.dll)");
        if (ver) CHECK(FreeLibrary(ver), "FreeLibrary(version.dll)");

        void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc");
        if (pg) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &oldp) && oldp == PAGE_READWRITE, "VirtualProtect RO");
            CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp) && oldp == PAGE_READONLY, "VirtualProtect RW");
            CHECK(VirtualFree(pg, 0, MEM_RELEASE), "VirtualFree");
        }

        HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(nul != INVALID_HANDLE_VALUE, "CreateFileW(NUL)");
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    }

#ifdef _WIN64
    /* 6. x64 14-byte verbatim-copy detour relocation on RtlAddVectoredExceptionHandler, VirtualProtect, CreateFileW */
    {
        detour_t d_veh, d_vp, d_cfw;
        void *p_veh = (void *)GetProcAddress(nt, "RtlAddVectoredExceptionHandler");
        void *p_vp  = (void *)GetProcAddress(k32, "VirtualProtect");
        void *p_cfw = (void *)GetProcAddress(kb, "CreateFileW");
        CHECK(detour_on(&d_veh, p_veh, (void *)hk_addveh, 15, (void **)&g_tramp_addveh), "detour AddVEH");
        CHECK(detour_on(&d_vp,  p_vp,  (void *)hk_vp,     15, (void **)&g_tramp_vp),     "detour VirtualProtect");
        CHECK(detour_on(&d_cfw, p_cfw, (void *)hk_cfw,    15, (void **)&g_tramp_cfw),    "detour CreateFileW");

        if (d_veh.tramp) {
            g_hk_addveh = 0; g_veh_hits = 0;
            PVOID h = ((pAddVeh_t)p_veh)(1, test_veh_handler);
            CHECK(h != NULL && g_hk_addveh == 1, "detoured AddVEH h=%p hits=%ld", h, g_hk_addveh);
            if (h) {
                RaiseException(0xE2323230u, 0, 0, NULL);
                CHECK(g_veh_hits == 1, "detoured VEH raise");
                RemoveVectoredExceptionHandler(h);
            }
            detour_off(&d_veh);
        }
        if (d_vp.tramp) {
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD oldp = 0;
            g_hk_vp = 0;
            CHECK(pg && ((pVirtProt_t)p_vp)(pg, 4096, PAGE_READONLY, &oldp) && g_hk_vp >= 1 && oldp == PAGE_READWRITE,
                  "detoured VirtualProtect hits=%ld", g_hk_vp);
            if (pg) VirtualFree(pg, 0, MEM_RELEASE);
            detour_off(&d_vp);
        }
        if (d_cfw.tramp) {
            g_hk_cfw = 0;
            HANDLE h = ((pCreateFileW_t)p_cfw)(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                NULL, OPEN_EXISTING, 0, NULL);
            CHECK(h != INVALID_HANDLE_VALUE && g_hk_cfw == 1, "detoured CreateFileW h=%p hits=%ld", h, g_hk_cfw);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            detour_off(&d_cfw);
        }
    }
#endif

    if (g_fail) {
        fprintf(stderr, "TEST_BODYCAM_P23_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_BODYCAM_P23_1440 OK\n");
    return 0;
}
