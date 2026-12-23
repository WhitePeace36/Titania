/*
 * Topic 530 (ntdll.dll Wave 1):
 *   1. Builtin PE section order: .text first at RVA 0x1000 (BaseOfCode == 0x1000), .rdata,
 *      .pdata (x64), .rsrc (base DLLs), .reloc (i386), .data (last) + 100% disk==memory parity.
 *   2. Real sorted .pdata (IMAGE_DIRECTORY_ENTRY_EXCEPTION) + leaf UNWIND_INFO in .rdata,
 *      RtlLookupFunctionEntry / RtlLookupFunctionTable / RtlVirtualUnwind on x64 builtins.
 *   3. Real Windows PE OptionalHeader.CheckSum matching CheckSumMappedFile on disk and memory.
 *   4. Win10 PEB_LDR_DATA (0x58 x64 / 0x30 i386) & LDR_DATA_TABLE_ENTRY (0x120 x64 / 0xA8 i386):
 *      HashLinks, DdagNode, NodeModuleLink, OriginalBase, LoadTime, BaseNameHashValue, LoadReason.
 *   5. 5 core ntdll.dll exports: LdrSystemDllInitBlock, _fltused, and i386 KiFastSystemCall,
 *      KiFastSystemCallRet, KiIntSystemCall.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;

typedef struct _RTL_BALANCED_NODE_ {
    struct _RTL_BALANCED_NODE_ *Left;
    struct _RTL_BALANCED_NODE_ *Right;
    ULONG_PTR ParentValue;
} RTL_BALANCED_NODE_;

typedef struct _LDR_DDAG_NODE_ {
    LIST_ENTRY Modules;
    PVOID ServiceTagList;
    LONG LoadCount;
    ULONG LoadWhileUnloadingCount;
    ULONG LowestLink;
    PVOID DependenciesTail;
    PVOID IncomingDependenciesTail;
    LONG State;
    PVOID CondenseLink;
    ULONG PreorderNumber;
} LDR_DDAG_NODE_;

typedef struct _LDR_DATA_TABLE_ENTRY_ {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING_ FullDllName;
    UNICODE_STRING_ BaseDllName;
    ULONG Flags;
    USHORT LoadCount;
    USHORT TlsIndex;
    LIST_ENTRY HashLinks;
    ULONG TimeDateStamp;
    PVOID EntryPointActivationContext;
    PVOID Lock;
    LDR_DDAG_NODE_ *DdagNode;
    LIST_ENTRY NodeModuleLink;
    PVOID LoadContext;
    PVOID ParentDllBase;
    PVOID SwitchBackContext;
    RTL_BALANCED_NODE_ BaseAddressIndexNode;
    RTL_BALANCED_NODE_ MappingInfoIndexNode;
    ULONG_PTR OriginalBase;
    LARGE_INTEGER LoadTime;
    ULONG BaseNameHashValue;
    ULONG LoadReason;
    ULONG ImplicitPathOptions;
    ULONG ReferenceCount;
    ULONG DependentLoadFlags;
    BYTE SigningLevel;
    BYTE Pad2[3];
} LDR_DATA_TABLE_ENTRY_;

typedef struct _PEB_LDR_DATA_ {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
    PVOID EntryInProgress;
    BOOLEAN ShutdownInProgress;
    HANDLE ShutdownThreadId;
} PEB_LDR_DATA_;

typedef struct _PS_SYSTEM_DLL_INIT_BLOCK_ {
    ULONG Size;
    ULONG Pad0;
    ULONGLONG SystemDllWowRelocation;
    ULONGLONG SystemDllNativeRelocation;
    ULONGLONG Wow64SharedInformation[16];
    ULONG RngData;
    ULONG Flags;
    ULONGLONG MitigationOptionsMap[3];
    ULONGLONG MitigationAuditOptionsMap[3];
    ULONGLONG HotPatchState;
    ULONGLONG CfgBitMap;
    ULONGLONG CfgBitMapSize;
    ULONGLONG Wow64CfgBitMap;
} PS_SYSTEM_DLL_INIT_BLOCK_;

#ifdef _WIN64
_Static_assert(sizeof(PEB_LDR_DATA_) == 0x58, "PEB_LDR_DATA x64 size");
_Static_assert(offsetof(PEB_LDR_DATA_, EntryInProgress) == 0x40, "PEB_LDR_DATA.EntryInProgress x64");
_Static_assert(offsetof(PEB_LDR_DATA_, ShutdownInProgress) == 0x48, "PEB_LDR_DATA.ShutdownInProgress x64");
_Static_assert(offsetof(PEB_LDR_DATA_, ShutdownThreadId) == 0x50, "PEB_LDR_DATA.ShutdownThreadId x64");
_Static_assert(sizeof(LDR_DATA_TABLE_ENTRY_) == 0x120, "LDR_DATA_TABLE_ENTRY x64 size");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, HashLinks) == 0x70, "HashLinks x64");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, EntryPointActivationContext) == 0x88, "EntryPointActivationContext x64");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, DdagNode) == 0x98, "DdagNode x64");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, NodeModuleLink) == 0xA0, "NodeModuleLink x64");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, OriginalBase) == 0xF8, "OriginalBase x64");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, LoadTime) == 0x100, "LoadTime x64");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, BaseNameHashValue) == 0x108, "BaseNameHashValue x64");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, LoadReason) == 0x10C, "LoadReason x64");
#else
_Static_assert(sizeof(PEB_LDR_DATA_) == 0x30, "PEB_LDR_DATA i386 size");
_Static_assert(offsetof(PEB_LDR_DATA_, EntryInProgress) == 0x24, "PEB_LDR_DATA.EntryInProgress i386");
_Static_assert(offsetof(PEB_LDR_DATA_, ShutdownInProgress) == 0x28, "PEB_LDR_DATA.ShutdownInProgress i386");
_Static_assert(offsetof(PEB_LDR_DATA_, ShutdownThreadId) == 0x2C, "PEB_LDR_DATA.ShutdownThreadId i386");
_Static_assert(sizeof(LDR_DATA_TABLE_ENTRY_) == 0xA8, "LDR_DATA_TABLE_ENTRY i386 size");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, HashLinks) == 0x3C, "HashLinks i386");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, EntryPointActivationContext) == 0x48, "EntryPointActivationContext i386");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, DdagNode) == 0x50, "DdagNode i386");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, NodeModuleLink) == 0x54, "NodeModuleLink i386");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, OriginalBase) == 0x80, "OriginalBase i386");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, LoadTime) == 0x88, "LoadTime i386");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, BaseNameHashValue) == 0x90, "BaseNameHashValue i386");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY_, LoadReason) == 0x94, "LoadReason i386");
#endif
_Static_assert(sizeof(PS_SYSTEM_DLL_INIT_BLOCK_) == 0xF0, "PS_SYSTEM_DLL_INIT_BLOCK size");

static void *walk_eat(HMODULE mod, const char *target)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (strcmp((const char *)(base + names[i]), target) == 0)
            return (void *)(base + funcs[ords[i]]);
    }
    return NULL;
}

static BYTE *read_sys_dll(const char *dll, DWORD *out_len)
{
    char path[MAX_PATH];
    UINT n = GetSystemDirectoryA(path, MAX_PATH);
    snprintf(path + n, sizeof path - n, "\\%s", dll);
    HANDLE fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (fh == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(fh, NULL);
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD got = 0;
    if (!buf || !ReadFile(fh, buf, sz, &got, NULL) || got != sz) {
        CloseHandle(fh);
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        return NULL;
    }
    CloseHandle(fh);
    *out_len = sz;
    return buf;
}

static const IMAGE_SECTION_HEADER *find_section(const IMAGE_NT_HEADERS *nt, const char *name)
{
    const IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (strncmp((const char *)s[i].Name, name, 8) == 0) return &s[i];
    return NULL;
}

static void test_pe_layout_and_checksum(void)
{
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    typedef PIMAGE_NT_HEADERS (WINAPI *CheckSumMappedFile_t)(PVOID, DWORD, PDWORD, PDWORD);
    CheckSumMappedFile_t pCheckSum = ih ? (CheckSumMappedFile_t)(void *)GetProcAddress(ih, "CheckSumMappedFile") : NULL;
    CHECK(pCheckSum != NULL, "missing imagehlp!CheckSumMappedFile");

    static const char *const dlls[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll", "win32u.dll" };
    for (size_t i = 0; i < sizeof dlls / sizeof dlls[0]; i++) {
        HMODULE m = GetModuleHandleA(dlls[i]);
        if (!m) m = LoadLibraryA(dlls[i]);
        CHECK(m != NULL, "load %s failed", dlls[i]);
        if (!m) continue;

        const BYTE *b = (const BYTE *)m;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
        const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);

        CHECK(nt->FileHeader.NumberOfSections >= 3, "%s NumberOfSections=%u", dlls[i], (unsigned)nt->FileHeader.NumberOfSections);
        /* Section[0] MUST be .text at RVA 0x1000 with BaseOfCode == 0x1000 */
        CHECK(strncmp((const char *)sec[0].Name, ".text", 8) == 0, "%s sec[0]=%.8s want .text", dlls[i], (const char *)sec[0].Name);
        CHECK(sec[0].VirtualAddress == 0x1000, "%s .text VA=%#lx want 0x1000", dlls[i], (unsigned long)sec[0].VirtualAddress);
        CHECK(sec[0].PointerToRawData == 0x1000, "%s .text raw=%#lx want 0x1000", dlls[i], (unsigned long)sec[0].PointerToRawData);
        CHECK(sec[0].Characteristics == 0x60000020u, "%s .text chars=%#lx", dlls[i], (unsigned long)sec[0].Characteristics);
        CHECK(nt->OptionalHeader.BaseOfCode == 0x1000, "%s BaseOfCode=%#lx want 0x1000", dlls[i], (unsigned long)nt->OptionalHeader.BaseOfCode);
        CHECK(nt->OptionalHeader.SizeOfCode == sec[0].SizeOfRawData, "%s SizeOfCode mismatch", dlls[i]);

        /* Section[1] MUST be .rdata after .text, holding export directory */
        CHECK(strncmp((const char *)sec[1].Name, ".rdata", 8) == 0, "%s sec[1]=%.8s want .rdata", dlls[i], (const char *)sec[1].Name);
        CHECK(sec[1].VirtualAddress == sec[0].VirtualAddress + sec[0].Misc.VirtualSize, "%s .rdata VA=%#lx", dlls[i], (unsigned long)sec[1].VirtualAddress);
        const IMAGE_DATA_DIRECTORY *exp = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        CHECK(exp->VirtualAddress == sec[1].VirtualAddress && exp->Size > 0 && exp->Size <= sec[1].Misc.VirtualSize,
              "%s DIR_EXPORT VA=%#lx sz=%#lx", dlls[i], (unsigned long)exp->VirtualAddress, (unsigned long)exp->Size);

        /* Last section MUST be .data */
        const IMAGE_SECTION_HEADER *last = &sec[nt->FileHeader.NumberOfSections - 1];
        CHECK(strncmp((const char *)last->Name, ".data", 8) == 0, "%s last=%.8s want .data", dlls[i], (const char *)last->Name);
#ifdef _WIN64
        /* Section[2] MUST be .pdata on x64 */
        CHECK(strncmp((const char *)sec[2].Name, ".pdata", 8) == 0, "%s sec[2]=%.8s want .pdata", dlls[i], (const char *)sec[2].Name);
        const IMAGE_DATA_DIRECTORY *exc = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        CHECK(exc->VirtualAddress == sec[2].VirtualAddress && exc->Size == sec[2].Misc.VirtualSize && exc->Size > 0 && (exc->Size % 12) == 0,
              "%s DIR_EXCEPTION VA=%#lx sz=%#lx vsz=%#lx", dlls[i],
              (unsigned long)exc->VirtualAddress, (unsigned long)exc->Size, (unsigned long)sec[2].Misc.VirtualSize);
        CHECK(last->Characteristics == 0xC0000040u, "%s .data chars=%#lx want 0xC0000040", dlls[i], (unsigned long)last->Characteristics);
#endif

        /* CheckSum non-zero and matches disk file + CheckSumMappedFile */
        CHECK(nt->OptionalHeader.CheckSum != 0, "%s mem CheckSum == 0", dlls[i]);
        DWORD fsz = 0;
        BYTE *f = read_sys_dll(dlls[i], &fsz);
        CHECK(f != NULL && fsz >= 0x1000, "%s disk file read failed", dlls[i]);
        if (f) {
            const IMAGE_NT_HEADERS *fnt = (const IMAGE_NT_HEADERS *)(f + ((const IMAGE_DOS_HEADER *)f)->e_lfanew);
            CHECK(fnt->OptionalHeader.CheckSum == nt->OptionalHeader.CheckSum,
                  "%s disk CheckSum=%#lx != mem CheckSum=%#lx", dlls[i],
                  (unsigned long)fnt->OptionalHeader.CheckSum, (unsigned long)nt->OptionalHeader.CheckSum);
            if (pCheckSum) {
                DWORD hsum = 0, csum = 0;
                PIMAGE_NT_HEADERS rnt = pCheckSum(f, fsz, &hsum, &csum);
                CHECK(rnt == fnt && hsum == csum && csum == nt->OptionalHeader.CheckSum,
                      "%s CheckSumMappedFile hsum=%#lx csum=%#lx mem=%#lx", dlls[i],
                      (unsigned long)hsum, (unsigned long)csum, (unsigned long)nt->OptionalHeader.CheckSum);
            }
#ifdef _WIN64
            /* Verify disk == memory parity across .text, .rdata, .pdata, .rsrc (skipping snapped read-only .rdata IAT
             * declared by IMAGE_DIRECTORY_ENTRY_IAT, whose slots are validated individually as live ntdll VAs). */
            IMAGE_DATA_DIRECTORY iat = fnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
            IMAGE_DATA_DIRECTORY miat = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
            CHECK(iat.VirtualAddress == miat.VirtualAddress && iat.Size == miat.Size,
                  "%s DIR_IAT disk (%#lx/%#lx) != mem (%#lx/%#lx)", dlls[i],
                  (unsigned long)iat.VirtualAddress, (unsigned long)iat.Size,
                  (unsigned long)miat.VirtualAddress, (unsigned long)miat.Size);
            HMODULE nt_mod = GetModuleHandleA("ntdll.dll");
            ULONG_PTR nt_lo = (ULONG_PTR)nt_mod;
            ULONG_PTR nt_hi = nt_lo + ((const IMAGE_NT_HEADERS *)((const BYTE *)nt_mod + ((const IMAGE_DOS_HEADER *)nt_mod)->e_lfanew))->OptionalHeader.SizeOfImage;
            const IMAGE_SECTION_HEADER *fsec = IMAGE_FIRST_SECTION(fnt);
            for (WORD s = 0; s < fnt->FileHeader.NumberOfSections; s++) {
                DWORD raw = fsec[s].SizeOfRawData;
                if (!raw || (fsec[s].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
                DWORD sec_lo = fsec[s].VirtualAddress, sec_hi = sec_lo + raw;
                if (iat.VirtualAddress && iat.Size && iat.VirtualAddress >= sec_lo && iat.VirtualAddress + iat.Size <= sec_hi) {
                    DWORD pre = iat.VirtualAddress - sec_lo;
                    DWORD post_off = iat.VirtualAddress + iat.Size - sec_lo;
                    CHECK((!pre || memcmp(f + fsec[s].PointerToRawData, b + sec_lo, pre) == 0) &&
                          (post_off >= raw || memcmp(f + fsec[s].PointerToRawData + post_off, b + sec_lo + post_off, raw - post_off) == 0),
                          "%s section %.8s disk != memory outside DIR_IAT", dlls[i], (const char *)fsec[s].Name);
                    CHECK(iat.Size >= 16 && (iat.Size % 8) == 0, "%s DIR_IAT bad size %#lx", dlls[i], (unsigned long)iat.Size);
                    IMAGE_DATA_DIRECTORY imp = fnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
                    CHECK(imp.VirtualAddress >= sec_lo && imp.VirtualAddress + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= sec_hi,
                          "%s DIR_IMPORT outside section %.8s", dlls[i], (const char *)fsec[s].Name);
                    if (imp.VirtualAddress >= sec_lo && imp.VirtualAddress + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= sec_hi) {
                        const IMAGE_IMPORT_DESCRIPTOR *desc = (const IMAGE_IMPORT_DESCRIPTOR *)(b + imp.VirtualAddress);
                        CHECK(desc->FirstThunk == iat.VirtualAddress, "%s DIR_IMPORT FirstThunk=%#lx != DIR_IAT=%#lx",
                              dlls[i], (unsigned long)desc->FirstThunk, (unsigned long)iat.VirtualAddress);
                    }
                    DWORD nslots = iat.Size / 8;
                    for (DWORD k = 0; k < nslots; k++) {
                        ULONG_PTR mv = 0, fv = 0;
                        memcpy(&mv, b + iat.VirtualAddress + k * 8, 8);
                        memcpy(&fv, f + fsec[s].PointerToRawData + pre + k * 8, 8);
                        if (k + 1 == nslots)
                            CHECK(mv == 0 && fv == 0, "%s IAT terminator[%lu] non-zero", dlls[i], (unsigned long)k);
                        else
                            CHECK(mv >= nt_lo && mv < nt_hi && fv >= sec_lo && fv < sec_hi,
                                  "%s IAT[%lu] bad mem=%#llx disk=%#llx", dlls[i], (unsigned long)k,
                                  (unsigned long long)mv, (unsigned long long)fv);
                    }
                } else {
                    CHECK(memcmp(f + fsec[s].PointerToRawData, b + sec_lo, raw) == 0,
                          "%s section %.8s disk != memory", dlls[i], (const char *)fsec[s].Name);
                }
            }
#endif
            VirtualFree(f, 0, MEM_RELEASE);
        }
    }
    if (ih) FreeLibrary(ih);
}

#ifdef _WIN64
static volatile LONG g_bp_hits;
static PVOID g_bp_expected;
static LONG WINAPI dbgbp_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT &&
        ep->ExceptionRecord->ExceptionAddress == g_bp_expected) {
        g_bp_hits++;
        ep->ContextRecord->Rip += 1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_pdata_and_unwind(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(ntdll && k32 && gdi, "base modules missing");
    if (!ntdll || !k32 || !gdi) return;

    typedef PRUNTIME_FUNCTION (WINAPI *RtlLookupFunctionTable_t)(DWORD64, PDWORD64, PULONG);
    RtlLookupFunctionTable_t pLookupTab = (RtlLookupFunctionTable_t)(void *)GetProcAddress(ntdll, "RtlLookupFunctionTable");

    /* Verify .pdata is strictly sorted and every entry points to valid leaf UNWIND_INFO in .rdata */
    HMODULE mods[3] = { ntdll, k32, gdi };
    const char *mnames[3] = { "ntdll.dll", "kernel32.dll", "gdi32.dll" };
    for (int m = 0; m < 3; m++) {
        const BYTE *base = (const BYTE *)mods[m];
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
        const IMAGE_SECTION_HEADER *text = find_section(nt, ".text");
        const IMAGE_SECTION_HEADER *rdata = find_section(nt, ".rdata");
        const IMAGE_DATA_DIRECTORY *exc = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        CHECK(text && rdata && exc->VirtualAddress && exc->Size >= sizeof(RUNTIME_FUNCTION), "%s missing .pdata", mnames[m]);
        const RUNTIME_FUNCTION *rf = (const RUNTIME_FUNCTION *)(base + exc->VirtualAddress);
        DWORD cnt = exc->Size / (DWORD)sizeof(RUNTIME_FUNCTION);
        DWORD prev_end = 0;
        for (DWORD i = 0; i < cnt; i++) {
            CHECK(rf[i].BeginAddress < rf[i].EndAddress, "%s pdata[%lu] empty", mnames[m], (unsigned long)i);
            CHECK(rf[i].BeginAddress >= prev_end, "%s pdata[%lu] unsorted (%#lx < %#lx)",
                  mnames[m], (unsigned long)i, (unsigned long)rf[i].BeginAddress, (unsigned long)prev_end);
            CHECK(rf[i].BeginAddress >= text->VirtualAddress && rf[i].EndAddress <= text->VirtualAddress + text->Misc.VirtualSize,
                  "%s pdata[%lu] outside .text", mnames[m], (unsigned long)i);
            CHECK(rf[i].UnwindData >= rdata->VirtualAddress && rf[i].UnwindData + 4 <= rdata->VirtualAddress + rdata->Misc.VirtualSize,
                  "%s pdata[%lu] unwind outside .rdata", mnames[m], (unsigned long)i);
            /* version 1, no handler, no frame register or RBP frame register (NT_BODY_VEH_OFF);
               a leaf, or a real prolog inside the function (the framed thread-entry / TLS / BaseThreadInitThunk / VEH trampolines) */
            const BYTE *uw = base + rf[i].UnwindData;
            CHECK(uw[0] == 0x01 && (uw[3] == 0x00 || uw[3] == 0x05) &&
                  (uw[2] == 0 ? uw[1] == 0 : uw[1] <= rf[i].EndAddress - rf[i].BeginAddress),
                  "%s pdata[%lu] bad UNWIND_INFO %02x %02x %02x %02x",
                  mnames[m], (unsigned long)i, uw[0], uw[1], uw[2], uw[3]);
            prev_end = rf[i].EndAddress;
            if (g_fail > 20) break;
        }
    }

    /* RtlLookupFunctionEntry on syscall stubs, nt_body, export thunks, k32 GetProcAddress, non-base gdi32 */
    struct { HMODULE mod; const char *name; } probes[] = {
        { ntdll, "NtClose" },
        { ntdll, "NtQueryInformationProcess" },
        { ntdll, "RtlAllocateHeap" },
        { ntdll, "RtlUserThreadStart" },
        { ntdll, "KiUserExceptionDispatcher" },
        { ntdll, "DbgBreakPoint" },
        { k32,   "GetProcAddress" },
        { k32,   "GetTickCount" },
        { gdi,   "GetStockObject" },
    };
    for (size_t i = 0; i < sizeof probes / sizeof probes[0]; i++) {
        void *fn = (void *)GetProcAddress(probes[i].mod, probes[i].name);
        CHECK(fn != NULL, "GetProcAddress(%s) failed", probes[i].name);
        if (!fn) continue;
        DWORD64 img_base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)fn, &img_base, NULL);
        DWORD rva = (DWORD)((const BYTE *)fn - (const BYTE *)probes[i].mod);
        CHECK(rf != NULL && img_base == (DWORD64)(uintptr_t)probes[i].mod && rva >= rf->BeginAddress && rva < rf->EndAddress,
              "RtlLookupFunctionEntry(%s) rf=%p base=%#llx rva=%#lx",
              probes[i].name, (void *)rf, (unsigned long long)img_base, (unsigned long)rva);
    }

    /* RtlLookupFunctionTable on ntdll!NtClose */
    if (pLookupTab) {
        void *fn = (void *)GetProcAddress(ntdll, "NtClose");
        DWORD64 tb = 0;
        ULONG tlen = 0;
        PRUNTIME_FUNCTION tab = pLookupTab((DWORD64)(uintptr_t)fn, &tb, &tlen);
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const BYTE *)ntdll + ((const IMAGE_DOS_HEADER *)ntdll)->e_lfanew);
        const IMAGE_DATA_DIRECTORY *exc = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        CHECK(tab == (const RUNTIME_FUNCTION *)((const BYTE *)ntdll + exc->VirtualAddress) &&
              tb == (DWORD64)(uintptr_t)ntdll && tlen == exc->Size,
              "RtlLookupFunctionTable(ntdll!NtClose) tab=%p tb=%#llx tlen=%#lx",
              (void *)tab, (unsigned long long)tb, (unsigned long)tlen);
    }

    /* RtlVirtualUnwind with leaf UNWIND_INFO at ntdll!NtClose */
    {
        void *fn = (void *)GetProcAddress(ntdll, "NtClose");
        DWORD64 img_base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)fn, &img_base, NULL);
        if (rf) {
            DWORD64 fake_stack[4] = { 0x1122334455667788ULL, 0, 0, 0 };
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.Rip = (DWORD64)(uintptr_t)fn;
            ctx.Rsp = (DWORD64)(uintptr_t)&fake_stack[0];
            PVOID hdata = NULL;
            DWORD64 frame = 0;
            PEXCEPTION_ROUTINE h = RtlVirtualUnwind(UNW_FLAG_NHANDLER, img_base, ctx.Rip, rf, &ctx, &hdata, &frame, NULL);
            CHECK(h == NULL && ctx.Rip == 0x1122334455667788ULL && ctx.Rsp == (DWORD64)(uintptr_t)&fake_stack[1],
                  "RtlVirtualUnwind(NtClose) h=%p rip=%#llx rsp=%#llx",
                  (void *)h, (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp);
        }
    }
    FreeLibrary(gdi);

    /* R2 regression: RtlLookupFunctionEntry on a freshly loaded, unmaterialized builtin (.pdata still PROT_NONE
     * before any GetProcAddress or .rdata walk) materializes cleanly outside ModListRead. */
    {
        HMODULE fresh = LoadLibraryA("powrprof.dll");
        CHECK(fresh != NULL, "LoadLibraryA(powrprof.dll) failed");
        if (fresh) {
            DWORD64 img_base = 0;
            PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry((DWORD64)(uintptr_t)fresh + 0x1000, &img_base, NULL);
            CHECK(rf != NULL && img_base == (DWORD64)(uintptr_t)fresh && rf->BeginAddress == 0x1000,
                  "RtlLookupFunctionEntry(unmaterialized powrprof.dll+0x1000) rf=%p base=%#llx",
                  (void *)rf, (unsigned long long)img_base);
            FreeLibrary(fresh);
        }
    }

    /* R2 regression: SIGTRAP from ntdll!DbgBreakPoint (nt_body) delivers EXCEPTION_BREAKPOINT cleanly via VEH. */
    {
        typedef void (WINAPI *DbgBreakPoint_t)(void);
        DbgBreakPoint_t pBp = (DbgBreakPoint_t)(void *)GetProcAddress(ntdll, "DbgBreakPoint");
        CHECK(pBp != NULL, "missing ntdll!DbgBreakPoint");
        if (pBp) {
            g_bp_hits = 0;
            g_bp_expected = (PVOID)pBp;
            PVOID vh = AddVectoredExceptionHandler(1, dbgbp_veh);
            CHECK(vh != NULL, "AddVectoredExceptionHandler failed");
            if (vh) {
                pBp();
                RemoveVectoredExceptionHandler(vh);
                CHECK(g_bp_hits == 1, "DbgBreakPoint VEH hits=%ld want 1", (long)g_bp_hits);
            }
        }
    }
}
#endif

static PEB_LDR_DATA_ *get_peb_ldr(void)
{
    BYTE *peb = NULL;
#ifdef _WIN64
    __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    return *(PEB_LDR_DATA_ **)(peb + 0x18);
#else
    __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    return *(PEB_LDR_DATA_ **)(peb + 0x0C);
#endif
}

static void test_win10_peb_ldr(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *RtlHashUnicodeString_t)(const UNICODE_STRING_ *, BOOLEAN, ULONG, ULONG *);
    RtlHashUnicodeString_t pHash = (RtlHashUnicodeString_t)(void *)GetProcAddress(ntdll, "RtlHashUnicodeString");
    CHECK(pHash != NULL, "missing RtlHashUnicodeString");

    PEB_LDR_DATA_ *ldr = get_peb_ldr();
    CHECK(ldr != NULL, "PEB->Ldr is NULL");
    if (!ldr) return;
    CHECK(ldr->Length == sizeof(PEB_LDR_DATA_), "PEB_LDR_DATA.Length=%#lx want %#zx",
          (unsigned long)ldr->Length, sizeof(PEB_LDR_DATA_));
    CHECK(ldr->Initialized == 1, "PEB_LDR_DATA.Initialized=%u", (unsigned)ldr->Initialized);
    CHECK(ldr->ShutdownInProgress == 0, "ShutdownInProgress=%u", (unsigned)ldr->ShutdownInProgress);

    HMODULE ver = LoadLibraryA("version.dll");
    CHECK(ver != NULL, "LoadLibraryA(version.dll) failed");

    int seen = 0, seen_ntdll = 0, seen_exe = 0, seen_ver = 0;
    HMODULE exe = GetModuleHandleA(NULL);
    LIST_ENTRY *head = &ldr->InLoadOrderModuleList;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head && seen < 512; cur = cur->Flink, seen++) {
        LDR_DATA_TABLE_ENTRY_ *e = (LDR_DATA_TABLE_ENTRY_ *)cur;
        CHECK(e->HashLinks.Flink != NULL && e->HashLinks.Blink != NULL, "mod[%d] NULL HashLinks", seen);
        if (e->HashLinks.Flink && e->HashLinks.Blink) {
            CHECK(e->HashLinks.Flink->Blink == &e->HashLinks && e->HashLinks.Blink->Flink == &e->HashLinks,
                  "mod[%d] corrupt HashLinks", seen);
        }
        CHECK(e->DdagNode != NULL, "mod[%d] NULL DdagNode", seen);
        if (e->DdagNode) {
            CHECK(e->DdagNode->State == 9 /* LdrModulesReadyToRun */, "mod[%d] DdagNode->State=%ld", seen, (long)e->DdagNode->State);
            CHECK(e->DdagNode->LoadCount != 0, "mod[%d] DdagNode->LoadCount==0", seen);
            CHECK(e->NodeModuleLink.Flink == &e->DdagNode->Modules && e->NodeModuleLink.Blink == &e->DdagNode->Modules,
                  "mod[%d] NodeModuleLink mismatch", seen);
        }
        CHECK(e->OriginalBase != 0, "mod[%d] OriginalBase==0", seen);
        CHECK(e->LoadTime.QuadPart > 116444736000000000LL, "mod[%d] invalid LoadTime=%lld", seen, (long long)e->LoadTime.QuadPart);
        if (pHash) {
            ULONG want_hash = 0;
            CHECK(pHash(&e->BaseDllName, TRUE, 1, &want_hash) == 0 && e->BaseNameHashValue == want_hash,
                  "mod[%d] BaseNameHashValue=%#lx want %#lx", seen, (unsigned long)e->BaseNameHashValue, (unsigned long)want_hash);
        }
        if (e->DllBase == ntdll) {
            seen_ntdll = 1;
            CHECK(e->LoadReason == 0 /* LoadReasonStaticDependency */, "ntdll LoadReason=%lu", (unsigned long)e->LoadReason);
        }
        if (e->DllBase == exe) {
            seen_exe = 1;
            CHECK(e->LoadReason == 4 /* LoadReasonDynamicLoad: sweep110 fuzz.s110_peb_teb_ldr.002, .009 */, "exe LoadReason=%lu", (unsigned long)e->LoadReason);
        }
        if (ver && e->DllBase == ver) seen_ver = 1;
    }
    CHECK(seen >= 3 && seen_ntdll && seen_exe && seen_ver,
          "module walk seen=%d ntdll=%d exe=%d ver=%d", seen, seen_ntdll, seen_exe, seen_ver);
    if (ver) FreeLibrary(ver);
}

static void test_core_exports(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll missing");
    if (!ntdll) return;
    const BYTE *base = (const BYTE *)ntdll;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    const IMAGE_SECTION_HEADER *text = find_section(nt, ".text");
    const IMAGE_SECTION_HEADER *data = find_section(nt, ".data");
    CHECK(text && data, "ntdll missing .text or .data");
    if (!text || !data) return;

    /* 1. LdrSystemDllInitBlock */
    void *p_gpa = (void *)GetProcAddress(ntdll, "LdrSystemDllInitBlock");
    void *p_eat = walk_eat(ntdll, "LdrSystemDllInitBlock");
    CHECK(p_gpa != NULL && p_gpa == p_eat, "LdrSystemDllInitBlock gpa=%p eat=%p", p_gpa, p_eat);
    if (p_gpa) {
        DWORD rva = (DWORD)((const BYTE *)p_gpa - base);
        CHECK(rva >= data->VirtualAddress && rva + sizeof(PS_SYSTEM_DLL_INIT_BLOCK_) <= data->VirtualAddress + data->Misc.VirtualSize,
              "LdrSystemDllInitBlock outside .data (rva=%#lx)", (unsigned long)rva);
        const PS_SYSTEM_DLL_INIT_BLOCK_ *blk = (const PS_SYSTEM_DLL_INIT_BLOCK_ *)p_gpa;
        CHECK(blk->Size == 0xF0u, "LdrSystemDllInitBlock.Size=%#lx want 0xF0", (unsigned long)blk->Size);
        CHECK(blk->Wow64SharedInformation[6] == (ULONGLONG)(uintptr_t)ntdll, "ntdll_handle mismatch");
        CHECK(blk->Wow64SharedInformation[7] == (ULONGLONG)(uintptr_t)blk, "pLdrSystemDllInitBlock mismatch");
        CHECK(blk->Wow64SharedInformation[1] == (ULONGLONG)(uintptr_t)GetProcAddress(ntdll, "KiUserExceptionDispatcher"),
              "pKiUserExceptionDispatcher mismatch");
        CHECK(blk->Wow64SharedInformation[4] == (ULONGLONG)(uintptr_t)GetProcAddress(ntdll, "RtlUserThreadStart"),
              "pRtlUserThreadStart mismatch");
#ifdef _WIN64
        CHECK(blk->Wow64SharedInformation[0] == (ULONGLONG)(uintptr_t)GetProcAddress(ntdll, "LdrInitializeThunk"),
              "pLdrInitializeThunk mismatch");
        CHECK(blk->Wow64SharedInformation[2] == (ULONGLONG)(uintptr_t)GetProcAddress(ntdll, "KiUserApcDispatcher"),
              "pKiUserApcDispatcher mismatch");
#endif
        CHECK(blk->RngData != 0, "LdrSystemDllInitBlock.RngData == 0");
    }

    /* 2. _fltused */
    void *f_gpa = (void *)GetProcAddress(ntdll, "_fltused");
    void *f_eat = walk_eat(ntdll, "_fltused");
    CHECK(f_gpa != NULL && f_gpa == f_eat, "_fltused gpa=%p eat=%p", f_gpa, f_eat);
    if (f_gpa) {
        DWORD rva = (DWORD)((const BYTE *)f_gpa - base);
        CHECK(rva >= data->VirtualAddress && rva + 4 <= data->VirtualAddress + data->Misc.VirtualSize,
              "_fltused outside .data (rva=%#lx)", (unsigned long)rva);
        CHECK(*(const int *)f_gpa == 1, "_fltused value=%d want 1", *(const int *)f_gpa);
    }

    /* 3. KiFastSystemCall / KiFastSystemCallRet / KiIntSystemCall */
    void *kfsc = (void *)GetProcAddress(ntdll, "KiFastSystemCall");
    void *kfsc_ret = (void *)GetProcAddress(ntdll, "KiFastSystemCallRet");
    void *kisc = (void *)GetProcAddress(ntdll, "KiIntSystemCall");
#ifdef _WIN64
    CHECK(kfsc == NULL && kfsc_ret == NULL && kisc == NULL,
          "x64 ntdll must not export i386 KiFastSystemCall* (%p/%p/%p)", kfsc, kfsc_ret, kisc);
#else
    CHECK(kfsc && kfsc == walk_eat(ntdll, "KiFastSystemCall"), "i386 KiFastSystemCall missing/mismatch");
    CHECK(kfsc_ret && kfsc_ret == walk_eat(ntdll, "KiFastSystemCallRet"), "i386 KiFastSystemCallRet missing/mismatch");
    CHECK(kisc && kisc == walk_eat(ntdll, "KiIntSystemCall"), "i386 KiIntSystemCall missing/mismatch");
    CHECK(kfsc != kfsc_ret && kfsc != kisc && kfsc_ret != kisc, "i386 Ki*SystemCall pointers not distinct");
    if (kfsc && kfsc_ret && kisc) {
        DWORD r1 = (DWORD)((const BYTE *)kfsc - base);
        DWORD r2 = (DWORD)((const BYTE *)kfsc_ret - base);
        DWORD r3 = (DWORD)((const BYTE *)kisc - base);
        CHECK(r1 >= text->VirtualAddress && r1 < text->VirtualAddress + text->Misc.VirtualSize, "KiFastSystemCall outside .text");
        CHECK(r2 >= text->VirtualAddress && r2 < text->VirtualAddress + text->Misc.VirtualSize, "KiFastSystemCallRet outside .text");
        CHECK(r3 >= text->VirtualAddress && r3 < text->VirtualAddress + text->Misc.VirtualSize, "KiIntSystemCall outside .text");
        CHECK(*(const BYTE *)kfsc_ret == 0xC3, "KiFastSystemCallRet byte=%#x want 0xC3", *(const BYTE *)kfsc_ret);
        ((void (*)(void))kfsc_ret)();

        /* Invoke KiFastSystemCall and KiIntSystemCall with NtClose (0x000F) on invalid handle 0x7FFFFFF0 */
        NTSTATUS st1 = 0, st2 = 0;
        __asm__ volatile(
            "pushl $0x7FFFFFF0\n\t"
            "pushl $0xDEADBEEF\n\t"
            "movl $0x000F, %%eax\n\t"
            "call *%1\n\t"
            "addl $8, %%esp\n\t"
            : "=a"(st1) : "r"(kfsc) : "ecx", "edx", "memory"
        );
        __asm__ volatile(
            "pushl $0x7FFFFFF0\n\t"
            "pushl $0xDEADBEEF\n\t"
            "movl $0x000F, %%eax\n\t"
            "call *%1\n\t"
            "addl $8, %%esp\n\t"
            : "=a"(st2) : "r"(kisc) : "ecx", "edx", "memory"
        );
        CHECK(st1 == (NTSTATUS)0xC0000008, "KiFastSystemCall(NtClose) st=%#lx want 0xC0000008", (unsigned long)st1);
        CHECK(st2 == (NTSTATUS)0xC0000008, "KiIntSystemCall(NtClose) st=%#lx want 0xC0000008", (unsigned long)st2);
    }
#endif
}

int main(void)
{
    test_pe_layout_and_checksum();
#ifdef _WIN64
    test_pdata_and_unwind();
#endif
    test_win10_peb_ldr();
    test_core_exports();
    if (g_fail) {
        printf("NTDLL_WAVE1_530 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("NTDLL_WAVE1_530 OK\n");
    return 0;
}
