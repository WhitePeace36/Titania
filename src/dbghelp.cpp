/*
 * dbghelp/imagehlp for the current process:
 *
 *  - the symbol handler (SymInitialize, options, search path, modules) with symbols from PE export
 *    tables (what Wine's dbghelp also falls back to without PDBs) and Titania's builtin export
 *    tables for builtin DLL functions;
 *  - StackWalk64/StackWalkEx/StackWalk over the PE unwind tables (x64) or the EBP chain (x86);
 *    a walk ends where Titania's own (host) code begins, as Titania's stack dumps do;
 *  - PE image helpers (ImageNtHeader, ImageDirectoryEntryToData(Ex), ImageRvaToSection/Va);
 *  - MiniDumpWriteDump: system info, misc info, modules (with CodeView records so debuggers find
 *    PDBs), threads with contexts and stacks, the exception and user streams;
 *    MiniDumpReadDumpStream reads them back.
 *
 * Line numbers need PDB/DWARF parsing and are not available (SymGetLineFromAddr fails).
 */
#include "titania.h"
#include "fingerprint.h"
#include <pthread.h>
#include <string>
#include <vector>
#include <algorithm>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "com.h"
typedef uint32_t ULONG32;
struct FILETIME { DWORD dwLowDateTime, dwHighDateTime; };

const char *tt_builtin_symbol(const void *addr, const char **dll);   /* loader.cpp */

/* PE headers of this runtime's architecture (as in loader.cpp) */
#pragma pack(push, 1)
typedef struct { WORD e_magic; WORD pad[29]; LONG e_lfanew; } IMAGE_DOS_HEADER;
typedef struct { WORD Machine, NumberOfSections; DWORD TimeDateStamp, PointerToSymbolTable, NumberOfSymbols; WORD SizeOfOptionalHeader, Characteristics; } IMAGE_FILE_HEADER;
typedef struct { DWORD VirtualAddress, Size; } IMAGE_DATA_DIRECTORY;
/* the headers of this runtime's architecture: PE32+ on x64, PE32 in the 32-bit runtime */
#ifdef __x86_64__
typedef ULONGLONG PE_ULONG_PTR;
#define PE_MACHINE 0x8664
#define PE_MAGIC   0x20B
typedef struct {
    WORD Magic; BYTE MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode;
    ULONGLONG ImageBase; DWORD SectionAlignment, FileAlignment;
    WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllCharacteristics;
    ULONGLONG SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes; IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER;
#else
typedef DWORD PE_ULONG_PTR;
#define PE_MACHINE 0x14C
#define PE_MAGIC   0x10B
typedef struct {
    WORD Magic; BYTE MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode, BaseOfData;
    DWORD ImageBase; DWORD SectionAlignment, FileAlignment;
    WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion, MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllCharacteristics;
    DWORD SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes; IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER;
#endif
typedef struct { DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER OptionalHeader; } IMAGE_NT_HEADERS;
typedef struct { BYTE Name[8]; DWORD VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData, PointerToRelocations, PointerToLinenumbers; WORD NumberOfRelocations, NumberOfLinenumbers; DWORD Characteristics; } IMAGE_SECTION_HEADER;
typedef struct { DWORD OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk; } IMAGE_IMPORT_DESCRIPTOR;
typedef struct { DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion; DWORD Name, Base, NumberOfFunctions, NumberOfNames, AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals; } IMAGE_EXPORT_DIRECTORY;
typedef struct { PE_ULONG_PTR StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks; DWORD SizeOfZeroFill, Characteristics; } IMAGE_TLS_DIRECTORY_N;
typedef struct { DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion; DWORD Type, SizeOfData, AddressOfRawData, PointerToRawData; } IMAGE_DEBUG_DIRECTORY;
#pragma pack(pop)
#define IMAGE_FIRST_SECTION(nt) ((IMAGE_SECTION_HEADER *)((uint8_t *)&(nt)->OptionalHeader + (nt)->FileHeader.SizeOfOptionalHeader))

namespace {
constexpr DWORD ERROR_INVALID_ADDRESS_ = 487, ERROR_MOD_NOT_FOUND_ = 126, ERROR_INVALID_HANDLE_ = 6, ERROR_INVALID_PARAMETER_ = 87,
    ERROR_NOT_SUPPORTED_ = 50, ERROR_INSUFFICIENT_BUFFER_ = 122, ERROR_FILE_NOT_FOUND_ = 2, ERROR_NOT_FOUND_ = 1168;
template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

struct sym { DWORD64 addr; std::string name; };
struct module_info {
    DWORD64 base; DWORD size; DWORD timestamp, checksum;
    std::string name;                  /* base name without extension */
    std::string image;                 /* full path */
    bool builtin;
    bool loaded_syms = false;
    std::vector<sym> syms;             /* sorted by address */
};
struct sym_process {
    HANDLE handle;
    DWORD options = 0x00000002 | 0x00000004;   /* SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS */
    std::wstring_view dummy;
    std::basic_string<WCHAR> search;
    std::vector<module_info> mods;
};
pthread_mutex_t sym_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
std::vector<sym_process *> procs;
DWORD global_options = 0x00000002 | 0x00000004;
bool extended_options[4] = {};         /* SYMOPT_EX_DISABLEACCESSTIMEUPDATE .. SYMOPT_EX_NEVERLOADSYMBOLS */

bool is_self(HANDLE p) { return p == (HANDLE)(LONG_PTR)-1 || api<DWORD (WINAPI *)(HANDLE)>("kernel32", "GetProcessId")(p) == (DWORD)getpid(); }
sym_process *find_proc(HANDLE h)
{
    for (sym_process *p : procs) if (p->handle == h) return p;
    tt_set_last_error(ERROR_INVALID_HANDLE_);
    return nullptr;
}
const IMAGE_NT_HEADERS *nt_of(const void *base)
{
    const uint8_t *b = (const uint8_t *)base;
    if (!b || *(const WORD *)b != 0x5A4D) return nullptr;
    LONG off = *(const LONG *)(b + 0x3C);
    if (off <= 0 || off > 0x10000) return nullptr;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + off);
    return nt->Signature == 0x4550 ? nt : nullptr;
}
const void *dir_data(const void *base, int which, DWORD *size)
{
    const IMAGE_NT_HEADERS *nt = nt_of(base);
    if (!nt || (DWORD)which >= nt->OptionalHeader.NumberOfRvaAndSizes) return nullptr;
    const IMAGE_DATA_DIRECTORY &d = nt->OptionalHeader.DataDirectory[which];
    if (!d.VirtualAddress || !d.Size) return nullptr;
    if (size) *size = d.Size;
    return (const uint8_t *)base + d.VirtualAddress;
}
std::string base_name(const char *path)
{
    const char *s = path;
    for (const char *p = path; *p; p++) if (*p == '\\' || *p == '/') s = p + 1;
    std::string n(s);
    size_t dot = n.rfind('.');
    if (dot != std::string::npos) n.resize(dot);
    return n;
}
void add_module(sym_process *p, tt_module *m)
{
    for (auto &x : p->mods) if (x.base == (DWORD64)m->base) return;
    module_info mi;
    mi.base = (DWORD64)m->base; mi.size = (DWORD)m->size; mi.builtin = m->builtin;
    mi.timestamp = mi.checksum = 0;
    if (const IMAGE_NT_HEADERS *nt = nt_of(m->base)) { mi.timestamp = nt->FileHeader.TimeDateStamp; mi.checksum = nt->OptionalHeader.CheckSum; if (!mi.size) mi.size = nt->OptionalHeader.SizeOfImage; }
    char *path = m->win_path ? tt_w2u(m->win_path, -1) : nullptr;
    mi.image = path ? path : m->name;
    free(path);
    mi.name = base_name(m->name);
    p->mods.push_back(mi);
}
void refresh_modules(sym_process *p)
{
    tt::ScopedLock l(tt_loader_lock);   /* FreeLibrary frees modules under it */
    for (tt_module *m = tt_modules; m; m = m->next) if (m->base) add_module(p, m);
}
void load_symbols(module_info &mi)
{
    if (mi.loaded_syms) return;
    mi.loaded_syms = true;
    DWORD size = 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)dir_data((void *)mi.base, 0, &size);
    if (ed && (!mi.builtin || TT_64)) {
        const uint8_t *b = (const uint8_t *)mi.base;
        const DWORD *funcs = (const DWORD *)(b + ed->AddressOfFunctions), *names = (const DWORD *)(b + ed->AddressOfNames);
        const WORD *ords = (const WORD *)(b + ed->AddressOfNameOrdinals);
        DWORD lo = (DWORD)((const uint8_t *)ed - b), hi = lo + size;
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            if (ords[i] >= ed->NumberOfFunctions) continue;
            DWORD rva = funcs[ords[i]];
            if (!rva || rva >= mi.size || (rva >= lo && rva < hi)) continue;   /* forwarders or out-of-image */
            mi.syms.push_back({ mi.base + rva, (const char *)(b + names[i]) });
        }
    }
    std::sort(mi.syms.begin(), mi.syms.end(), [](const sym &a, const sym &b) { return a.addr < b.addr; });
}
module_info *module_at(sym_process *p, DWORD64 addr)
{
    for (auto &m : p->mods) if (addr >= m.base && addr < m.base + m.size) return &m;
    if (is_self(p->handle)) {                                           /* loaded after SymInitialize */
        tt_module *t = tt_find_module_by_addr((void *)addr);
        if (t && t->base) { add_module(p, t); return module_at(p, addr); }
    }
    return nullptr;
}
bool wild_match(const char *pat, const char *s)
{
    if (!*pat) return !*s;
    if (*pat == '*') { for (; ; s++) { if (wild_match(pat + 1, s)) return true; if (!*s) return false; } }
    if (!*s) return false;
    if (*pat != '?' && tolower((unsigned char)*pat) != tolower((unsigned char)*s)) return false;
    return wild_match(pat + 1, s + 1);
}
/* the symbol at or before addr: from the module's exports, or a builtin function's own entry point */
bool lookup(sym_process *p, DWORD64 addr, std::string *name, DWORD64 *start, DWORD64 *modbase, ULONG *sym_idx = nullptr)
{
    module_info *m = module_at(p, addr);
    if (!m) {
        const char *dll = nullptr;
        if (const char *n = tt_builtin_symbol((void *)addr, &dll)) { *name = n; *start = addr; *modbase = 0; if (sym_idx) *sym_idx = 0; return true; }
        tt_set_last_error(ERROR_MOD_NOT_FOUND_);
        return false;
    }
    load_symbols(*m);
    auto it = std::upper_bound(m->syms.begin(), m->syms.end(), addr, [](DWORD64 a, const sym &s) { return a < s.addr; });
    if (it == m->syms.begin()) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return false; }
    --it;
    *name = it->name; *start = it->addr; *modbase = m->base;
    if (sym_idx) *sym_idx = (ULONG)(it - m->syms.begin()) + 1;
    return true;
}
} // namespace

/* ------------------------------------------------------------------ symbol handler */
static WINAPI BOOL tt_SymInitializeW(HANDLE process, const WCHAR *path, BOOL invade)
{
    tt::ScopedLock l(sym_lock);
    for (sym_process *p : procs) if (p->handle == process) return TRUE;   /* native also succeeds again */
    sym_process *p = new sym_process();
    p->handle = process;
    p->options = global_options;
    if (path) p->search = path;
    else { static const WCHAR dot[] = { '.', 0 }; p->search = dot; }
    if (invade && is_self(process)) refresh_modules(p);
    procs.push_back(p);
    return TRUE;
}
static WINAPI BOOL tt_SymInitialize(HANDLE process, const char *path, BOOL invade)
{
    if (!path) return tt_SymInitializeW(process, nullptr, invade);
    tt::U16 w(path); return tt_SymInitializeW(process, w.c_str(), invade);
}
static WINAPI BOOL tt_SymCleanup(HANDLE process)
{
    tt::ScopedLock l(sym_lock);
    for (size_t i = 0; i < procs.size(); i++) if (procs[i]->handle == process) { delete procs[i]; procs.erase(procs.begin() + (long)i); return TRUE; }
    tt_set_last_error(ERROR_INVALID_HANDLE_);
    return FALSE;
}
static WINAPI DWORD tt_SymSetOptions(DWORD o)
{
    tt::ScopedLock l(sym_lock);
    global_options = o;
    for (sym_process *p : procs) p->options = o;
    return o;
}
static WINAPI DWORD tt_SymGetOptions(void) { return global_options; }
static WINAPI BOOL tt_SymGetExtendedOption(DWORD option)
{
    tt::ScopedLock l(sym_lock);
    return option < 4 ? (extended_options[option] ? TRUE : FALSE) : FALSE;
}
static WINAPI BOOL tt_SymSetExtendedOption(DWORD option, BOOL value)
{
    tt::ScopedLock l(sym_lock);
    if (option >= 4) return FALSE;
    BOOL prev = extended_options[option] ? TRUE : FALSE;
    extended_options[option] = value != FALSE;
    return prev;
}
static WINAPI BOOL tt_SymSetSearchPathW(HANDLE process, const WCHAR *path)
{
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    static const WCHAR dot[] = { '.', 0 };
    p->search = path ? path : dot;
    return TRUE;
}
static WINAPI BOOL tt_SymSetSearchPath(HANDLE process, const char *path)
{
    if (!path) return tt_SymSetSearchPathW(process, nullptr);
    tt::U16 w(path); return tt_SymSetSearchPathW(process, w.c_str());
}
static WINAPI BOOL tt_SymGetSearchPathW(HANDLE process, WCHAR *out, DWORD n)
{
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    if (!out || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    size_t i = 0;
    for (; i < p->search.size() && i + 1 < n; i++) out[i] = p->search[i];
    out[i] = 0;
    return TRUE;
}
static WINAPI BOOL tt_SymGetSearchPath(HANDLE process, char *out, DWORD n)
{
    WCHAR w[1024];
    if (!tt_SymGetSearchPathW(process, w, 1024)) return FALSE;
    if (!out || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    char *u = tt_w2u(w, -1); snprintf(out, n, "%s", u ? u : ""); free(u);
    return TRUE;
}
static WINAPI BOOL tt_SymRefreshModuleList(HANDLE process)
{
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    if (is_self(process)) refresh_modules(p);
    return TRUE;
}
static WINAPI DWORD64 tt_SymLoadModuleExW(HANDLE process, HANDLE file, const WCHAR *image, const WCHAR *modname, DWORD64 base, DWORD size, void *data, DWORD flags)
{
    (void)file; (void)data; (void)flags;
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return 0;
    if (!base && image && is_self(process)) {                       /* a module already loaded in this process */
        char *u = tt_w2u(image, -1);
        tt_module *m = tt_find_module_by_name(u);
        free(u);
        if (m) base = (DWORD64)m->base;
    }
    if (!base) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return 0; }
    for (auto &m : p->mods) if (m.base == base) { tt_set_last_error(0); return 0; }   /* already loaded: 0 with ERROR_SUCCESS */
    tt_module *t = is_self(process) ? tt_find_module_by_addr((void *)base) : nullptr;
    if (t) add_module(p, t);
    else {
        module_info mi; mi.base = base; mi.size = size; mi.builtin = false; mi.timestamp = mi.checksum = 0;
        char *u = image ? tt_w2u(image, -1) : nullptr; mi.image = u ? u : ""; free(u);
        char *mn = modname ? tt_w2u(modname, -1) : nullptr; mi.name = mn ? std::string(mn) : base_name(mi.image.c_str()); free(mn);
        p->mods.push_back(mi);
    }
    if (modname) { char *mn = tt_w2u(modname, -1); p->mods.back().name = mn ? mn : p->mods.back().name; free(mn); }
    return base;
}
static WINAPI DWORD64 tt_SymLoadModuleEx(HANDLE process, HANDLE file, const char *image, const char *modname, DWORD64 base, DWORD size, void *data, DWORD flags)
{
    tt::U16 wi(image ? image : ""), wm(modname ? modname : "");
    return tt_SymLoadModuleExW(process, file, image ? wi.c_str() : nullptr, modname ? wm.c_str() : nullptr, base, size, data, flags);
}
static WINAPI DWORD64 tt_SymLoadModule64(HANDLE process, HANDLE file, const char *image, const char *modname, DWORD64 base, DWORD size)
{ return tt_SymLoadModuleEx(process, file, image, modname, base, size, nullptr, 0); }
static WINAPI DWORD tt_SymLoadModule(HANDLE process, HANDLE file, const char *image, const char *modname, DWORD base, DWORD size)
{ return (DWORD)tt_SymLoadModuleEx(process, file, image, modname, base, size, nullptr, 0); }
static WINAPI BOOL tt_SymUnloadModule64(HANDLE process, DWORD64 base)
{
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    for (size_t i = 0; i < p->mods.size(); i++) if (p->mods[i].base == base) { p->mods.erase(p->mods.begin() + (long)i); return TRUE; }
    tt_set_last_error(ERROR_MOD_NOT_FOUND_);
    return FALSE;
}
static WINAPI BOOL tt_SymUnloadModule(HANDLE process, DWORD base) { return tt_SymUnloadModule64(process, base); }
static WINAPI DWORD64 tt_SymGetModuleBase64(HANDLE process, DWORD64 addr)
{
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return 0;
    module_info *m = module_at(p, addr);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return 0; }
    return m->base;
}
static WINAPI DWORD tt_SymGetModuleBase(HANDLE process, DWORD addr) { return (DWORD)tt_SymGetModuleBase64(process, addr); }

namespace {
template <class C> struct IMAGEHLP_MODULE64_T {
    DWORD SizeOfStruct; DWORD64 BaseOfImage; DWORD ImageSize, TimeDateStamp, CheckSum, NumSyms; DWORD SymType;
    C ModuleName[32], ImageName[256], LoadedImageName[256], LoadedPdbName[256];
    DWORD CVSig; C CVData[780]; DWORD PdbSig; GUID PdbSig70; DWORD PdbAge;
    BOOL PdbUnmatched, DbgUnmatched, LineNumbers, GlobalSymbols, TypeInfo, SourceIndexed, Publics; DWORD MachineType, Reserved;
};
static_assert(sizeof(IMAGEHLP_MODULE64_T<char>) == 1680, "IMAGEHLP_MODULE64");
static_assert(sizeof(IMAGEHLP_MODULE64_T<WCHAR>) == 3264, "IMAGEHLP_MODULEW64");
template <class C> struct IMAGEHLP_MODULE_T {
    DWORD SizeOfStruct, BaseOfImage, ImageSize, TimeDateStamp, CheckSum, NumSyms, SymType;
    C ModuleName[32], ImageName[256], LoadedImageName[256];
};
static_assert(sizeof(IMAGEHLP_MODULE_T<char>) == 572, "IMAGEHLP_MODULE");
static_assert(sizeof(IMAGEHLP_MODULE_T<WCHAR>) == 1116, "IMAGEHLP_MODULEW");
void put(char *d, const std::string &s, size_t n) { snprintf(d, n, "%s", s.c_str()); }
void put(WCHAR *d, const std::string &s, size_t n) { tt_utf8_to_utf16(s.c_str(), -1, d, (int)n); }
template <class C> BOOL module_info_t(HANDLE process, DWORD64 addr, IMAGEHLP_MODULE64_T<C> *mi)
{
    if (!mi) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    /* older layouts end before CVSig (V2) or before PdbUnmatched (V3) */
    DWORD sz = mi->SizeOfStruct;
    if (sz != sizeof *mi && sz != offsetof(IMAGEHLP_MODULE64_T<C>, CVSig) && sz != offsetof(IMAGEHLP_MODULE64_T<C>, PdbUnmatched)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE;
    }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    module_info *m = module_at(p, addr);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    load_symbols(*m);
    memset((char *)mi + sizeof(DWORD), 0, sz - sizeof(DWORD));
    mi->BaseOfImage = m->base; mi->ImageSize = m->size; mi->TimeDateStamp = m->timestamp; mi->CheckSum = m->checksum;
    mi->NumSyms = (DWORD)m->syms.size(); mi->SymType = m->syms.empty() ? 0 /* SymNone */ : 4 /* SymExport */;
    put(mi->ModuleName, m->name, 32); put(mi->ImageName, m->image, 256); put(mi->LoadedImageName, m->image, 256);
    if (sz == sizeof *mi) { mi->GlobalSymbols = FALSE; mi->Publics = !m->syms.empty();
#ifdef __x86_64__
        mi->MachineType = 0x8664;
#else
        mi->MachineType = 0x14C;
#endif
    }
    return TRUE;
}
}
static WINAPI BOOL tt_SymGetModuleInfo64(HANDLE process, DWORD64 addr, IMAGEHLP_MODULE64_T<char> *mi) { return module_info_t(process, addr, mi); }
static WINAPI BOOL tt_SymGetModuleInfoW64(HANDLE process, DWORD64 addr, IMAGEHLP_MODULE64_T<WCHAR> *mi) { return module_info_t(process, addr, mi); }
template <class C> static BOOL module_info32_t(HANDLE process, DWORD addr, IMAGEHLP_MODULE_T<C> *mi)
{
    if (!mi || mi->SizeOfStruct != sizeof *mi) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    IMAGEHLP_MODULE64_T<C> m64 = {};
    m64.SizeOfStruct = sizeof m64;
    if (!module_info_t(process, (DWORD64)addr, &m64)) return FALSE;
    memset((char *)mi + sizeof(DWORD), 0, sizeof *mi - sizeof(DWORD));
    mi->BaseOfImage = (DWORD)m64.BaseOfImage;
    mi->ImageSize = m64.ImageSize;
    mi->TimeDateStamp = m64.TimeDateStamp;
    mi->CheckSum = m64.CheckSum;
    mi->NumSyms = m64.NumSyms;
    mi->SymType = m64.SymType;
    memcpy(mi->ModuleName, m64.ModuleName, sizeof mi->ModuleName);
    memcpy(mi->ImageName, m64.ImageName, sizeof mi->ImageName);
    memcpy(mi->LoadedImageName, m64.LoadedImageName, sizeof mi->LoadedImageName);
    return TRUE;
}
static WINAPI BOOL tt_SymGetModuleInfo(HANDLE process, DWORD addr, IMAGEHLP_MODULE_T<char> *mi) { return module_info32_t(process, addr, mi); }
static WINAPI BOOL tt_SymGetModuleInfoW(HANDLE process, DWORD addr, IMAGEHLP_MODULE_T<WCHAR> *mi) { return module_info32_t(process, addr, mi); }

static WINAPI void *tt_SymFunctionTableAccess64(HANDLE process, DWORD64 addr)
{
    (void)process;
#ifdef __x86_64__
    DWORD64 base = 0;
    return api<void *(WINAPI *)(DWORD64, DWORD64 *, void *)>("kernel32", "RtlLookupFunctionEntry")(addr, &base, nullptr);
#else
    (void)addr;
    return nullptr;                                                   /* x86 images have no unwind tables (FPO data is in PDBs) */
#endif
}
static WINAPI void *tt_SymFunctionTableAccess(HANDLE process, DWORD addr) { return tt_SymFunctionTableAccess64(process, addr); }

namespace {
template <class C> struct SYMBOL_INFO_T {
    ULONG SizeOfStruct, TypeIndex; ULONG64 Reserved[2]; ULONG Index, Size; ULONG64 ModBase; ULONG Flags; ULONG64 Value, Address;
    ULONG Register, Scope, Tag, NameLen, MaxNameLen; C Name[1];
};
static_assert(sizeof(SYMBOL_INFO_T<char>) == 88 && sizeof(SYMBOL_INFO_T<WCHAR>) == 88, "SYMBOL_INFO");
template <class C> bool fill_symbol(SYMBOL_INFO_T<C> *si, const std::string &name, DWORD64 addr, DWORD64 modbase, ULONG idx = 0)
{
    if (si->SizeOfStruct != sizeof(SYMBOL_INFO_T<C>)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    ULONG max = si->MaxNameLen;
    si->TypeIndex = 0; si->Index = idx; si->Size = 0; si->ModBase = modbase; si->Flags = 0x200 /* SYMFLAG_EXPORT */;
    si->Value = addr; si->Address = addr; si->Register = 0; si->Scope = 0; si->Tag = 10 /* SymTagPublicSymbol */;
    si->NameLen = (ULONG)name.size();
    if (max) { put(si->Name, name, max); }
    return true;
}
}
template <class C> static BOOL sym_from_addr(HANDLE process, DWORD64 addr, DWORD64 *disp, SYMBOL_INFO_T<C> *si)
{
    if (!si) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    std::string name; DWORD64 start, base; ULONG idx = 0;
    if (!lookup(p, addr, &name, &start, &base, &idx)) return FALSE;
    if (!fill_symbol(si, name, start, base, idx)) return FALSE;
    if (disp) *disp = addr - start;
    return TRUE;
}
static WINAPI BOOL tt_SymFromAddr(HANDLE process, DWORD64 addr, DWORD64 *disp, SYMBOL_INFO_T<char> *si) { return sym_from_addr(process, addr, disp, si); }
static WINAPI BOOL tt_SymFromAddrW(HANDLE process, DWORD64 addr, DWORD64 *disp, SYMBOL_INFO_T<WCHAR> *si) { return sym_from_addr(process, addr, disp, si); }
template <class C> static BOOL sym_from_index(HANDLE process, ULONG64 base, DWORD index, SYMBOL_INFO_T<C> *si)
{
    if (!si) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    module_info *m = module_at(p, base);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    load_symbols(*m);
    if (!index || index > m->syms.size()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    const sym &s = m->syms[index - 1];
    return fill_symbol(si, s.name, s.addr, m->base, index) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SymFromIndex(HANDLE process, ULONG64 base, DWORD index, SYMBOL_INFO_T<char> *si) { return sym_from_index(process, base, index, si); }
static WINAPI BOOL tt_SymFromIndexW(HANDLE process, ULONG64 base, DWORD index, SYMBOL_INFO_T<WCHAR> *si) { return sym_from_index(process, base, index, si); }
template <class C> static BOOL sym_from_inline(HANDLE process, DWORD64 addr, ULONG inline_ctx, DWORD64 *disp, SYMBOL_INFO_T<C> *si)
{
    if (inline_ctx != 0xFFFFFFFFu && ((inline_ctx >> 30) & 3u) == 3u) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return sym_from_addr(process, addr, disp, si);
}
static WINAPI BOOL tt_SymFromInlineContext(HANDLE process, DWORD64 addr, ULONG inline_ctx, DWORD64 *disp, SYMBOL_INFO_T<char> *si) { return sym_from_inline(process, addr, inline_ctx, disp, si); }
static WINAPI BOOL tt_SymFromInlineContextW(HANDLE process, DWORD64 addr, ULONG inline_ctx, DWORD64 *disp, SYMBOL_INFO_T<WCHAR> *si) { return sym_from_inline(process, addr, inline_ctx, disp, si); }
static BOOL find_by_name(HANDLE process, const char *spec, std::string *name, DWORD64 *addr, DWORD64 *modbase, ULONG *sym_idx = nullptr)
{
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    std::string s(spec ? spec : ""), mod, fn = s;
    size_t bang = s.find('!');
    if (bang != std::string::npos) { mod = s.substr(0, bang); fn = s.substr(bang + 1); }
    for (auto &m : p->mods) {
        if (!mod.empty() && strcasecmp(m.name.c_str(), mod.c_str())) continue;
        load_symbols(m);
        for (size_t i = 0; i < m.syms.size(); i++)
            if (m.syms[i].name == fn) { *name = m.syms[i].name; *addr = m.syms[i].addr; *modbase = m.base; if (sym_idx) *sym_idx = (ULONG)(i + 1); return TRUE; }
    }
    if (!mod.empty() && is_self(process)) {                            /* builtin DLLs: their exports by name */
        std::string dll = mod + ".dll";
        tt_module *t = tt_find_module_by_name(dll.c_str());
        void *f = t ? api<void *(WINAPI *)(HMODULE, const char *)>("kernel32", "GetProcAddress")((HMODULE)t->base, fn.c_str()) : nullptr;
        if (f) { *name = fn; *addr = (DWORD64)f; *modbase = (DWORD64)t->base; if (sym_idx) *sym_idx = 0; return TRUE; }
    }
    tt_set_last_error(ERROR_MOD_NOT_FOUND_);
    return FALSE;
}
static WINAPI BOOL tt_SymFromName(HANDLE process, const char *spec, SYMBOL_INFO_T<char> *si)
{
    if (!si || !spec) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a, b; ULONG idx = 0;
    return find_by_name(process, spec, &n, &a, &b, &idx) && fill_symbol(si, n, a, b, idx);
}
static WINAPI BOOL tt_SymFromNameW(HANDLE process, const WCHAR *spec, SYMBOL_INFO_T<WCHAR> *si)
{
    if (!si || !spec) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::U8 u(spec);
    std::string n; DWORD64 a, b; ULONG idx = 0;
    return find_by_name(process, u.c_str(), &n, &a, &b, &idx) && fill_symbol(si, n, a, b, idx);
}
namespace {
struct IMAGEHLP_SYMBOL64_ { DWORD SizeOfStruct; DWORD64 Address; DWORD Size, Flags, MaxNameLength; char Name[1]; };
static_assert(sizeof(IMAGEHLP_SYMBOL64_) == 32, "IMAGEHLP_SYMBOL64");
bool fill_sym64(IMAGEHLP_SYMBOL64_ *s, const std::string &name, DWORD64 addr)
{
    if (s->SizeOfStruct < sizeof(IMAGEHLP_SYMBOL64_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    s->Address = addr; s->Size = 0; s->Flags = 0x200;
    if (s->MaxNameLength) snprintf(s->Name, s->MaxNameLength, "%s", name.c_str());
    return true;
}
}
static WINAPI BOOL tt_SymGetSymFromAddr64(HANDLE process, DWORD64 addr, DWORD64 *disp, IMAGEHLP_SYMBOL64_ *s)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    std::string name; DWORD64 start, base;
    if (!lookup(p, addr, &name, &start, &base) || !fill_sym64(s, name, start)) return FALSE;
    if (disp) *disp = addr - start;
    return TRUE;
}
/* The 32-bit form (both arches export it): a DWORD address and IMAGEHLP_SYMBOL (DWORD Address). Its own entry,
 * not an alias of the 64 form: i386 callers push 16 argument bytes, not 20 (seen missing in a real game, topic 231). */
namespace {
struct IMAGEHLP_SYMBOL_ { DWORD SizeOfStruct, Address, Size, Flags, MaxNameLength; char Name[1]; };
static_assert(sizeof(IMAGEHLP_SYMBOL_) == 24, "IMAGEHLP_SYMBOL");
bool fill_sym32(IMAGEHLP_SYMBOL_ *s, const std::string &name, DWORD64 addr)
{
    if (s->SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    s->Address = (DWORD)addr; s->Size = 0; s->Flags = 0x200 /* SYMFLAG_EXPORT */;
    if (s->MaxNameLength) snprintf(s->Name, s->MaxNameLength, "%s", name.c_str());
    return true;
}
bool sym_step(HANDLE process, DWORD64 cur_addr, bool next, std::string *name, DWORD64 *out_addr)
{
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return false;
    module_info *m = module_at(p, cur_addr);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return false; }
    load_symbols(*m);
    if (m->syms.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return false; }
    if (next) {
        auto it = std::upper_bound(m->syms.begin(), m->syms.end(), cur_addr, [](DWORD64 a, const sym &s) { return a < s.addr; });
        if (it == m->syms.end()) { tt_set_last_error(ERROR_NOT_FOUND_); return false; }
        *name = it->name; *out_addr = it->addr;
        return true;
    } else {
        auto it = std::lower_bound(m->syms.begin(), m->syms.end(), cur_addr, [](const sym &s, DWORD64 a) { return s.addr < a; });
        if (it == m->syms.begin()) { tt_set_last_error(ERROR_NOT_FOUND_); return false; }
        --it;
        *name = it->name; *out_addr = it->addr;
        return true;
    }
}
}
static WINAPI BOOL tt_SymGetSymFromAddr(HANDLE process, DWORD addr, DWORD *disp, IMAGEHLP_SYMBOL_ *s)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    if (s->SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string name; DWORD64 start, base;
    if (!lookup(p, addr, &name, &start, &base) || !fill_sym32(s, name, start)) return FALSE;
    if (disp) *disp = (DWORD)(addr - start);
    return TRUE;
}
static WINAPI BOOL tt_SymGetSymFromName64(HANDLE process, const char *spec, IMAGEHLP_SYMBOL64_ *s)
{
    if (!s || !spec) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a, b;
    return find_by_name(process, spec, &n, &a, &b) && fill_sym64(s, n, a);
}
static WINAPI BOOL tt_SymGetSymNext64(HANDLE process, IMAGEHLP_SYMBOL64_ *s)
{
    if (!s || s->SizeOfStruct < sizeof(IMAGEHLP_SYMBOL64_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, s->Address, true, &n, &a) && fill_sym64(s, n, a);
}
static WINAPI BOOL tt_SymGetSymPrev64(HANDLE process, IMAGEHLP_SYMBOL64_ *s)
{
    if (!s || s->SizeOfStruct < sizeof(IMAGEHLP_SYMBOL64_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, s->Address, false, &n, &a) && fill_sym64(s, n, a);
}
static WINAPI BOOL tt_SymGetSymFromName(HANDLE process, const char *spec, IMAGEHLP_SYMBOL_ *s)
{
    if (!s || !spec) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a, b;
    return find_by_name(process, spec, &n, &a, &b) && fill_sym32(s, n, a);
}
static WINAPI BOOL tt_SymGetSymNext(HANDLE process, IMAGEHLP_SYMBOL_ *s)
{
    if (!s || s->SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, (DWORD64)s->Address, true, &n, &a) && fill_sym32(s, n, a);
}
static WINAPI BOOL tt_SymGetSymPrev(HANDLE process, IMAGEHLP_SYMBOL_ *s)
{
    if (!s || s->SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, (DWORD64)s->Address, false, &n, &a) && fill_sym32(s, n, a);
}
template <class C> using enum_sym_cb = BOOL (WINAPI *)(SYMBOL_INFO_T<C> *, ULONG, void *);
template <class C> static BOOL enum_symbols(HANDLE process, DWORD64 base, const char *mask, enum_sym_cb<C> cb, void *ctx)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct hit_sym { sym s; uint64_t modbase; ULONG idx; };
    std::vector<hit_sym> hits;   /* uint64_t: the i386 DWORD64 has an alignment attribute */
    {
        tt::ScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        std::string m(mask ? mask : "*"), modpat = "*", fnpat = m;
        size_t bang = m.find('!');
        if (bang != std::string::npos) { modpat = m.substr(0, bang); fnpat = m.substr(bang + 1); }
        for (auto &mod : p->mods) {
            if (base && mod.base != base) continue;
            if (!base && !wild_match(modpat.c_str(), mod.name.c_str())) continue;
            load_symbols(mod);
            for (size_t i = 0; i < mod.syms.size(); i++)
                if (wild_match(fnpat.c_str(), mod.syms[i].name.c_str())) hits.push_back({ mod.syms[i], mod.base, (ULONG)(i + 1) });
        }
    }
    struct { SYMBOL_INFO_T<C> si; C extra[512]; } buf;
    for (auto &h : hits) {
        buf.si.SizeOfStruct = sizeof(SYMBOL_INFO_T<C>); buf.si.MaxNameLen = 512;
        fill_symbol(&buf.si, h.s.name, h.s.addr, h.modbase, h.idx);
        if (!cb(&buf.si, 0, ctx)) break;
    }
    return TRUE;
}
static WINAPI BOOL tt_SymEnumSymbols(HANDLE process, DWORD64 base, const char *mask, enum_sym_cb<char> cb, void *ctx) { return enum_symbols(process, base, mask, cb, ctx); }
static WINAPI BOOL tt_SymEnumSymbolsW(HANDLE process, DWORD64 base, const WCHAR *mask, enum_sym_cb<WCHAR> cb, void *ctx)
{
    if (!mask) return enum_symbols(process, base, nullptr, cb, ctx);
    tt::U8 u(mask); return enum_symbols(process, base, u.c_str(), cb, ctx);
}
namespace {
struct IMAGEHLP_LINE64_ { DWORD SizeOfStruct; void *Key; DWORD LineNumber; char *FileName; DWORD64 Address; };
struct IMAGEHLP_LINEW64_ { DWORD SizeOfStruct; void *Key; DWORD LineNumber; WCHAR *FileName; DWORD64 Address; };
static_assert(sizeof(IMAGEHLP_LINE64_) == (TT_64 ? 40 : 24), "IMAGEHLP_LINE64");
static_assert(sizeof(IMAGEHLP_LINEW64_) == (TT_64 ? 40 : 24), "IMAGEHLP_LINEW64");
struct IMAGEHLP_LINE_ { DWORD SizeOfStruct; void *Key; DWORD LineNumber; char *FileName; DWORD Address; };
static_assert(sizeof(IMAGEHLP_LINE_) == (TT_64 ? 40 : 20), "IMAGEHLP_LINE");
}
static WINAPI BOOL tt_SymGetLineFromAddr64(HANDLE process, DWORD64 addr, DWORD *disp, void *line)
{
    (void)disp;
    tt::ScopedLock l(sym_lock);
    if (!find_proc(process)) return FALSE;
    if (!line) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    (void)addr;
    tt_set_last_error(ERROR_INVALID_ADDRESS_);                         /* no line information without PDB/DWARF parsing */
    return FALSE;
}
/* its own entry for the same reason as SymGetSymFromAddr: a DWORD address (16 argument bytes on i386) */
static WINAPI BOOL tt_SymGetLineFromAddr(HANDLE process, DWORD addr, DWORD *disp, void *line) { return tt_SymGetLineFromAddr64(process, addr, disp, line); }
static BOOL line_from_name_common(HANDLE process, const char *mod_name, const char *file_name, DWORD line_num, LONG *disp, void *line, DWORD need_sz)
{
    (void)line_num; (void)disp;
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    if (!file_name || !*file_name || !line) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    DWORD sz = 0; memcpy(&sz, line, sizeof sz);
    if (sz != need_sz) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (mod_name && *mod_name) {
        bool found = false;
        for (const auto &m : p->mods) if (!strcasecmp(m.name.c_str(), mod_name)) { found = true; break; }
        if (!found) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return FALSE;
}
static WINAPI BOOL tt_SymGetLineFromName64(HANDLE process, const char *mod, const char *file, DWORD ln, LONG *disp, IMAGEHLP_LINE64_ *line)
{ return line_from_name_common(process, mod, file, ln, disp, line, sizeof *line); }
static WINAPI BOOL tt_SymGetLineFromNameW64(HANDLE process, const WCHAR *mod, const WCHAR *file, DWORD ln, LONG *disp, IMAGEHLP_LINEW64_ *line)
{
    if (!file) { tt::ScopedLock l(sym_lock); if (find_proc(process)) tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::U8 um(mod ? mod : (const WCHAR *)u""), uf(file);
    return line_from_name_common(process, mod ? um.c_str() : nullptr, uf.c_str(), ln, disp, line, sizeof *line);
}
static BOOL line_step_common(HANDLE process, void *line, DWORD need_sz)
{
    tt::ScopedLock l(sym_lock);
    if (!find_proc(process)) return FALSE;
    if (!line) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    DWORD sz = 0; memcpy(&sz, line, sizeof sz);
    if (sz != need_sz) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt_set_last_error(ERROR_INVALID_ADDRESS_);
    return FALSE;
}
static WINAPI BOOL tt_SymGetLineNext64(HANDLE process, IMAGEHLP_LINE64_ *line) { return line_step_common(process, line, sizeof *line); }
static WINAPI BOOL tt_SymGetLineNextW64(HANDLE process, IMAGEHLP_LINEW64_ *line) { return line_step_common(process, line, sizeof *line); }
static WINAPI BOOL tt_SymGetLinePrev64(HANDLE process, IMAGEHLP_LINE64_ *line) { return line_step_common(process, line, sizeof *line); }
static WINAPI BOOL tt_SymGetLinePrevW64(HANDLE process, IMAGEHLP_LINEW64_ *line) { return line_step_common(process, line, sizeof *line); }
static WINAPI BOOL tt_SymGetLineFromInlineContext(HANDLE process, DWORD64 addr, ULONG inline_ctx, DWORD64 base, DWORD *disp, IMAGEHLP_LINE64_ *line)
{
    (void)addr; (void)base; (void)disp;
    tt::ScopedLock l(sym_lock);
    if (!find_proc(process)) return FALSE;
    if ((inline_ctx != 0xFFFFFFFFu && ((inline_ctx >> 30) & 3u) == 3u) || !line) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    DWORD sz = 0; memcpy(&sz, line, sizeof sz);
    if (sz != sizeof *line) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt_set_last_error(ERROR_INVALID_ADDRESS_);
    return FALSE;
}
static WINAPI BOOL tt_SymGetLineFromInlineContextW(HANDLE process, DWORD64 addr, ULONG inline_ctx, DWORD64 base, DWORD *disp, IMAGEHLP_LINEW64_ *line)
{
    (void)addr; (void)base; (void)disp;
    tt::ScopedLock l(sym_lock);
    if (!find_proc(process)) return FALSE;
    if ((inline_ctx != 0xFFFFFFFFu && ((inline_ctx >> 30) & 3u) == 3u) || !line) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    DWORD sz = 0; memcpy(&sz, line, sizeof sz);
    if (sz != sizeof *line) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt_set_last_error(ERROR_INVALID_ADDRESS_);
    return FALSE;
}
static WINAPI BOOL tt_SymGetLineFromName(HANDLE process, const char *mod, const char *file, DWORD ln, LONG *disp, IMAGEHLP_LINE_ *line)
{ return line_from_name_common(process, mod, file, ln, disp, line, sizeof *line); }
static WINAPI BOOL tt_SymGetLineNext(HANDLE process, IMAGEHLP_LINE_ *line) { return line_step_common(process, line, sizeof *line); }
static WINAPI BOOL tt_SymGetLinePrev(HANDLE process, IMAGEHLP_LINE_ *line) { return line_step_common(process, line, sizeof *line); }

static WINAPI HANDLE tt_FindDebugInfoFileEx(const char *file_name, const char *sym_path, char *debug_file_path,
                                            BOOL (WINAPI *cb)(HANDLE, const char *, void *), void *caller_data)
{
    if (!file_name || !*file_name || !debug_file_path) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return NULL; }
    typedef HANDLE (WINAPI *cf_t)(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef DWORD (WINAPI *gfpn_t)(const char *, DWORD, char *, char **);
    typedef DWORD (WINAPI *sp_t)(const char *, const char *, const char *, DWORD, char *, char **);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    cf_t cf = api<cf_t>("kernel32", "CreateFileA");
    gfpn_t gfpn = api<gfpn_t>("kernel32", "GetFullPathNameA");
    sp_t sp = api<sp_t>("kernel32", "SearchPathA");
    ch_t ch = api<ch_t>("kernel32", "CloseHandle");
    if (!cf || !ch) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return NULL; }

    std::vector<std::string> tried;
    auto try_open = [&](const char *cand) -> HANDLE {
        if (!cand || !*cand) return NULL;
        char tmp_path[260] = {};
        DWORD r = gfpn ? gfpn(cand, sizeof tmp_path, tmp_path, nullptr) : 0;
        if (r >= sizeof tmp_path) return NULL;
        if (!r) {
            if (strlen(cand) >= sizeof tmp_path) return NULL;
            snprintf(tmp_path, sizeof tmp_path, "%s", cand);
        }
        for (const std::string &prev : tried)
            if (!strcasecmp(prev.c_str(), tmp_path)) return NULL;
        HANDLE h = cf(cand, 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, NULL);
        if (h == (HANDLE)(LONG_PTR)-1) return NULL;
        tried.emplace_back(tmp_path);
        if (cb && !cb(h, tmp_path, caller_data)) { ch(h); return NULL; }
        memcpy(debug_file_path, tmp_path, strlen(tmp_path) + 1);
        return h;
    };

    const char *base = file_name;
    bool has_dir = file_name[0] && file_name[1] == ':';
    for (const char *p = file_name; *p; p++) if (*p == '\\' || *p == '/') { base = p + 1; has_dir = true; }
    if (has_dir) {
        if (HANDLE h = try_open(file_name)) return h;
    }
    if (sym_path && *sym_path) {
        const char *p = sym_path;
        while (*p) {
            const char *semi = strchr(p, ';');
            std::string dir = semi ? std::string(p, semi - p) : std::string(p);
            if (!dir.empty()) {
                if (dir.back() != '\\' && dir.back() != '/') dir.push_back('\\');
                std::string cand = dir + base;
                if (HANDLE h = try_open(cand.c_str())) return h;
            }
            if (!semi) break;
            p = semi + 1;
        }
    }
    if (!has_dir) {
        if (HANDLE h = try_open(file_name)) return h;
    }
    char found[260] = {};
    if (sp && sp(nullptr, base, nullptr, sizeof found, found, nullptr)) {
        if (HANDLE h = try_open(found)) return h;
    }
    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
    return NULL;
}
static WINAPI HANDLE tt_FindDebugInfoFile(const char *file_name, const char *sym_path, char *debug_file_path)
{
    return tt_FindDebugInfoFileEx(file_name, sym_path, debug_file_path, nullptr, nullptr);
}
static WINAPI BOOL tt_SymRegisterCallback64(HANDLE process, void *cb, ULONG64 ctx) { (void)cb; (void)ctx; tt::ScopedLock l(sym_lock); return find_proc(process) != nullptr; }
static WINAPI BOOL tt_SymRegisterCallbackW64(HANDLE process, void *cb, ULONG64 ctx) { return tt_SymRegisterCallback64(process, cb, ctx); }

/* UnDecorateSymbolName: undecorated names are copied; MSVC names go through the C++ runtime's undecorator */
static WINAPI DWORD tt_UnDecorateSymbolName(const char *name, char *out, DWORD n, DWORD flags)
{
    (void)flags;
    if (!name || !out || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    if (name[0] == '?') {
        typedef char *(CDECL *und_t)(char *, const char *, int, void *, void *, unsigned short);
        und_t und = (und_t)tt_builtin_lookup("msvcrt", "__unDName");
        if (und && und(out, name, (int)n, nullptr, nullptr, (unsigned short)flags)) return (DWORD)strlen(out);
    }
    snprintf(out, n, "%s", name);
    return (DWORD)strlen(out);
}
static WINAPI DWORD tt_UnDecorateSymbolNameW(const WCHAR *name, WCHAR *out, DWORD n, DWORD flags)
{
    if (!name || !out || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    tt::U8 u(name);
    std::vector<char> b(n * 3 + 1);
    DWORD r = tt_UnDecorateSymbolName(u.c_str(), b.data(), (DWORD)b.size(), flags);
    if (!r) return 0;
    tt_utf8_to_utf16(b.data(), -1, out, (int)n);
    return (DWORD)tt_wcslen(out);
}

/* ------------------------------------------------------------------ stack walking */
namespace {
struct ADDRESS64_ { DWORD64 Offset; WORD Segment; DWORD Mode; };
struct KDHELP64_ { DWORD64 Thread; DWORD ThCallbackStack, ThCallbackBStore, NextCallback, FramePointer; DWORD64 KiCallUserMode, KeUserCallbackDispatcher,
                   SystemRangeStart, KiUserExceptionDispatcher, StackBase, StackLimit; DWORD BuildVersion, RetpolineStubFunctionTableSize;
                   DWORD64 RetpolineStubFunctionTable; DWORD RetpolineStubOffset, RetpolineStubSize; DWORD64 Reserved0[2]; };
struct STACKFRAME64_ { ADDRESS64_ AddrPC, AddrReturn, AddrFrame, AddrStack, AddrBStore; void *FuncTableEntry; DWORD64 Params[4];
                       BOOL Far, Virtual; DWORD64 Reserved[3]; KDHELP64_ KdHelp; };
struct STACKFRAME_EX_ { STACKFRAME64_ f; DWORD StackFrameSize, InlineFrameContext; };
typedef BOOL (WINAPI *read_mem_t)(HANDLE, DWORD64, void *, DWORD, DWORD *);
bool read_mem(HANDLE process, read_mem_t rd, DWORD64 addr, void *buf, DWORD n)
{
    if (rd) { DWORD got = 0; return rd(process, addr, buf, n, &got) && got == n; }
    if (!is_self(process)) {
        SIZE_T got = 0;
        return api<BOOL (WINAPI *)(HANDLE, const void *, void *, SIZE_T, SIZE_T *)>("kernel32", "ReadProcessMemory")(process, (void *)addr, buf, n, &got) && got == n;
    }
    if (!tt_mem_readable((void *)addr, n)) return false;
    memcpy(buf, (void *)addr, n);
    return true;
}
}
/* one frame per call: the first call reports the frame the context describes, later calls unwind */
static BOOL walk(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME64_ *f, void *ctxp, read_mem_t rd)
{
    (void)thread;
    if (!f || !ctxp) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
#ifdef __x86_64__
    if (machine != 0x8664) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    CONTEXT *ctx = (CONTEXT *)ctxp;
    if (f->Reserved[0] == 0) {                                          /* first call: start where the context is */
        f->Reserved[0] = 1;
        if (!f->AddrPC.Offset) f->AddrPC.Offset = ctx->Rip;
        if (!f->AddrStack.Offset) f->AddrStack.Offset = ctx->Rsp;
        if (!f->AddrFrame.Offset) f->AddrFrame.Offset = ctx->Rbp;
    } else {
        DWORD64 pc = ctx->Rip, base = 0, frame = 0; void *data;
        if (!tt_find_module_by_addr((void *)pc)) return FALSE;          /* host code: the walk ends here */
        typedef RUNTIME_FUNCTION *(WINAPI *lookup_t)(DWORD64, DWORD64 *, void *);
        typedef void *(WINAPI *unwind_t)(DWORD, DWORD64, DWORD64, RUNTIME_FUNCTION *, CONTEXT *, void **, DWORD64 *, void *);
        RUNTIME_FUNCTION *fe = api<lookup_t>("kernel32", "RtlLookupFunctionEntry")(pc, &base, nullptr);
        if (fe) api<unwind_t>("kernel32", "RtlVirtualUnwind")(0, base, pc, fe, ctx, &data, &frame, nullptr);
        else { DWORD64 ret; if (!read_mem(process, rd, ctx->Rsp, &ret, 8)) return FALSE; ctx->Rip = ret; ctx->Rsp += 8; }   /* leaf */
        if (!ctx->Rip || ctx->Rsp <= f->AddrStack.Offset) return FALSE;   /* no progress: the end */
        f->AddrPC.Offset = ctx->Rip; f->AddrStack.Offset = ctx->Rsp; f->AddrFrame.Offset = ctx->Rbp;
    }
    f->AddrPC.Mode = f->AddrStack.Mode = f->AddrFrame.Mode = f->AddrReturn.Mode = 3 /* AddrModeFlat */;
    f->FuncTableEntry = tt_SymFunctionTableAccess64(process, f->AddrPC.Offset);
    /* the return address: unwind a copy one step further */
    CONTEXT next = *ctx;
    DWORD64 base = 0, frame = 0; void *data;
    typedef RUNTIME_FUNCTION *(WINAPI *lookup_t)(DWORD64, DWORD64 *, void *);
    typedef void *(WINAPI *unwind_t)(DWORD, DWORD64, DWORD64, RUNTIME_FUNCTION *, CONTEXT *, void **, DWORD64 *, void *);
    RUNTIME_FUNCTION *fe = (RUNTIME_FUNCTION *)f->FuncTableEntry;
    if (fe) { api<lookup_t>("kernel32", "RtlLookupFunctionEntry")(next.Rip, &base, nullptr); api<unwind_t>("kernel32", "RtlVirtualUnwind")(0, base, next.Rip, fe, &next, &data, &frame, nullptr); }
    else read_mem(process, rd, next.Rsp, &next.Rip, 8);
    f->AddrReturn.Offset = next.Rip;
    for (int i = 0; i < 4; i++) { DWORD64 v = 0; read_mem(process, rd, next.Rsp + 8 * i, &v, 8); f->Params[i] = v; }   /* the caller's home space */
    f->Far = FALSE; f->Virtual = TRUE;
    return f->AddrPC.Offset != 0;
#else
    if (machine != 0x14C) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    CONTEXT *ctx = (CONTEXT *)ctxp;
    if (f->Reserved[0] == 0) {
        f->Reserved[0] = 1;
        if (!f->AddrPC.Offset) f->AddrPC.Offset = ctx->Eip;
        if (!f->AddrStack.Offset) f->AddrStack.Offset = ctx->Esp;
        if (!f->AddrFrame.Offset) f->AddrFrame.Offset = ctx->Ebp;
    } else {                                                            /* the EBP chain */
        DWORD ebp = (DWORD)f->AddrFrame.Offset, link[2];
        if (!ebp || (ebp & 3) || !read_mem(process, rd, ebp, link, 8) || link[0] <= ebp) return FALSE;
        f->AddrPC.Offset = link[1]; f->AddrStack.Offset = ebp + 8; f->AddrFrame.Offset = link[0];
        ctx->Eip = link[1]; ctx->Esp = ebp + 8; ctx->Ebp = link[0];
        if (!f->AddrPC.Offset) return FALSE;
    }
    f->AddrPC.Mode = f->AddrStack.Mode = f->AddrFrame.Mode = f->AddrReturn.Mode = 3;
    DWORD link[2] = {};
    read_mem(process, rd, f->AddrFrame.Offset, link, 8);
    f->AddrReturn.Offset = link[1];
    for (int i = 0; i < 4; i++) { DWORD v = 0; read_mem(process, rd, f->AddrFrame.Offset + 8 + 4 * i, &v, 4); f->Params[i] = v; }
    f->FuncTableEntry = nullptr; f->Far = FALSE; f->Virtual = TRUE;
    return TRUE;
#endif
}
static WINAPI BOOL tt_StackWalk64(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME64_ *f, void *ctx, read_mem_t rd, void *fta, void *gmb, void *tr)
{ (void)fta; (void)gmb; (void)tr; return walk(machine, process, thread, f, ctx, rd); }
static WINAPI BOOL tt_StackWalkEx(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME_EX_ *f, void *ctx, read_mem_t rd, void *fta, void *gmb, void *tr, DWORD flags)
{
    (void)fta; (void)gmb; (void)tr; (void)flags;
    if (f && f->StackFrameSize != sizeof *f) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    BOOL r = walk(machine, process, thread, f ? &f->f : nullptr, ctx, rd);
    if (r) f->InlineFrameContext = 0;
    return r;
}
#ifndef __x86_64__
/* the 32-bit StackWalk with 32-bit addresses (STACKFRAME) */
struct ADDRESS_ { DWORD Offset; WORD Segment; DWORD Mode; };
struct KDHELP_ { DWORD Thread, ThCallbackStack, NextCallback, FramePointer, KiCallUserMode, KeUserCallbackDispatcher, SystemRangeStart, ThCallbackBStore,
                 KiUserExceptionDispatcher, StackBase, StackLimit, Reserved[5]; };
struct STACKFRAME_ { ADDRESS_ AddrPC, AddrReturn, AddrFrame, AddrStack; void *FuncTableEntry; DWORD Params[4]; BOOL Far, Virtual; DWORD Reserved[3]; KDHELP_ KdHelp; ADDRESS_ AddrBStore; };
typedef BOOL (WINAPI *read_mem32_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
static WINAPI BOOL tt_StackWalk(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME_ *f, void *ctx, read_mem32_t rd, void *fta, void *gmb, void *tr)
{
    (void)fta; (void)gmb; (void)tr; (void)rd;
    if (!f) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    STACKFRAME64_ f64 = {};
    f64.AddrPC.Offset = f->AddrPC.Offset; f64.AddrFrame.Offset = f->AddrFrame.Offset; f64.AddrStack.Offset = f->AddrStack.Offset;
    f64.Reserved[0] = f->Reserved[0];
    BOOL r = walk(machine, process, thread, &f64, ctx, nullptr);
    f->AddrPC.Offset = (DWORD)f64.AddrPC.Offset; f->AddrFrame.Offset = (DWORD)f64.AddrFrame.Offset; f->AddrStack.Offset = (DWORD)f64.AddrStack.Offset;
    f->AddrReturn.Offset = (DWORD)f64.AddrReturn.Offset; f->AddrPC.Mode = f->AddrFrame.Mode = f->AddrStack.Mode = f->AddrReturn.Mode = 3;
    for (int i = 0; i < 4; i++) f->Params[i] = (DWORD)f64.Params[i];
    f->Reserved[0] = (DWORD)f64.Reserved[0]; f->Far = FALSE; f->Virtual = TRUE;
    return r;
}
#endif

/* ------------------------------------------------------------------ modules and images */
typedef BOOL (WINAPI *enum_mod64_t)(const char *, DWORD64, ULONG, void *);
typedef BOOL (WINAPI *enum_modw64_t)(const WCHAR *, DWORD64, ULONG, void *);
static WINAPI BOOL tt_EnumerateLoadedModules64(HANDLE process, enum_mod64_t cb, void *ctx)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!is_self(process)) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return FALSE; }
    std::vector<std::pair<std::string, std::pair<uint64_t, ULONG>>> list;
    tt::ScopedLock l(tt_loader_lock);   /* FreeLibrary frees modules under it */
    for (tt_module *m = tt_modules; m; m = m->next) {
        if (!m->base) continue;
        char *p = m->win_path ? tt_w2u(m->win_path, -1) : nullptr;
        list.push_back({ p ? p : m->name, { (DWORD64)m->base, (ULONG)m->size } });
        free(p);
    }
    l.unlock();   /* the callbacks run without it */
    for (auto &e : list) if (!cb(e.first.c_str(), e.second.first, e.second.second, ctx)) break;
    return TRUE;
}
namespace { struct wctx { enum_modw64_t cb; void *ctx; }; BOOL WINAPI to_w(const char *n, DWORD64 b, ULONG s, void *c)
{ wctx *w = (wctx *)c; tt::U16 u(n); return w->cb(u.c_str(), b, s, w->ctx); } }
static WINAPI BOOL tt_EnumerateLoadedModulesW64(HANDLE process, enum_modw64_t cb, void *ctx)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    wctx w = { cb, ctx };
    return tt_EnumerateLoadedModules64(process, to_w, &w);
}
static WINAPI BOOL tt_EnumerateLoadedModules(HANDLE process, enum_mod64_t cb, void *ctx) { return tt_EnumerateLoadedModules64(process, cb, ctx); }
static WINAPI IMAGE_NT_HEADERS *tt_ImageNtHeader(void *base) { return (IMAGE_NT_HEADERS *)nt_of(base); }
static WINAPI void *tt_ImageDirectoryEntryToDataEx(void *base, BOOLEAN mapped, USHORT entry, ULONG *size, IMAGE_SECTION_HEADER **found)
{
    if (found) *found = nullptr;
    const IMAGE_NT_HEADERS *nt = nt_of(base);
    if (!nt || entry >= nt->OptionalHeader.NumberOfRvaAndSizes) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    const IMAGE_DATA_DIRECTORY &d = nt->OptionalHeader.DataDirectory[entry];
    if (!d.VirtualAddress) { if (size) *size = 0; return nullptr; }
    if (size) *size = d.Size;
    if (mapped || entry == 4 /* IMAGE_DIRECTORY_ENTRY_SECURITY: a file offset */) return (uint8_t *)base + d.VirtualAddress;
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (d.VirtualAddress >= sec[i].VirtualAddress && d.VirtualAddress < sec[i].VirtualAddress + sec[i].SizeOfRawData) {
            if (found) *found = (IMAGE_SECTION_HEADER *)&sec[i];
            return (uint8_t *)base + sec[i].PointerToRawData + (d.VirtualAddress - sec[i].VirtualAddress);
        }
    return nullptr;
}
static WINAPI void *tt_ImageDirectoryEntryToData(void *base, BOOLEAN mapped, USHORT entry, ULONG *size)
{ return tt_ImageDirectoryEntryToDataEx(base, mapped, entry, size, nullptr); }
static WINAPI IMAGE_SECTION_HEADER *tt_ImageRvaToSection(IMAGE_NT_HEADERS *nt, void *base, ULONG rva)
{
    (void)base;
    if (!nt) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD sz = sec[i].VirtualSize ? sec[i].VirtualSize : sec[i].SizeOfRawData;
        if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + sz) return &sec[i];
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER_);
    return nullptr;
}
/* a file-layout image (MapViewOfFile of the file): RVA -> pointer into the raw data */
static WINAPI void *tt_ImageRvaToVa(IMAGE_NT_HEADERS *nt, void *base, ULONG rva, IMAGE_SECTION_HEADER **last)
{
    IMAGE_SECTION_HEADER *s = tt_ImageRvaToSection(nt, base, rva);
    if (!s) return nullptr;
    if (last) *last = s;
    return (uint8_t *)base + s->PointerToRawData + (rva - s->VirtualAddress);
}
static WINAPI DWORD tt_GetTimestampForLoadedLibrary(HMODULE m) { const IMAGE_NT_HEADERS *nt = nt_of(m); return nt ? nt->FileHeader.TimeDateStamp : 0; }
static WINAPI BOOL tt_MakeSureDirectoryPathExists(const char *path)
{
    if (!path || !*path) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string p(path);
    typedef BOOL (WINAPI *cd_t)(const char *, void *);
    typedef DWORD (WINAPI *ga_t)(const char *);
    for (size_t i = 1; i < p.size(); i++) {
        if (p[i] != '\\' && p[i] != '/') continue;
        if (i == 2 && p[1] == ':') continue;                            /* "C:\" */
        std::string part = p.substr(0, i);
        DWORD a = api<ga_t>("kernel32", "GetFileAttributesA")(part.c_str());
        if (a != 0xFFFFFFFF) { if (!(a & 0x10)) { tt_set_last_error(183 /* ERROR_ALREADY_EXISTS */); return FALSE; } continue; }
        if (!api<cd_t>("kernel32", "CreateDirectoryA")(part.c_str(), nullptr)) return FALSE;
    }
    return TRUE;                                                         /* the part after the last separator is a file name */
}
struct API_VERSION_ { USHORT MajorVersion, MinorVersion, Revision, Reserved; };
static API_VERSION_ api_version = { 6, 3, 11, 0 };
static WINAPI API_VERSION_ *tt_ImagehlpApiVersion(void) { return &api_version; }
static WINAPI API_VERSION_ *tt_ImagehlpApiVersionEx(API_VERSION_ *v) { if (v) { api_version.MajorVersion = v->MajorVersion; api_version.MinorVersion = v->MinorVersion; } return &api_version; }

/* ------------------------------------------------------------------ minidumps */
namespace {
#pragma pack(push, 4)
struct MD_LOC { ULONG32 DataSize, Rva; };
struct MD_MEM { ULONG64 Start; MD_LOC Memory; };
struct MD_HEADER { ULONG32 Signature, Version, NumberOfStreams, StreamDirectoryRva, CheckSum, TimeDateStamp; ULONG64 Flags; };
struct MD_DIR { ULONG32 StreamType; MD_LOC Location; };
struct MD_THREAD { ULONG32 ThreadId, SuspendCount, PriorityClass, Priority; ULONG64 Teb; MD_MEM Stack; MD_LOC ThreadContext; };
struct VS_FFI { DWORD dwSignature, dwStrucVersion, dwFileVersionMS, dwFileVersionLS, dwProductVersionMS, dwProductVersionLS, dwFileFlagsMask, dwFileFlags,
                dwFileOS, dwFileType, dwFileSubtype, dwFileDateMS, dwFileDateLS; };
struct MD_MODULE { ULONG64 BaseOfImage; ULONG32 SizeOfImage, CheckSum, TimeDateStamp, ModuleNameRva; VS_FFI VersionInfo; MD_LOC CvRecord, MiscRecord;
                   ULONG64 Reserved0, Reserved1; };
struct MD_SYSINFO { USHORT ProcessorArchitecture, ProcessorLevel, ProcessorRevision; UCHAR NumberOfProcessors, ProductType;
                    ULONG32 MajorVersion, MinorVersion, BuildNumber, PlatformId, CSDVersionRva; USHORT SuiteMask, Reserved2;
                    ULONG32 VendorId[3], VersionInformation, FeatureInformation, AMDExtendedCpuFeatures; };
struct MD_MISC { ULONG32 SizeOfInfo, Flags1, ProcessId, ProcessCreateTime, ProcessUserTime, ProcessKernelTime; };
struct MD_EXCEPTION { ULONG32 ExceptionCode, ExceptionFlags; ULONG64 ExceptionRecord, ExceptionAddress; ULONG32 NumberParameters, unused; ULONG64 ExceptionInformation[15]; };
struct MD_EXC_STREAM { ULONG32 ThreadId, alignment; MD_EXCEPTION ExceptionRecord; MD_LOC ThreadContext; };
#pragma pack(pop)
static_assert(sizeof(MD_MODULE) == 108 && sizeof(MD_THREAD) == 48 && sizeof(MD_SYSINFO) == 56 && sizeof(MD_EXC_STREAM) == 168 && sizeof(MD_HEADER) == 32);
#pragma pack(push, 4)                                   /* the SDK packs these API structures to 4 too */
struct MINIDUMP_EXCEPTION_INFORMATION_ { DWORD ThreadId; EXCEPTION_POINTERS *ExceptionPointers; BOOL ClientPointers; };
struct MINIDUMP_USER_STREAM_ { ULONG32 Type; ULONG BufferSize; void *Buffer; };
struct MINIDUMP_USER_STREAM_INFORMATION_ { ULONG UserStreamCount; MINIDUMP_USER_STREAM_ *UserStreamArray; };
#pragma pack(pop)
static_assert(sizeof(MINIDUMP_EXCEPTION_INFORMATION_) == (TT_64 ? 16 : 12) && sizeof(MINIDUMP_USER_STREAM_INFORMATION_) == (TT_64 ? 12 : 8));

struct dump_writer {
    std::vector<uint8_t> buf;
    ULONG32 add(const void *p, size_t n) { while (buf.size() % 4) buf.push_back(0); ULONG32 rva = (ULONG32)buf.size(); buf.insert(buf.end(), (const uint8_t *)p, (const uint8_t *)p + n); return rva; }
    ULONG32 add_string(const std::string &s)
    {
        std::vector<WCHAR> w(s.size() + 1);
        int n = tt_utf8_to_utf16(s.c_str(), -1, w.data(), (int)w.size());
        ULONG32 len = (ULONG32)((n > 0 ? n - 1 : 0) * 2);
        ULONG32 rva = add(&len, 4);
        add(w.data(), len + 2);
        return rva;
    }
    template <class T> T *at(ULONG32 rva) { return (T *)(buf.data() + rva); }
};
struct thread_dump { DWORD id; ULONG64 teb; CONTEXT ctx; ULONG64 stack_lo; std::vector<uint8_t> stack; };
void cpuid(unsigned leaf, unsigned r[4]) { __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(0)); }
#if defined(__SANITIZE_ADDRESS__)
/* a thread's raw stack, red zones of make asan's instrumented frames included: copied byte by byte without ASan */
__attribute__((no_sanitize_address)) void copy_raw(uint8_t *d, const uint8_t *s, size_t n) { for (size_t i = 0; i < n; i++) d[i] = ((const volatile uint8_t *)s)[i]; }
#endif
void read_stack(thread_dump &t, ULONG64 sp, ULONG64 base)
{
    if (!sp || sp > base) return;
    ULONG64 lo = sp & ~(ULONG64)15, len = base - lo;
    if (len > (1u << 20)) len = 1u << 20;                               /* at most 1 MiB per thread */
    t.stack_lo = lo;
    t.stack.resize((size_t)len);
#if defined(__SANITIZE_ADDRESS__)
    if (tt_mem_readable((void *)lo, (size_t)len)) copy_raw(t.stack.data(), (const uint8_t *)lo, (size_t)len);
#else
    if (tt_mem_readable((void *)lo, (size_t)len)) memcpy(t.stack.data(), (void *)lo, (size_t)len);
#endif
    else t.stack.clear();
}
struct module_dump { ULONG64 base; ULONG32 size, checksum, stamp; std::string name; std::vector<uint8_t> cv; };

/* ---- another process (a debugger dumping its debuggee): everything through ReadProcessMemory, its threads by id */
typedef BOOL (WINAPI *rpm_t)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
bool rread(HANDLE p, ULONG64 a, void *buf, size_t n)
{
    SIZE_T got = 0;
    return a && api<rpm_t>("kernel32", "ReadProcessMemory")(p, (const void *)(uintptr_t)a, buf, n, &got) && got == n;
}
/* its stack from sp up to the TEB's StackBase, at most 1 MiB; a partly unreadable range: what reads from sp on */
void read_stack_remote(HANDLE p, thread_dump &t, ULONG64 sp, ULONG64 base)
{
    if (!sp || sp > base) return;
    ULONG64 lo = sp & ~(ULONG64)15, len = base - lo;
    if (len > (1u << 20)) len = 1u << 20;
    t.stack_lo = lo;
    t.stack.resize((size_t)len);
    size_t ok = 0;
    while (ok < len) {
        size_t chunk = (size_t)std::min<ULONG64>(len - ok, 4096 - ((lo + ok) & 4095));
        if (!rread(p, lo + ok, t.stack.data() + ok, chunk)) break;
        ok += chunk;
    }
    t.stack.resize(ok);
}
void remote_threads(HANDLE p, DWORD pid, const MINIDUMP_EXCEPTION_INFORMATION_ *exc, const CONTEXT *exc_ctx, std::vector<thread_dump> &out)
{
    typedef HANDLE (WINAPI *ot_t)(DWORD, BOOL, DWORD);
    typedef DWORD (WINAPI *sr_t)(HANDLE);
    typedef BOOL (WINAPI *gtc_t)(HANDLE, CONTEXT *);
    std::vector<tt_rthread_ent> ids;
    for (uint32_t skip = 0; ids.size() < 4096;) {   /* its Windows threads, in pages */
        tt_rthread_ent page[63]; uint32_t n = 63;
        if (tt_hbroker_tthread((pid_t)pid, 0, TT_MT_LIST, skip, nullptr, 0, 0, nullptr, nullptr, page, &n) || !n) break;
        ids.insert(ids.end(), page, page + n);
        skip += n;
        if (n < 63) break;
    }
    (void)p;
    for (const tt_rthread_ent &e : ids) {
        thread_dump t = {}; t.id = e.tid; t.teb = e.teb;
        HANDLE h = api<ot_t>("kernel32", "OpenThread")(0x1FFFFF /* THREAD_ALL_ACCESS */, FALSE, e.tid);
        if (!h) continue;
        alignas(16) CONTEXT c = {};
        c.ContextFlags = TT_64 ? 0x10000B : 0x1000B;
        bool susp = api<sr_t>("kernel32", "SuspendThread")(h) != (DWORD)-1;
        bool got = susp && api<gtc_t>("kernel32", "GetThreadContext")(h, &c);
        if (susp) api<sr_t>("kernel32", "ResumeThread")(h);
        tt_handle_close(h);
        if (!got) continue;
        t.ctx = c;
        if (exc && exc->ThreadId == e.tid && exc_ctx) t.ctx = *exc_ctx;
        ULONG_PTR stack_base = 0;
        rread(p, t.teb + (TT_64 ? 8 : 4), &stack_base, sizeof stack_base);   /* NT_TIB.StackBase */
#ifdef __x86_64__
        read_stack_remote(p, t, t.ctx.Rsp, stack_base);
#else
        read_stack_remote(p, t, t.ctx.Esp, stack_base);
#endif
        out.push_back(std::move(t));
    }
}
/* its modules from its PEB->Ldr list (the same layout: a process of this runtime's architecture) */
void remote_modules(HANDLE p, std::vector<module_dump> &out)
{
    struct PBI { LONG ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR UniqueProcessId, InheritedFromUniqueProcessId; } pbi = {};
    typedef LONG (WINAPI *nqip_t)(HANDLE, int, void *, ULONG, ULONG *);
    if (api<nqip_t>("ntdll", "NtQueryInformationProcess")(p, 0, &pbi, sizeof pbi, nullptr) || !pbi.PebBaseAddress) return;
    ULONG_PTR ldr = 0;
    if (!rread(p, (ULONG64)(uintptr_t)pbi.PebBaseAddress + PEB_Ldr, &ldr, sizeof ldr) || !ldr) return;
    ULONG64 head = ldr + offsetof(PEB_LDR_DATA, InLoadOrderModuleList);
    LIST_ENTRY le;
    if (!rread(p, head, &le, sizeof le)) return;
    for (ULONG64 cur = (ULONG64)(uintptr_t)le.Flink; cur && cur != head && out.size() < 4096;) {
        LDR_DATA_TABLE_ENTRY e;
        if (!rread(p, cur, &e, sizeof e)) break;
        cur = (ULONG64)(uintptr_t)e.InLoadOrderLinks.Flink;
        if (!e.DllBase) continue;
        module_dump m = {}; m.base = (ULONG64)(uintptr_t)e.DllBase; m.size = e.SizeOfImage;
        std::vector<WCHAR> name(e.FullDllName.Length / 2 + 1, 0);
        if (e.FullDllName.Length && rread(p, (ULONG64)(uintptr_t)e.FullDllName.Buffer, name.data(), e.FullDllName.Length)) {
            char *u = tt_w2u(name.data(), -1); if (u) { m.name = u; free(u); }
        }
        IMAGE_DOS_HEADER dos; IMAGE_NT_HEADERS nt;
        if (rread(p, m.base, &dos, sizeof dos) && dos.e_magic == 0x5A4D && rread(p, m.base + (ULONG64)dos.e_lfanew, &nt, sizeof nt) && nt.Signature == 0x4550) {
            m.checksum = nt.OptionalHeader.CheckSum; m.stamp = nt.FileHeader.TimeDateStamp;
            if (!m.size) m.size = nt.OptionalHeader.SizeOfImage;
            const IMAGE_DATA_DIRECTORY &d = nt.OptionalHeader.DataDirectory[6 /* DEBUG */];
            IMAGE_DEBUG_DIRECTORY dd[16];
            DWORD cnt = d.Size / sizeof *dd; if (cnt > 16) cnt = 16;
            if (d.VirtualAddress && cnt && rread(p, m.base + d.VirtualAddress, dd, cnt * sizeof *dd))
                for (DWORD k = 0; k < cnt; k++)
                    if (dd[k].Type == 2 /* CODEVIEW */ && dd[k].AddressOfRawData && dd[k].SizeOfData < 4096) {
                        m.cv.resize(dd[k].SizeOfData);
                        if (!rread(p, m.base + dd[k].AddressOfRawData, m.cv.data(), m.cv.size())) m.cv.clear();
                        break;
                    }
        }
        out.push_back(std::move(m));
    }
}
} // namespace

static WINAPI BOOL tt_MiniDumpWriteDump(HANDLE process, DWORD pid, HANDLE file, int type, MINIDUMP_EXCEPTION_INFORMATION_ *exc,
                                        MINIDUMP_USER_STREAM_INFORMATION_ *user, void *callback)
{
    (void)type; (void)callback;
    if (!file || file == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    DWORD hpid = api<DWORD (WINAPI *)(HANDLE)>("kernel32", "GetProcessId")(process);
    if (!hpid || hpid != pid) { tt_set_last_error(hpid ? ERROR_INVALID_PARAMETER_ : ERROR_INVALID_HANDLE_); return FALSE; }   /* the handle and the id name one process */
    bool remote = pid != (DWORD)getpid();
    if (remote) {
        extern int tt_process_is_32bit(HANDLE h);
        if (tt_process_is_32bit(process) != (TT_64 ? 0 : 1)) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return FALSE; }   /* the other architecture */
    }
    /* the exception: our pointers, or (ClientPointers) pointers in the dumped process */
    EXCEPTION_RECORD exc_rec = {};
    alignas(16) CONTEXT exc_ctx = {};
    const EXCEPTION_RECORD *exc_recp = nullptr; const CONTEXT *exc_ctxp = nullptr;
    if (exc && exc->ExceptionPointers) {
        if (remote && exc->ClientPointers) {
            EXCEPTION_POINTERS ep;
            if (rread(process, (ULONG64)(uintptr_t)exc->ExceptionPointers, &ep, sizeof ep)) {
                if (rread(process, (ULONG64)(uintptr_t)ep.ExceptionRecord, &exc_rec, sizeof exc_rec)) exc_recp = &exc_rec;
                if (rread(process, (ULONG64)(uintptr_t)ep.ContextRecord, &exc_ctx, sizeof exc_ctx)) exc_ctxp = &exc_ctx;
            }
        } else { exc_recp = exc->ExceptionPointers->ExceptionRecord; exc_ctxp = exc->ExceptionPointers->ContextRecord; }
    }
    typedef DWORD (WINAPI *gct_t)(void);
    DWORD self_tid = api<gct_t>("kernel32", "GetCurrentThreadId")();
    /* threads: this one from its own context (or the exception's), the others suspended briefly */
    std::vector<thread_dump> threads;
    std::vector<module_dump> modules;
    if (remote) { remote_threads(process, pid, exc, exc_ctxp, threads); remote_modules(process, modules); }
    else {
        typedef HANDLE (WINAPI *snap_t)(DWORD, DWORD);
        struct THREADENTRY32_ { DWORD dwSize, cntUsage, th32ThreadID, th32OwnerProcessID; LONG tpBasePri, tpDeltaPri; DWORD dwFlags; };
        typedef BOOL (WINAPI *t32_t)(HANDLE, THREADENTRY32_ *);
        HANDLE snap = api<snap_t>("kernel32", "CreateToolhelp32Snapshot")(4 /* TH32CS_SNAPTHREAD */, 0);
        THREADENTRY32_ te = { sizeof te };
        std::vector<DWORD> ids;
        if (snap != INVALID_HANDLE_VALUE) {
            for (BOOL ok = api<t32_t>("kernel32", "Thread32First")(snap, &te); ok; ok = api<t32_t>("kernel32", "Thread32Next")(snap, &te))
                if (te.th32OwnerProcessID == (DWORD)getpid()) ids.push_back(te.th32ThreadID);
            tt_handle_close(snap);
        }
        if (std::find(ids.begin(), ids.end(), self_tid) == ids.end()) ids.push_back(self_tid);
        typedef HANDLE (WINAPI *ot_t)(DWORD, BOOL, DWORD);
        typedef DWORD (WINAPI *sr_t)(HANDLE);
        typedef BOOL (WINAPI *gtc_t)(HANDLE, CONTEXT *);
        typedef LONG (WINAPI *nqit_t)(HANDLE, int, void *, ULONG, ULONG *);
        for (DWORD id : ids) {
            thread_dump t = {}; t.id = id;
            struct TBI { LONG ExitStatus; void *TebBaseAddress; ULONG_PTR p, tid, aff; LONG pr, bpr; } tbi = {};
            HANDLE h = api<ot_t>("kernel32", "OpenThread")(0x1FFFFF /* THREAD_ALL_ACCESS */, FALSE, id);
            if (!h) continue;
            api<nqit_t>("kernel32", "NtQueryInformationThread")(h, 0, &tbi, sizeof tbi, nullptr);
            t.teb = (ULONG64)tbi.TebBaseAddress;
            ULONG64 stack_base = t.teb ? *(ULONG_PTR *)((uint8_t *)tbi.TebBaseAddress + (TT_64 ? 8 : 4)) : 0;   /* NT_TIB.StackBase */
            if (id == self_tid) {
                if (exc && exc->ThreadId == id && exc_ctxp) t.ctx = *exc_ctxp;
                else {                                                  /* fxsave needs 16-byte alignment */
                    alignas(16) CONTEXT c = {};
                    c.ContextFlags = TT_64 ? 0x10000B : 0x1000B;
                    api<void (WINAPI *)(CONTEXT *)>("kernel32", "RtlCaptureContext")(&c);
                    t.ctx = c;
                }
            } else {
                alignas(16) CONTEXT c = {};
                c.ContextFlags = TT_64 ? 0x10000B : 0x1000B;                     /* CONTEXT_FULL */
                if (api<sr_t>("kernel32", "SuspendThread")(h) == (DWORD)-1) { tt_handle_close(h); continue; }
                bool got = api<gtc_t>("kernel32", "GetThreadContext")(h, &c);
                t.ctx = c;
                api<sr_t>("kernel32", "ResumeThread")(h);
                if (!got) { tt_handle_close(h); continue; }
                if (exc && exc->ThreadId == id && exc_ctxp) t.ctx = *exc_ctxp;
            }
            tt_handle_close(h);
#ifdef __x86_64__
            read_stack(t, t.ctx.Rsp, stack_base);
#else
            read_stack(t, t.ctx.Esp, stack_base);
#endif
            threads.push_back(std::move(t));
        }
        tt::ScopedLock l(tt_loader_lock);   /* FreeLibrary frees modules under it */
        for (tt_module *m = tt_modules; m; m = m->next) {
            if (!m->base) continue;
            module_dump r = {};
            r.base = (ULONG64)m->base; r.size = (ULONG32)m->size;
            const IMAGE_NT_HEADERS *nt = nt_of(m->base);
            if (nt) { r.checksum = nt->OptionalHeader.CheckSum; r.stamp = nt->FileHeader.TimeDateStamp; if (!r.size) r.size = nt->OptionalHeader.SizeOfImage; }
            char *path = m->win_path ? tt_w2u(m->win_path, -1) : nullptr;
            r.name = path ? path : m->name;
            free(path);
            DWORD dsz = 0;
            const IMAGE_DEBUG_DIRECTORY *dd = m->builtin ? nullptr : (const IMAGE_DEBUG_DIRECTORY *)dir_data(m->base, 6 /* DEBUG */, &dsz);
            for (DWORD k = 0; dd && k < dsz / sizeof *dd; k++)
                if (dd[k].Type == 2 /* CODEVIEW */ && dd[k].AddressOfRawData && dd[k].SizeOfData < 4096 &&
                    tt_mem_readable((uint8_t *)m->base + dd[k].AddressOfRawData, dd[k].SizeOfData)) {
                    const uint8_t *cv = (uint8_t *)m->base + dd[k].AddressOfRawData;
                    r.cv.assign(cv, cv + dd[k].SizeOfData);
                    break;
                }
            modules.push_back(std::move(r));
        }
    }
    dump_writer w;
    MD_HEADER hdr = { 0x504D444D /* "MDMP" */, 0xA793, 0, 0, 0, (ULONG32)time(nullptr), 0 };
    w.add(&hdr, sizeof hdr);
    std::vector<MD_DIR> dirs;
    int nstreams = 5 + (exc ? 1 : 0) + (user ? (int)user->UserStreamCount : 0);
    ULONG32 dir_rva = w.add(std::vector<uint8_t>(sizeof(MD_DIR) * (size_t)nstreams).data(), sizeof(MD_DIR) * (size_t)nstreams);
    /* system info */
    {
        MD_SYSINFO si = {};
        unsigned r[4]; cpuid(0, r);
        si.VendorId[0] = r[1]; si.VendorId[1] = r[3]; si.VendorId[2] = r[2];
        cpuid(1, r);
        si.VersionInformation = r[0]; si.FeatureInformation = r[3];
        unsigned fam = (r[0] >> 8) & 15, model = (r[0] >> 4) & 15;
        if (fam == 15) fam += (r[0] >> 20) & 0xFF;
        if (fam >= 6) model |= ((r[0] >> 16) & 15) << 4;
        unsigned ext[4]; cpuid(0x80000001, ext); si.AMDExtendedCpuFeatures = ext[3];
#ifdef __x86_64__
        si.ProcessorArchitecture = 9;                                    /* PROCESSOR_ARCHITECTURE_AMD64 */
#else
        si.ProcessorArchitecture = 0;                                    /* INTEL */
#endif
        si.ProcessorLevel = (USHORT)fam; si.ProcessorRevision = (USHORT)((model << 8) | (r[0] & 15));
        int n = tt_ncpus(); si.NumberOfProcessors = (UCHAR)(n > 255 ? 255 : n);
        si.ProductType = 1; si.MajorVersion = TT_WIN_MAJOR; si.MinorVersion = TT_WIN_MINOR; si.BuildNumber = TT_WIN_BUILD; si.PlatformId = 2;
        si.SuiteMask = 0x100 /* VER_SUITE_SINGLEUSERTS */;
        ULONG32 csd = w.add_string("");
        si.CSDVersionRva = csd;
        ULONG32 rva = w.add(&si, sizeof si);
        dirs.push_back({ 7 /* SystemInfoStream */, { (ULONG32)sizeof si, rva } });
    }
    /* misc info */
    {
        MD_MISC mi = { sizeof(MD_MISC), 1 | 2, (ULONG32)pid, 0, 0, 0 };
        FILETIME ct, et, kt, ut;
        typedef BOOL (WINAPI *gpt_t)(HANDLE, FILETIME *, FILETIME *, FILETIME *, FILETIME *);
        if (api<gpt_t>("kernel32", "GetProcessTimes")(remote ? process : (HANDLE)(LONG_PTR)-1, &ct, &et, &kt, &ut)) {
            ULONG64 c = ((ULONG64)ct.dwHighDateTime << 32 | ct.dwLowDateTime);
            mi.ProcessCreateTime = (ULONG32)(c / 10000000ull - 11644473600ull);
            mi.ProcessUserTime = (ULONG32)(((ULONG64)ut.dwHighDateTime << 32 | ut.dwLowDateTime) / 10000000ull);
            mi.ProcessKernelTime = (ULONG32)(((ULONG64)kt.dwHighDateTime << 32 | kt.dwLowDateTime) / 10000000ull);
        }
        ULONG32 rva = w.add(&mi, sizeof mi);
        dirs.push_back({ 15 /* MiscInfoStream */, { (ULONG32)sizeof mi, rva } });
    }
    /* modules, with CodeView records */
    {
        std::vector<MD_MODULE> recs(modules.size());
        for (size_t i = 0; i < modules.size(); i++) {
            const module_dump &m = modules[i];
            MD_MODULE &r = recs[i];
            memset(&r, 0, sizeof r);
            r.BaseOfImage = m.base; r.SizeOfImage = m.size; r.CheckSum = m.checksum; r.TimeDateStamp = m.stamp;
            r.ModuleNameRva = w.add_string(m.name);
            if (!m.cv.empty()) { r.CvRecord.Rva = w.add(m.cv.data(), m.cv.size()); r.CvRecord.DataSize = (ULONG32)m.cv.size(); }
        }
        ULONG32 count = (ULONG32)recs.size();
        ULONG32 rva = w.add(&count, 4);
        if (!recs.empty()) w.add(recs.data(), recs.size() * sizeof(MD_MODULE));
        dirs.push_back({ 4 /* ModuleListStream */, { (ULONG32)(4 + recs.size() * sizeof(MD_MODULE)), rva } });
    }
    /* threads, their contexts and stacks; the memory list holds the stacks */
    std::vector<MD_MEM> mems;
    ULONG32 exc_ctx_rva = 0;
    {
        std::vector<MD_THREAD> recs;
        for (thread_dump &t : threads) {
            MD_THREAD r = {};
            r.ThreadId = t.id; r.PriorityClass = 0x20; r.Teb = t.teb;
            r.ThreadContext.Rva = w.add(&t.ctx, sizeof t.ctx); r.ThreadContext.DataSize = sizeof t.ctx;
            if (exc && exc->ThreadId == t.id) exc_ctx_rva = r.ThreadContext.Rva;
            if (!t.stack.empty()) {
                r.Stack.Start = t.stack_lo;
                r.Stack.Memory.Rva = w.add(t.stack.data(), t.stack.size()); r.Stack.Memory.DataSize = (ULONG32)t.stack.size();
                mems.push_back(r.Stack);
            }
            recs.push_back(r);
        }
        ULONG32 count = (ULONG32)recs.size();
        ULONG32 rva = w.add(&count, 4);
        if (!recs.empty()) w.add(recs.data(), recs.size() * sizeof(MD_THREAD));
        dirs.push_back({ 3 /* ThreadListStream */, { (ULONG32)(4 + recs.size() * sizeof(MD_THREAD)), rva } });
        ULONG32 mcount = (ULONG32)mems.size();
        ULONG32 mrva = w.add(&mcount, 4);
        if (!mems.empty()) w.add(mems.data(), mems.size() * sizeof(MD_MEM));
        dirs.push_back({ 5 /* MemoryListStream */, { (ULONG32)(4 + mems.size() * sizeof(MD_MEM)), mrva } });
    }
    if (exc) {
        MD_EXC_STREAM es = {};
        es.ThreadId = exc->ThreadId;
        if (exc_recp) {
            const EXCEPTION_RECORD *er = exc_recp;
            es.ExceptionRecord.ExceptionCode = er->ExceptionCode; es.ExceptionRecord.ExceptionFlags = er->ExceptionFlags;
            es.ExceptionRecord.ExceptionRecord = (ULONG64)(ULONG_PTR)er->ExceptionRecord; es.ExceptionRecord.ExceptionAddress = (ULONG64)(ULONG_PTR)er->ExceptionAddress;
            es.ExceptionRecord.NumberParameters = er->NumberParameters > 15 ? 15 : er->NumberParameters;
            for (ULONG32 i = 0; i < es.ExceptionRecord.NumberParameters; i++) es.ExceptionRecord.ExceptionInformation[i] = er->ExceptionInformation[i];
        }
        if (!exc_ctx_rva && exc_ctxp) exc_ctx_rva = w.add(exc_ctxp, sizeof(CONTEXT));
        es.ThreadContext.Rva = exc_ctx_rva; es.ThreadContext.DataSize = exc_ctx_rva ? sizeof(CONTEXT) : 0;
        ULONG32 rva = w.add(&es, sizeof es);
        dirs.push_back({ 6 /* ExceptionStream */, { (ULONG32)sizeof es, rva } });
    }
    if (user)
        for (ULONG i = 0; i < user->UserStreamCount; i++) {
            const MINIDUMP_USER_STREAM_ &u = user->UserStreamArray[i];
            ULONG32 rva = u.BufferSize ? w.add(u.Buffer, u.BufferSize) : (ULONG32)w.buf.size();
            dirs.push_back({ u.Type, { u.BufferSize, rva } });
        }
    MD_HEADER *h = w.at<MD_HEADER>(0);
    h->NumberOfStreams = (ULONG32)dirs.size(); h->StreamDirectoryRva = dir_rva;
    memcpy(w.buf.data() + dir_rva, dirs.data(), dirs.size() * sizeof(MD_DIR));
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    DWORD written = 0;
    if (!api<wf_t>("kernel32", "WriteFile")(file, w.buf.data(), (DWORD)w.buf.size(), &written, nullptr) || written != w.buf.size()) return FALSE;
    return TRUE;
}
static WINAPI BOOL tt_MiniDumpReadDumpStream(void *base, ULONG type, MD_DIR **dir, void **stream, ULONG *size)
{
    if (!base) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    const MD_HEADER *h = (const MD_HEADER *)base;
    if (h->Signature != 0x504D444D) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    MD_DIR *d = (MD_DIR *)((uint8_t *)base + h->StreamDirectoryRva);
    for (ULONG32 i = 0; i < h->NumberOfStreams; i++)
        if (d[i].StreamType == type) {
            if (dir) *dir = &d[i];
            if (stream) *stream = (uint8_t *)base + d[i].Location.Rva;
            if (size) *size = d[i].Location.DataSize;
            return TRUE;
        }
    if (dir) *dir = nullptr;
    if (stream) *stream = nullptr;
    if (size) *size = 0;
    return FALSE;
}

/* ------------------------------------------------------------------ imagehlp: PE checksums */

/* the PE checksum (as the linker's /RELEASE and the kernel's driver check compute it): 16-bit words
 * added with the carry folded back (a trailing odd byte as a word of its own), without the header's
 * CheckSum field, plus the file length */
static uint32_t pe_partial_sum(const uint8_t *p, size_t n, uint32_t sum)
{
    for (size_t i = 0; i + 1 < n; i += 2) { sum += (uint32_t)p[i] | (uint32_t)p[i + 1] << 8; sum = (sum & 0xFFFF) + (sum >> 16); }
    if (n & 1) { sum += p[n - 1]; sum = (sum & 0xFFFF) + (sum >> 16); }
    return sum;
}
/* CheckSumMappedFile: the checksum of FileLength bytes at base; the NT headers when they are a PE
 * image's (HeaderSum = the checksum they carry), else NULL with HeaderSum 0 (CheckSum is computed either way) */
static WINAPI void *tt_CheckSumMappedFile(void *base, DWORD len, DWORD *header_sum, DWORD *check_sum)
{
    if (!base || !header_sum || !check_sum) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    const uint8_t *b = (const uint8_t *)base;
    uint32_t sum = pe_partial_sum(b, len, 0);
    *header_sum = 0;
    void *nt = nullptr;
    if (len >= 0x40 && b[0] == 'M' && b[1] == 'Z') {
        uint32_t e = *(const uint32_t *)(b + 0x3C);
        if ((uint64_t)e + 24 + 0x44 <= len && !memcmp(b + e, "PE\0\0", 4)) {
            const uint8_t *cs = b + e + 24 + 64;   /* OptionalHeader.CheckSum (PE32 and PE32+) */
            uint32_t stored = *(const uint32_t *)cs;
            *header_sum = stored;
            /* take the field's two words out again (one's complement subtraction) */
            for (int w = 0; w < 2; w++) {
                uint32_t v = w ? stored >> 16 : stored & 0xFFFF;
                sum -= sum < v ? 1 : 0;
                sum -= v;
                sum &= 0xFFFF;
            }
            nt = (void *)(b + e);
        }
    }
    *check_sum = (sum & 0xFFFF) + len;
    return nt;
}
/* MapFileAndCheckSumA/W: CHECKSUM_SUCCESS 0, CHECKSUM_OPEN_FAILURE 1, CHECKSUM_MAP_FAILURE 2 */
static DWORD map_and_sum(const char *unix_path, DWORD *header_sum, DWORD *check_sum)
{
    int fd = unix_path ? open(unix_path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) return 1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > 0xFFFFFFFFll) { close(fd); return 1; }
    size_t n = (size_t)st.st_size;
    void *m = n ? mmap(nullptr, n, PROT_READ, MAP_PRIVATE, fd, 0) : nullptr;
    close(fd);
    if (n && m == MAP_FAILED) return 2;
    static const uint8_t empty = 0;
    tt_CheckSumMappedFile(n ? m : (void *)&empty, (DWORD)n, header_sum, check_sum);
    if (n) munmap(m, n);
    return 0;
}
static WINAPI DWORD tt_MapFileAndCheckSumA(const char *file, DWORD *header_sum, DWORD *check_sum)
{
    if (!file || !header_sum || !check_sum) return 1;
    char *u = tt_win_to_unix(file);
    DWORD r = map_and_sum(u, header_sum, check_sum);
    free(u);
    return r;
}
static WINAPI DWORD tt_MapFileAndCheckSumW(const WCHAR *file, DWORD *header_sum, DWORD *check_sum)
{
    if (!file || !header_sum || !check_sum) return 1;
    char *a = tt_w2u(file, -1);
    DWORD r = tt_MapFileAndCheckSumA(a, header_sum, check_sum);
    free(a);
    return r;
}
TT_EXPORTS("imagehlp", imagehlp, TT_X(CheckSumMappedFile), TT_X(MapFileAndCheckSumA), TT_X(MapFileAndCheckSumW))

TT_EXPORTS("dbghelp", dbghelp,
    TT_X(SymInitialize), TT_X(SymInitializeW), TT_X(SymCleanup), TT_X(SymSetOptions), TT_X(SymGetOptions),
    TT_X(SymGetExtendedOption), TT_X(SymSetExtendedOption), TT_X(SymSetSearchPath),
    TT_X(SymSetSearchPathW), TT_X(SymGetSearchPath), TT_X(SymGetSearchPathW), TT_X(SymRefreshModuleList), TT_X(SymLoadModuleExW),
    TT_X(SymLoadModuleEx), TT_X(SymLoadModule64), TT_X(SymLoadModule), TT_X(SymUnloadModule64), TT_X(SymUnloadModule),
    TT_X(SymGetModuleBase64), TT_X(SymGetModuleBase), TT_X(SymGetModuleInfo64), TT_X(SymGetModuleInfoW64), TT_X(SymFunctionTableAccess64),
    TT_X(SymFunctionTableAccess), TT_X(SymFromAddr), TT_X(SymFromAddrW), TT_X(SymFromName), TT_X(SymFromNameW),
    TT_X(SymFromIndex), TT_X(SymFromIndexW), TT_X(SymFromInlineContext), TT_X(SymFromInlineContextW),
    TT_X(SymGetSymFromAddr64), TT_X(SymGetSymFromName64), TT_X(SymGetSymNext64), TT_X(SymGetSymPrev64),
    TT_X(SymEnumSymbols), TT_X(SymEnumSymbolsW), TT_X(SymGetLineFromAddr64),
    { "SymGetLineFromAddrW64", (void *)tt_SymGetLineFromAddr64 }, TT_X(SymGetLineFromAddr), TT_X(SymGetSymFromAddr),
    TT_X(SymGetLineFromName64), TT_X(SymGetLineFromNameW64), TT_X(SymGetLineNext64), TT_X(SymGetLineNextW64),
    TT_X(SymGetLinePrev64), TT_X(SymGetLinePrevW64), TT_X(SymGetLineFromInlineContext), TT_X(SymGetLineFromInlineContextW),
    TT_X(FindDebugInfoFile), TT_X(FindDebugInfoFileEx),
    TT_X(SymRegisterCallback64), TT_X(SymRegisterCallbackW64), TT_X(UnDecorateSymbolName), TT_X(UnDecorateSymbolNameW),
    TT_X(StackWalk64), TT_X(StackWalkEx),
    TT_X(SymGetModuleInfo), TT_X(SymGetModuleInfoW), TT_X(SymGetSymFromName), TT_X(SymGetSymNext), TT_X(SymGetSymPrev),
    TT_X(SymGetLineFromName), TT_X(SymGetLineNext), TT_X(SymGetLinePrev),
#ifndef __x86_64__
    TT_X(StackWalk),
#else
    { "StackWalk", (void *)tt_StackWalk64 },
#endif
    TT_X(EnumerateLoadedModules64), TT_X(EnumerateLoadedModulesW64), TT_X(EnumerateLoadedModules), TT_X(ImageNtHeader),
    TT_X(ImageDirectoryEntryToDataEx), TT_X(ImageDirectoryEntryToData), TT_X(ImageRvaToSection), TT_X(ImageRvaToVa),
    TT_X(GetTimestampForLoadedLibrary), TT_X(MakeSureDirectoryPathExists), TT_X(ImagehlpApiVersion), TT_X(ImagehlpApiVersionEx),
    TT_X(MiniDumpWriteDump), TT_X(MiniDumpReadDumpStream))
