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
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/filetime.h"
#include "util/fd_io.h"
#include "util/host_io.h"
#include "util/pe_view.h"
#include "util/ldr_walk.h"
#include "util/k32_alloc.h"
#include "util/oleaut_decl.h"
#include "util/win_id.h"
#include "util/win_path.h"
#include "util/try_alloc.h"
#include "nt_internal.h"
#include "remote_thread.h"
#include "module_lookup.h"
#include "fingerprint.h"
#include <pthread.h>
#include <atomic>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "com.h"
#include "util/com_box.h"
#include "util/copy_over.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/retire_obj.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <zlib.h>
#include <memory>
#include <new>
typedef uint32_t ULONG32;
struct FILETIME { DWORD dwLowDateTime, dwHighDateTime; };

const char *tt_builtin_symbol(const void *addr, const char **dll);   /* loader.cpp */
static WINAPI DWORD tt_UnDecorateSymbolName(const char *name, char *out, DWORD n, DWORD flags);
bool tt_spawn_ended(HANDLE h);   /* spawn.cpp */
extern BOOL tt_vm_read(HANDLE p, const void *addr, void *buf, SIZE_T n, SIZE_T *done, bool probe_buf); /* kernel32_ext.cpp */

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
#define API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
/* kernel32's ntdll pass-through n: a program's inline hook on ntdll's export runs (zero cost while ntdll is unpatched) */
#define NT_API(hk_slot, name, ...) ({ static void *k32_slot_ = nullptr; void *h_ = tt_ntdll_hooked((hk_slot), "" name); (__VA_ARGS__)(h_ ? h_ : tt_cached_builtin(&k32_slot_, "kernel32", "" name)); })

struct sym { DWORD64 addr; std::string name; DWORD size = 0; DWORD flags = 0x200 /* SYMFLAG_EXPORT */; DWORD tag = 10 /* SymTagPublicSymbol */; };
struct pdb_type {
    ULONG id = 0;
    DWORD tag = 0;
    std::string name;
    bool has_length = false; DWORD64 length = 0;
    bool has_type = false; ULONG type_id = 0;
    bool has_base_type = false; DWORD base_type = 0;
    bool has_array_idx = false; ULONG array_idx_type = 0;
    bool has_data_kind = false; DWORD data_kind = 0;
    bool has_offset = false; DWORD offset = 0;
    bool has_bitpos = false; DWORD bit_pos = 0;
    bool has_udt_kind = false; DWORD udt_kind = 0;
    bool has_count = false; DWORD count = 0;
    bool has_call_conv = false; DWORD call_conv = 0;
    bool has_is_ref = false; BOOL is_ref = FALSE;
    bool has_value = false; bool val_signed = false; uint64_t value = 0;
    bool is_fwdref = false;
    bool is_modifier = false;
    std::vector<ULONG> children;
};
struct srcsrv_entry {
    std::string file;
    std::string token_a;
    std::basic_string<WCHAR> token_w;
};
struct omap_entry {
    DWORD rva = 0;
    DWORD rvaTo = 0;
};
struct GuestBuf {
    void *p = nullptr;
    GuestBuf() = default;
    explicit GuestBuf(void *q) noexcept : p(q) {}
    GuestBuf(GuestBuf &&o) noexcept : p(o.p) { o.p = nullptr; }
    GuestBuf &operator=(GuestBuf &&o) noexcept
    {
        if (this != &o) {
            if (p) tt_heap_free(p);
            p = o.p;
            o.p = nullptr;
        }
        return *this;
    }
    ~GuestBuf() { if (p) tt_heap_free(p); }
    GuestBuf(const GuestBuf &) = delete;
    GuestBuf &operator=(const GuestBuf &) = delete;
};
struct line_entry {
    DWORD64 addr = 0;
    DWORD line_num = 0;
    std::string file;
    std::string obj;
    std::basic_string<WCHAR> file_w;
};
struct module_info {
    DWORD64 base; DWORD size; DWORD timestamp, checksum;
    WORD machine = 0;
    DWORD sym_type = 0;                /* 0=SymNone, 3=SymPdb, 4=SymExport, 7=SymDeferred, 8=SymVirtual */
    DWORD slm_flags = 0;
    bool deferred = false;
    std::string name;                  /* base name without extension */
    std::string alias;                 /* optional ModuleName passed to SymLoadModuleEx */
    std::string image;                 /* input/full path */
    std::string loaded_image;          /* resolved image path on disk (empty while deferred) */
    std::string loaded_pdb;            /* resolved PDB path on disk */
    uint8_t pdb_guid[16] = {};
    DWORD pdb_sig = 0;
    DWORD pdb_age = 0;
    DWORD cv_sig = 0;                  /* CodeView record signature ('RSDS'/'NB10') and its PDB name */
    std::string cv_data;
    BOOL pdb_unmatched = FALSE;
    bool builtin;
    bool loaded_syms = false;
    bool loaded_pdb_syms = false;
    bool has_tpi = false;
    bool pdb_x86 = false;              /* the PDB is i386 (DBI machine 0x14C): its publics carry C decoration */
    std::string pdb_path;
    std::vector<sym> syms;             /* sorted by address */
    ULONG max_sym_size = 0;
    bool max_sym_size_valid = false;
    bool name_map_valid = false;
    DWORD name_map_options = 0;
    std::unordered_map<std::string, size_t> syms_by_name;   /* lazy display-name -> first index in syms */
    std::unordered_map<ULONG, pdb_type> types;
    std::unordered_map<std::string, ULONG> types_by_name;
    bool types_lname_valid = false;
    std::unordered_map<std::string, std::vector<ULONG>> types_by_lname;
    std::vector<srcsrv_entry> srcsrv;
    std::unordered_map<std::string, std::string> srcsrv_vars;
    std::vector<line_entry> lines;     /* sorted by (addr, line_num) */
    bool line_file_map_valid = false;
    std::unordered_map<std::string, std::vector<size_t>> lines_by_path;
    std::unordered_map<std::string, std::vector<size_t>> lines_by_base;
    std::unordered_map<std::string, GuestBuf> line_files_guest_a;
    std::unordered_map<std::string, GuestBuf> line_files_guest_w;
    std::vector<omap_entry> omap_to;
    std::vector<omap_entry> omap_from;
    std::shared_ptr<void> omap_to_guest;
    std::shared_ptr<void> omap_from_guest;
    void *dia_session = nullptr;
    tt::ComBox<tt::IUnknown> dia_session_box;
};
struct IMAGEHLP_STACK_FRAME_ {
    DWORD64 InstructionOffset;
    DWORD64 ReturnOffset;
    DWORD64 FrameOffset;
    DWORD64 StackOffset;
    DWORD64 BackingStoreOffset;
    DWORD64 FuncTableEntry;
    DWORD64 Params[4];
    DWORD64 Reserved[5];
    BOOL Virtual;
    DWORD Reserved2;
};
static_assert(sizeof(IMAGEHLP_STACK_FRAME_) == 128, "IMAGEHLP_STACK_FRAME");

struct HomeDirBuf {
    char *a = nullptr;
    WCHAR *w = nullptr;
    void reset() {
        tt_heap_free(a);
        tt_heap_free(w);
        a = nullptr;
        w = nullptr;
    }
};
struct sym_process {
    HANDLE handle;
    DWORD options = 0x00000002;   /* SYMOPT_UNDNAME */
    int refs = 1;                 /* SymInitialize calls not yet matched by SymCleanup */
    std::wstring_view dummy;
    std::basic_string<WCHAR> search;
    std::vector<module_info> mods;     /* kept sorted by base for O(log M) module_at */
    bool mods_overlap = false;
    HomeDirBuf home_dir;
    IMAGEHLP_STACK_FRAME_ ctx_frame = {};
    bool has_ctx_frame = false;
    DWORD64 local_scope_pc = 0;
    ULONG local_scope_idx = 0;
    void *reg_cb = nullptr;
    ULONG64 reg_cb_ctx = 0;
    bool reg_cb_wide = false;
    void *func_entry_cb = nullptr;
    ULONG64 func_entry_cb_ctx = 0;
    /* Guest-heap token cache for SymGetSourceFileToken{,W}: stable across srcsrv vector growth & <2GiB on non-LAA i386 */
    std::unordered_map<std::string, void *> srcsrv_tok_a;
    std::unordered_map<std::string, void *> srcsrv_tok_w;
    ~sym_process() {
        home_dir.reset();
        for (auto &kv : srcsrv_tok_a) tt_heap_free(kv.second);
        for (auto &kv : srcsrv_tok_w) tt_heap_free(kv.second);
    }
};
/* Guest-addressable (< 2 GiB on non-LAA i386), SEH-unwind-safe staging buffer for guest callbacks. */
struct DbgGuestBuf {
    void *p_ = nullptr;
    size_t cap_ = 0;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) DbgGuestBuf()
        : undo_(nullptr, [](void *q) { tt_heap_free(q); }) {}
    __attribute__((always_inline)) ~DbgGuestBuf() { undo_.end(); tt_heap_free(p_); }
    void *reserve(size_t bytes) {
        size_t need = bytes ? bytes : 1;
        if (need > cap_) {
            void *np = tt_heap_alloc(need, false);
            if (!np) return nullptr;
            undo_.held(np);
            tt_heap_free(p_);
            p_ = np;
            cap_ = need;
        }
        return p_;
    }
    char *copy_a(const char *s) {
        if (!s) s = "";
        size_t n = strlen(s) + 1;
        char *dst = (char *)reserve(n);
        if (dst) memcpy(dst, s, n);
        return dst;
    }
    WCHAR *copy_w(const WCHAR *s) {
        size_t len = 0;
        if (s) while (s[len]) len++;
        size_t bytes = (len + 1) * sizeof(WCHAR);
        WCHAR *dst = (WCHAR *)reserve(bytes);
        if (dst) {
            if (len) memcpy(dst, s, len * sizeof(WCHAR));
            dst[len] = 0;
        }
        return dst;
    }
    void *copy_bytes(const void *src, size_t n) {
        void *dst = reserve(n);
        if (dst && n) memcpy(dst, src, n);
        return dst;
    }
    DbgGuestBuf(const DbgGuestBuf &) = delete;
    DbgGuestBuf &operator=(const DbgGuestBuf &) = delete;
};
bool read_guest_cstr(const char *p, std::string &out);
bool read_guest_wstr(const WCHAR *p, std::string &out);
template <class C> bool read_guest_str_t(const C *p, std::string &out)
{
    if constexpr (sizeof(C) == 1) return read_guest_cstr((const char *)p, out);
    else return read_guest_wstr((const WCHAR *)p, out);
}
pthread_mutex_t sym_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void sym_lock_region(void) { tt_mutex_region(&sym_lock); }
std::vector<sym_process *> procs;
DWORD global_options = 0x00000002;   /* SYMOPT_UNDNAME: Windows' default before any SymSetOptions */
bool extended_options[4] = {};         /* SYMOPT_EX_DISABLEACCESSTIMEUPDATE .. SYMOPT_EX_NEVERLOADSYMBOLS */
void *sym_parent_hwnd = nullptr;
HomeDirBuf global_home_dir;
void *windbg_ext_apis = nullptr;
WORD windbg_ext_major = 0, windbg_ext_minor = 0;

bool is_self(HANDLE p)
{
    if (p == (HANDLE)(LONG_PTR)-1) return true;
    DWORD saved = tt_get_last_error();
    DWORD pid = API("kernel32", "GetProcessId", DWORD (WINAPI *)(HANDLE))(p);
    tt_set_last_error(saved);
    return tt_linux_id(pid) == getpid();
}
sym_process *find_proc(HANDLE h)
{
    for (sym_process *p : procs) if (p->handle == h) return p;
    tt_set_last_error(ERROR_INVALID_HANDLE_);
    return nullptr;
}
const IMAGE_NT_HEADERS *nt_of(const void *base)
{
    const uint8_t *nt = tt_pe_probe_nt(base);
    if (!nt || !tt_mem_readable(nt, 24u + 68u)) return nullptr;
    return (const IMAGE_NT_HEADERS *)nt;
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
void invalidate_sym_name_map(module_info &m)
{
    m.name_map_valid = false;
    m.syms_by_name.clear();
    m.max_sym_size_valid = false;
    m.max_sym_size = 0;
}
bool norm_line_path_try(const char *s, std::string &r)
{
    r.clear();
    if (!s) return true;
    size_t len = strlen(s);
    if (!tt::try_str_reserve(r, len)) return false;
    for (const char *p = s; *p; p++) {
        unsigned char uc = (unsigned char)*p;
        if (uc == '/') r.push_back('\\');
        else if (uc >= 'A' && uc <= 'Z') r.push_back((char)(uc + 32));
        else r.push_back((char)uc);
    }
    return true;
}
bool ensure_line_file_map(module_info &m)
{
    if (m.line_file_map_valid) return true;
    m.lines_by_path.clear();
    m.lines_by_base.clear();
    auto append_idx = [](std::unordered_map<std::string, std::vector<size_t>> &mp, const std::string &k, size_t idx) -> bool {
        auto it = mp.find(k);
        if (it == mp.end()) {
            if (!tt::try_hash_insert_probe(mp, k.size() + 1u)) return false;
            it = mp.emplace(k, std::vector<size_t>{}).first;
        }
        if (!tt::try_vec_grow(it->second, it->second.size() + 1u)) return false;
        it->second.push_back(idx);
        return true;
    };
    std::string np, base;
    for (size_t i = 0; i < m.lines.size(); i++) {
        if (!norm_line_path_try(m.lines[i].file.c_str(), np)) {
            m.lines_by_path.clear(); m.lines_by_base.clear();
            return false;
        }
        size_t pos = np.rfind('\\');
        const char *bptr = (pos == std::string::npos) ? np.c_str() : np.c_str() + pos + 1;
        size_t blen = (pos == std::string::npos) ? np.size() : np.size() - (pos + 1);
        base.clear();
        if (!tt::try_str_reserve(base, blen)) {
            m.lines_by_path.clear(); m.lines_by_base.clear();
            return false;
        }
        base.assign(bptr, blen);
        if (!append_idx(m.lines_by_path, np, i) || !append_idx(m.lines_by_base, base, i)) {
            m.lines_by_path.clear(); m.lines_by_base.clear();
            return false;
        }
    }
    auto by_line = [&](size_t a, size_t b) {
        if (m.lines[a].line_num != m.lines[b].line_num) return m.lines[a].line_num < m.lines[b].line_num;
        return a < b;
    };
    for (auto &kv : m.lines_by_path) std::sort(kv.second.begin(), kv.second.end(), by_line);
    for (auto &kv : m.lines_by_base) std::sort(kv.second.begin(), kv.second.end(), by_line);
    m.line_file_map_valid = true;
    return true;
}
bool lower_ascii_str_try(const char *s, std::string &r)
{
    r.clear();
    if (!s) return true;
    size_t len = strlen(s);
    if (!tt::try_str_reserve(r, len)) return false;
    for (const char *p = s; *p; p++) r.push_back((char)tolower((unsigned char)*p));
    return true;
}
bool has_wild_basic(const char *s)
{
    for (; s && *s; s++) if (*s == '*' || *s == '?') return true;
    return false;
}
bool has_wild_sym(const char *s)
{
    for (; s && *s; s++) if (*s == '*' || *s == '?' || *s == '[') return true;
    return false;
}
bool ensure_types_lname_map(module_info &m)
{
    if (m.types_lname_valid) return true;
    m.types_by_lname.clear();
    std::string low;
    for (const auto &kv : m.types) {
        if (kv.second.name.empty()) continue;
        if (!lower_ascii_str_try(kv.second.name.c_str(), low)) {
            m.types_by_lname.clear();
            return false;
        }
        auto it = m.types_by_lname.find(low);
        if (it == m.types_by_lname.end()) {
            if (!tt::try_hash_insert_probe(m.types_by_lname, low.size() + 1u)) {
                m.types_by_lname.clear();
                return false;
            }
            it = m.types_by_lname.emplace(low, std::vector<ULONG>{}).first;
        }
        if (!tt::try_vec_grow(it->second, it->second.size() + 1u)) {
            m.types_by_lname.clear();
            return false;
        }
        it->second.push_back(kv.second.id);
    }
    for (auto &kv : m.types_by_lname) std::sort(kv.second.begin(), kv.second.end());
    m.types_lname_valid = true;
    return true;
}
module_info *find_mod_by_base(sym_process *p, DWORD64 base)
{
    auto it = std::lower_bound(p->mods.begin(), p->mods.end(), base,
                               [](const module_info &m, DWORD64 b) { return m.base < b; });
    return (it != p->mods.end() && it->base == base) ? &*it : nullptr;
}
module_info *insert_mod_sorted(sym_process *p, module_info &&mi)
{
    auto it = std::lower_bound(p->mods.begin(), p->mods.end(), mi.base,
                               [](const module_info &m, DWORD64 b) { return m.base < b; });
    if (it != p->mods.end() && it->base == mi.base) return &*it;
    size_t pos = (size_t)(it - p->mods.begin());
    if (!tt::try_vec_grow(p->mods, p->mods.size() + 1u)) return nullptr;
    p->mods.insert(p->mods.begin() + (ptrdiff_t)pos, std::move(mi));
    if (pos > 0 && p->mods[pos - 1].size && p->mods[pos - 1].base + p->mods[pos - 1].size > p->mods[pos].base)
        p->mods_overlap = true;
    if (pos + 1 < p->mods.size() && p->mods[pos].size && p->mods[pos].base + p->mods[pos].size > p->mods[pos + 1].base)
        p->mods_overlap = true;
    return &p->mods[pos];
}
module_info *find_mod_at_sorted(sym_process *p, DWORD64 addr)
{
    auto it = std::upper_bound(p->mods.begin(), p->mods.end(), addr,
                               [](DWORD64 a, const module_info &m) { return a < m.base; });
    if (it == p->mods.begin()) return nullptr;
    --it;
    if (addr >= it->base && addr < it->base + it->size) return &*it;
    if (!p->mods_overlap) return nullptr;
    while (it != p->mods.begin()) {
        --it;
        if (addr >= it->base && addr < it->base + it->size) return &*it;
    }
    return nullptr;
}
/* Fault-safe guest PE readers (safe under sym_lock / ModListRead, overflow-checked on i386). */
bool peek_pe_nt_at(const void *base, uintptr_t *nt_addr_out, IMAGE_FILE_HEADER *fh_out, WORD *magic_out)
{
    if (!base) return false;
    WORD mz = 0;
    LONG lfanew = 0;
    uintptr_t lf_addr = 0;
    if (!tt::checked_add<uintptr_t>((uintptr_t)base, 0x3Cu, &lf_addr)) return false;
    if (!tt_peek_copy(&mz, base, sizeof mz) || mz != 0x5A4Du) return false;
    if (!tt_peek_copy(&lfanew, (const void *)lf_addr, sizeof lfanew)) return false;
    if (lfanew < 0x40) return false;
    uintptr_t nt_addr = 0, fh_addr = 0, opt_addr = 0;
    if (!tt::checked_add<uintptr_t>((uintptr_t)base, (uintptr_t)(uint32_t)lfanew, &nt_addr)) return false;
    if (!tt::checked_add<uintptr_t>(nt_addr, 4u, &fh_addr) || !tt::checked_add<uintptr_t>(nt_addr, 24u, &opt_addr)) return false;
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh{};
    WORD magic = 0;
    if (!tt_peek_copy(&sig, (const void *)nt_addr, sizeof sig) || sig != 0x00004550u) return false;
    if (!tt_peek_copy(&fh, (const void *)fh_addr, sizeof fh)) return false;
    if (fh.SizeOfOptionalHeader < 2u) return false;
    if (!tt_peek_copy(&magic, (const void *)opt_addr, sizeof magic) || (magic != 0x10Bu && magic != 0x20Bu)) return false;
    *nt_addr_out = nt_addr;
    *fh_out = fh;
    *magic_out = magic;
    return true;
}
bool peek_pe_hdr_fields(const void *base, DWORD *ts, DWORD *csum, DWORD *img_size)
{
    uintptr_t nt_addr = 0;
    IMAGE_FILE_HEADER fh{};
    WORD magic = 0;
    if (!peek_pe_nt_at(base, &nt_addr, &fh, &magic)) return false;
    if (ts) *ts = fh.TimeDateStamp;
    if (fh.SizeOfOptionalHeader >= 68u) {
        uintptr_t sz_addr = 0, cs_addr = 0;
        DWORD sz = 0, cs = 0;
        if (img_size && tt::checked_add<uintptr_t>(nt_addr, 24u + 56u, &sz_addr) && tt_peek_copy(&sz, (const void *)sz_addr, sizeof sz))
            *img_size = sz;
        if (csum && tt::checked_add<uintptr_t>(nt_addr, 24u + 64u, &cs_addr) && tt_peek_copy(&cs, (const void *)cs_addr, sizeof cs))
            *csum = cs;
    }
    return true;
}
bool peek_pe_dir(const void *base, uint32_t which, uint32_t *rva_out, uint32_t *sz_out)
{
    if (which >= 16u) return false;
    uintptr_t nt_addr = 0;
    IMAGE_FILE_HEADER fh{};
    WORD magic = 0;
    if (!peek_pe_nt_at(base, &nt_addr, &fh, &magic)) return false;
    const uint32_t dd_off = (magic == 0x20Bu) ? 112u : 96u;
    if (fh.SizeOfOptionalHeader < dd_off + (which + 1u) * 8u) return false;
    uintptr_t cnt_addr = 0, ent_addr = 0;
    DWORD num_dirs = 0;
    IMAGE_DATA_DIRECTORY dd{};
    if (!tt::checked_add<uintptr_t>(nt_addr, 24u + dd_off - 4u, &cnt_addr) ||
        !tt::checked_add<uintptr_t>(nt_addr, 24u + dd_off + which * 8u, &ent_addr)) return false;
    if (!tt_peek_copy(&num_dirs, (const void *)cnt_addr, sizeof num_dirs) || which >= num_dirs) return false;
    if (!tt_peek_copy(&dd, (const void *)ent_addr, sizeof dd) || !dd.VirtualAddress || !dd.Size) return false;
    if (rva_out) *rva_out = dd.VirtualAddress;
    if (sz_out) *sz_out = dd.Size;
    return true;
}
bool peek_pe_sections(const void *base, std::vector<IMAGE_SECTION_HEADER> &out, uint16_t max_sec = 1024)
{
    out.clear();
    uintptr_t nt_addr = 0;
    IMAGE_FILE_HEADER fh{};
    WORD magic = 0;
    if (!peek_pe_nt_at(base, &nt_addr, &fh, &magic)) return false;
    if (!fh.NumberOfSections || fh.NumberOfSections > max_sec) return false;
    uintptr_t sec_addr = 0, sec_end = 0;
    size_t bytes = (size_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (!tt::checked_add<uintptr_t>(nt_addr, 24u + (uintptr_t)fh.SizeOfOptionalHeader, &sec_addr) ||
        !tt::checked_add<uintptr_t>(sec_addr, bytes, &sec_end)) return false;
    if (!tt::try_vec_grow(out, fh.NumberOfSections)) return false;
    out.resize(fh.NumberOfSections);
    if (!tt_peek_copy(out.data(), (const void *)sec_addr, bytes)) { out.clear(); return false; }
    return true;
}
void add_module(sym_process *p, tt_module *m)
{
    if (find_mod_by_base(p, (DWORD64)(uintptr_t)m->base)) return;
    module_info mi;
    mi.base = (DWORD64)(uintptr_t)m->base; mi.size = (DWORD)m->size; mi.builtin = m->builtin;
    mi.timestamp = mi.checksum = 0;
    DWORD pe_img_sz = 0;
    if (peek_pe_hdr_fields(m->base, &mi.timestamp, &mi.checksum, &pe_img_sz) && !mi.size) mi.size = pe_img_sz;
    char *path = m->win_path ? tt_w2u(m->win_path, -1) : nullptr;
    mi.image = path ? path : m->name;
    mi.loaded_image = mi.image;
    free(path);
    mi.name = base_name(m->name);
    insert_mod_sorted(p, std::move(mi));
}
struct remote_mod_dbg {
    std::string path;
    std::basic_string<WCHAR> wpath;
    DWORD64 base = 0;
    DWORD size = 0;
    DWORD timestamp = 0;
    DWORD checksum = 0;
    WORD machine = 0;
};
extern "C" bool tt_k32_enum_remote_modules(HANDLE p, void (*cb)(void *ctx, DWORD64 base, DWORD size, const WCHAR *wpath), void *ctx, DWORD *err_out);
#ifdef __x86_64__
extern "C" void tt_k32_enum_wow64_host_modules(DWORD pid, void (*cb)(void *ctx, DWORD64 base, DWORD size, const WCHAR *wpath), void *ctx);
#endif

bool read_remote_pe_hdr(HANDLE proc, DWORD64 base, DWORD *size_out, DWORD *ts_out, DWORD *csum_out, WORD *mach_out)
{
    if (!base || base > (DWORD64)(uintptr_t)-1) return false;
    DWORD saved_err = tt_get_last_error();
    std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[4096]);
    if (!hdr) return false;
    SIZE_T got = 0;
    BOOL ok = tt_vm_read(proc, (const void *)(uintptr_t)base, hdr.get(), 4096, &got, false);
    tt_set_last_error(saved_err);
    tt_pe_view pe{};
    if ((!ok && got < 0x40u) || !tt_pe_parse(hdr.get(), (size_t)got, &pe, false)) return false;
    if (size_out && !*size_out && pe.size_of_image) *size_out = pe.size_of_image;
    if (ts_out) *ts_out = pe.timestamp;
    if (csum_out) *csum_out = pe.checksum;
    if (mach_out) *mach_out = pe.machine;
    return true;
}

bool collect_remote_modules_dbg(HANDLE process, std::vector<remote_mod_dbg> &out, DWORD *err_out, bool for_enum = false, DWORD opts = 0xFFFFFFFFu)
{
    out.clear();
    if (!process) { if (err_out) *err_out = 0xC0000008u /* STATUS_INVALID_HANDLE */; return false; }
    auto gpid = API("kernel32", "GetProcessId", DWORD (WINAPI *)(HANDLE));
    DWORD pid = gpid ? gpid(process) : 0;
    if (!pid) { if (err_out) *err_out = 0xC000000Bu /* STATUS_INVALID_CID */; return false; }
    struct Ctx { HANDLE proc; std::vector<remote_mod_dbg> *out; };
    Ctx ctx = { process, &out };
    auto on_mod = [](void *c, DWORD64 base, DWORD size, const WCHAR *wpath) {
        Ctx *x = (Ctx *)c;
        remote_mod_dbg r;
        r.base = base;
        r.size = size;
        if (wpath && wpath[0]) {
            r.wpath.assign(wpath);
            char *u = tt_w2u(r.wpath.c_str(), (int)r.wpath.size());
            if (u) { r.path = u; free(u); }
        }
        read_remote_pe_hdr(x->proc, base, &r.size, &r.timestamp, &r.checksum, &r.machine);
        x->out->push_back(std::move(r));
    };
    DWORD err = 0;
    if (!tt_k32_enum_remote_modules(process, on_mod, &ctx, &err)) {
        if (err_out) *err_out = err;
        return false;
    }
#ifdef __x86_64__
    /* Win11 64-bit dbghelp on a 32-bit WoW64 process enumerates the 64-bit PEB view (main 32-bit .exe +
     * 64-bit WoW64 host layer modules in system32: ntdll, wow64*), and when SYMOPT_INCLUDE_32BIT_MODULES
     * (0x2000) is set, also appends the 32-bit PEB32 module list (EnumerateLoadedModules* visits the main
     * .exe in both lists; SymInitialize/SymRefreshModuleList deduplicate by base). */
    auto is_wow = API("kernel32", "IsWow64Process", BOOL (WINAPI *)(HANDLE, BOOL *));
    BOOL wow64 = FALSE;
    if (is_wow && is_wow(process, &wow64) && wow64 && !out.empty()) {
        std::vector<remote_mod_dbg> host_mods;
        Ctx hctx = { process, &host_mods };
        tt_k32_enum_wow64_host_modules(tt_linux_id(pid), on_mod, &hctx);
        for (auto &hm : host_mods) if (!hm.machine) hm.machine = 0x8664u;
        DWORD eff_opts = (opts == 0xFFFFFFFFu) ? __atomic_load_n(&global_options, __ATOMIC_RELAXED) : opts;
        std::vector<remote_mod_dbg> combined;
        combined.reserve(out.size() + host_mods.size() + 1);
        combined.push_back(out[0]);
        for (auto &hm : host_mods) combined.push_back(std::move(hm));
        if (eff_opts & 0x00002000u) {
            if (for_enum) combined.push_back(out[0]);
            static const char16_t k_sys[] = u"\\windows\\system32\\";
            static const char16_t k_wow[] = u"\\windows\\syswow64\\";
            for (size_t i = 1; i < out.size(); i++) {
                /* Win11 x64 dbghelp (+32bit) reports 32-bit WoW64 system DLLs under SysWOW64 (matching TH32CS_SNAPMODULE32). */
                auto &wp = out[i].wpath;
                if ((!out[i].machine || out[i].machine == 0x14Cu) && wp.size() > 20 && wp[1] == (WCHAR)':') {
                    bool match = true;
                    for (size_t j = 0; j < 18 && match; j++) {
                        WCHAR c = wp[2 + j];
                        if (c >= (WCHAR)'A' && c <= (WCHAR)'Z') c = (WCHAR)(c + 32);
                        if (c != (WCHAR)k_sys[j]) match = false;
                    }
                    if (match) {
                        for (size_t j = 0; j < 18; j++) wp[2 + j] = (WCHAR)k_wow[j];
                        char *u = tt_w2u(wp.c_str(), (int)wp.size());
                        if (u) { out[i].path = u; free(u); }
                    }
                }
                combined.push_back(std::move(out[i]));
            }
        } else {
            for (size_t i = 1; i < out.size(); i++)
                if (out[i].machine != 0x14Cu) combined.push_back(std::move(out[i]));
        }
        out.swap(combined);
    }
#else
    (void)for_enum; (void)opts;
    /* Win11 32-bit WoW64 PEB32->Ldr records system DLLs under C:\windows\system32\ while keeping the main
     * .exe's launch path (e.g. C:\windows\syswow64\msinfo32.exe); rewrite syswow64 -> system32 for non-exe
     * modules so EnumerateLoadedModules/SymInitialize match Win11 26100. */
    auto is_wow = API("kernel32", "IsWow64Process", BOOL (WINAPI *)(HANDLE, BOOL *));
    BOOL wow64 = FALSE;
    if (is_wow && is_wow(process, &wow64) && wow64 && out.size() > 1) {
        static const char k_wow[] = "\\windows\\syswow64\\";
        static const WCHAR k_sys[] = { '\\','w','i','n','d','o','w','s','\\','s','y','s','t','e','m','3','2','\\' };
        for (size_t i = 1; i < out.size(); i++) {
            auto &wp = out[i].wpath;
            if (wp.size() <= 20 || wp[1] != ':') continue;
            bool match = true;
            for (size_t j = 0; j < 18; j++) {
                WCHAR c = wp[2 + j];
                if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
                if (c != (WCHAR)k_wow[j]) { match = false; break; }
            }
            if (!match) continue;
            for (size_t j = 0; j < 18; j++) wp[2 + j] = k_sys[j];
            char *u = tt_w2u(wp.c_str(), (int)wp.size());
            if (u) { out[i].path = u; free(u); }
        }
    }
#endif
    return true;
}
void add_remote_modules(sym_process *p, const std::vector<remote_mod_dbg> &rmods)
{
    for (const auto &r : rmods) {
        if (!r.base || find_mod_by_base(p, r.base)) continue;
        module_info mi;
        mi.base = r.base;
        mi.size = r.size;
        mi.timestamp = r.timestamp;
        mi.checksum = r.checksum;
        mi.machine = r.machine;
        mi.image = r.path;
        mi.loaded_image = r.path;
        mi.name = base_name(r.path.c_str());
        insert_mod_sorted(p, std::move(mi));
    }
}
void refresh_modules(sym_process *p)
{
    tt::ModListRead rd;   /* FreeLibrary frees no module while it is held; the loader lock would wait for a DllMain */
    TT_FOR_EACH_MODULE(m) if (m->base && !(m->builtin && m->refcount <= 0)) add_module(p, m);
}
void load_pdb(sym_process *p, module_info &mi);
/* a matching PDB's symbols replace the export table (Windows: SymPdb); virtual modules have only added symbols */
void load_symbols(sym_process *p, module_info &mi)
{
    if (mi.loaded_syms) return;
    if (mi.slm_flags & 4 /* SLMFLAG_NO_SYMBOLS */) { mi.loaded_syms = true; return; }
    if (!(mi.slm_flags & 1 /* SLMFLAG_VIRTUAL */)) load_pdb(p, mi);
    if (mi.loaded_syms) return;
    mi.loaded_syms = true;
    if (is_self(p->handle) && mi.base && mi.base <= (DWORD64)UINTPTR_MAX) {
        const uintptr_t b = (uintptr_t)mi.base;
        uint32_t dir_rva = 0, dir_sz = 0;
        IMAGE_EXPORT_DIRECTORY ed{};
        uintptr_t ed_addr = 0;
        if (peek_pe_dir((const void *)b, 0, &dir_rva, &dir_sz) &&
            (uint64_t)dir_rva + sizeof(ed) <= mi.size &&
            tt::checked_add<uintptr_t>(b, dir_rva, &ed_addr) &&
            tt_peek_copy(&ed, (const void *)ed_addr, sizeof ed)) {
            auto check_arr = [&](DWORD rva, uint64_t bytes, uintptr_t *addr_out) -> bool {
                if (!bytes) { *addr_out = 0; return true; }
                uintptr_t a = 0, e = 0;
                if ((uint64_t)rva + bytes > mi.size ||
                    !tt::checked_add<uintptr_t>(b, rva, &a) ||
                    !tt::checked_add<uintptr_t>(a, (size_t)bytes, &e)) return false;
                *addr_out = a;
                return true;
            };
            uintptr_t fa = 0, na = 0, oa = 0;
            uint64_t fbytes = 4ull * ed.NumberOfFunctions, nbytes = 4ull * ed.NumberOfNames, obytes = 2ull * ed.NumberOfNames;
            if (check_arr(ed.AddressOfFunctions, fbytes, &fa) &&
                check_arr(ed.AddressOfNames, nbytes, &na) &&
                check_arr(ed.AddressOfNameOrdinals, obytes, &oa)) {
                std::unique_ptr<DWORD, decltype(&free)> funcs(fbytes ? (DWORD *)malloc((size_t)fbytes) : nullptr, free);
                std::unique_ptr<DWORD, decltype(&free)> names(nbytes ? (DWORD *)malloc((size_t)nbytes) : nullptr, free);
                std::unique_ptr<WORD, decltype(&free)> ords(obytes ? (WORD *)malloc((size_t)obytes) : nullptr, free);
                if ((!fbytes || (funcs && tt_peek_copy(funcs.get(), (const void *)fa, (size_t)fbytes))) &&
                    (!nbytes || (names && tt_peek_copy(names.get(), (const void *)na, (size_t)nbytes))) &&
                    (!obytes || (ords && tt_peek_copy(ords.get(), (const void *)oa, (size_t)obytes)))) {
                    uint64_t lo = dir_rva, hi = (uint64_t)dir_rva + dir_sz;
                    constexpr size_t kNbufCap = 4096;
                    std::unique_ptr<char[]> nbuf(new (std::nothrow) char[kNbufCap]);
                    for (DWORD i = 0; nbuf && i < ed.NumberOfNames; i++) {
                        WORD ord = ords.get()[i];
                        if (ord >= ed.NumberOfFunctions) continue;
                        DWORD rva = funcs.get()[ord];
                        if (!rva || rva >= mi.size || ((uint64_t)rva >= lo && (uint64_t)rva < hi)) continue;   /* forwarders or out-of-image */
                        DWORD nrva = names.get()[i];
                        if (nrva >= mi.size) continue;
                        uintptr_t naddr = 0;
                        if (!tt::checked_add<uintptr_t>(b, nrva, &naddr)) continue;
                        size_t max_n = std::min<size_t>(mi.size - nrva, kNbufCap - 1);
                        max_n = std::min<size_t>(max_n, (size_t)(UINTPTR_MAX - naddr));
                        size_t len = 0;
                        bool ok_name = false;
                        while (len < max_n) {
                            uint8_t ch = 0;
                            if (!tt_peek_u8((const void *)(naddr + len), &ch)) break;
                            if (!ch) { ok_name = true; break; }
                            nbuf[len++] = (char)ch;
                        }
                        if (!ok_name) continue;
                        if (!tt::try_vec_grow(mi.syms, mi.syms.size() + 1)) break;
                        mi.syms.push_back({ mi.base + rva, std::string(nbuf.get(), len) });
                    }
                }
            }
        }
    }
    std::sort(mi.syms.begin(), mi.syms.end(), [](const sym &a, const sym &b) { return a.addr < b.addr; });
    invalidate_sym_name_map(mi);
}
/* the name a symbol is reported under: PDB publics are kept decorated and SYMOPT_UNDNAME applies when read, so
 * SymSetOptions also changes loaded modules (Windows). An MSVC C++ name becomes its name only; on i386 the C
 * decoration (_x, _x@N, @x@N) goes too. Exports and added symbols keep their name. */
std::string sym_display_name(const sym &s, const module_info &m, DWORD options)
{
    if (!(options & 0x00000002u /* SYMOPT_UNDNAME */) || s.tag != 10 || (s.flags & 0x1200u /* EXPORT|VIRTUAL */) || s.name.size() < 2)
        return s.name;
    if (s.name[0] == '?') {
        typedef char *(CDECL *und_t)(char *, const char *, int, void *, void *, unsigned short);
        und_t und = API("msvcrt", "__unDName", und_t);
        char buf[2048];
        buf[sizeof buf - 1] = 0;
        DWORD gle = tt_get_last_error();   /* a successful lookup leaves the last error alone */
        bool ok = und && und(buf, s.name.c_str(), (int)sizeof buf - 1, nullptr, nullptr, 0x1000 /* UNDNAME_NAME_ONLY */);
        tt_set_last_error(gle);
        return ok ? std::string(buf, strnlen(buf, sizeof buf)) : s.name;
    }
    if (!m.pdb_x86 || (s.name[0] != '_' && s.name[0] != '@')) return s.name;
    std::string n = s.name.substr(1);
    size_t at = n.rfind('@');
    if (at != std::string::npos && at && at + 1 < n.size() && n.find_first_not_of("0123456789", at + 1) == std::string::npos) n.resize(at);
    return n;
}
void ensure_sym_name_map(module_info &m, DWORD options)
{
    DWORD und_bit = options & 0x00000002u /* SYMOPT_UNDNAME */;
    if (m.name_map_valid && m.name_map_options == und_bit) return;
    m.syms_by_name.clear();
    m.syms_by_name.reserve(m.syms.size());
    for (size_t i = 0; i < m.syms.size(); i++)
        m.syms_by_name.emplace(sym_display_name(m.syms[i], m, options), i);
    m.name_map_options = und_bit;
    m.name_map_valid = true;
}
module_info *module_at(sym_process *p, DWORD64 addr)
{
    if (module_info *m = find_mod_at_sorted(p, addr)) return m;
    if (is_self(p->handle)) {                                           /* loaded after SymInitialize */
        bool added = tt::with_module_by_addr((void *)addr, [&](tt_module *t) {
            if (!t || !t->base) return false;
            add_module(p, t);
            return true;
        });
        if (added) return find_mod_at_sorted(p, addr);
    }
    return nullptr;
}
bool wild_match(const char *pat, const char *s)
{
    const char *star_p = nullptr, *star_s = nullptr;
    while (*s) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            star_p = pat;
            star_s = s;
        } else if (*pat == '?' || tolower((unsigned char)*pat) == tolower((unsigned char)*s)) {
            pat++;
            s++;
        } else if (star_p) {
            pat = star_p;
            s = ++star_s;
        } else {
            return false;
        }
    }
    while (*pat == '*') pat++;
    return !*pat;
}
/* the symbol at or before addr: from the module's exports, or a builtin function's own entry point */
bool lookup(sym_process *p, DWORD64 addr, std::string *name, DWORD64 *start, DWORD64 *modbase, ULONG *sym_idx = nullptr, const sym **hit = nullptr)
{
    module_info *m = module_at(p, addr);
    if (!m) {
        const char *dll = nullptr;
        if (const char *n = tt_builtin_symbol((void *)addr, &dll)) { *name = n; *start = addr; *modbase = 0; if (sym_idx) *sym_idx = 0; if (hit) *hit = nullptr; return true; }
        tt_set_last_error(ERROR_MOD_NOT_FOUND_);
        return false;
    }
    load_symbols(p, *m);
    auto it = std::upper_bound(m->syms.begin(), m->syms.end(), addr, [](DWORD64 a, const sym &s) { return a < s.addr; });
    if (it == m->syms.begin()) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return false; }
    --it;
    *name = sym_display_name(*it, *m, p->options); *start = it->addr; *modbase = m->base;
    if (sym_idx) *sym_idx = (ULONG)(it - m->syms.begin()) + 1;
    if (hit) *hit = &*it;
    return true;
}
} // namespace

/* ------------------------------------------------------------------ symbol handler */
static bool get_env_w(const WCHAR *vn, std::basic_string<WCHAR> &val)
{
    val.clear();
    typedef DWORD (WINAPI *gev_t)(const WCHAR *, WCHAR *, DWORD);
    auto gev = API("kernel32", "GetEnvironmentVariableW", gev_t);
    if (!gev) return false;
    WCHAR sbo[1024];
    DWORD n = gev(vn, sbo, 1024);
    if (n == 0) return false;
    if (n < 1024) {
        if (!tt::try_str_reset_resize(val, n)) return false;
        memcpy(val.data(), sbo, (size_t)n * sizeof(WCHAR));
        return true;
    }
    for (int tries = 0; tries < 4; ++tries) {
        if (!tt::try_str_reset_resize(val, n)) return false;
        DWORD got = gev(vn, val.data(), n);
        if (got == 0) { val.clear(); return false; }
        if (got < n) { val.resize(got); return true; }
        n = got;
    }
    val.clear();
    return false;
}

static std::basic_string<WCHAR> default_search_path(bool *had_env = nullptr)
{
    std::basic_string<WCHAR> out(1, (WCHAR)'.');
    bool any = false;
    static const WCHAR v1[] = { '_','N','T','_','S','Y','M','B','O','L','_','P','A','T','H',0 };
    static const WCHAR v2[] = { '_','N','T','_','A','L','T','_','S','Y','M','B','O','L','_','P','A','T','H',0 };
    const WCHAR *vars[2] = { v1, v2 };
    std::basic_string<WCHAR> val;
    for (const WCHAR *vn : vars) {
        if (get_env_w(vn, val) && !val.empty()) {
            size_t want = 0;
            if (!__builtin_add_overflow(out.size(), val.size() + 1, &want) &&
                tt::try_str_reserve(out, want)) {
                out.push_back((WCHAR)';');
                out.append(val);
                any = true;
            }
        }
    }
    if (had_env) *had_env = any;
    return out;
}
static WINAPI BOOL tt_SymInitializeW(HANDLE process, const WCHAR *path, BOOL invade)
{
    std::basic_string<WCHAR> path_copy;
    if (path) {
        std::u16string tmp;
        if (!tt_peek_guest_wstr(path, tmp)) {
            tt_set_last_error(0);
            return FALSE;
        }
        path_copy.assign(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size());
    }
    if (invade && process != (HANDLE)(LONG_PTR)-1 && !API("kernel32", "GetProcessId", DWORD (WINAPI *)(HANDLE))(process)) {
        tt_set_last_error(0xC000000Bu /* STATUS_INVALID_CID */);
        return FALSE;
    }
    std::vector<remote_mod_dbg> rmods;
    if (invade && !is_self(process)) {
        DWORD rerr = 0;
        if (!collect_remote_modules_dbg(process, rmods, &rerr) && rerr == 0xC000000Bu) {
            tt_set_last_error(rerr);
            return FALSE;
        }
    }
    tt::SysvScopedLock l(sym_lock);
    /* again: TRUE with ERROR_INVALID_HANDLE, and each call needs its own SymCleanup (Windows) */
    for (sym_process *p : procs) if (p->handle == process) { p->refs++; tt_set_last_error(ERROR_INVALID_HANDLE_); return TRUE; }
    if (!tt::try_vec_grow(procs, procs.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sym_process *p = new (std::nothrow) sym_process();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    p->handle = process;
    p->options = global_options;
    bool had_env = false;
    if (path) p->search = std::move(path_copy);
    else p->search = default_search_path(&had_env);
    if (invade) {
        if (is_self(process)) refresh_modules(p);
        else add_remote_modules(p, rmods);
    }
    procs.push_back(p);
    tt_set_last_error((path || had_env) ? 0 : 0xCB /* ERROR_ENVVAR_NOT_FOUND */);
    return TRUE;
}
static WINAPI BOOL tt_SymInitialize(HANDLE process, const char *path, BOOL invade)
{
    if (!path) return tt_SymInitializeW(process, nullptr, invade);
    std::string raw;
    if (!tt_peek_guest_astr(path, raw)) { tt_set_last_error(0); return FALSE; }
    tt::A16 w(raw.c_str(), -1, tt_file_cp());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_SymInitializeW(process, w.c_str(), invade);
}
static WINAPI BOOL tt_SymCleanup(HANDLE process)
{
    sym_process *dead = nullptr;
    bool found = false;
    {
        tt::SysvScopedLock l(sym_lock);
        for (size_t i = 0; i < procs.size(); i++) {
            if (procs[i]->handle != process) continue;
            found = true;
            if (!--procs[i]->refs) { dead = procs[i]; procs.erase(procs.begin() + (long)i); }
            break;
        }
    }
    delete dead;   /* frees srcsrv_tok_* via tt_heap_free off sym_lock */
    if (found) { tt_set_last_error(0); return TRUE; }
    tt_set_last_error(ERROR_INVALID_HANDLE_);
    return FALSE;
}
template <class LockT>
static inline __attribute__((always_inline)) DWORD sym_set_options_t(DWORD o)
{
    LockT l(sym_lock);
    global_options = o;
    for (sym_process *p : procs) p->options = o;
    return o;
}
static WINAPI DWORD tt_SymSetOptions(DWORD o) { return sym_set_options_t<tt::ScopedLock>(o); }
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
    std::basic_string<WCHAR> path_copy;
    if (path) {
        std::u16string tmp;
        if (!tt_peek_guest_wstr(path, tmp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        path_copy.assign(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size());
    }
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    bool had_env = false;
    p->search = path ? std::move(path_copy) : default_search_path(&had_env);
    tt_set_last_error((path || had_env) ? 0 : 0xCB /* ERROR_ENVVAR_NOT_FOUND */);
    return TRUE;
}
static WINAPI BOOL tt_SymSetSearchPath(HANDLE process, const char *path)
{
    if (!path) return tt_SymSetSearchPathW(process, nullptr);
    std::string tmp;
    bool oom = false;
    if (!tt_peek_guest_astr(path, tmp, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::A16 w(tmp.c_str(), -1, tt_file_cp());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_SymSetSearchPathW(process, w.c_str());
}
static WINAPI BOOL tt_SymGetSearchPathW(HANDLE process, WCHAR *out, DWORD n)
{
    std::basic_string<WCHAR> snap;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!out || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        snap = p->search;
    }
    /* Win11 26100: if the search path does not fit in n chars (including NUL), write empty string and return TRUE */
    if (snap.size() + 1 > n) {
        if (!tt_mem_writable(out, sizeof(WCHAR)) || !tt_poke_zero(out, sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        return TRUE;
    }
    size_t bytes = (snap.size() + 1) * sizeof(WCHAR);
    if (!tt_mem_writable(out, bytes) || !tt_poke_copy(out, snap.c_str(), bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_SymGetSearchPath(HANDLE process, char *out, DWORD n)
{
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::basic_string<WCHAR> snap;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        snap = p->search;
    }
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::A8 a(snap.c_str(), -1, tt_file_cp());
    const char *s = a.c_str();
    size_t slen = s ? strlen(s) : 0;
    if (slen + 1 > n || !s) {
        if (!tt_poke_zero(out, 1u)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    } else if (!tt_poke_copy(out, s, slen + 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_SymRefreshModuleList(HANDLE process)
{
    if (!is_self(process)) {
        DWORD popts = 0;
        {
            tt::SysvScopedLock l(sym_lock);
            sym_process *p = find_proc(process);
            if (!p) return FALSE;
            popts = p->options;
        }
        std::vector<remote_mod_dbg> rmods;
        DWORD rerr = 0;
        if (!collect_remote_modules_dbg(process, rmods, &rerr, false, popts)) {
            tt_set_last_error(rerr ? rerr : 0xC000000Bu);
            return FALSE;
        }
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        add_remote_modules(p, rmods);
        return TRUE;
    }
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    refresh_modules(p);
    return TRUE;
}
/* an image file: as named, else its file name in each directory of the search path (as Windows; the last error is
 * the last attempt's); its preferred base and size from the PE headers */
static void resolve_module_debug_info_unlocked(const std::basic_string<WCHAR> &search, DWORD options, module_info &mi);
static void resolve_module_debug_info(sym_process *p, module_info &mi)
{
    resolve_module_debug_info_unlocked(p->search, p->options, mi);
}
static bool image_file_layout(const std::basic_string<WCHAR> &search, const WCHAR *image, DWORD64 *base, DWORD *size,
                              DWORD *tstamp = nullptr, DWORD *csum = nullptr, WORD *machine = nullptr,
                              std::string *resolved_path = nullptr)
{
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    cf_t cf = API("kernel32", "CreateFileW", cf_t);
    std::basic_string<WCHAR> name(image), file = name.substr(name.find_last_of((const WCHAR *)u"\\/:") + 1);
    std::vector<std::basic_string<WCHAR>> tries = { name };
    for (size_t i = 0; i <= search.size();) {
        size_t e = search.find(';', i);
        if (e == search.npos) e = search.size();
        std::basic_string<WCHAR> dir = search.substr(i, e - i);
        if (!dir.empty() && dir.find('*') == dir.npos) {
            if (dir.back() == '\\' || dir.back() == '/') tries.push_back(dir + file);
            else tries.push_back(dir + (WCHAR)'\\' + file);
        }
        i = e + 1;
    }
    HANDLE h = INVALID_HANDLE_VALUE;
    std::basic_string<WCHAR> hit;
    for (auto &t : tries)
        if ((h = cf(t.c_str(), 0x80000000 /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr)) != INVALID_HANDLE_VALUE) { hit = t; break; }
    if (h == INVALID_HANDLE_VALUE) {
        if (tt_get_last_error() == ERROR_FILE_NOT_FOUND_) tt_set_last_error(18 /* ERROR_NO_MORE_FILES */);
        return false;
    }
    tt::Ref h_ref = tt::handle(h, TT_OBJ_FILE);
    if (resolved_path) {
        char *u = tt_w2u(hit.c_str(), -1);
        if (u) { *resolved_path = u; free(u); }
    }
    std::vector<uint8_t> hdr(4096);
    DWORD got = 0;
    bool ok = tt_file_read_host(h, hdr.data(), (DWORD)hdr.size(), &got, nullptr);
    if (h_ref) tt_handle_close_if(h, h_ref.get());
    tt_pe_view pe{};
    if (!ok || !tt_pe_parse(hdr.data(), got, &pe, false)) { tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */); return false; }
    *base = pe.image_base;
    *size = pe.size_of_image;
    if (tstamp) *tstamp = pe.timestamp;
    if (csum) *csum = pe.checksum;
    if (machine) *machine = pe.machine;
    return true;
}
static WINAPI DWORD64 tt_SymLoadModuleExW(HANDLE process, HANDLE file, const WCHAR *image, const WCHAR *modname, DWORD64 base, DWORD size, void *data, DWORD flags)
{
    (void)file; (void)data;
    const bool has_image = (image != nullptr);
    const bool has_modname = (modname != nullptr);
    std::u16string img_w, mod_w;
    if (has_image) {
        bool oom = false;
        if (!tt_peek_guest_wstr(image, img_w, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 0xC0000005u);
            return 0;
        }
    }
    if (has_modname) {
        bool oom = false;
        if (!tt_peek_guest_wstr(modname, mod_w, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 0xC0000005u);
            return 0;
        }
    }
    const WCHAR *img_p = has_image ? reinterpret_cast<const WCHAR *>(img_w.c_str()) : nullptr;
    const WCHAR *mod_p = has_modname ? reinterpret_cast<const WCHAR *>(mod_w.c_str()) : nullptr;
    std::basic_string<WCHAR> search_snap;
    DWORD options_snap = 0;
    const DWORD64 orig_base = base;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return 0;
        if (flags & ~0x1Fu) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        if (!base && (!has_image || img_w.empty())) { tt_set_last_error(0); return 0; }
        /* already loaded at exact caller-supplied base: ERROR_SUCCESS, 0 for image, base for virtual */
        if (base && find_mod_by_base(p, base)) { tt_set_last_error(0); return flags & 1 ? base : 0; }
        search_snap = p->search;
        options_snap = p->options;
    }
    /* Parse PE/PDB files off sym_lock so concurrent symbol queries and loads never serialize on disk I/O. */
    DWORD fsize = 0, ftstamp = 0, fcsum = 0;
    WORD fmach = 0;
    std::string resolved_img;
    bool have_file_layout = false;
    bool file_missing = false;
    DWORD missing_err = 0;
    bool is_deferred = (options_snap & 0x00000004u /* SYMOPT_DEFERRED_LOADS */) != 0;
    bool self_proc = is_self(process);
    if (!base && has_image && self_proc) {                               /* a module already loaded in this process */
        char *u = tt_w2u(img_p, -1);
        base = tt::with_module_by_name(u, [](tt_module *m) -> uintptr_t { return m ? (uintptr_t)m->base : 0; });
        free(u);
    }
    if (has_image && !img_w.empty() && !(flags & 1 /* SLMFLAG_VIRTUAL */)) {
        if (!base || !size || !is_deferred) {
            DWORD64 fbase = 0;
            have_file_layout = image_file_layout(search_snap, img_p, &fbase, &fsize, &ftstamp, &fcsum, &fmach, &resolved_img);
            if (!base) {
                if (!have_file_layout) return 0;
                base = fbase;
            } else if (!have_file_layout && resolved_img.empty() && !is_deferred) {
                file_missing = true;
                missing_err = tt_get_last_error();
            }
            if (!size && have_file_layout) size = fsize;
        }
    }
    if (!have_file_layout && !self_proc && base && !(flags & 1 /* SLMFLAG_VIRTUAL */) && (!size || !is_deferred)) {
        have_file_layout = read_remote_pe_hdr(process, base, &fsize, &ftstamp, &fcsum, &fmach);
        if (have_file_layout) file_missing = false;
        if (!size && have_file_layout) size = fsize;
    }
    if (!base) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return 0; }
    if (file_missing && !file) {
        /* Win11 26100 (S143-RP-01): non-virtual, non-deferred SymLoadModuleEx on missing image fails with 0
         * and ERROR_NO_MORE_FILES (18) (or image_file_layout's search error) across all bases on self and fake handles. */
        tt_set_last_error(missing_err ? missing_err : 18u /* ERROR_NO_MORE_FILES */);
        return 0;
    }
    module_info mi;
    bool is_live = self_proc && tt::with_module_by_addr((void *)base, [&](tt_module *t) {
        if (!t) return false;
        mi.base = (DWORD64)(uintptr_t)t->base; mi.size = (DWORD)t->size; mi.builtin = t->builtin;
        mi.timestamp = mi.checksum = 0;
        DWORD pe_sz = 0;
        if (peek_pe_hdr_fields(t->base, &mi.timestamp, &mi.checksum, &pe_sz) && !mi.size) mi.size = pe_sz;
        char *path = t->win_path ? tt_w2u(t->win_path, -1) : nullptr;
        mi.image = path ? path : t->name;
        mi.loaded_image = mi.image;
        free(path);
        mi.name = base_name(t->name);
        return true;
    });
    if (is_live && has_modname && !mod_w.empty()) {
        char *mn = tt_w2u(mod_p, -1);
        if (mn) { mi.alias = mn; free(mn); }
    }
    if (!is_live) {
        mi.base = base; mi.size = size; mi.builtin = false;
        mi.slm_flags = flags;
        mi.deferred = is_deferred;
        /* Win11 26100 populates PE TimeDateStamp on non-deferred loads even with SLMFLAG_NO_SYMBOLS (dbghelp:path:1897) */
        mi.timestamp = (!is_deferred && have_file_layout) ? ftstamp : 0;
        mi.checksum = (!is_deferred && have_file_layout) ? fcsum : 0;
        mi.machine = (!is_deferred && have_file_layout) ? fmach : 0;
        char *u = has_image ? tt_w2u(img_p, -1) : nullptr; mi.image = u ? u : ""; free(u);
        char *mn = has_modname ? tt_w2u(mod_p, -1) : nullptr; mi.alias = mn ? mn : ""; free(mn);
        /* Win11 derives ModuleName solely from image (empty when image == NULL; path.c:1827); modname is mi.alias */
        mi.name = mi.image.empty() ? "" : base_name(mi.image.c_str());
        if (is_deferred) {
            mi.sym_type = 5 /* SymDeferred */;
            mi.loaded_image.clear();
        } else if (flags & 1 /* SLMFLAG_VIRTUAL */) {
            mi.sym_type = 8 /* SymVirtual */;
            mi.loaded_image = mi.image;
        } else {
            mi.loaded_image = !resolved_img.empty() ? resolved_img : mi.image;
            resolve_module_debug_info_unlocked(search_snap, options_snap, mi);
        }
    }
    /* Win11 26100 (S143-RP-01): virtual/deferred/no-symbols/PDB-loaded clear LastError=0; eager PE without PDB leaves 2 */
    const DWORD ok_err = (!is_deferred && !(flags & (1u /* SLMFLAG_VIRTUAL */ | 4u /* SLMFLAG_NO_SYMBOLS */)) &&
                          have_file_layout && mi.sym_type != 3 /* SymPdb */)
                             ? ERROR_FILE_NOT_FOUND_
                             : 0u;
    std::vector<tt::ComBox<tt::IUnknown>> drop_dia;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return 0;
        /* Handle duplicate-load race after re-acquiring sym_lock */
        if (find_mod_by_base(p, base)) {
            if (orig_base) { tt_set_last_error(0); return flags & 1 ? base : 0; }
            tt_set_last_error(ERROR_INVALID_ADDRESS_);
            return 0;
        }
        /* overlap: if new base falls strictly inside an existing module, unload that existing module */
        size_t drop_n = 0;
        for (const auto &em : p->mods) {
            if (base > em.base && em.size && base < em.base + em.size && em.dia_session_box) drop_n++;
        }
        if ((drop_n && !tt::try_vec_grow(drop_dia, drop_n)) ||
            !tt::try_vec_grow(p->mods, p->mods.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        for (size_t i = 0; i < p->mods.size(); ) {
            if (base > p->mods[i].base && p->mods[i].size && base < p->mods[i].base + p->mods[i].size) {
                if (p->mods[i].dia_session_box)
                    drop_dia.push_back(std::move(p->mods[i].dia_session_box));
                p->mods.erase(p->mods.begin() + (long)i);
            } else {
                i++;
            }
        }
        if (is_live) {
            if (!find_mod_by_base(p, mi.base)) insert_mod_sorted(p, std::move(mi));
            else if (has_modname && !mod_w.empty() && mi.base == base) {
                if (module_info *am = find_mod_by_base(p, base)) am->alias = std::move(mi.alias);
            }
        } else {
            insert_mod_sorted(p, std::move(mi));
        }
    }
    drop_dia.clear();
    tt_set_last_error(ok_err);
    return base;
}
static WINAPI [[gnu::noinline]] DWORD64 tt_SymLoadModuleEx(HANDLE process, HANDLE file, const char *image, const char *modname, DWORD64 base, DWORD size, void *data, DWORD flags)
{
    std::string img_s, mod_s;
    if ((image && !read_guest_cstr(image, img_s)) ||
        (modname && !read_guest_cstr(modname, mod_s))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    /* read_guest_cstr already converted tt_file_cp() -> UTF-8 */
    tt::U16 wi(image ? img_s.c_str() : nullptr), wm(modname ? mod_s.c_str() : nullptr);
    if ((image && !wi.c_str()) || (modname && !wm.c_str())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    return tt_SymLoadModuleExW(process, file, image ? wi.c_str() : nullptr, modname ? wm.c_str() : nullptr, base, size, data, flags);
}
static WINAPI DWORD64 tt_SymLoadModule64(HANDLE process, HANDLE file, const char *image, const char *modname, DWORD64 base, DWORD size)
{ return tt_SymLoadModuleEx(process, file, image, modname, base, size, nullptr, 0); }
static WINAPI DWORD tt_SymLoadModule(HANDLE process, HANDLE file, const char *image, const char *modname, DWORD base, DWORD size)
{ return (DWORD)tt_SymLoadModuleEx(process, file, image, modname, base, size, nullptr, 0); }
static WINAPI BOOL tt_SymUnloadModule64(HANDLE process, DWORD64 base)
{
    tt::ComBox<tt::IUnknown> drop_dia;
    bool removed = false;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        auto it = std::lower_bound(p->mods.begin(), p->mods.end(), base,
                                   [](const module_info &m, DWORD64 b) { return m.base < b; });
        if (it != p->mods.end() && it->base == base) {
            drop_dia = std::move(it->dia_session_box);
            p->mods.erase(it);
            removed = true;
        } else {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);   /* no module at base (Windows) */
        }
    }
    drop_dia.reset();
    return removed ? TRUE : FALSE;
}
static WINAPI BOOL tt_SymUnloadModule(HANDLE process, DWORD base) { return tt_SymUnloadModule64(process, base); }
static WINAPI DWORD64 tt_SymGetModuleBase64(HANDLE process, DWORD64 addr)
{
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return 0;
    module_info *m = module_at(p, addr);
    if (!m) { tt_set_last_error(0); return 0; }   /* no module there: 0 with ERROR_SUCCESS (Windows) */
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
void put(char *d, const std::string &s, size_t n)
{
    if (!n) return;
    tt::UA a(s.c_str(), tt_file_cp());
    snprintf(d, n, "%s", a.c_str() ? a.c_str() : "");
}
void put(WCHAR *d, const std::string &s, size_t n) { if (tt_utf8_to_utf16(s.c_str(), -1, d, (int)n) < 0 && n) d[n - 1] = 0; }   /* truncated: still terminated */
template <class C> BOOL module_info_t(HANDLE process, DWORD64 addr, IMAGEHLP_MODULE64_T<C> *mi)
{
    if (!mi) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    DWORD sz = 0;
    bool mi_readable = tt_mem_readable(mi, sizeof(DWORD)) && tt_peek_copy(&sz, mi, sizeof(sz));
    IMAGEHLP_MODULE64_T<C> out{};
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        /* older layouts end before CVSig (V2) or before PdbUnmatched (V3) */
        if (!mi_readable || (sz != sizeof *mi && sz != offsetof(IMAGEHLP_MODULE64_T<C>, CVSig) && sz != offsetof(IMAGEHLP_MODULE64_T<C>, PdbUnmatched))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE;
        }
        module_info *m = module_at(p, addr);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        if (!m->deferred) load_symbols(p, *m);
        out.SizeOfStruct = sz;
        out.BaseOfImage = m->base; out.ImageSize = m->size; out.TimeDateStamp = m->timestamp; out.CheckSum = m->checksum;
        out.NumSyms = (DWORD)m->syms.size();
        if (m->deferred) out.SymType = 5 /* SymDeferred */;
        else if (m->sym_type) out.SymType = m->sym_type;
        else out.SymType = (!m->syms.empty() && !(m->slm_flags & 4 /* SLMFLAG_NO_SYMBOLS */)) ? 4 /* SymExport */ : 0 /* SymNone */;
        put(out.ModuleName, m->name, 32); put(out.ImageName, m->image, 256); put(out.LoadedImageName, m->loaded_image, 256);
        if (sz > offsetof(IMAGEHLP_MODULE64_T<C>, LoadedPdbName)) {
            put(out.LoadedPdbName, m->loaded_pdb, 256);
        }
        if (sz >= offsetof(IMAGEHLP_MODULE64_T<C>, PdbUnmatched)) {
            out.CVSig = m->cv_sig;
            put(out.CVData, m->cv_data, 780);
            out.PdbSig = m->pdb_sig;
            memcpy(&out.PdbSig70, m->pdb_guid, 16);
            out.PdbAge = m->pdb_age;
        }
        if (sz == sizeof *mi) {
            out.PdbUnmatched = m->pdb_unmatched;
            out.GlobalSymbols = FALSE; out.Publics = !m->syms.empty(); out.LineNumbers = !m->lines.empty();
            out.MachineType = m->machine ? (DWORD)m->machine : (DWORD)PE_MACHINE;
        }
    }
    if (!tt_mem_writable(mi, sz) || !tt_poke_copy(mi, &out, sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}
}
static WINAPI BOOL tt_SymGetModuleInfo64(HANDLE process, DWORD64 addr, IMAGEHLP_MODULE64_T<char> *mi) { return module_info_t(process, addr, mi); }
static WINAPI BOOL tt_SymGetModuleInfoW64(HANDLE process, DWORD64 addr, IMAGEHLP_MODULE64_T<WCHAR> *mi)
{
    DWORD sz = 0;
    if (!mi || !tt_mem_writable(mi, sizeof(DWORD)) || !tt_peek_copy(&sz, mi, sizeof(sz))) { tt_set_last_error(0xC0000005u); return FALSE; }
    if (!sz) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return module_info_t(process, addr, mi);
}
template <class C> static BOOL module_info32_t(HANDLE process, DWORD addr, IMAGEHLP_MODULE_T<C> *mi)
{
    DWORD sz = 0;
    if (!mi || !tt_mem_writable(mi, sizeof *mi) || !tt_peek_copy(&sz, mi, sizeof(sz)) || sz != sizeof *mi) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    IMAGEHLP_MODULE64_T<C> m64 = {};
    m64.SizeOfStruct = sizeof m64;
    if (!module_info_t(process, (DWORD64)addr, &m64)) return FALSE;
    IMAGEHLP_MODULE_T<C> out32 = {};
    out32.SizeOfStruct = sizeof out32;
    out32.BaseOfImage = (DWORD)m64.BaseOfImage;
    out32.ImageSize = m64.ImageSize;
    out32.TimeDateStamp = m64.TimeDateStamp;
    out32.CheckSum = m64.CheckSum;
    out32.NumSyms = m64.NumSyms;
    out32.SymType = m64.SymType;
    memcpy(out32.ModuleName, m64.ModuleName, sizeof out32.ModuleName);
    memcpy(out32.ImageName, m64.ImageName, sizeof out32.ImageName);
    memcpy(out32.LoadedImageName, m64.LoadedImageName, sizeof out32.LoadedImageName);
    if (!tt_poke_copy(mi, &out32, sizeof out32)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SymGetModuleInfo(HANDLE process, DWORD addr, IMAGEHLP_MODULE_T<char> *mi) { return module_info32_t(process, addr, mi); }
static WINAPI BOOL tt_SymGetModuleInfoW(HANDLE process, DWORD addr, IMAGEHLP_MODULE_T<WCHAR> *mi) { return module_info32_t(process, addr, mi); }

typedef BOOL (WINAPI *read_mem_t)(HANDLE, DWORD64, void *, DWORD, DWORD *);
typedef void *(WINAPI *fta_t)(HANDLE, DWORD64);
typedef DWORD64 (WINAPI *gmb_t)(HANDLE, DWORD64);
#ifdef __x86_64__
static bool remote_lookup_rf(HANDLE process, read_mem_t rd, DWORD64 base, DWORD64 pc, RUNTIME_FUNCTION *out);
static void *lookup_func_table_entry(DWORD64 addr)
{
    DWORD64 base = 0;
    static void *s_hk;
    return NT_API(&s_hk, "RtlLookupFunctionEntry", void *(WINAPI *)(DWORD64, DWORD64 *, void *))(addr, &base, nullptr);
}
#endif
static void *sym_func_table_access_impl(HANDLE process, DWORD64 addr, read_mem_t rd, gmb_t gmb)
{
    static thread_local uint32_t func_entry_buf[3];
#ifdef __x86_64__
    if (!is_self(process) || rd || gmb) {
        DWORD64 base = 0;
        if (gmb && tt_code_callable((const void *)gmb)) {
            tt::AppCall app;
            base = gmb(process, addr);
        }
        if (!base) {
            tt::SysvScopedLock l(sym_lock);
            sym_process *p = find_proc(process);
            if (!p) return nullptr;
            module_info *m = module_at(p, addr);
            base = m ? m->base : 0;
        }
        if (!base) return nullptr;
        RUNTIME_FUNCTION rf = {};
        if (!remote_lookup_rf(process, rd, base, addr, &rf)) return nullptr;
        memcpy(func_entry_buf, &rf, sizeof func_entry_buf);
        return func_entry_buf;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        if (!find_proc(process)) return nullptr;
    }
    void *raw = lookup_func_table_entry(addr);   /* no lock held: a program's hook on it may run */
    if (!raw) return nullptr;
    memcpy(func_entry_buf, raw, sizeof func_entry_buf);
    return func_entry_buf;
#else
    (void)rd; (void)gmb; (void)addr; (void)func_entry_buf;
    tt::SysvScopedLock l(sym_lock);
    if (!find_proc(process)) return nullptr;
    return nullptr;
#endif
}
static WINAPI void *tt_SymFunctionTableAccess64(HANDLE process, DWORD64 addr)
{ return sym_func_table_access_impl(process, addr, nullptr, nullptr); }
static WINAPI void *tt_SymFunctionTableAccess(HANDLE process, DWORD addr) { return tt_SymFunctionTableAccess64(process, addr); }

namespace {
template <class C> struct SYMBOL_INFO_T {
    ULONG SizeOfStruct, TypeIndex; ULONG64 Reserved[2]; ULONG Index, Size; ULONG64 ModBase; ULONG Flags; ULONG64 Value, Address;
    ULONG Register, Scope, Tag, NameLen, MaxNameLen; C Name[1];
};
static_assert(sizeof(SYMBOL_INFO_T<char>) == 88 && sizeof(SYMBOL_INFO_T<WCHAR>) == 88, "SYMBOL_INFO");
template <class C> bool fill_symbol(SYMBOL_INFO_T<C> *si, const std::string &name, DWORD64 addr, DWORD64 modbase, ULONG idx = 0, DWORD size = 0, DWORD flags = 0x200, DWORD tag = 10)
{
    SYMBOL_INFO_T<C> out = {};
    if (!si || !tt_peek_copy(&out, si, offsetof(SYMBOL_INFO_T<C>, Name)) || out.SizeOfStruct != sizeof(SYMBOL_INFO_T<C>)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return false;
    }
    ULONG max = out.MaxNameLen;
    out.TypeIndex = 0; out.Index = idx; out.Size = size; out.ModBase = modbase; out.Flags = flags;
    out.Value = addr; out.Address = addr; out.Register = 0; out.Scope = 0; out.Tag = tag;
    if (!max) {
        out.NameLen = 0;
        if (!tt_poke_copy(si, &out, offsetof(SYMBOL_INFO_T<C>, Name))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        return true;
    }
    if constexpr (std::is_same_v<C, char>) {
        tt::UA a(name.c_str(), tt_file_cp());
        const char *src = a.c_str() ? a.c_str() : "";
        size_t slen = strlen(src);
        size_t copy = slen < (size_t)max ? slen : (size_t)max;
        out.NameLen = (ULONG)copy;
        if (!tt_poke_copy(si, &out, offsetof(SYMBOL_INFO_T<C>, Name))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        if (copy && !tt_poke_copy(si->Name, src, copy)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        char nul = 0;
        if (!tt_poke_copy(&si->Name[copy], &nul, 1) && copy)
            (void)tt_poke_copy(&si->Name[copy - 1], &nul, 1);
    } else {
        tt::U16 w(name.c_str());
        const WCHAR *src = w.c_str() ? w.c_str() : (const WCHAR *)u"";
        size_t slen = tt_wcslen(src);
        size_t copy = slen < (size_t)max ? slen : (size_t)max;
        out.NameLen = (ULONG)copy;
        if (!tt_poke_copy(si, &out, offsetof(SYMBOL_INFO_T<C>, Name))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        if (copy && !tt_poke_copy(si->Name, src, copy * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        WCHAR nul = 0;
        if (!tt_poke_copy(&si->Name[copy], &nul, sizeof(WCHAR)) && copy)
            (void)tt_poke_copy(&si->Name[copy - 1], &nul, sizeof(WCHAR));
    }
    return true;
}
}
template <class C> static BOOL sym_from_addr(HANDLE process, DWORD64 addr, DWORD64 *disp, SYMBOL_INFO_T<C> *si)
{
    /* a wrong SizeOfStruct is refused before the address is looked up (Windows); bad guest pointers raise AV off sym_lock */
    if (!si || si->SizeOfStruct != sizeof(SYMBOL_INFO_T<C>)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string name; DWORD64 start, base; ULONG idx = 0;
    DWORD size = 0, flags = 0x200, tag = 10;   /* fill_symbol's own */
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        const sym *hit = nullptr;
        if (!lookup(p, addr, &name, &start, &base, &idx, &hit)) return FALSE;
        if (hit) { size = hit->size; flags = hit->flags; tag = hit->tag; }
    }
    if (!fill_symbol(si, name, start, base, idx, size, flags, tag)) return FALSE;   /* the program's memory: without the lock */
    if (disp) *disp = addr - start;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SymFromAddr(HANDLE process, DWORD64 addr, DWORD64 *disp, SYMBOL_INFO_T<char> *si) { return sym_from_addr(process, addr, disp, si); }
static WINAPI BOOL tt_SymFromAddrW(HANDLE process, DWORD64 addr, DWORD64 *disp, SYMBOL_INFO_T<WCHAR> *si) { return sym_from_addr(process, addr, disp, si); }
template <class C> static BOOL sym_from_index(HANDLE process, ULONG64 base, DWORD index, SYMBOL_INFO_T<C> *si)
{
    std::string name; DWORD64 addr; DWORD size, flags, tag;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!si) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_symbols(p, *m);
        if (!index || index > m->syms.size()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        const sym &s = m->syms[index - 1];
        name = sym_display_name(s, *m, p->options); addr = s.addr; base = m->base; size = s.size; flags = s.flags; tag = s.tag;
    }
    return fill_symbol(si, name, addr, base, index, size, flags, tag) ? TRUE : FALSE;   /* the program's memory: without the lock */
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
static BOOL find_by_name(HANDLE process, const char *spec, std::string *name, DWORD64 *addr, DWORD64 *modbase,
                         ULONG *sym_idx = nullptr, DWORD *sym_size = nullptr, DWORD *sym_flags = nullptr, DWORD *sym_tag = nullptr)
{
    const std::string s(spec ? spec : "");   /* a bad pointer faults here off sym_lock (Win11 AV parity, test_locked_reads_1440) */
    std::string mod, fn = s;
    size_t bang = s.find('!');
    if (bang != std::string::npos) { mod = s.substr(0, bang); fn = s.substr(bang + 1); }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        for (auto &m : p->mods) {
            if (!mod.empty() && strcasecmp(m.name.c_str(), mod.c_str()) &&
                (m.alias.empty() || strcasecmp(m.alias.c_str(), mod.c_str()))) continue;
            if (m.deferred) {
                m.deferred = false;
                if (m.slm_flags & 1) { m.sym_type = 8; m.loaded_image = m.image; }
                else resolve_module_debug_info(p, m);
            }
            load_symbols(p, m);
            ensure_sym_name_map(m, p->options);
            auto it = m.syms_by_name.find(fn);
            if (it != m.syms_by_name.end()) {
                size_t i = it->second;
                *name = it->first; *addr = m.syms[i].addr; *modbase = m.base;
                if (sym_idx) *sym_idx = (ULONG)(i + 1);
                if (sym_size) *sym_size = m.syms[i].size;
                if (sym_flags) *sym_flags = m.syms[i].flags;
                if (sym_tag) *sym_tag = m.syms[i].tag;
                return TRUE;
            }
        }
    }
    /* Off sym_lock: GetProcAddress acquires tt_loader_lock (and may run DllMain) on forwarded exports. */
    if (!mod.empty() && is_self(process)) {
        std::string dll = mod + ".dll";
        HMODULE hmod = tt::with_module_by_name(dll.c_str(), [](tt_module *t) -> HMODULE {
            return t ? (HMODULE)t->base : nullptr;
        });
        void *f = hmod ? API("kernel32", "GetProcAddress", void *(WINAPI *)(HMODULE, const char *))(hmod, fn.c_str()) : nullptr;
        if (f) {
            *name = fn; *addr = (DWORD64)(uintptr_t)f; *modbase = (DWORD64)(uintptr_t)hmod;
            if (sym_idx) *sym_idx = 0;
            if (sym_size) *sym_size = 0;
            if (sym_flags) *sym_flags = 0x200;
            if (sym_tag) *sym_tag = 10;
            return TRUE;
        }
    }
    tt_set_last_error(ERROR_MOD_NOT_FOUND_);
    return FALSE;
}
static WINAPI BOOL tt_SymFromName(HANDLE process, const char *spec, SYMBOL_INFO_T<char> *si)
{
    if (!si || !spec) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a, b; ULONG idx = 0; DWORD sz = 0, fl = 0x200, tag = 10;
    return find_by_name(process, spec, &n, &a, &b, &idx, &sz, &fl, &tag) && fill_symbol(si, n, a, b, idx, sz, fl, tag);
}
static WINAPI BOOL tt_SymFromNameW(HANDLE process, const WCHAR *spec, SYMBOL_INFO_T<WCHAR> *si)
{
    {
        tt::SysvScopedLock l(sym_lock);
        if (!find_proc(process)) return FALSE;
    }
    if (!si || !spec || !tt_mem_writable(si, sizeof(*si))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::u16string wspec;
    bool oom = false;
    if (!tt_peek_guest_wstr(spec, wspec, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::U8 u(reinterpret_cast<const WCHAR *>(wspec.c_str()));
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::string n; DWORD64 a, b; ULONG idx = 0; DWORD sz = 0, fl = 0x200, tag = 10;
    return find_by_name(process, u.c_str(), &n, &a, &b, &idx, &sz, &fl, &tag) && fill_symbol(si, n, a, b, idx, sz, fl, tag);
}
namespace {
struct IMAGEHLP_SYMBOL64_ { DWORD SizeOfStruct; DWORD64 Address; DWORD Size, Flags, MaxNameLength; char Name[1]; };
static_assert(sizeof(IMAGEHLP_SYMBOL64_) == 32, "IMAGEHLP_SYMBOL64");
bool fill_sym64(IMAGEHLP_SYMBOL64_ *s, const std::string &name, DWORD64 addr, DWORD sz = 0, DWORD fl = 0x200)
{
    IMAGEHLP_SYMBOL64_ snap{};
    constexpr size_t hdr_sz = offsetof(IMAGEHLP_SYMBOL64_, Name);
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL64_) - 1) || !tt_probe_peek_copy(&snap, s, hdr_sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return false;
    }
    if (snap.SizeOfStruct < sizeof(IMAGEHLP_SYMBOL64_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    DWORD maxn = snap.MaxNameLength;
    size_t ncopy = 0;
    if (maxn) {
        size_t want = name.size() < (size_t)(maxn - 1) ? name.size() : (size_t)(maxn - 1);
        if (!tt_mem_writable(s->Name, want + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        ncopy = want;
    }
    snap.Address = addr; snap.Size = sz; snap.Flags = fl;
    if (!tt_probe_poke_copy(s, &snap, hdr_sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    if (maxn) {
        if (ncopy && !tt_probe_poke_copy(s->Name, name.data(), ncopy)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        char nul = 0;
        if (!tt_probe_poke_copy(s->Name + ncopy, &nul, 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    }
    return true;
}
}
static WINAPI BOOL tt_SymGetSymFromAddr64(HANDLE process, DWORD64 addr, DWORD64 *disp, IMAGEHLP_SYMBOL64_ *s)
{
    if (disp && !tt_mem_writable(disp, sizeof(*disp))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL64_) - 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string name; DWORD64 start = 0, base = 0; DWORD sz = 0, fl = 0x200;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        const sym *hit = nullptr;
        if (!lookup(p, addr, &name, &start, &base, nullptr, &hit)) return FALSE;
        if (hit) { sz = hit->size; fl = hit->flags; }
    }
    if (!fill_sym64(s, name, start, sz, fl)) return FALSE;
    if (disp) {
        DWORD64 dval = addr - start;
        if (!tt_probe_poke_copy(disp, &dval, sizeof dval)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    }
    return TRUE;
}
/* The 32-bit form (both arches export it): a DWORD address and IMAGEHLP_SYMBOL (DWORD Address). Its own entry,
 * not an alias of the 64 form: i386 callers push 16 argument bytes, not 20 (seen missing in a real game, topic 231). */
namespace {
struct IMAGEHLP_SYMBOL_ { DWORD SizeOfStruct, Address, Size, Flags, MaxNameLength; char Name[1]; };
static_assert(sizeof(IMAGEHLP_SYMBOL_) == 24, "IMAGEHLP_SYMBOL");
bool fill_sym32(IMAGEHLP_SYMBOL_ *s, const std::string &name, DWORD64 addr, DWORD sz = 0, DWORD fl = 0x200)
{
    IMAGEHLP_SYMBOL_ snap{};
    constexpr size_t hdr_sz = offsetof(IMAGEHLP_SYMBOL_, Name);
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL_) - 1) || !tt_probe_peek_copy(&snap, s, hdr_sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return false;
    }
    if (snap.SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    DWORD maxn = snap.MaxNameLength;
    size_t ncopy = 0;
    if (maxn) {
        size_t want = name.size() < (size_t)(maxn - 1) ? name.size() : (size_t)(maxn - 1);
        if (!tt_mem_writable(s->Name, want + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        ncopy = want;
    }
    snap.Address = (DWORD)addr; snap.Size = sz; snap.Flags = fl;
    if (!tt_probe_poke_copy(s, &snap, hdr_sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    if (maxn) {
        if (ncopy && !tt_probe_poke_copy(s->Name, name.data(), ncopy)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
        char nul = 0;
        if (!tt_probe_poke_copy(s->Name + ncopy, &nul, 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    }
    return true;
}
bool sym_step(HANDLE process, DWORD64 cur_addr, bool next, std::string *name, DWORD64 *out_addr)
{
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return false;
    module_info *m = module_at(p, cur_addr);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return false; }
    load_symbols(p, *m);
    if (m->syms.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return false; }
    if (next) {
        auto it = std::upper_bound(m->syms.begin(), m->syms.end(), cur_addr, [](DWORD64 a, const sym &s) { return a < s.addr; });
        if (it == m->syms.end()) { tt_set_last_error(ERROR_NOT_FOUND_); return false; }
        *name = sym_display_name(*it, *m, p->options); *out_addr = it->addr;
        return true;
    } else {
        auto it = std::lower_bound(m->syms.begin(), m->syms.end(), cur_addr, [](const sym &s, DWORD64 a) { return s.addr < a; });
        if (it == m->syms.begin()) { tt_set_last_error(ERROR_NOT_FOUND_); return false; }
        --it;
        *name = sym_display_name(*it, *m, p->options); *out_addr = it->addr;
        return true;
    }
}
}
static WINAPI BOOL tt_SymGetSymFromAddr(HANDLE process, DWORD addr, DWORD *disp, IMAGEHLP_SYMBOL_ *s)
{
    if (disp && !tt_mem_writable(disp, sizeof(*disp))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL_) - 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string name; DWORD64 start = 0, base = 0; DWORD sz = 0, fl = 0x200;
    {
        tt::SysvScopedLock l(sym_lock);
        if (!find_proc(process)) return FALSE;
    }
    IMAGEHLP_SYMBOL_ hdr{};
    if (!tt_probe_peek_copy(&hdr, s, offsetof(IMAGEHLP_SYMBOL_, Name)) || hdr.SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        const sym *hit = nullptr;
        if (!lookup(p, addr, &name, &start, &base, nullptr, &hit)) return FALSE;
        if (hit) { sz = hit->size; fl = hit->flags; }
    }
    if (!fill_sym32(s, name, start, sz, fl)) return FALSE;
    if (disp && !tt_poke(disp, (DWORD)(addr - start))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SymGetSymFromName64(HANDLE process, const char *spec, IMAGEHLP_SYMBOL64_ *s)
{
    if (!process && !spec && !s) return TRUE;
    if (!s || !spec || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL64_) - 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a, b; DWORD sz = 0, fl = 0x200;
    return find_by_name(process, spec, &n, &a, &b, nullptr, &sz, &fl) && fill_sym64(s, n, a, sz, fl);
}
static WINAPI BOOL tt_SymGetSymNext64(HANDLE process, IMAGEHLP_SYMBOL64_ *s)
{
    IMAGEHLP_SYMBOL64_ hdr{};
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL64_) - 1) || !tt_probe_peek_copy(&hdr, s, offsetof(IMAGEHLP_SYMBOL64_, Name))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    { tt::SysvScopedLock l(sym_lock); if (!find_proc(process)) return FALSE; }
    if (hdr.SizeOfStruct < sizeof(IMAGEHLP_SYMBOL64_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, hdr.Address, true, &n, &a) && fill_sym64(s, n, a);
}
static WINAPI BOOL tt_SymGetSymPrev64(HANDLE process, IMAGEHLP_SYMBOL64_ *s)
{
    IMAGEHLP_SYMBOL64_ hdr{};
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL64_) - 1) || !tt_probe_peek_copy(&hdr, s, offsetof(IMAGEHLP_SYMBOL64_, Name))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    { tt::SysvScopedLock l(sym_lock); if (!find_proc(process)) return FALSE; }
    if (hdr.SizeOfStruct < sizeof(IMAGEHLP_SYMBOL64_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, hdr.Address, false, &n, &a) && fill_sym64(s, n, a);
}
static WINAPI BOOL tt_SymGetSymFromName(HANDLE process, const char *spec, IMAGEHLP_SYMBOL_ *s)
{
    if (!process && !spec && !s) return TRUE;
    if (!s || !spec || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL_) - 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a, b; DWORD sz = 0, fl = 0x200;
    return find_by_name(process, spec, &n, &a, &b, nullptr, &sz, &fl) && fill_sym32(s, n, a, sz, fl);
}
static WINAPI BOOL tt_SymGetSymNext(HANDLE process, IMAGEHLP_SYMBOL_ *s)
{
    IMAGEHLP_SYMBOL_ hdr{};
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL_) - 1) || !tt_probe_peek_copy(&hdr, s, offsetof(IMAGEHLP_SYMBOL_, Name))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    { tt::SysvScopedLock l(sym_lock); if (!find_proc(process)) return FALSE; }
    if (hdr.SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, (DWORD64)hdr.Address, true, &n, &a) && fill_sym32(s, n, a);
}
static WINAPI BOOL tt_SymGetSymPrev(HANDLE process, IMAGEHLP_SYMBOL_ *s)
{
    IMAGEHLP_SYMBOL_ hdr{};
    if (!s || !tt_mem_writable(s, sizeof(IMAGEHLP_SYMBOL_) - 1) || !tt_probe_peek_copy(&hdr, s, offsetof(IMAGEHLP_SYMBOL_, Name))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    { tt::SysvScopedLock l(sym_lock); if (!find_proc(process)) return FALSE; }
    if (hdr.SizeOfStruct < sizeof(IMAGEHLP_SYMBOL_) - 1) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string n; DWORD64 a = 0;
    return sym_step(process, (DWORD64)hdr.Address, false, &n, &a) && fill_sym32(s, n, a);
}
template <class C> using enum_sym_cb = BOOL (WINAPI *)(SYMBOL_INFO_T<C> *, ULONG, void *);
template <class C> static BOOL enum_symbols(HANDLE process, DWORD64 base, const C *raw_mask, enum_sym_cb<C> cb, void *ctx)
{
    if (!process && !cb) return TRUE;
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct hit_sym { sym s; uint64_t modbase; ULONG idx; };
    tt::Box<std::vector<hit_sym>> hits_box;   /* uint64_t: the i386 DWORD64 has an alignment attribute */
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        std::string m("*");
        if (raw_mask) {
            if (!read_guest_str_t(raw_mask, m)) {
                tt::SysvScopedLock l(sym_lock);
                if (find_proc(process)) tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
        }
        std::string modpat = "*", fnpat = m;
        size_t bang = m.find('!');
        if (bang != std::string::npos) { modpat = m.substr(0, bang); fnpat = m.substr(bang + 1); }
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        for (auto &mod : p->mods) {
            if (base && mod.base != base) continue;
            if (!base && !wild_match(modpat.c_str(), mod.name.c_str())) continue;
            load_symbols(p, mod);
            for (size_t i = 0; i < mod.syms.size(); i++) {
                std::string dn = sym_display_name(mod.syms[i], mod, p->options);
                if (!wild_match(fnpat.c_str(), dn.c_str())) continue;
                if (!tt::try_vec_grow(hits, hits.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                sym cp{ mod.syms[i].addr, std::move(dn), mod.syms[i].size, mod.syms[i].flags, mod.syms[i].tag };
                hits.push_back({ std::move(cp), mod.base, (ULONG)(i + 1) });
            }
        }
    }
    struct { SYMBOL_INFO_T<C> si; C extra[512]; } buf;
    for (auto &h : hits) {
        buf.si.SizeOfStruct = sizeof(SYMBOL_INFO_T<C>); buf.si.MaxNameLen = 512;
        fill_symbol(&buf.si, h.s.name, h.s.addr, h.modbase, h.idx, h.s.size, h.s.flags, h.s.tag);
        BOOL cont;
        { tt::AppCall app; cont = cb(&buf.si, 0, ctx); }
        if (!cont) break;
    }
    return TRUE;
}
static WINAPI BOOL tt_SymEnumSymbols(HANDLE process, DWORD64 base, const char *mask, enum_sym_cb<char> cb, void *ctx)
{ return enum_symbols<char>(process, base, mask, cb, ctx); }
static WINAPI BOOL tt_SymEnumSymbolsW(HANDLE process, DWORD64 base, const WCHAR *mask, enum_sym_cb<WCHAR> cb, void *ctx)
{ return enum_symbols<WCHAR>(process, base, mask, cb, ctx); }
namespace {
void load_pdb(sym_process *p, module_info &mi);
bool read_pdb_sig_info(const char *unix_path, DWORD *out_sig, DWORD *out_age, uint8_t out_guid[16]);
bool read_pe_sig_info(const char *unix_path, DWORD *out_ts, DWORD *out_imgsz,
                      std::string *out_pdb_name, uint8_t out_pdb_guid[16], DWORD *out_pdb_age, bool *out_has_rsds);
bool paths_match_srcsrv(const std::string &entry, const std::string &query);

struct IMAGEHLP_LINE64_ { DWORD SizeOfStruct; void *Key; DWORD LineNumber; char *FileName; DWORD64 Address; };
struct IMAGEHLP_LINEW64_ { DWORD SizeOfStruct; void *Key; DWORD LineNumber; WCHAR *FileName; DWORD64 Address; };
static_assert(sizeof(IMAGEHLP_LINE64_) == (TT_64 ? 40 : 24), "IMAGEHLP_LINE64");
static_assert(sizeof(IMAGEHLP_LINEW64_) == (TT_64 ? 40 : 24), "IMAGEHLP_LINEW64");
#ifndef __x86_64__
struct IMAGEHLP_LINE_ { DWORD SizeOfStruct; void *Key; DWORD LineNumber; char *FileName; DWORD Address; };
struct IMAGEHLP_LINEW_ { DWORD SizeOfStruct; void *Key; DWORD LineNumber; WCHAR *FileName; DWORD Address; };
static_assert(sizeof(IMAGEHLP_LINE_) == 20, "IMAGEHLP_LINE");
static_assert(sizeof(IMAGEHLP_LINEW_) == 20, "IMAGEHLP_LINEW");
#endif

template <class C> struct SRCCODEINFO_T {
    DWORD SizeOfStruct;
    void *Key;
    DWORD64 ModBase;
    C Obj[261];
    C FileName[261];
    DWORD LineNumber;
    DWORD64 Address;
};
static_assert(sizeof(SRCCODEINFO_T<char>) == (TT_64 ? 560 : 552), "SRCCODEINFO");
static_assert(sizeof(SRCCODEINFO_T<WCHAR>) == (TT_64 ? 1080 : 1072), "SRCCODEINFOW");

char *ensure_line_file_a(module_info &m, const std::string &s)
{
    auto it = m.line_files_guest_a.find(s);
    if (it != m.line_files_guest_a.end()) return static_cast<char *>(it->second.p);
    size_t n = 0;
    if (!tt::checked_add(s.size(), (size_t)1u, &n)) return nullptr;
    char *g = static_cast<char *>(tt_heap_alloc(n, false));
    if (!g) return nullptr;
    if (!tt::try_hash_insert_probe(m.line_files_guest_a, n)) {
        tt_heap_free(g);
        return nullptr;
    }
    memcpy(g, s.c_str(), n);
    m.line_files_guest_a.emplace(s, GuestBuf(g));
    return g;
}
WCHAR *ensure_line_file_w(module_info &m, const std::string &key, const std::basic_string<WCHAR> &w)
{
    auto it = m.line_files_guest_w.find(key);
    if (it != m.line_files_guest_w.end()) return static_cast<WCHAR *>(it->second.p);
    size_t chars = 0, bytes = 0, kn = 0;
    if (!tt::checked_add(w.size(), (size_t)1u, &chars) || !tt::checked_mul(chars, sizeof(WCHAR), &bytes) ||
        !tt::checked_add(key.size(), (size_t)1u, &kn))
        return nullptr;
    WCHAR *g = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!g) return nullptr;
    if (!tt::try_hash_insert_probe(m.line_files_guest_w, kn)) {
        tt_heap_free(g);
        return nullptr;
    }
    memcpy(g, w.c_str(), bytes);
    m.line_files_guest_w.emplace(key, GuestBuf(g));
    return g;
}
bool fill_line_entry(IMAGEHLP_LINE64_ *dst, module_info &m, const line_entry &e, size_t idx)
{
    char *fn = ensure_line_file_a(m, e.file);
    if (!fn) return false;
    dst->Key = (void *)(uintptr_t)(idx + 1);
    dst->LineNumber = e.line_num;
    dst->FileName = fn;
    dst->Address = e.addr;
    return true;
}
bool fill_line_entry(IMAGEHLP_LINEW64_ *dst, module_info &m, const line_entry &e, size_t idx)
{
    WCHAR *fn = ensure_line_file_w(m, e.file, e.file_w);
    if (!fn) return false;
    dst->Key = (void *)(uintptr_t)(idx + 1);
    dst->LineNumber = e.line_num;
    dst->FileName = fn;
    dst->Address = e.addr;
    return true;
}
#ifndef __x86_64__
bool fill_line_entry(IMAGEHLP_LINE_ *dst, module_info &m, const line_entry &e, size_t idx)
{
    char *fn = ensure_line_file_a(m, e.file);
    if (!fn) return false;
    dst->Key = (void *)(uintptr_t)(idx + 1);
    dst->LineNumber = e.line_num;
    dst->FileName = fn;
    dst->Address = (DWORD)e.addr;
    return true;
}
bool fill_line_entry(IMAGEHLP_LINEW_ *dst, module_info &m, const line_entry &e, size_t idx)
{
    WCHAR *fn = ensure_line_file_w(m, e.file, e.file_w);
    if (!fn) return false;
    dst->Key = (void *)(uintptr_t)(idx + 1);
    dst->LineNumber = e.line_num;
    dst->FileName = fn;
    dst->Address = (DWORD)e.addr;
    return true;
}
#endif

template <class LineT>
BOOL line_from_addr_t(HANDLE process, DWORD64 addr, DWORD *disp, LineT *line)
{
    DWORD in_sz = 0;
    bool line_ok = line && tt_mem_writable(line, sizeof(*line)) && tt_probe_peek_copy(&in_sz, &line->SizeOfStruct, sizeof(in_sz));
    bool line_ro = line && !line_ok;
    bool disp_ok = !disp || tt_mem_writable(disp, sizeof(*disp));
    LineT out{};
    out.SizeOfStruct = sizeof(out);
    DWORD out_disp = 0;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (line_ro || !disp_ok) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        module_info *m = module_at(p, addr);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        if (m->lines.empty()) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        if (!line_ok || in_sz != sizeof(*line)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        auto it = std::upper_bound(m->lines.begin(), m->lines.end(), addr,
                                   [](DWORD64 a, const line_entry &e) { return a < e.addr; });
        if (it == m->lines.begin()) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        --it;
        size_t idx = (size_t)(it - m->lines.begin());
        if (!fill_line_entry(&out, *m, *it, idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        out_disp = (DWORD)(addr - it->addr);
    }
    if (!tt_probe_poke_copy(line, &out, sizeof(out)) || (disp && !tt_probe_poke_copy(disp, &out_disp, sizeof(out_disp)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

template <class LineT>
BOOL line_from_name_t(HANDLE process, const char *mod_name, const char *file_name, DWORD line_num, LONG *disp, LineT *line)
{
    DWORD in_sz = 0;
    bool line_ok = line && tt_mem_writable(line, sizeof(*line)) && tt_probe_peek_copy(&in_sz, &line->SizeOfStruct, sizeof(in_sz));
    bool disp_ok = !disp || tt_mem_writable(disp, sizeof(*disp));
    std::string file_copy, mod_copy;
    bool file_oom = false, mod_oom = false;
    bool file_ok = file_name && tt_peek_guest_astr(file_name, file_copy, false, &file_oom);
    bool mod_ok = !mod_name || tt_peek_guest_astr(mod_name, mod_copy, false, &mod_oom);
    LineT out{};
    out.SizeOfStruct = sizeof(out);
    LONG out_disp = 0;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (file_oom || mod_oom) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!file_ok || file_copy.empty() || !mod_ok || !line_ok || !disp_ok || in_sz != sizeof(*line)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }

        bool has_mod = !mod_copy.empty();
        bool mod_matched = !has_mod;
        module_info *best_mod = nullptr;
        const line_entry *best = nullptr;
        size_t best_idx = 0;
        DWORD best_delta = UINT32_MAX;
        std::string nq;
        if (!norm_line_path_try(file_copy.c_str(), nq)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        bool query_has_sep = nq.find('\\') != std::string::npos;
        for (auto &m : p->mods) {
            if (has_mod && strcasecmp(m.name.c_str(), mod_copy.c_str()) != 0) continue;
            mod_matched = true;
            load_pdb(p, m);
            if (m.lines.empty()) continue;
            if (ensure_line_file_map(m)) {
                const auto &idx_map = query_has_sep ? m.lines_by_path : m.lines_by_base;
                auto fit = idx_map.find(nq);
                if (fit == idx_map.end()) continue;
                const auto &idxs = fit->second;
                auto lit = std::lower_bound(idxs.begin(), idxs.end(), line_num,
                                            [&](size_t idx, DWORD ln) { return m.lines[idx].line_num < ln; });
                if (lit != idxs.end()) {
                    size_t i = *lit;
                    const line_entry &e = m.lines[i];
                    DWORD d = e.line_num - line_num;
                    if (d < best_delta) { best_delta = d; best_mod = &m; best = &e; best_idx = i; }
                }
            } else {
                for (size_t i = 0; i < m.lines.size(); i++) {
                    const line_entry &e = m.lines[i];
                    if (e.line_num < line_num || !paths_match_srcsrv(e.file, file_copy.c_str())) continue;
                    DWORD d = e.line_num - line_num;
                    if (d < best_delta) { best_delta = d; best_mod = &m; best = &e; best_idx = i; }
                }
            }
            if (best && best_delta == 0) break;
        }
        if (!mod_matched) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        if (!best) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        if (!fill_line_entry(&out, *best_mod, *best, best_idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        out_disp = (LONG)best->line_num - (LONG)line_num;
    }
    if (!tt_probe_poke_copy(line, &out, sizeof(out)) || (disp && !tt_probe_poke_copy(disp, &out_disp, sizeof(out_disp)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

template <class LineT>
BOOL line_step_t(HANDLE process, LineT *line, bool next)
{
    LineT in_line{};
    bool line_ok = line && tt_mem_writable(line, sizeof(*line)) && tt_probe_peek_copy(&in_line, line, sizeof(in_line));
    LineT out{};
    out.SizeOfStruct = sizeof(out);
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!line_ok || in_line.SizeOfStruct != sizeof(*line)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        DWORD64 cur_addr = (DWORD64)in_line.Address;
        module_info *m = module_at(p, cur_addr);
        if (!m) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        load_pdb(p, *m);
        if (m->lines.empty()) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }

        size_t cur_idx = m->lines.size();
        uintptr_t k = (uintptr_t)in_line.Key;
        if (k >= 1 && k <= m->lines.size() &&
            m->lines[k - 1].addr == cur_addr && m->lines[k - 1].line_num == in_line.LineNumber) {
            cur_idx = (size_t)(k - 1);
        } else {
            auto it = std::lower_bound(m->lines.begin(), m->lines.end(), cur_addr,
                                       [](const line_entry &e, DWORD64 a) { return e.addr < a; });
            if (it != m->lines.end() && it->addr == cur_addr) {
                cur_idx = (size_t)(it - m->lines.begin());
            } else if (next) {
                if (it == m->lines.end()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
                if (!fill_line_entry(&out, *m, *it, (size_t)(it - m->lines.begin()))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                goto done;
            } else {
                if (it == m->lines.begin()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
                --it;
                if (!fill_line_entry(&out, *m, *it, (size_t)(it - m->lines.begin()))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                goto done;
            }
        }

        if (next) {
            if (cur_idx + 1 >= m->lines.size()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            if (!fill_line_entry(&out, *m, m->lines[cur_idx + 1], cur_idx + 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        } else {
            if (cur_idx == 0) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            if (!fill_line_entry(&out, *m, m->lines[cur_idx - 1], cur_idx - 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    }
done:
    if (!tt_probe_poke_copy(line, &out, sizeof(out))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

template <class C> using enum_lines_cb_t = BOOL (WINAPI *)(SRCCODEINFO_T<C> *, void *);

template <class C>
BOOL enum_lines_t(HANDLE process, ULONG64 base, const C *raw_obj, const C *raw_file, enum_lines_cb_t<C> cb, void *ctx)
{
    if (!process && !cb) return TRUE;
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct line_hit { DWORD64 modbase; size_t idx; line_entry e; };
    tt::Box<std::vector<line_hit>> hits_box;
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        std::string so, sf;
        if ((raw_obj && !read_guest_str_t(raw_obj, so)) ||
            (raw_file && !read_guest_str_t(raw_file, sf))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        const char *obj_pat = raw_obj ? so.c_str() : nullptr;
        const char *file_pat = raw_file ? sf.c_str() : nullptr;
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        auto push_hit = [&](size_t i) -> bool {
            const line_entry &e = m->lines[i];
            size_t extra = e.obj.size() + e.file.size() + 64u;
            if (!tt::try_vec_grow(hits, hits.size() + 1u) || !tt::try_alloc_probe(extra)) return false;
            hits.push_back({ m->base, i, e });
            return true;
        };
        std::string nq;
        bool use_idx = file_pat && *file_pat && !has_wild_basic(file_pat) &&
                       norm_line_path_try(file_pat, nq) && ensure_line_file_map(*m);
        if (use_idx) {
            const auto &idx_map = (nq.find('\\') != std::string::npos) ? m->lines_by_path : m->lines_by_base;
            if (auto fit = idx_map.find(nq); fit != idx_map.end()) {
                for (size_t i : fit->second) {
                    const line_entry &e = m->lines[i];
                    if (obj_pat && *obj_pat && !wild_match(obj_pat, e.obj.c_str())) continue;
                    if (!push_hit(i)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                }
                std::sort(hits.begin(), hits.end(), [](const auto &a, const auto &b) { return a.idx < b.idx; });
            }
        } else {
            for (size_t i = 0; i < m->lines.size(); i++) {
                const line_entry &e = m->lines[i];
                if (obj_pat && *obj_pat && !wild_match(obj_pat, e.obj.c_str())) continue;
                if (file_pat && *file_pat) {
                    if (!wild_match(file_pat, e.file.c_str()) && !paths_match_srcsrv(e.file, file_pat)) {
                        size_t sep = e.file.find_last_of("\\/");
                        const char *bn = (sep == std::string::npos) ? e.file.c_str() : e.file.c_str() + sep + 1;
                        if (!wild_match(file_pat, bn)) continue;
                    }
                }
                if (!push_hit(i)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
        }
    }
    for (const auto &h : hits) {
        SRCCODEINFO_T<C> sci = {};
        sci.SizeOfStruct = sizeof(sci);
        sci.Key = (void *)(uintptr_t)(h.idx + 1);
        sci.ModBase = h.modbase;
        put(sci.Obj, h.e.obj, 261);
        put(sci.FileName, h.e.file, 261);
        sci.LineNumber = h.e.line_num;
        sci.Address = h.e.addr;
        BOOL cont;
        { tt::AppCall app; cont = cb(&sci, ctx); }
        if (!cont) break;
    }
    return TRUE;
}
} // namespace

template <class LineT>
static bool validate_line_w(LineT *line)
{
    if (!line || !tt_mem_writable(line, sizeof(*line))) { tt_set_last_error(0xC0000005u); return false; }
    if (line->SizeOfStruct != sizeof(*line)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    return true;
}
static WINAPI BOOL tt_SymGetLineFromAddr64(HANDLE process, DWORD64 addr, DWORD *disp, IMAGEHLP_LINE64_ *line)
{ return line_from_addr_t(process, addr, disp, line); }
static WINAPI BOOL tt_SymGetLineFromAddrW64(HANDLE process, DWORD64 addr, DWORD *disp, IMAGEHLP_LINEW64_ *line)
{ if (!validate_line_w(line)) return FALSE; return line_from_addr_t(process, addr, disp, line); }
#ifndef __x86_64__
/* its own entry for the same reason as SymGetSymFromAddr: a DWORD address (16 argument bytes on i386) */
static WINAPI BOOL tt_SymGetLineFromAddr(HANDLE process, DWORD addr, DWORD *disp, IMAGEHLP_LINE_ *line)
{ return line_from_addr_t(process, (DWORD64)addr, disp, line); }
#endif

static WINAPI BOOL tt_SymGetLineFromName64(HANDLE process, const char *mod, const char *file, DWORD ln, LONG *disp, IMAGEHLP_LINE64_ *line)
{
    std::string sm, sf;
    if ((mod && !read_guest_cstr(mod, sm)) || !read_guest_cstr(file, sf)) {
        tt::SysvScopedLock l(sym_lock);
        if (find_proc(process)) tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return line_from_name_t(process, mod ? sm.c_str() : nullptr, sf.c_str(), ln, disp, line);
}
static WINAPI BOOL tt_SymGetLineFromNameW64(HANDLE process, const WCHAR *mod, const WCHAR *file, DWORD ln, LONG *disp, IMAGEHLP_LINEW64_ *line)
{
    if (!validate_line_w(line)) return FALSE;
    std::string sm, sf;
    if ((mod && !read_guest_wstr(mod, sm)) || !read_guest_wstr(file, sf)) {
        tt::SysvScopedLock l(sym_lock);
        if (find_proc(process)) tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return line_from_name_t(process, mod ? sm.c_str() : nullptr, sf.c_str(), ln, disp, line);
}
static WINAPI BOOL tt_SymGetLineNext64(HANDLE process, IMAGEHLP_LINE64_ *line) { return line_step_t(process, line, true); }
static WINAPI BOOL tt_SymGetLineNextW64(HANDLE process, IMAGEHLP_LINEW64_ *line) { if (!validate_line_w(line)) return FALSE; return line_step_t(process, line, true); }
static WINAPI BOOL tt_SymGetLinePrev64(HANDLE process, IMAGEHLP_LINE64_ *line) { return line_step_t(process, line, false); }
static WINAPI BOOL tt_SymGetLinePrevW64(HANDLE process, IMAGEHLP_LINEW64_ *line) { if (!validate_line_w(line)) return FALSE; return line_step_t(process, line, false); }
static WINAPI BOOL tt_SymGetLineFromInlineContext(HANDLE process, DWORD64 addr, ULONG inline_ctx, DWORD64 base, DWORD *disp, IMAGEHLP_LINE64_ *line)
{
    (void)base;
    if (inline_ctx != 0xFFFFFFFFu && ((inline_ctx >> 30) & 3u) == 3u) {
        tt::SysvScopedLock l(sym_lock);
        if (find_proc(process)) tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return line_from_addr_t(process, addr, disp, line);
}
static WINAPI BOOL tt_SymGetLineFromInlineContextW(HANDLE process, DWORD64 addr, ULONG inline_ctx, DWORD64 base, DWORD *disp, IMAGEHLP_LINEW64_ *line)
{
    (void)base;
    if (!validate_line_w(line)) return FALSE;
    if (inline_ctx != 0xFFFFFFFFu && ((inline_ctx >> 30) & 3u) == 3u) {
        tt::SysvScopedLock l(sym_lock);
        if (find_proc(process)) tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return line_from_addr_t(process, addr, disp, line);
}
#ifndef __x86_64__
static WINAPI BOOL tt_SymGetLineFromName(HANDLE process, const char *mod, const char *file, DWORD ln, LONG *disp, IMAGEHLP_LINE_ *line)
{
    std::string sm, sf;
    if ((mod && !read_guest_cstr(mod, sm)) || !read_guest_cstr(file, sf)) {
        tt::SysvScopedLock l(sym_lock);
        if (find_proc(process)) tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return line_from_name_t(process, mod ? sm.c_str() : nullptr, sf.c_str(), ln, disp, line);
}
static WINAPI BOOL tt_SymGetLineNext(HANDLE process, IMAGEHLP_LINE_ *line) { return line_step_t(process, line, true); }
static WINAPI BOOL tt_SymGetLinePrev(HANDLE process, IMAGEHLP_LINE_ *line) { return line_step_t(process, line, false); }
#endif
static WINAPI BOOL tt_SymEnumLines(HANDLE process, ULONG64 base, const char *obj, const char *file, enum_lines_cb_t<char> cb, void *ctx)
{ return enum_lines_t<char>(process, base, obj, file, cb, ctx); }
static WINAPI BOOL tt_SymEnumLinesW(HANDLE process, ULONG64 base, const WCHAR *obj, const WCHAR *file, enum_lines_cb_t<WCHAR> cb, void *ctx)
{ return enum_lines_t<WCHAR>(process, base, obj, file, cb, ctx); }

/* ------------------------------------------------------------------ PDB (MSF 7.00) TPI & srcsrv reader */
namespace {
constexpr DWORD SymTagData_ = 7, SymTagUDT_ = 11, SymTagEnum_ = 12, SymTagFunctionType_ = 13,
    SymTagPointerType_ = 14, SymTagArrayType_ = 15, SymTagBaseType_ = 16;
constexpr DWORD DataIsMember_ = 7, DataIsConstant_ = 9;
constexpr DWORD UdtStruct_ = 0, UdtClass_ = 1, UdtUnion_ = 2;

bool read_u16_le(const uint8_t *b, size_t n, size_t &off, uint16_t &out)
{
    if (off > n || n - off < 2) return false;
    memcpy(&out, b + off, 2);
    off += 2;
    return true;
}
bool read_u32_le(const uint8_t *b, size_t n, size_t &off, uint32_t &out)
{
    if (off > n || n - off < 4) return false;
    memcpy(&out, b + off, 4);
    off += 4;
    return true;
}
bool read_cv_numeric(const uint8_t *b, size_t n, size_t &off, uint64_t &uval, bool &is_signed)
{
    uint16_t lf = 0;
    if (!read_u16_le(b, n, off, lf)) return false;
    is_signed = false;
    if (lf < 0x8000u) { uval = lf; return true; }
    switch (lf) {
    case 0x8000u: { /* LF_CHAR */
        if (off >= n) return false;
        int8_t v = (int8_t)b[off++];
        is_signed = true; uval = (uint64_t)(int64_t)v; return true;
    }
    case 0x8001u: { /* LF_SHORT */
        if (n - off < 2) return false;
        int16_t v = 0; memcpy(&v, b + off, 2); off += 2;
        is_signed = true; uval = (uint64_t)(int64_t)v; return true;
    }
    case 0x8002u: { /* LF_USHORT */
        uint16_t v = 0; if (!read_u16_le(b, n, off, v)) return false;
        uval = v; return true;
    }
    case 0x8003u: { /* LF_LONG */
        if (n - off < 4) return false;
        int32_t v = 0; memcpy(&v, b + off, 4); off += 4;
        is_signed = true; uval = (uint64_t)(int64_t)v; return true;
    }
    case 0x8004u: { /* LF_ULONG */
        uint32_t v = 0; if (!read_u32_le(b, n, off, v)) return false;
        uval = v; return true;
    }
    case 0x8009u: { /* LF_QUADWORD */
        if (n - off < 8) return false;
        int64_t v = 0; memcpy(&v, b + off, 8); off += 8;
        is_signed = true; uval = (uint64_t)v; return true;
    }
    case 0x800Au: { /* LF_UQUADWORD */
        if (n - off < 8) return false;
        uint64_t v = 0; memcpy(&v, b + off, 8); off += 8;
        uval = v; return true;
    }
    default: return false;
    }
}
bool read_cv_cstr(const uint8_t *b, size_t n, size_t &off, std::string &out)
{
    size_t start = off;
    while (off < n && b[off] != 0) off++;
    if (off >= n) return false;
    out.assign((const char *)(b + start), off - start);
    off++;
    return true;
}
void skip_cv_pad(const uint8_t *b, size_t n, size_t &off)
{
    if (off < n && b[off] >= 0xF0u) {
        size_t pad = (size_t)(b[off] & 0x0Fu);
        if (pad > 0 && pad <= n - off) off += pad;
    }
}

bool resolve_primitive_type(ULONG tid, pdb_type &out)
{
    if (tid >= 0x1000u) return false;
    ULONG mode = (tid >> 8) & 0xFu;
    ULONG base = tid & 0xFFu;
    out = pdb_type{};
    out.id = tid;
    if (mode != 0) {
        DWORD64 psz = 0;
        if (mode == 0x4u || mode == 0x5u) psz = 4;
        else if (mode == 0x6u) psz = 8;
        else return false;
        out.tag = SymTagPointerType_;
        out.has_length = true; out.length = psz;
        out.has_type = true; out.type_id = base;
        out.has_is_ref = true; out.is_ref = FALSE;
        return true;
    }
    DWORD bt = 0; DWORD64 len = 0;
    switch (base) {
    case 0x03u: bt = 1  /* btVoid */;    len = 0; break;
    case 0x08u: bt = 31 /* btHresult */; len = 4; break;
    case 0x10u: case 0x70u: bt = 2 /* btChar */; len = 1; break;
    case 0x20u: bt = 7  /* btUInt */;    len = 1; break;
    case 0x71u: bt = 3  /* btWChar */;   len = 2; break;
    case 0x11u: case 0x72u: bt = 6 /* btInt */;  len = 2; break;
    case 0x21u: case 0x73u: bt = 7 /* btUInt */; len = 2; break;
    case 0x12u: bt = 13 /* btLong */;    len = 4; break;
    case 0x22u: bt = 14 /* btULong */;   len = 4; break;
    case 0x74u: bt = 6  /* btInt */;     len = 4; break;
    case 0x75u: bt = 7  /* btUInt */;    len = 4; break;
    case 0x13u: case 0x76u: bt = 6 /* btInt */;  len = 8; break;
    case 0x23u: case 0x77u: bt = 7 /* btUInt */; len = 8; break;
    case 0x40u: bt = 8  /* btFloat */;   len = 4; break;
    case 0x41u: bt = 8  /* btFloat */;   len = 8; break;
    case 0x30u: bt = 10 /* btBool */;    len = 1; break;
    default: return false;
    }
    out.tag = SymTagBaseType_;
    out.has_base_type = true; out.base_type = bt;
    out.has_length = true; out.length = len;
    return true;
}

struct MsfBuf {
    uint8_t *p = nullptr;
    size_t n = 0;
    MsfBuf() = default;
    MsfBuf(MsfBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    MsfBuf &operator=(MsfBuf &&o) noexcept
    {
        if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    MsfBuf(const MsfBuf &) = delete;
    MsfBuf &operator=(const MsfBuf &) = delete;
    ~MsfBuf() { free(p); }
    bool alloc(size_t sz)
    {
        free(p);
        p = sz ? (uint8_t *)malloc(sz) : nullptr;
        n = p ? sz : 0;
        return !sz || p != nullptr;
    }
    void shrink(size_t sz) { if (sz < n) n = sz; }
    uint8_t *data() { return p; }
    const uint8_t *data() const { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    uint8_t operator[](size_t i) const { return p[i]; }
};

bool read_msf_stream_fd(int fd, uint64_t file_sz, uint32_t block_size, uint32_t num_blocks,
                        uint32_t stream_size, const uint8_t *blk_ids_le, size_t blk_cnt, MsfBuf &out)
{
    /* a stream larger than the file would need aliased blocks: a crafted PDB amplifying its size */
    if (stream_size == 0xFFFFFFFFu || stream_size == 0 || (uint64_t)stream_size > file_sz) return false;
    uint64_t need_blks = ((uint64_t)stream_size + (uint64_t)block_size - 1u) / (uint64_t)block_size;
    if (need_blks > blk_cnt || !out.alloc(stream_size)) return false;
    size_t written = 0;
    for (size_t k = 0; k < blk_cnt && written < stream_size; k++) {
        uint32_t blk = 0;
        memcpy(&blk, blk_ids_le + k * 4u, 4u);
        if (blk >= num_blocks) return false;
        uint64_t boff = (uint64_t)blk * (uint64_t)block_size;
        if (boff >= file_sz) return false;
        size_t take = std::min((size_t)block_size, (size_t)stream_size - written);
        if (take > file_sz - boff) return false;
        if (!tt_pread_all(fd, out.data() + written, take, boff)) return false;
        written += take;
    }
    return written == stream_size;
}

void parse_srcsrv_stream(const uint8_t *data, size_t len, module_info &mi)
{
    const char *base = (const char *)data;
    bool in_files = false, in_vars = false;
    size_t pos = 0;
    while (pos < len) {
        const void *nl = memchr(base + pos, '\n', len - pos);
        size_t eol = nl ? (size_t)((const char *)nl - base) : len;
        size_t end = eol;
        if (end > pos && base[end - 1] == '\r') end--;
        size_t lsz = end - pos;
        const char *lp = base + pos;
        pos = (eol < len) ? eol + 1 : len;
        if (!lsz) continue;
        if (lsz >= 7 && !strncasecmp(lp, "SRCSRV:", 7)) {
            std::string line(lp, lsz);
            in_files = (line.find("source files") != std::string::npos || line.find("SOURCE FILES") != std::string::npos);
            in_vars  = (line.find("variables") != std::string::npos || line.find("VARIABLES") != std::string::npos);
            continue;
        }
        if (in_vars) {
            const void *eqp = memchr(lp, '=', lsz);
            if (eqp && (const char *)eqp > lp) {
                size_t eq = (size_t)((const char *)eqp - lp);
                std::string k(lp, eq);
                for (char &c : k) c = (char)toupper((unsigned char)c);
                mi.srcsrv_vars[k] = std::string(lp + eq + 1, lsz - eq - 1);
            }
            continue;
        }
        if (!in_files) continue;
        const void *starp = memchr(lp, '*', lsz);
        if (!starp || (const char *)starp == lp) continue;
        size_t star = (size_t)((const char *)starp - lp);
        srcsrv_entry e;
        e.file.assign(lp, star);
        e.token_a.assign(lp, lsz);
        WCHAR *w = tt_u2w(e.token_a.c_str(), (int)e.token_a.size());
        if (w) { e.token_w.assign(w); free(w); }
        mi.srcsrv.push_back(std::move(e));
    }
}

void parse_tpi_stream(const uint8_t *tpi_data, size_t tpi_sz, module_info &mi)
{
    if (tpi_sz < 56) return;
    size_t off = 0;
    uint32_t ver = 0, hdr_sz = 0, ti_begin = 0, ti_end = 0, rec_bytes = 0;
    if (!read_u32_le(tpi_data, tpi_sz, off, ver) ||
        !read_u32_le(tpi_data, tpi_sz, off, hdr_sz) ||
        !read_u32_le(tpi_data, tpi_sz, off, ti_begin) ||
        !read_u32_le(tpi_data, tpi_sz, off, ti_end) ||
        !read_u32_le(tpi_data, tpi_sz, off, rec_bytes)) return;
    (void)ver;
    if (hdr_sz < 56 || ti_begin < 0x1000u || ti_end < ti_begin || ti_end > 0xEFFFFFFFu) return;
    size_t rec_end = 0;
    if (__builtin_add_overflow((size_t)hdr_sz, (size_t)rec_bytes, &rec_end) || rec_end > tpi_sz) return;

    struct raw_rec { uint16_t leaf; size_t off, len; };
    struct bitfield_info { uint32_t utype; uint8_t bit_len, bit_pos; };
    std::unordered_map<ULONG, raw_rec> recs;
    std::unordered_map<ULONG, bitfield_info> bitfields;
    std::vector<std::pair<ULONG, ULONG>> pending_fields; /* (parent_ti, fieldlist_ti) */

    size_t p = hdr_sz;
    ULONG cur_ti = ti_begin;
    while (cur_ti < ti_end && p + 4 <= rec_end) {
        uint16_t rlen = 0, leaf = 0;
        memcpy(&rlen, tpi_data + p, 2);
        if (rlen < 2 || (size_t)rlen + 2 > rec_end - p) break;
        memcpy(&leaf, tpi_data + p + 2, 2);
        size_t pay_off = p + 4, pay_len = (size_t)rlen - 2;
        recs[cur_ti] = { leaf, pay_off, pay_len };
        p += (size_t)rlen + 2;
        cur_ti++;
    }
    if (recs.empty()) return;
    mi.has_tpi = true;

    for (auto &kv : recs) {
        ULONG ti = kv.first;
        const raw_rec &r = kv.second;
        const uint8_t *d = tpi_data + r.off;
        size_t n = r.len, o = 0;
        if (r.leaf == 0x1205u /* LF_BITFIELD */) {
            uint32_t ut = 0;
            if (read_u32_le(d, n, o, ut) && o + 2 <= n)
                bitfields[ti] = { ut, d[o], d[o + 1] };
        }
    }

    for (auto &kv : recs) {
        ULONG ti = kv.first;
        const raw_rec &r = kv.second;
        const uint8_t *d = tpi_data + r.off;
        size_t n = r.len, o = 0;
        pdb_type t;
        t.id = ti;
        switch (r.leaf) {
        case 0x1001u: { /* LF_MODIFIER */
            uint32_t mt = 0; uint16_t attr = 0;
            if (!read_u32_le(d, n, o, mt) || !read_u16_le(d, n, o, attr)) break;
            (void)attr;
            t.is_modifier = true;
            t.has_type = true; t.type_id = mt;
            mi.types[ti] = std::move(t);
            break;
        }
        case 0x1002u: { /* LF_POINTER */
            uint32_t rt = 0, attr = 0;
            if (!read_u32_le(d, n, o, rt) || !read_u32_le(d, n, o, attr)) break;
            uint32_t ptype = attr & 0x1Fu;
            uint32_t pmode = (attr >> 5) & 0x7u;
            uint32_t psz = (attr >> 13) & 0x3Fu;
            if (!psz) psz = (ptype == 0x0Cu /* PTR_64 */) ? 8u : 4u;
            t.tag = SymTagPointerType_;
            t.has_type = true; t.type_id = rt;
            t.has_length = true; t.length = psz;
            t.has_is_ref = true; t.is_ref = (pmode == 1u || pmode == 4u) ? TRUE : FALSE;
            mi.types[ti] = std::move(t);
            break;
        }
        case 0x1008u: { /* LF_PROCEDURE */
            uint32_t rt = 0, arglist = 0; uint16_t nparams = 0;
            if (!read_u32_le(d, n, o, rt) || o + 2 > n) break;
            uint8_t cc = d[o]; o += 2;
            if (!read_u16_le(d, n, o, nparams) || !read_u32_le(d, n, o, arglist)) break;
            (void)arglist;
            t.tag = SymTagFunctionType_;
            t.has_type = true; t.type_id = rt;
            t.has_call_conv = true; t.call_conv = cc;
            t.has_count = true; t.count = nparams;
            mi.types[ti] = std::move(t);
            break;
        }
        case 0x1503u: { /* LF_ARRAY */
            uint32_t et = 0, it = 0; uint64_t sz = 0; bool sgn = false; std::string nm;
            if (!read_u32_le(d, n, o, et) || !read_u32_le(d, n, o, it) || !read_cv_numeric(d, n, o, sz, sgn)) break;
            (void)sgn; (void)read_cv_cstr(d, n, o, nm);
            t.tag = SymTagArrayType_;
            t.has_type = true; t.type_id = et;
            t.has_array_idx = true; t.array_idx_type = it;
            t.has_length = true; t.length = sz;
            t.name = std::move(nm);
            mi.types[ti] = std::move(t);
            break;
        }
        case 0x1504u: /* LF_CLASS */
        case 0x1505u: /* LF_STRUCTURE */ {
            uint16_t cnt = 0, props = 0; uint32_t fl = 0, derived = 0, vshape = 0; uint64_t sz = 0; bool sgn = false; std::string nm;
            if (!read_u16_le(d, n, o, cnt) || !read_u16_le(d, n, o, props) ||
                !read_u32_le(d, n, o, fl) || !read_u32_le(d, n, o, derived) || !read_u32_le(d, n, o, vshape) ||
                !read_cv_numeric(d, n, o, sz, sgn) || !read_cv_cstr(d, n, o, nm)) break;
            (void)cnt; (void)derived; (void)vshape; (void)sgn;
            t.tag = SymTagUDT_;
            t.has_udt_kind = true; t.udt_kind = (r.leaf == 0x1504u) ? UdtClass_ : UdtStruct_;
            t.has_length = true; t.length = sz;
            t.is_fwdref = (props & 0x0080u) != 0;
            t.name = std::move(nm);
            if (fl) pending_fields.push_back({ ti, fl });
            if (!t.name.empty()) {
                auto it = mi.types_by_name.find(t.name);
                if (it == mi.types_by_name.end() || (!t.is_fwdref && mi.types[it->second].is_fwdref))
                    mi.types_by_name[t.name] = ti;
            }
            mi.types[ti] = std::move(t);
            break;
        }
        case 0x1506u: { /* LF_UNION */
            uint16_t cnt = 0, props = 0; uint32_t fl = 0; uint64_t sz = 0; bool sgn = false; std::string nm;
            if (!read_u16_le(d, n, o, cnt) || !read_u16_le(d, n, o, props) ||
                !read_u32_le(d, n, o, fl) || !read_cv_numeric(d, n, o, sz, sgn) || !read_cv_cstr(d, n, o, nm)) break;
            (void)cnt; (void)sgn;
            t.tag = SymTagUDT_;
            t.has_udt_kind = true; t.udt_kind = UdtUnion_;
            t.has_length = true; t.length = sz;
            t.is_fwdref = (props & 0x0080u) != 0;
            t.name = std::move(nm);
            if (fl) pending_fields.push_back({ ti, fl });
            if (!t.name.empty()) {
                auto it = mi.types_by_name.find(t.name);
                if (it == mi.types_by_name.end() || (!t.is_fwdref && mi.types[it->second].is_fwdref))
                    mi.types_by_name[t.name] = ti;
            }
            mi.types[ti] = std::move(t);
            break;
        }
        case 0x1507u: { /* LF_ENUM */
            uint16_t cnt = 0, props = 0; uint32_t ut = 0, fl = 0; std::string nm;
            if (!read_u16_le(d, n, o, cnt) || !read_u16_le(d, n, o, props) ||
                !read_u32_le(d, n, o, ut) || !read_u32_le(d, n, o, fl) || !read_cv_cstr(d, n, o, nm)) break;
            (void)cnt;
            t.tag = SymTagEnum_;
            t.has_type = true; t.type_id = ut;
            pdb_type ut_prim;
            if (resolve_primitive_type(ut, ut_prim)) {
                t.has_base_type = ut_prim.has_base_type; t.base_type = ut_prim.base_type;
                t.has_length = ut_prim.has_length; t.length = ut_prim.length;
            }
            t.is_fwdref = (props & 0x0080u) != 0;
            t.name = std::move(nm);
            if (fl) pending_fields.push_back({ ti, fl });
            if (!t.name.empty()) {
                auto it = mi.types_by_name.find(t.name);
                if (it == mi.types_by_name.end() || (!t.is_fwdref && mi.types[it->second].is_fwdref))
                    mi.types_by_name[t.name] = ti;
            }
            mi.types[ti] = std::move(t);
            break;
        }
        default:
            break;
        }
    }

    /* Expand LF_FIELDLIST children into synthetic member/enumerate TypeIds.
     * Guard next_id against wrapping into 32-bit overflow and track visited LF_INDEX IDs against cycles. */
    ULONG next_id = ti_end > 0x100000u ? ti_end : 0x100000u;
    for (auto &pf : pending_fields) {
        if (next_id >= 0xFFFFFFFFu) break;
        ULONG parent_ti = pf.first;
        ULONG cur_fl = pf.second;
        auto pit = mi.types.find(parent_ti);
        if (pit == mi.types.end()) continue;
        ULONG enum_utype = pit->second.has_type ? pit->second.type_id : 0;
        std::unordered_set<ULONG> visited_fl;
        while (cur_fl && visited_fl.insert(cur_fl).second) {
            auto fit = recs.find(cur_fl);
            if (fit == recs.end() || fit->second.leaf != 0x1203u /* LF_FIELDLIST */) break;
            const uint8_t *d = tpi_data + fit->second.off;
            size_t n = fit->second.len, o = 0;
            ULONG next_fl = 0;
            while (o + 2 <= n && next_id < 0xFFFFFFFFu) {
                uint16_t sub = 0;
                if (!read_u16_le(d, n, o, sub)) break;
                if (sub == 0x150Du /* LF_MEMBER */) {
                    uint16_t attr = 0; uint32_t ftype = 0; uint64_t moff = 0; bool sgn = false; std::string mname;
                    if (!read_u16_le(d, n, o, attr) || !read_u32_le(d, n, o, ftype) ||
                        !read_cv_numeric(d, n, o, moff, sgn) || !read_cv_cstr(d, n, o, mname)) break;
                    (void)attr; (void)sgn;
                    pdb_type child;
                    child.id = next_id++;
                    child.tag = SymTagData_;
                    child.name = std::move(mname);
                    child.has_data_kind = true; child.data_kind = DataIsMember_;
                    child.has_offset = true; child.offset = (DWORD)moff;
                    child.has_type = true;
                    auto bfit = bitfields.find(ftype);
                    if (bfit != bitfields.end()) {
                        child.type_id = bfit->second.utype;
                        child.has_length = true; child.length = bfit->second.bit_len;
                        child.has_bitpos = true; child.bit_pos = bfit->second.bit_pos;
                    } else {
                        child.type_id = ftype;
                    }
                    ULONG cid = child.id;
                    mi.types[cid] = std::move(child);
                    mi.types[parent_ti].children.push_back(cid);
                } else if (sub == 0x1502u /* LF_ENUMERATE */) {
                    uint16_t attr = 0; uint64_t val = 0; bool sgn = false; std::string ename;
                    if (!read_u16_le(d, n, o, attr) || !read_cv_numeric(d, n, o, val, sgn) || !read_cv_cstr(d, n, o, ename)) break;
                    (void)attr;
                    pdb_type child;
                    child.id = next_id++;
                    child.tag = SymTagData_;
                    child.name = std::move(ename);
                    child.has_data_kind = true; child.data_kind = DataIsConstant_;
                    child.has_value = true; child.val_signed = sgn; child.value = val;
                    if (enum_utype) { child.has_type = true; child.type_id = enum_utype; }
                    ULONG cid = child.id;
                    mi.types[cid] = std::move(child);
                    mi.types[parent_ti].children.push_back(cid);
                } else if (sub == 0x1404u /* LF_INDEX */) {
                    uint16_t pad = 0; uint32_t idx = 0;
                    if (!read_u16_le(d, n, o, pad) || !read_u32_le(d, n, o, idx)) break;
                    (void)pad;
                    next_fl = idx;
                } else if (sub == 0x1400u /* LF_BCLASS */) {
                    uint16_t attr = 0; uint32_t btype = 0; uint64_t boff = 0; bool sgn = false;
                    if (!read_u16_le(d, n, o, attr) || !read_u32_le(d, n, o, btype) || !read_cv_numeric(d, n, o, boff, sgn)) break;
                    (void)attr; (void)btype; (void)boff; (void)sgn;
                } else if (sub == 0x150Eu /* LF_STMEMBER */) {
                    uint16_t attr = 0; uint32_t ftype = 0; std::string sname;
                    if (!read_u16_le(d, n, o, attr) || !read_u32_le(d, n, o, ftype) || !read_cv_cstr(d, n, o, sname)) break;
                    (void)attr; (void)ftype;
                } else if (sub == 0x1510u /* LF_NESTTYPE */) {
                    uint16_t pad = 0; uint32_t ntype = 0; std::string nname;
                    if (!read_u16_le(d, n, o, pad) || !read_u32_le(d, n, o, ntype) || !read_cv_cstr(d, n, o, nname)) break;
                    (void)pad; (void)ntype;
                } else {
                    break;
                }
                skip_cv_pad(d, n, o);
            }
            cur_fl = next_fl;
        }
    }

    /* Bounded helper to resolve type length across LF_MODIFIER / type_id chains */
    auto resolve_len = [&](ULONG tid, DWORD64 *out_len) -> bool {
        ULONG seen_ids[8];
        int nseen = 0;
        for (int hop = 0; hop < 8; hop++) {
            for (int k = 0; k < nseen; k++) if (seen_ids[k] == tid) return false;
            seen_ids[nseen++] = tid;
            pdb_type prim;
            auto it = mi.types.find(tid);
            const pdb_type *cur = (it != mi.types.end()) ? &it->second : (resolve_primitive_type(tid, prim) ? &prim : nullptr);
            if (!cur) return false;
            if (cur->has_length) { *out_len = cur->length; return true; }
            if (!cur->has_type) return false;
            tid = cur->type_id;
        }
        return false;
    };

    /* Compute array element counts where element length is known */
    for (auto &kv : mi.types) {
        pdb_type &t = kv.second;
        if (t.tag == SymTagArrayType_ && t.has_type && t.has_length && !t.has_count) {
            DWORD64 elen = 0;
            if (resolve_len(t.type_id, &elen) && elen > 0) { t.has_count = true; t.count = (DWORD)(t.length / elen); }
        }
    }
}

struct ScopedRegFd {
    int fd = -1;
    uint64_t size = 0;
    ScopedRegFd() = default;
    ScopedRegFd(const ScopedRegFd &) = delete;
    ScopedRegFd &operator=(const ScopedRegFd &) = delete;
    ~ScopedRegFd() { if (fd >= 0) close(fd); }
    bool open(const char *unix_path, bool nofollow, uint64_t min_sz) {
        struct stat st{};
        int f = tt_open_regular_ro(unix_path, &st, nofollow);
        if (f < 0) return false;
        if (st.st_size < 0 || (uint64_t)st.st_size < min_sz) { close(f); return false; }
        fd = f;
        size = (uint64_t)st.st_size;
        return true;
    }
};

bool parse_pdb_file(const char *unix_path, module_info &mi, HANDLE proc_handle)
{
    ScopedRegFd f;
    if (!f.open(unix_path, false, 56u)) return false;
    uint8_t super[56];
    if (!tt_pread_all(f.fd, super, sizeof super, 0)) return false;
    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    bool ok = false;
    do {
        if (memcmp(super, magic, 32) != 0) break;
        size_t o = 32;
        uint32_t block_size = 0, fpm = 0, num_blocks = 0, dir_bytes = 0, unk = 0, blk_map = 0;
        if (!read_u32_le(super, sizeof super, o, block_size) || !read_u32_le(super, sizeof super, o, fpm) ||
            !read_u32_le(super, sizeof super, o, num_blocks) || !read_u32_le(super, sizeof super, o, dir_bytes) ||
            !read_u32_le(super, sizeof super, o, unk) || !read_u32_le(super, sizeof super, o, blk_map)) break;
        (void)fpm; (void)unk;
        if (block_size < 512 || block_size > 65536 || (block_size & (block_size - 1)) != 0) break;
        uint64_t total_bytes = (uint64_t)num_blocks * (uint64_t)block_size;
        if (total_bytes > f.size) break;
        if (!dir_bytes || (uint64_t)dir_bytes > f.size || blk_map >= num_blocks) break;
        uint64_t dir_blks64 = ((uint64_t)dir_bytes + (uint64_t)block_size - 1u) / (uint64_t)block_size;
        if (dir_blks64 > block_size / 4u) break;
        size_t dir_blks = (size_t)dir_blks64;
        uint64_t bm_off = (uint64_t)blk_map * (uint64_t)block_size;
        if (bm_off > f.size || dir_blks * 4u > f.size - bm_off) break;
        MsfBuf dir_blk_raw;
        if (!dir_blk_raw.alloc(dir_blks * 4u) || !tt_pread_all(f.fd, dir_blk_raw.data(), dir_blks * 4u, bm_off)) break;
        MsfBuf dir;
        if (!read_msf_stream_fd(f.fd, f.size, block_size, num_blocks, dir_bytes, dir_blk_raw.data(), dir_blks, dir)) break;

        size_t doff = 0;
        uint32_t nstreams = 0;
        if (!read_u32_le(dir.data(), dir.size(), doff, nstreams) || nstreams > (dir.size() - doff) / 4u) break;
        const uint8_t *ssizes_raw = dir.data() + doff;
        doff += (size_t)nstreams * 4u;
        auto stream_size_at = [&](uint32_t idx) -> uint32_t {
            uint32_t v = 0;
            memcpy(&v, ssizes_raw + (size_t)idx * 4u, 4u);
            return v;
        };
        std::unique_ptr<size_t[], decltype(&free)> sblk_off((size_t *)malloc((size_t)nstreams * sizeof(size_t)), free);
        std::unique_ptr<size_t[], decltype(&free)> sblk_cnt((size_t *)malloc((size_t)nstreams * sizeof(size_t)), free);
        if (nstreams && (!sblk_off || !sblk_cnt)) break;
        bool sz_ok = true;
        for (uint32_t i = 0; i < nstreams; i++) {
            sblk_off[i] = 0; sblk_cnt[i] = 0;
            uint32_t ssz = stream_size_at(i);
            if (ssz == 0xFFFFFFFFu || ssz == 0) continue;
            uint64_t nb64 = ((uint64_t)ssz + (uint64_t)block_size - 1u) / (uint64_t)block_size;
            if (nb64 > (uint64_t)((dir.size() - doff) / 4u)) { sz_ok = false; break; }
            sblk_off[i] = doff;
            sblk_cnt[i] = (size_t)nb64;
            doff += (size_t)nb64 * 4u;
        }
        if (!sz_ok) break;
        auto read_stream = [&](uint32_t sid, MsfBuf &out) -> bool {
            return sid < nstreams && read_msf_stream_fd(f.fd, f.size, block_size, num_blocks, stream_size_at(sid),
                                                        dir.data() + sblk_off[sid], sblk_cnt[sid], out);
        };

        /* Stream 1: PDB info stream -> named streams ("srcsrv", "/names") */
        uint32_t srcsrv_stream = 0xFFFFFFFFu;
        uint32_t names_stream = 0xFFFFFFFFu;
        bool s1_has_map = false;
        if (nstreams > 1) {
            MsfBuf s1;
            if (read_stream(1u, s1) && s1.size() >= 32) {
                s1_has_map = true;
                size_t p1 = 28;
                uint32_t names_sz = 0;
                if (read_u32_le(s1.data(), s1.size(), p1, names_sz) && names_sz <= s1.size() - p1) {
                    const uint8_t *names = s1.data() + p1;
                    p1 += names_sz;
                    uint32_t hsz = 0, hcap = 0, pwords = 0, dwords = 0;
                    if (read_u32_le(s1.data(), s1.size(), p1, hsz) && read_u32_le(s1.data(), s1.size(), p1, hcap) &&
                        read_u32_le(s1.data(), s1.size(), p1, pwords) && pwords <= (s1.size() - p1) / 4) {
                        uint32_t present_cnt = 0;
                        for (uint32_t w = 0; w < pwords; w++) {
                            uint32_t bits = 0; memcpy(&bits, s1.data() + p1 + (size_t)w * 4, 4);
                            present_cnt += (uint32_t)__builtin_popcount(bits);
                        }
                        p1 += (size_t)pwords * 4;
                        if (read_u32_le(s1.data(), s1.size(), p1, dwords) && dwords <= (s1.size() - p1) / 4) {
                            p1 += (size_t)dwords * 4;
                            uint32_t nent = std::min(present_cnt, hsz);
                            for (uint32_t e = 0; e < nent; e++) {
                                uint32_t koff = 0, vsid = 0;
                                if (!read_u32_le(s1.data(), s1.size(), p1, koff) || !read_u32_le(s1.data(), s1.size(), p1, vsid)) break;
                                if (koff < names_sz && vsid < nstreams) {
                                    size_t max_len = names_sz - koff;
                                    const void *nul = memchr(names + koff, 0, max_len);
                                    if (nul) {
                                        const char *nm = (const char *)(names + koff);
                                        if (!strcasecmp(nm, "srcsrv") && srcsrv_stream == 0xFFFFFFFFu) {   /* first entry only (crafted repeats) */
                                            srcsrv_stream = vsid;
                                            MsfBuf ss;
                                            if (read_stream(vsid, ss))
                                                parse_srcsrv_stream(ss.data(), ss.size(), mi);
                                        } else if (!strcasecmp(nm, "/names")) {
                                            names_stream = vsid;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        /* Stream 2: TPI stream */
        bool s2_valid_tpi = false;
        if (nstreams > 2) {
            MsfBuf s2;
            if (read_stream(2u, s2)) {
                if (s2.size() >= 56) {
                    size_t toff = 0;
                    uint32_t tver = 0, thdr = 0, tib = 0, tie = 0, trec = 0;
                    size_t tend = 0;
                    if (read_u32_le(s2.data(), s2.size(), toff, tver) &&
                        read_u32_le(s2.data(), s2.size(), toff, thdr) &&
                        read_u32_le(s2.data(), s2.size(), toff, tib) &&
                        read_u32_le(s2.data(), s2.size(), toff, tie) &&
                        read_u32_le(s2.data(), s2.size(), toff, trec) &&
                        tver == 20040203u && thdr >= 56u && tib >= 0x1000u &&
                        tie >= tib && tie <= 0xEFFFFFFFu &&
                        !__builtin_add_overflow((size_t)thdr, (size_t)trec, &tend) && tend <= s2.size())
                        s2_valid_tpi = true;
                }
                parse_tpi_stream(s2.data(), s2.size(), mi);
            }
        }

        /* Stream 3: DBI stream -> module C13 line tables (DEBUG_S_LINES / DEBUG_S_FILECHKSMS) */
        if (nstreams > 3 && srcsrv_stream != 3 && names_stream != 3) {
            MsfBuf s3;
            if (read_stream(3u, s3) && s3.size() >= 64) {
                uint32_t dbi_sig = 0;
                memcpy(&dbi_sig, s3.data(), 4);
                if (dbi_sig == 0xFFFFFFFFu) {
                    /* Load /names string table if available */
                    MsfBuf strtab;
                    const uint8_t *names_buf = nullptr;
                    size_t names_len = 0;
                    if (names_stream < nstreams) {
                        if (read_stream(names_stream, strtab) && strtab.size() >= 12) {
                            uint32_t nsig = 0, nver = 0, nbytes = 0;
                            size_t noff = 0;
                            if (read_u32_le(strtab.data(), strtab.size(), noff, nsig) &&
                                read_u32_le(strtab.data(), strtab.size(), noff, nver) &&
                                read_u32_le(strtab.data(), strtab.size(), noff, nbytes) &&
                                nsig == 0xEFFEEFFEu && nbytes <= strtab.size() - noff) {
                                (void)nver;
                                names_buf = strtab.data() + noff;
                                names_len = nbytes;
                            }
                        }
                    }

                    uint32_t mod_info_sz = 0, sec_contrib_sz = 0, sec_map_sz = 0, src_info_sz = 0;
                    uint32_t type_srv_sz = 0, opt_dbg_sz = 0, ec_sz = 0;
                    memcpy(&mod_info_sz, s3.data() + 24, 4);
                    memcpy(&sec_contrib_sz, s3.data() + 28, 4);
                    memcpy(&sec_map_sz, s3.data() + 32, 4);
                    memcpy(&src_info_sz, s3.data() + 36, 4);
                    memcpy(&type_srv_sz, s3.data() + 40, 4);
                    memcpy(&opt_dbg_sz, s3.data() + 48, 4);
                    memcpy(&ec_sz, s3.data() + 52, 4);

                    /* Optional section headers stream -> section RVAs */
                    std::vector<DWORD> sec_rvas;
                    size_t opt_off = 64;
                    bool opt_ok = !__builtin_add_overflow(opt_off, (size_t)mod_info_sz, &opt_off) &&
                                  !__builtin_add_overflow(opt_off, (size_t)sec_contrib_sz, &opt_off) &&
                                  !__builtin_add_overflow(opt_off, (size_t)sec_map_sz, &opt_off) &&
                                  !__builtin_add_overflow(opt_off, (size_t)src_info_sz, &opt_off) &&
                                  !__builtin_add_overflow(opt_off, (size_t)type_srv_sz, &opt_off) &&
                                  !__builtin_add_overflow(opt_off, (size_t)ec_sz, &opt_off);
                    if (s1_has_map && s2_valid_tpi && opt_ok && opt_dbg_sz >= 8 && opt_off <= s3.size() && s3.size() - opt_off >= 8) {
                        auto parse_omap_stream = [&](uint16_t strm_idx, std::vector<omap_entry> &dst) {
                            if (strm_idx >= nstreams) return;
                            MsfBuf ob;
                            if (!read_stream(strm_idx, ob)) return;
                            size_t cnt = ob.size() / 8u, bytes = 0;
                            if (!cnt || !tt::checked_mul<size_t>(cnt, sizeof(omap_entry), &bytes) || !tt::try_alloc_probe(bytes)) return;
                            dst.resize(cnt);
                            for (size_t oi = 0; oi < cnt; oi++) {
                                dst[oi].rva = tt_rd32_le(ob.data() + oi * 8u);
                                dst[oi].rvaTo = tt_rd32_le(ob.data() + oi * 8u + 4u);
                            }
                        };
                        uint16_t omap_to_stream = 0xFFFFu;
                        memcpy(&omap_to_stream, s3.data() + opt_off + 6, 2);
                        parse_omap_stream(omap_to_stream, mi.omap_to);
                        if (opt_dbg_sz >= 10 && s3.size() - opt_off >= 10) {
                            uint16_t omap_from_stream = 0xFFFFu;
                            memcpy(&omap_from_stream, s3.data() + opt_off + 8, 2);
                            parse_omap_stream(omap_from_stream, mi.omap_from);
                        }
                    }
                    if (opt_ok && opt_dbg_sz >= 12 && opt_off <= s3.size() && s3.size() - opt_off >= 12) {
                        uint16_t sec_stream = 0xFFFFu;
                        memcpy(&sec_stream, s3.data() + opt_off + 10, 2);
                        if (sec_stream < nstreams) {
                            MsfBuf sh;
                            if (read_stream(sec_stream, sh)) {
                                size_t nsec = sh.size() / sizeof(IMAGE_SECTION_HEADER);
                                for (size_t si = 0; si < nsec; si++) {
                                    IMAGE_SECTION_HEADER hdr = {};
                                    memcpy(&hdr, sh.data() + si * sizeof(hdr), sizeof(hdr));
                                    sec_rvas.push_back(hdr.VirtualAddress);
                                }
                            }
                        }
                    }
                    if (sec_rvas.empty() && !mi.builtin && mi.base) {
                        const bool self_proc = is_self(proc_handle);
                        const bool real_remote = !self_proc && API("kernel32", "GetProcessId", DWORD (WINAPI *)(HANDLE))(proc_handle) != 0;
                        if (real_remote) {
                            std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[4096]);
                            tt_pe_view pev{};
                            SIZE_T got = 0;
                            DWORD saved_err = tt_get_last_error();
                            BOOL rok = hdr && mi.base <= (DWORD64)UINTPTR_MAX &&
                                tt_vm_read(proc_handle, (const void *)(uintptr_t)mi.base, hdr.get(), 4096, &got, false) &&
                                got >= 1024;
                            tt_set_last_error(saved_err);
                            if (rok && tt_pe_parse(hdr.get(), got, &pev, true)) {
                                for (uint16_t si = 0; si < pev.num_sections; si++) {
                                    IMAGE_SECTION_HEADER sh = {};
                                    memcpy(&sh, hdr.get() + pev.sections_off + (size_t)si * sizeof sh, sizeof sh);
                                    sec_rvas.push_back(sh.VirtualAddress);
                                }
                            }
                        } else if (mi.base <= (DWORD64)UINTPTR_MAX) {
                            bool allow_local = self_proc || !tt::with_module_by_addr((void *)(uintptr_t)mi.base, [](tt_module *m) {
                                return m && m->base;
                            });
                            if (allow_local) {
                                std::vector<IMAGE_SECTION_HEADER> secs;
                                if (peek_pe_sections((const void *)(uintptr_t)mi.base, secs, 65535)) {
                                    for (const auto &sh : secs) sec_rvas.push_back(sh.VirtualAddress);
                                }
                            }
                        }
                    }

                    /* symbols: S_PUB32 from the symbol record stream, S_[GL]PROC32[_ID] from the module streams (static
                     * functions are only there); section:offset through the section headers, an unknown section skipped */
                    std::vector<sym> psyms;
                    uint16_t dbi_machine = 0, symrec_stream = 0xFFFFu;
                    memcpy(&dbi_machine, s3.data() + 58, 2);
                    memcpy(&symrec_stream, s3.data() + 20, 2);
                    auto scan_syms = [&](const uint8_t *b, size_t off, size_t end) {
                        while (off + 4 <= end) {
                            uint16_t rlen = 0, kind = 0;
                            memcpy(&rlen, b + off, 2);
                            memcpy(&kind, b + off + 2, 2);
                            if (rlen < 2 || rlen > end - off - 2) break;
                            const uint8_t *r = b + off + 4;
                            size_t rn = rlen - 2u, name_at = 0;
                            off += 2u + rlen;
                            uint32_t soff = 0, size = 0, flags = 0, tag = 0;
                            uint16_t seg = 0;
                            if (kind == 0x110Eu /* S_PUB32 */ && rn > 10) {
                                uint32_t pflags = 0;
                                memcpy(&pflags, r, 4); memcpy(&soff, r + 4, 4); memcpy(&seg, r + 8, 2);
                                name_at = 10; tag = 10 /* SymTagPublicSymbol */;
                                flags = (pflags & 2u /* cvpsfFunction */) ? 0x400000u /* SYMFLAG_PUBLIC_CODE */ : 0;
                            } else if ((kind == 0x110Fu || kind == 0x1110u || kind == 0x1146u || kind == 0x1147u) && rn > 35) {
                                memcpy(&size, r + 12, 4); memcpy(&soff, r + 28, 4); memcpy(&seg, r + 32, 2);
                                name_at = 35; tag = 5 /* SymTagFunction */;
                            } else continue;
                            const uint8_t *nm = r + name_at;
                            const uint8_t *nul = (const uint8_t *)memchr(nm, 0, rn - name_at);
                            if (!nul || nul == nm || !seg || seg > sec_rvas.size()) continue;
                            psyms.push_back({ mi.base + sec_rvas[seg - 1] + soff, std::string((const char *)nm, (size_t)(nul - nm)), size, flags, tag });
                        }
                    };
                    if (symrec_stream < nstreams) {
                        MsfBuf sr;
                        if (read_stream(symrec_stream, sr))
                            scan_syms(sr.data(), 0, sr.size());
                    }

                    size_t mod_end = 0;
                    if (!__builtin_add_overflow((size_t)64, (size_t)mod_info_sz, &mod_end) && mod_end <= s3.size()) {
                        size_t mp = 64;
                        /* a crafted DBI can name one stream (itself one repeated block) from every module record:
                         * parse each stream once, and never copy more than the file holds in total */
                        MsfBuf mod_done;
                        size_t mod_done_bytes = ((size_t)nstreams + 7u) / 8u;
                        if (!mod_done.alloc(mod_done_bytes)) break;
                        memset(mod_done.data(), 0, mod_done.size());
                        uint64_t mod_bytes = 0;
                        while (mp + 64 <= mod_end) {   /* each record moves mp on by at least 66 bytes */
                            uint16_t mod_stream = 0xFFFFu;
                            uint32_t sym_sz = 0, c11_sz = 0, c13_sz = 0;
                            memcpy(&mod_stream, s3.data() + mp + 34, 2);
                            memcpy(&sym_sz, s3.data() + mp + 36, 4);
                            memcpy(&c11_sz, s3.data() + mp + 40, 4);
                            memcpy(&c13_sz, s3.data() + mp + 44, 4);
                            size_t no = mp + 64;
                            std::string mod_name, obj_name;
                            if (!read_cv_cstr(s3.data(), mod_end, no, mod_name) ||
                                !read_cv_cstr(s3.data(), mod_end, no, obj_name)) break;
                            no = (no + 3u) & ~(size_t)3u;
                            mp = no;

                            if (mod_stream >= nstreams || (!c13_sz && sym_sz <= 4) ||
                                (mod_done.data()[mod_stream >> 3] & (uint8_t)(1u << (mod_stream & 7u)))) continue;
                            mod_done.data()[mod_stream >> 3] |= (uint8_t)(1u << (mod_stream & 7u));
                            uint32_t msz = stream_size_at(mod_stream);
                            if (msz == 0xFFFFFFFFu || (uint64_t)msz > f.size - mod_bytes) continue;
                            MsfBuf ms;
                            if (!read_stream(mod_stream, ms)) continue;
                            if ((mod_bytes += ms.size()) > f.size) break;
                            scan_syms(ms.data(), 4 /* CV_SIGNATURE_C13 */, std::min<size_t>(sym_sz, ms.size()));
                            size_t c13_off = 0, c13_end = 0;
                            if (__builtin_add_overflow((size_t)sym_sz, (size_t)c11_sz, &c13_off) ||
                                __builtin_add_overflow(c13_off, (size_t)c13_sz, &c13_end) ||
                                c13_end > ms.size()) continue;

                            /* Pass 1: collect DEBUG_S_FILECHKSMS (0xF4) mapping offset -> filename */
                            std::unordered_map<uint32_t, std::string> file_map;
                            for (size_t sp = c13_off; sp + 8 <= c13_end;) {
                                uint32_t stype = 0, slen = 0;
                                memcpy(&stype, ms.data() + sp, 4);
                                memcpy(&slen, ms.data() + sp + 4, 4);
                                sp += 8;
                                if (slen > c13_end - sp) break;
                                if (stype == 0xF4u && names_buf) {
                                    size_t fp = 0;
                                    while (fp + 6 <= slen) {
                                        uint32_t name_off = 0;
                                        memcpy(&name_off, ms.data() + sp + fp, 4);
                                        uint8_t hash_len = ms[sp + fp + 4];
                                        if (name_off < names_len) {
                                            const void *nul = memchr(names_buf + name_off, 0, names_len - name_off);
                                            if (nul) {
                                                file_map[(uint32_t)fp] = std::string((const char *)(names_buf + name_off),
                                                    (size_t)((const uint8_t *)nul - (names_buf + name_off)));
                                            }
                                        }
                                        size_t step = ((size_t)6 + hash_len + 3u) & ~(size_t)3u;
                                        if (step > slen - fp) break;
                                        fp += step;
                                    }
                                }
                                size_t adv = ((size_t)slen + 3u) & ~(size_t)3u;
                                if (adv > c13_end - sp) break;
                                sp += adv;
                            }

                            /* Pass 2: collect DEBUG_S_LINES (0xF2) */
                            std::string obj_label = !obj_name.empty() ? obj_name : mod_name;
                            for (size_t sp = c13_off; sp + 8 <= c13_end;) {
                                uint32_t stype = 0, slen = 0;
                                memcpy(&stype, ms.data() + sp, 4);
                                memcpy(&slen, ms.data() + sp + 4, 4);
                                sp += 8;
                                if (slen > c13_end - sp) break;
                                if (stype == 0xF2u && slen >= 12) {
                                    uint32_t off_con = 0, len_con = 0;
                                    uint16_t seg_con = 0, lflags = 0;
                                    memcpy(&off_con, ms.data() + sp, 4);
                                    memcpy(&seg_con, ms.data() + sp + 4, 2);
                                    memcpy(&lflags, ms.data() + sp + 6, 2);
                                    memcpy(&len_con, ms.data() + sp + 8, 4);
                                    (void)lflags; (void)len_con;
                                    DWORD64 sec_rva = 0;
                                    if (seg_con >= 1 && (size_t)(seg_con - 1) < sec_rvas.size())
                                        sec_rva = sec_rvas[seg_con - 1];
                                    else if (seg_con >= 1)
                                        sec_rva = (DWORD64)seg_con * 0x1000ULL;

                                    size_t bp = 12;
                                    while (bp + 12 <= slen) {
                                        uint32_t fid = 0, nlines = 0, bsz = 0;
                                        memcpy(&fid, ms.data() + sp + bp, 4);
                                        memcpy(&nlines, ms.data() + sp + bp + 4, 4);
                                        memcpy(&bsz, ms.data() + sp + bp + 8, 4);
                                        if (bsz < 12 || bsz > slen - bp) break;
                                        size_t max_lines_in_blk = (bsz - 12) / 8;
                                        uint32_t take = (uint32_t)std::min<size_t>(nlines, max_lines_in_blk);
                                        auto fit = file_map.find(fid);
                                        std::string fname = (fit != file_map.end()) ? fit->second : std::string();
                                        std::basic_string<WCHAR> fname_w;
                                        if (!fname.empty()) {
                                            WCHAR *wf = tt_u2w(fname.c_str(), (int)fname.size());
                                            if (wf) { fname_w.assign(wf); free(wf); }
                                        }
                                        for (uint32_t li = 0; li < take; li++) {
                                            uint32_t loff = 0, lval = 0;
                                            memcpy(&loff, ms.data() + sp + bp + 12 + (size_t)li * 8, 4);
                                            memcpy(&lval, ms.data() + sp + bp + 12 + (size_t)li * 8 + 4, 4);
                                            DWORD line_num = lval & 0x00FFFFFFu;
                                            if (!line_num || line_num == 0xFEEFEEu) continue;
                                            line_entry le;
                                            le.addr = mi.base + sec_rva + (DWORD64)off_con + (DWORD64)loff;
                                            le.line_num = line_num;
                                            le.file = fname;
                                            le.obj = obj_label;
                                            le.file_w = fname_w;
                                            mi.lines.push_back(std::move(le));
                                        }
                                        bp += bsz;
                                    }
                                }
                                size_t adv = ((size_t)slen + 3u) & ~(size_t)3u;
                                if (adv > c13_end - sp) break;
                                sp += adv;
                            }
                        }
                        std::sort(mi.lines.begin(), mi.lines.end(), [](const line_entry &a, const line_entry &b) {
                            return a.addr != b.addr ? a.addr < b.addr : a.line_num < b.line_num;
                        });
                        mi.line_file_map_valid = false;
                        mi.lines_by_path.clear();
                        mi.lines_by_base.clear();
                    }
                    /* a function hides the public at its address (Windows names the function) */
                    std::sort(psyms.begin(), psyms.end(), [](const sym &a, const sym &b) { return a.addr != b.addr ? a.addr < b.addr : a.tag < b.tag; });
                    size_t w = 0;
                    for (size_t r = 0; r < psyms.size(); r++) {
                        if (psyms[r].tag == 10 && w && psyms[w - 1].addr == psyms[r].addr && psyms[w - 1].tag == 5) continue;
                        if (w != r) psyms[w] = std::move(psyms[r]);
                        w++;
                    }
                    psyms.resize(w);
                    if (!psyms.empty() && !mi.loaded_syms) { mi.syms = std::move(psyms); mi.loaded_syms = true; mi.pdb_x86 = dbi_machine == 0x14Cu; invalidate_sym_name_map(mi); }
                }
            }
        }
        ok = true;
    } while (0);
    return ok;
}

bool ends_with_pdb(const std::string &s)
{
    return s.size() >= 4 && !strcasecmp(s.c_str() + s.size() - 4, ".pdb");
}
std::string dir_of_path(const std::string &s)
{
    size_t pos = s.find_last_of("\\/");
    return pos == std::string::npos ? std::string() : s.substr(0, pos);
}
std::string file_of_path(const std::string &s)
{
    size_t pos = s.find_last_of("\\/");
    return pos == std::string::npos ? s : s.substr(pos + 1);
}

template <class ReadFn>
static bool stream_cstr_bounded(ReadFn &&read_at, uint64_t off, uint64_t max_n, std::string &out)
{
    std::string().swap(out);
    tt::TryBuf tb;
    char chunk[1024];
    uint64_t pos = 0;
    while (pos < max_n) {
        size_t want = (size_t)std::min<uint64_t>(max_n - pos, sizeof chunk);
        if (!read_at(off + pos, chunk, want)) return false;
        const void *nul = memchr(chunk, 0, want);
        size_t take = nul ? (size_t)((const char *)nul - chunk) : want;
        if (take && !tb.append(chunk, take)) return false;
        if (nul) break;
        pos += want;
    }
    if (tb.size()) {
        size_t need = 0;
        if (tb.size() > out.max_size() || !tt::checked_add(tb.size(), (size_t)1, &need) || !tt::try_alloc_probe(need))
            return false;
        out.assign(tb.data(), tb.size());
    }
    return true;
}

void load_pdb(sym_process *p, module_info &mi)
{
    if (mi.loaded_pdb_syms) return;
    mi.loaded_pdb_syms = true;
    std::vector<std::string> cands;
    if (ends_with_pdb(mi.image)) cands.push_back(mi.image);
    bool has_rsds = false;
    uint8_t rsds_guid[16] = {};
    DWORD rsds_age = 0;
    auto add_rsds_cands = [&](const std::string &rsds) {
        if (rsds.empty()) return;
        if (!(p->options & 0x00000080u /* SYMOPT_IGNORE_CVREC */)) cands.push_back(rsds);
        std::string bname = file_of_path(rsds);
        std::string mdir = dir_of_path(mi.image);
        if (!mdir.empty() && !bname.empty()) cands.push_back(mdir + "\\" + bname);
        char *su = tt_w2u(p->search.c_str(), -1);
        if (su) {
            const char *sp = su;
            while (*sp) {
                const char *semi = strchr(sp, ';');
                std::string sd = semi ? std::string(sp, semi - sp) : std::string(sp);
                if (!sd.empty() && !bname.empty()) cands.push_back(sd + "\\" + bname);
                if (!semi) break;
                sp = semi + 1;
            }
            free(su);
        }
    };

    /* Extract RSDS PDB path from PE debug directory when base is a readable local PE image (fault-safe under sym_lock) */
    const bool self_proc = is_self(p->handle);
    if (self_proc && !mi.builtin && mi.base && mi.base <= (DWORD64)UINTPTR_MAX) {
        const uintptr_t b = (uintptr_t)mi.base;
        uint32_t drva = 0, dsz = 0;
        uintptr_t dd_addr = 0;
        if (peek_pe_dir((const void *)b, 6 /* DEBUG */, &drva, &dsz) &&
            tt::checked_add<uintptr_t>(b, drva, &dd_addr)) {
            DWORD count = dsz / (DWORD)sizeof(IMAGE_DEBUG_DIRECTORY);
            IMAGE_DEBUG_DIRECTORY batch[32];
            bool found_cv = false;
            for (DWORD base_k = 0; base_k < count && !found_cv; ) {
                DWORD n = std::min<DWORD>(count - base_k, 32u);
                size_t ent_off = 0;
                uintptr_t ent_addr = 0;
                if (!tt::checked_mul<size_t>(base_k, sizeof(IMAGE_DEBUG_DIRECTORY), &ent_off) ||
                    !tt::checked_add<uintptr_t>(dd_addr, ent_off, &ent_addr) ||
                    !tt_peek_copy(batch, (const void *)ent_addr, (size_t)n * sizeof(IMAGE_DEBUG_DIRECTORY)))
                    break;
                for (DWORD k = 0; k < n; k++) {
                    const IMAGE_DEBUG_DIRECTORY &dd = batch[k];
                    if (dd.Type == 2 /* CODEVIEW */ && dd.AddressOfRawData && dd.SizeOfData >= 24) {
                        uintptr_t cv_addr = 0, cv_end = 0;
                        uint8_t hdr[24];
                        if (tt::checked_add<uintptr_t>(b, dd.AddressOfRawData, &cv_addr) &&
                            tt::checked_add<uintptr_t>(cv_addr, dd.SizeOfData, &cv_end) &&
                            tt_peek_copy(hdr, (const void *)cv_addr, sizeof hdr) &&
                            memcmp(hdr, "RSDS", 4) == 0) {
                            has_rsds = true;
                            memcpy(rsds_guid, hdr + 4, 16);
                            memcpy(&rsds_age, hdr + 20, 4);
                            std::string cv_path;
                            if (stream_cstr_bounded(
                                    [](uint64_t a, void *dst, size_t len) { return tt_peek_copy(dst, (const void *)(uintptr_t)a, len); },
                                    (uint64_t)(cv_addr + 24), dd.SizeOfData - 24u, cv_path))
                                add_rsds_cands(cv_path);
                            found_cv = true;
                            break;
                        }
                    }
                }
                base_k += n;
            }
        }
    }
    /* not mapped at its base (dump analysers, out-of-process symbolizers): the GUID/age come from the image on disk */
    const std::string &disk_img = mi.loaded_image.empty() ? mi.image : mi.loaded_image;
    if (!has_rsds && !mi.builtin && !disk_img.empty() && !ends_with_pdb(disk_img)) {
        if (char *u = tt_win_to_unix(disk_img.c_str())) {
            std::string rsds;
            read_pe_sig_info(u, nullptr, nullptr, &rsds, rsds_guid, &rsds_age, &has_rsds);
            free(u);
            if (has_rsds) add_rsds_cands(rsds);
        }
    }
    if (!mi.image.empty() && !ends_with_pdb(mi.image)) {
        size_t dot = mi.image.rfind('.');
        size_t sep = mi.image.find_last_of("\\/");
        if (dot != std::string::npos && (sep == std::string::npos || dot > sep))
            cands.push_back(mi.image.substr(0, dot) + ".pdb");
    }

    /* like resolve_module_debug_info: a PDB from another build is used only without RSDS or under SYMOPT_LOAD_ANYTHING */
    bool need_match = has_rsds && !(p->options & 0x00000040u /* SYMOPT_LOAD_ANYTHING */);
    for (const std::string &win_cand : cands) {
        char *u = tt_win_to_unix(win_cand.c_str());
        DWORD cage = 0;
        uint8_t cguid[16];
        bool match = !need_match || (u && read_pdb_sig_info(u, nullptr, &cage, cguid) && !memcmp(cguid, rsds_guid, 16) && cage == rsds_age);
        bool parsed = u && match && parse_pdb_file(u, mi, p->handle);
        free(u);
        if (parsed) {
            mi.pdb_path = win_cand;
            /* the module is loaded now (Windows: SymPdb); a deferred one gets its image/CodeView info as in find_by_name */
            if (mi.deferred) { mi.deferred = false; resolve_module_debug_info(p, mi); }
            if (mi.loaded_pdb.empty()) mi.loaded_pdb = win_cand;
            mi.sym_type = 3 /* SymPdb */;
            return;
        }
    }
}

WCHAR *alloc_dbg_wstr(const std::string &s)
{
    int need = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
    if (need <= 0) return nullptr;
    WCHAR *w = (WCHAR *)tt_LocalAlloc(0 /* LMEM_FIXED */, (SIZE_T)need * sizeof(WCHAR));
    if (!w) return nullptr;
    tt_utf8_to_utf16(s.c_str(), -1, w, need);
    return w;
}

bool paths_match_srcsrv(const std::string &entry, const std::string &query)
{
    auto norm = [](const std::string &s) {
        std::string r; r.reserve(s.size());
        for (char c : s) r.push_back(c == '/' ? '\\' : (char)tolower((unsigned char)c));
        return r;
    };
    std::string ne = norm(entry), nq = norm(query);
    if (ne == nq) return true;
    if (nq.find('\\') == std::string::npos) {
        size_t pos = ne.rfind('\\');
        std::string base = (pos == std::string::npos) ? ne : ne.substr(pos + 1);
        if (base == nq) return true;
    }
    return false;
}

struct TI_FINDCHILDREN_PARAMS_ { ULONG Count, Start, ChildId[1]; };
struct VARIANT_MINI_ { WORD vt, r1, r2, r3; uint64_t val; };
} // namespace

static WINAPI BOOL tt_SymGetTypeFromName(HANDLE process, ULONG64 base, const char *name, SYMBOL_INFO_T<char> *si)
{
    std::string name_copy;
    SYMBOL_INFO_T<char> in_si = {};
    if (!read_guest_cstr(name, name_copy) || name_copy.empty() || !si || !tt_mem_writable(si, sizeof(*si)) ||
        !tt_peek_copy(&in_si, si, offsetof(SYMBOL_INFO_T<char>, Name)) ||
        in_si.SizeOfStruct != sizeof(SYMBOL_INFO_T<char>)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    ULONG max = in_si.MaxNameLen;
    ULONG tid = 0, tsz = 0, ttag = 0;
    ULONG64 mbase = 0;
    std::string tname;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        auto it = m->types_by_name.find(name_copy);
        if (it == m->types_by_name.end()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        const pdb_type &t = m->types[it->second];
        tid = t.id;
        tsz = t.has_length ? (ULONG)t.length : 0;
        mbase = m->base;
        ttag = t.tag;
        tname = t.name;
    }
    std::string ansi_name;
    if (max > 0) {
        tt::UA a(tname.c_str(), tt_file_cp());
        const char *as = a.c_str() ? a.c_str() : "";
        size_t copy = std::min<size_t>(strlen(as), (size_t)(max - 1));
        if (!tt_mem_writable(si->Name, copy + 1)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        ansi_name.assign(as, copy);
    }
    in_si.TypeIndex = tid;
    in_si.Index = tid;
    in_si.Size = tsz;
    in_si.ModBase = mbase;
    in_si.Flags = 0;
    in_si.Value = 0;
    in_si.Address = 0;
    in_si.Register = 0;
    in_si.Scope = 0;
    in_si.Tag = ttag;
    in_si.NameLen = (ULONG)tname.size();
    if (!tt_poke_copy(si, &in_si, offsetof(SYMBOL_INFO_T<char>, Name))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (max > 0) {
        if (!tt_poke_copy(si->Name, ansi_name.c_str(), ansi_name.size() + 1)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SymGetTypeInfo(HANDLE process, DWORD64 mod_base, ULONG type_id, DWORD get_type, void *info)
{
    {
        tt::ScopedLock l(sym_lock);
        if (!find_proc(process)) return FALSE;
    }
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    ULONG fc_count = 0, fc_start = 0;
    if (get_type == 7 /* TI_FINDCHILDREN */) {
        TI_FINDCHILDREN_PARAMS_ fp = {};
        if (!tt_mem_readable(info, 8) || !tt_peek_copy(&fp, info, 8)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        fc_count = fp.Count;
        fc_start = fp.Start;
        size_t fc_bytes = 0;
        if (!tt::checked_mul((size_t)fc_count, sizeof(ULONG), &fc_bytes) ||
            (fc_bytes > 0 && !tt_mem_writable((BYTE *)info + 8, fc_bytes))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    } else {
        size_t out_bytes = 0;
        switch (get_type) {
        case 0: case 3: case 4: case 5: case 6: case 8: case 10:
        case 12: case 13: case 14: case 20: case 24: case 26:
            out_bytes = sizeof(DWORD); break;
        case 1: out_bytes = sizeof(WCHAR *); break;
        case 2: out_bytes = sizeof(DWORD64); break;
        case 11: out_bytes = TT_64 ? 24 : 16; break;
        case 31: out_bytes = sizeof(BOOL); break;
        default: tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE;
        }
        if (!tt_mem_writable(info, out_bytes)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    }
    DWORD out_dw = 0;
    DWORD64 out_u64 = 0;
    WCHAR *out_w = nullptr;
    VARIANT_MINI_ out_var = {};
    BOOL out_bool = FALSE;
    std::vector<ULONG> out_children;
    int out_kind = 0; /* 1=dw, 2=wstr, 3=u64, 4=children, 5=variant, 6=bool */
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, mod_base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        if (!m->has_tpi) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }

        pdb_type prim_storage;
        auto lookup_type = [&](ULONG tid, pdb_type &prim_buf) -> const pdb_type * {
            auto it = m->types.find(tid);
            if (it != m->types.end()) return &it->second;
            return resolve_primitive_type(tid, prim_buf) ? &prim_buf : nullptr;
        };
        const pdb_type *tp = lookup_type(type_id, prim_storage);
        if (!tp) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        /* Unwrap LF_MODIFIER chains (bounded to 8 hops with cycle guard) for non-type-id queries */
        pdb_type mod_prim_storage;
        const pdb_type *eff = tp;
        if (eff->is_modifier) {
            ULONG seen[8]; int nseen = 0;
            for (int hop = 0; hop < 8 && eff && eff->is_modifier && eff->has_type; hop++) {
                bool dup = false;
                for (int k = 0; k < nseen; k++) if (seen[k] == eff->id) { dup = true; break; }
                if (dup) break;
                seen[nseen++] = eff->id;
                const pdb_type *next = lookup_type(eff->type_id, mod_prim_storage);
                if (!next) break;
                eff = next;
            }
        }

        switch (get_type) {
        case 0: /* TI_GET_SYMTAG */
            if (eff->is_modifier) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = eff->tag; out_kind = 1; break;
        case 1: /* TI_GET_SYMNAME */ {
            const std::string &nm = !tp->name.empty() ? tp->name : eff->name;
            if (nm.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_w = alloc_dbg_wstr(nm);
            if (!out_w) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_kind = 2; break;
        }
        case 2: /* TI_GET_LENGTH */ {
            ULONG seen[8]; int nseen = 0;
            pdb_type cur_prim;
            const pdb_type *cur = tp;
            bool got_len = false;
            for (int hop = 0; hop < 8 && cur; hop++) {
                if (cur->has_length) { out_u64 = cur->length; got_len = true; break; }
                if (!cur->has_type) break;
                bool dup = false;
                for (int k = 0; k < nseen; k++) if (seen[k] == cur->id) { dup = true; break; }
                if (dup) break;
                seen[nseen++] = cur->id;
                cur = lookup_type(cur->type_id, cur_prim);
            }
            if (!got_len) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_kind = 3; break;
        }
        case 3: /* TI_GET_TYPE */
        case 4: /* TI_GET_TYPEID */
            if (!tp->has_type) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = tp->type_id; out_kind = 1; break;
        case 5: /* TI_GET_BASETYPE */
            if (!eff->has_base_type) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = eff->base_type; out_kind = 1; break;
        case 6: /* TI_GET_ARRAYINDEXTYPEID */
            if (!eff->has_array_idx) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = eff->array_idx_type; out_kind = 1; break;
        case 7: /* TI_FINDCHILDREN */ {
            size_t avail = fc_start < eff->children.size()
                ? std::min((size_t)fc_count, eff->children.size() - fc_start) : 0;
            if (avail > 0) {
                if (!tt::try_vec_grow(out_children, avail)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                out_children.assign(eff->children.begin() + (ptrdiff_t)fc_start,
                                    eff->children.begin() + (ptrdiff_t)(fc_start + avail));
            }
            out_kind = 4; break;
        }
        case 8: /* TI_GET_DATAKIND */
            if (!tp->has_data_kind) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = tp->data_kind; out_kind = 1; break;
        case 10: /* TI_GET_OFFSET */
            if (!tp->has_offset) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = tp->offset; out_kind = 1; break;
        case 11: /* TI_GET_VALUE */
            if (!tp->has_value) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_var.vt = tp->val_signed ? 20 /* VT_I8 */ : 21 /* VT_UI8 */;
            out_var.val = tp->value;
            out_kind = 5; break;
        case 12: /* TI_GET_COUNT */
            if (eff->has_count) { out_dw = eff->count; out_kind = 1; break; }
            if (eff->tag == SymTagUDT_ || eff->tag == SymTagEnum_) { out_dw = (DWORD)eff->children.size(); out_kind = 1; break; }
            tt_set_last_error(ERROR_NOT_FOUND_);
            return FALSE;
        case 13: /* TI_GET_CHILDRENCOUNT */
            out_dw = (DWORD)eff->children.size(); out_kind = 1; break;
        case 14: /* TI_GET_BITPOSITION */
            if (!tp->has_bitpos) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = tp->bit_pos; out_kind = 1; break;
        case 20: /* TI_GET_SYMINDEX */
            out_dw = tp->id; out_kind = 1; break;
        case 24: /* TI_GET_UDTKIND */
            if (!eff->has_udt_kind) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = eff->udt_kind; out_kind = 1; break;
        case 26: /* TI_GET_CALLING_CONVENTION */
            if (!eff->has_call_conv) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_dw = eff->call_conv; out_kind = 1; break;
        case 31: /* TI_GET_IS_REFERENCE */
            if (!eff->has_is_ref) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            out_bool = eff->is_ref; out_kind = 6; break;
        default:
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    switch (out_kind) {
    case 1:
        if (!tt_poke_copy(info, &out_dw, sizeof out_dw)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        break;
    case 2:
        if (!tt_mem_writable(info, sizeof out_w) || !tt_poke_copy(info, &out_w, sizeof out_w)) {
            tt_LocalFree(out_w);
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        break;
    case 3:
        if (!tt_poke_copy(info, &out_u64, sizeof out_u64)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        break;
    case 4:
        if (fc_count > 0) {
            ULONG *dst = ((TI_FINDCHILDREN_PARAMS_ *)info)->ChildId;
            if (!out_children.empty() && !tt_poke_copy(dst, out_children.data(), out_children.size() * sizeof(ULONG))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
            if (out_children.size() < fc_count &&
                !tt_poke_zero(dst + out_children.size(), ((size_t)fc_count - out_children.size()) * sizeof(ULONG))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
        }
        break;
    case 5: {
        BYTE vbuf[TT_64 ? 24 : 16] = {};
        memcpy(vbuf, &out_var, sizeof out_var);
        if (!tt_poke_copy(info, vbuf, sizeof vbuf)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        break;
    }
    case 6:
        if (!tt_poke_copy(info, &out_bool, sizeof out_bool)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymGetSourceFileToken(HANDLE process, ULONG64 base, const char *src, void **token, DWORD *size)
{
    std::string src_copy;
    if (!src || !read_guest_cstr(src, src_copy) || src_copy.empty() ||
        !token || !size || !tt_mem_writable(token, sizeof(*token)) || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    *token = nullptr; *size = 0;
    void *tok_out = nullptr;
    DWORD sz_out = 0;
    std::string tok_str;
    bool found = false;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        for (const auto &e : m->srcsrv) {
            if (paths_match_srcsrv(e.file, src_copy.c_str())) {
                found = true;
                sz_out = (DWORD)(e.token_a.size() + 1);
                auto it = p->srcsrv_tok_a.find(e.token_a);
                if (it != p->srcsrv_tok_a.end()) tok_out = it->second;
                else tok_str = e.token_a;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    if (!tok_out) {
        void *buf = tt_heap_alloc(sz_out, false);
        if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(buf, tok_str.c_str(), sz_out);
        void *drop = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock l(sym_lock);
            sym_process *p = find_proc(process);
            if (!p) { drop = buf; }
            else {
                auto it = p->srcsrv_tok_a.find(tok_str);
                if (it != p->srcsrv_tok_a.end()) {
                    tok_out = it->second;
                    drop = buf;
                } else if (!tt::try_hash_insert_probe(p->srcsrv_tok_a)) {
                    drop = buf;
                    oom = true;
                } else {
                    auto [ins_it, ins] = p->srcsrv_tok_a.emplace(std::move(tok_str), buf);
                    tok_out = ins_it->second;
                    if (!ins) drop = buf;
                }
            }
        }
        if (drop) tt_heap_free(drop);
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tok_out) return FALSE;
    }
    if (!tt_poke_copy(token, &tok_out, sizeof tok_out) || !tt_poke_copy(size, &sz_out, sizeof sz_out)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymGetSourceFileTokenW(HANDLE process, ULONG64 base, const WCHAR *src, void **token, DWORD *size)
{
    std::string src_copy;
    if (!src || !read_guest_wstr(src, src_copy) || src_copy.empty() ||
        !token || !size || !tt_mem_writable(token, sizeof(*token)) || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    *token = nullptr; *size = 0;
    void *tok_out = nullptr;
    DWORD sz_out = 0;
    std::string tok_key;
    std::basic_string<WCHAR> tok_w;
    bool found = false;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        for (const auto &e : m->srcsrv) {
            if (paths_match_srcsrv(e.file, src_copy.c_str())) {
                found = true;
                sz_out = (DWORD)((e.token_w.size() + 1) * sizeof(WCHAR));
                auto it = p->srcsrv_tok_w.find(e.token_a);
                if (it != p->srcsrv_tok_w.end()) tok_out = it->second;
                else { tok_key = e.token_a; tok_w = e.token_w; }
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    if (!tok_out) {
        void *buf = tt_heap_alloc(sz_out, false);
        if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(buf, tok_w.c_str(), sz_out);
        void *drop = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock l(sym_lock);
            sym_process *p = find_proc(process);
            if (!p) { drop = buf; }
            else {
                auto it = p->srcsrv_tok_w.find(tok_key);
                if (it != p->srcsrv_tok_w.end()) {
                    tok_out = it->second;
                    drop = buf;
                } else if (!tt::try_hash_insert_probe(p->srcsrv_tok_w)) {
                    drop = buf;
                    oom = true;
                } else {
                    auto [ins_it, ins] = p->srcsrv_tok_w.emplace(std::move(tok_key), buf);
                    tok_out = ins_it->second;
                    if (!ins) drop = buf;
                }
            }
        }
        if (drop) tt_heap_free(drop);
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tok_out) return FALSE;
    }
    if (!tt_poke_copy(token, &tok_out, sizeof tok_out) || !tt_poke_copy(size, &sz_out, sizeof sz_out)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

namespace {

constexpr DWORD SSRVOPT_DWORD_    = 0x0002u;
constexpr DWORD SSRVOPT_DWORDPTR_ = 0x0004u;
constexpr DWORD SSRVOPT_GUIDPTR_  = 0x0008u;

bool read_guest_cstr(const char *p, std::string &out)
{
    out.clear();
    std::string raw;
    if (!p || !tt_peek_guest_astr(p, raw)) return false;
    tt::AU u(raw.c_str(), tt_file_cp());
    const char *s = u.c_str();
    if (!s) return false;
    size_t len = strlen(s);
    if (!tt::try_str_reserve(out, len)) return false;
    out.assign(s, len);
    return true;
}

bool read_guest_wstr(const WCHAR *p, std::string &out)
{
    out.clear();
    std::u16string tmp;
    if (!p || !tt_peek_guest_wstr(p, tmp)) return false;
    if (tmp.size() > (size_t)INT_MAX) return false;
    char *u = tt_w2u(reinterpret_cast<const WCHAR *>(tmp.c_str()), (int)tmp.size());
    if (!u) return false;
    size_t len = strlen(u);
    bool ok = tt::try_str_reserve(out, len);
    if (ok) out.assign(u, len);
    free(u);
    return ok;
}

bool write_guest_str_a(char *dst, size_t cap, const std::string &src)
{
    if (!dst || cap == 0) return false;
    tt::UA a(src.c_str(), tt_file_cp());
    const char *s = a.c_str();
    if (!s) return false;
    size_t n = strlen(s);
    if (n + 1 > cap) return false;
    return tt_poke_copy(dst, s, n + 1);
}

bool write_guest_str_w(WCHAR *dst, size_t cap, const std::string &src)
{
    if (!dst || cap == 0) return false;
    int need = tt_utf8_to_utf16(src.c_str(), -1, nullptr, 0);
    if (need <= 0 || (size_t)need > cap) return false;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)need, sizeof(WCHAR), &bytes))
        return false;
    std::vector<WCHAR> tmp;
    if (!tt::try_vec_grow(tmp, (size_t)need)) return false;
    tmp.resize((size_t)need);
    tt_utf8_to_utf16(src.c_str(), -1, tmp.data(), need);
    return tt_poke_copy(dst, tmp.data(), bytes);
}

/* Read MSF 7.00 PDB Stream 1 signature (timestamp), age, and 16-byte GUID */
bool read_pdb_sig_info(const char *unix_path, DWORD *out_sig, DWORD *out_age, uint8_t out_guid[16])
{
    ScopedRegFd f;
    if (!f.open(unix_path, true, 56u)) return false;
    uint8_t super[56];
    if (!tt_pread_all(f.fd, super, sizeof super, 0)) return false;
    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    bool ok = false;
    do {
        if (memcmp(super, magic, 32) != 0) break;
        size_t o = 32;
        uint32_t block_size = 0, fpm = 0, num_blocks = 0, dir_bytes = 0, unk = 0, blk_map = 0;
        if (!read_u32_le(super, sizeof super, o, block_size) || !read_u32_le(super, sizeof super, o, fpm) ||
            !read_u32_le(super, sizeof super, o, num_blocks) || !read_u32_le(super, sizeof super, o, dir_bytes) ||
            !read_u32_le(super, sizeof super, o, unk) || !read_u32_le(super, sizeof super, o, blk_map)) break;
        (void)fpm; (void)unk;
        if (block_size < 512 || block_size > 65536 || (block_size & (block_size - 1)) != 0) break;
        uint64_t total_bytes = (uint64_t)num_blocks * (uint64_t)block_size;
        if (total_bytes > f.size) break;
        if (!dir_bytes || (uint64_t)dir_bytes > f.size || blk_map >= num_blocks) break;
        uint64_t dir_blks64 = ((uint64_t)dir_bytes + (uint64_t)block_size - 1u) / (uint64_t)block_size;
        if (dir_blks64 > block_size / 4u) break;
        size_t dir_blks = (size_t)dir_blks64;
        uint64_t bm_off = (uint64_t)blk_map * (uint64_t)block_size;
        if (bm_off > f.size || dir_blks * 4u > f.size - bm_off) break;
        MsfBuf dir_blk_raw;
        if (!dir_blk_raw.alloc(dir_blks * 4u) || !tt_pread_all(f.fd, dir_blk_raw.data(), dir_blks * 4u, bm_off)) break;
        MsfBuf dir;
        if (!read_msf_stream_fd(f.fd, f.size, block_size, num_blocks, dir_bytes, dir_blk_raw.data(), dir_blks, dir)) break;

        size_t doff = 0;
        uint32_t nstreams = 0;
        if (!read_u32_le(dir.data(), dir.size(), doff, nstreams) || nstreams <= 1 || nstreams > (dir.size() - doff) / 4u) break;
        const uint8_t *ssizes_raw = dir.data() + doff;
        doff += (size_t)nstreams * 4u;
        auto stream_size_at = [&](uint32_t idx) -> uint32_t {
            uint32_t v = 0;
            memcpy(&v, ssizes_raw + (size_t)idx * 4u, 4u);
            return v;
        };
        uint32_t s1_sz = stream_size_at(1u);
        if (s1_sz == 0xFFFFFFFFu || s1_sz < 28) break;
        size_t s1_off = 0, s1_cnt = 0, s3_off = 0, s3_cnt = 0;
        uint32_t max_s = (nstreams > 3) ? 3u : 1u;
        bool sz_ok = true;
        for (uint32_t i = 0; i <= max_s; i++) {
            uint32_t ssz = stream_size_at(i);
            if (ssz == 0xFFFFFFFFu || ssz == 0) continue;
            uint64_t nb64 = ((uint64_t)ssz + (uint64_t)block_size - 1u) / (uint64_t)block_size;
            if (nb64 > (uint64_t)((dir.size() - doff) / 4u)) { sz_ok = false; break; }
            if (i == 1) { s1_off = doff; s1_cnt = (size_t)nb64; }
            else if (i == 3) { s3_off = doff; s3_cnt = (size_t)nb64; }
            doff += (size_t)nb64 * 4u;
        }
        if (!sz_ok || !s1_cnt) break;
        /* Read only block 0 of Stream 1 (first 28 bytes hold ver/sig/age/guid) so arbitrary-size Stream 1 needs 0 heap alloc. */
        uint32_t s1_blk0 = 0;
        memcpy(&s1_blk0, dir.data() + s1_off, 4u);
        if (s1_blk0 >= num_blocks || block_size < 28) break;
        uint64_t s1_b0_off = (uint64_t)s1_blk0 * (uint64_t)block_size;
        uint8_t s1_hdr[28];
        if (s1_b0_off > f.size || f.size - s1_b0_off < 28 || !tt_pread_all(f.fd, s1_hdr, 28, s1_b0_off)) break;
        DWORD sig = 0, age = 0;
        memcpy(&sig, s1_hdr + 4, 4);
        memcpy(&age, s1_hdr + 8, 4);
        /* Read only the 12-byte DBI header from block 0 so >4 MiB AAA PDB DBI streams work without huge allocs. */
        uint32_t s3_sz = (nstreams > 3) ? stream_size_at(3u) : 0u;
        if (nstreams > 3 && s3_cnt > 0 && s3_sz != 0xFFFFFFFFu && s3_sz >= 12 && block_size >= 12) {
            uint32_t s3_blk0 = 0;
            memcpy(&s3_blk0, dir.data() + s3_off, 4u);
            if (s3_blk0 < num_blocks) {
                uint64_t b0_off = (uint64_t)s3_blk0 * (uint64_t)block_size;
                uint8_t dbi_hdr[12];
                if (b0_off <= f.size && f.size - b0_off >= 12 && tt_pread_all(f.fd, dbi_hdr, 12, b0_off)) {
                    uint32_t dbi_sig = 0, dbi_ver = 0, dbi_age = 0;
                    memcpy(&dbi_sig, dbi_hdr, 4);
                    memcpy(&dbi_ver, dbi_hdr + 4, 4);
                    memcpy(&dbi_age, dbi_hdr + 8, 4);
                    if (dbi_sig == 0xFFFFFFFFu && dbi_ver == 19990903u) age = dbi_age;
                }
            }
        }
        if (out_sig) *out_sig = sig;
        if (out_age) *out_age = age;
        if (out_guid) memcpy(out_guid, s1_hdr + 12, 16);
        ok = true;
    } while (0);
    return ok;
}

/* Stream-read PE TimeDateStamp, SizeOfImage, stripped flag, and Debug Directory records via tt_pread_all. */
static bool read_pe_file_debug_info(const char *unix_path, DWORD *out_ts, DWORD *out_imgsz, BOOL *out_stripped,
                                    std::string *out_dbg_name, std::string *out_pdb_name, uint8_t out_pdb_guid[16],
                                    DWORD *out_pdb_sig, DWORD *out_pdb_age, bool *out_has_rsds,
                                    bool *out_has_nb10, bool *out_has_debug_dir, bool sig_only_mode)
{
    if (out_stripped) *out_stripped = FALSE;
    if (out_dbg_name) out_dbg_name->clear();
    if (out_pdb_name) out_pdb_name->clear();
    if (out_pdb_guid) memset(out_pdb_guid, 0, 16);
    if (out_pdb_sig) *out_pdb_sig = 0;
    if (out_pdb_age) *out_pdb_age = 0;
    if (out_has_rsds) *out_has_rsds = false;
    if (out_has_nb10) *out_has_nb10 = false;
    if (out_has_debug_dir) *out_has_debug_dir = false;

    ScopedRegFd f;
    if (!f.open(unix_path, true, 0x80u)) return false;
    uint8_t dos[64];
    if (!tt_pread_all(f.fd, dos, sizeof dos, 0) || dos[0] != 'M' || dos[1] != 'Z') return false;
    uint32_t lfanew = 0;
    memcpy(&lfanew, dos + 0x3C, 4);
    if (lfanew < 0x40 || (uint64_t)lfanew > f.size || f.size - lfanew < 24u + 96u) return false;
    uint8_t pe_hdr[24];
    if (!tt_pread_all(f.fd, pe_hdr, sizeof pe_hdr, lfanew) || memcmp(pe_hdr, "PE\0\0", 4) != 0) return false;
    IMAGE_FILE_HEADER fh = {};
    memcpy(&fh, pe_hdr + 4, sizeof fh);
    uint64_t opt_off = (uint64_t)lfanew + 24u;
    if (fh.SizeOfOptionalHeader < 96 || (uint64_t)fh.SizeOfOptionalHeader > f.size - opt_off) return false;
    std::vector<uint8_t> opt(fh.SizeOfOptionalHeader);
    if (!tt_pread_all(f.fd, opt.data(), opt.size(), opt_off)) return false;
    WORD omagic = 0;
    memcpy(&omagic, opt.data(), 2);
    if (omagic != 0x10Bu && omagic != 0x20Bu) return false;
    DWORD img_sz = 0;
    memcpy(&img_sz, opt.data() + 56, 4);
    if (out_ts) *out_ts = fh.TimeDateStamp;
    if (out_imgsz) *out_imgsz = img_sz;
    BOOL stripped = (fh.Characteristics & 0x0200u /* IMAGE_FILE_DEBUG_STRIPPED */) ? TRUE : FALSE;
    if (out_stripped) *out_stripped = stripped;

    bool want_dbg = out_dbg_name || out_pdb_name || out_pdb_guid || out_pdb_sig ||
                    out_pdb_age || out_has_rsds || out_has_nb10 || out_has_debug_dir;
    if (!want_dbg) return true;

    size_t dd_rel = (omagic == 0x20Bu) ? 112u : 96u;
    if (opt.size() < dd_rel + 7u * sizeof(IMAGE_DATA_DIRECTORY)) return true;
    DWORD n_rva = 0;
    memcpy(&n_rva, opt.data() + dd_rel - 4u, 4);
    if (n_rva <= 6u) return true;
    IMAGE_DATA_DIRECTORY dbg_dir = {};
    memcpy(&dbg_dir, opt.data() + dd_rel + 6u * sizeof(IMAGE_DATA_DIRECTORY), sizeof dbg_dir);
    if (!dbg_dir.VirtualAddress || dbg_dir.Size < sizeof(IMAGE_DEBUG_DIRECTORY)) return true;

    uint64_t sec_off = opt_off + fh.SizeOfOptionalHeader;
    uint64_t sec_bytes = (uint64_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (!fh.NumberOfSections || sec_off > f.size || sec_bytes > f.size - sec_off) return true;
    std::vector<uint8_t> secs((size_t)sec_bytes);
    if (!tt_pread_all(f.fd, secs.data(), secs.size(), sec_off)) return true;

    uint64_t dfo = 0;
    bool mapped = false;
    for (WORD i = 0; i < fh.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER sh = {};
        memcpy(&sh, secs.data() + (size_t)i * sizeof sh, sizeof sh);
        if (dbg_dir.VirtualAddress >= sh.VirtualAddress && dbg_dir.VirtualAddress - sh.VirtualAddress < sh.SizeOfRawData) {
            uint64_t foff = (uint64_t)sh.PointerToRawData + (uint64_t)(dbg_dir.VirtualAddress - sh.VirtualAddress);
            if (foff < f.size) { dfo = foff; mapped = true; }
            break;
        }
    }
    if (!mapped) return true;
    if (!sig_only_mode && dbg_dir.Size > f.size - dfo) return true;
    if (out_has_debug_dir) *out_has_debug_dir = true;

    uint64_t avail_cnt = (f.size - dfo) / sizeof(IMAGE_DEBUG_DIRECTORY);
    DWORD cnt = (DWORD)std::min<uint64_t>(dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY), avail_cnt);
    if (!cnt) return true;

    auto read_fd = [&](uint64_t off, void *dst, size_t len) { return tt_pread_all(f.fd, dst, len, off); };
    IMAGE_DEBUG_DIRECTORY batch[32];
    bool stop = false;
    for (DWORD base_k = 0; base_k < cnt && !stop; ) {
        DWORD n = std::min<DWORD>(cnt - base_k, 32u);
        if (!tt_pread_all(f.fd, batch, (size_t)n * sizeof(IMAGE_DEBUG_DIRECTORY), dfo + (uint64_t)base_k * sizeof(IMAGE_DEBUG_DIRECTORY)))
            return true;
        for (DWORD k = 0; k < n; k++) {
            const IMAGE_DEBUG_DIRECTORY &dd = batch[k];
            if (!dd.PointerToRawData || (uint64_t)dd.PointerToRawData > f.size || (uint64_t)dd.SizeOfData > f.size - dd.PointerToRawData)
                continue;
            if (dd.Type == 2 /* CODEVIEW */ && dd.SizeOfData >= 16) {
                uint8_t hdr[24];
                size_t hlen = dd.SizeOfData >= 24 ? 24u : 16u;
                if (!tt_pread_all(f.fd, hdr, hlen, dd.PointerToRawData)) continue;
                if (dd.SizeOfData >= 24 && memcmp(hdr, "RSDS", 4) == 0) {
                    if (out_pdb_guid) memcpy(out_pdb_guid, hdr + 4, 16);
                    if (out_pdb_age) memcpy(out_pdb_age, hdr + 20, 4);
                    if (out_pdb_name) stream_cstr_bounded(read_fd, (uint64_t)dd.PointerToRawData + 24u, dd.SizeOfData - 24u, *out_pdb_name);
                    if (out_has_rsds) *out_has_rsds = true;
                    if (sig_only_mode) { stop = true; break; }
                } else if (!sig_only_mode && memcmp(hdr, "NB10", 4) == 0) {
                    if (out_has_nb10) *out_has_nb10 = true;
                    if (out_pdb_sig) memcpy(out_pdb_sig, hdr + 8, 4);
                    if (out_pdb_age) memcpy(out_pdb_age, hdr + 12, 4);
                    if (out_pdb_name) stream_cstr_bounded(read_fd, (uint64_t)dd.PointerToRawData + 16u, dd.SizeOfData - 16u, *out_pdb_name);
                }
            } else if (!sig_only_mode && dd.Type == 4 /* MISC */ && stripped && out_dbg_name && out_dbg_name->empty() && dd.SizeOfData > 12) {
                uint8_t mhdr[12];
                if (!tt_pread_all(f.fd, mhdr, sizeof mhdr, dd.PointerToRawData)) continue;
                uint32_t mtype = 0, mlen = 0;
                memcpy(&mtype, mhdr, 4);
                memcpy(&mlen, mhdr + 4, 4);
                uint8_t unicode = mhdr[8];
                if (mtype == 1 && !unicode && mlen <= dd.SizeOfData && mlen > 12)
                    stream_cstr_bounded(read_fd, (uint64_t)dd.PointerToRawData + 12u, mlen - 12u, *out_dbg_name);
            }
        }
        base_k += n;
    }
    return true;
}

/* Read PE TimeDateStamp, SizeOfImage, and optional RSDS CodeView PDB info from a disk image */
bool read_pe_sig_info(const char *unix_path, DWORD *out_ts, DWORD *out_imgsz,
                      std::string *out_pdb_name, uint8_t out_pdb_guid[16], DWORD *out_pdb_age, bool *out_has_rsds)
{
    return read_pe_file_debug_info(unix_path, out_ts, out_imgsz, nullptr, nullptr,
                                   out_pdb_name, out_pdb_guid, nullptr, out_pdb_age,
                                   out_has_rsds, nullptr, nullptr, true);
}

/* Shared helper for FindDebugInfoFile{,Ex,ExW} and FindExecutableImage{,Ex,ExW} */
struct find_file_state {
    std::string fn, sp, base, dir, cand, sf, full_utf8;
    std::vector<std::string> tried;
    std::vector<WCHAR> wtmp, found_w;
};

template <class C>
HANDLE find_file_in_path_open(find_file_state &st,
                              C *out_path, BOOL (WINAPI *cb)(HANDLE, const C *, void *), void *caller_data)
{
    if (st.fn.empty() || !out_path || !tt_mem_writable(out_path, sizeof(C))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return NULL;
    }
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *sp_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    cf_t cf = API("kernel32", "CreateFileW", cf_t);
    gfpn_t gfpn = API("kernel32", "GetFullPathNameW", gfpn_t);
    sp_t sp = API("kernel32", "SearchPathW", sp_t);
    if (!cf) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return NULL; }

    bool fatal_err = false;
    auto try_open = [&](const std::string &cand) -> HANDLE {
        if (cand.empty()) return NULL;
        DWORD r = 0;
        {
            tt::U16 wcand(cand.c_str());
            if (!wcand.c_str()) return NULL;
            if (gfpn) {
                size_t cap = std::max<size_t>(260u, st.wtmp.size());
                if (!tt::try_vec_grow(st.wtmp, cap)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); fatal_err = true; return NULL; }
                st.wtmp.assign(cap, 0);
                r = gfpn(wcand.c_str(), (DWORD)st.wtmp.size(), st.wtmp.data(), nullptr);
                if (r >= st.wtmp.size()) {
                    size_t need = (size_t)r + 1u;
                    if (!tt::try_vec_grow(st.wtmp, need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); fatal_err = true; return NULL; }
                    st.wtmp.assign(need, 0);
                    r = gfpn(wcand.c_str(), (DWORD)st.wtmp.size(), st.wtmp.data(), nullptr);
                    if (r >= st.wtmp.size()) r = 0;
                }
            }
        }
        st.full_utf8.clear();
        if (r) {
            char *u = tt_w2u(st.wtmp.data(), -1);
            if (!u) return NULL;
            st.full_utf8.assign(u);
            free(u);
        } else {
            int need = tt_utf8_to_utf16(cand.c_str(), -1, nullptr, 0);
            if (need <= 0) return NULL;
            if (!tt::try_vec_grow(st.wtmp, (size_t)need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); fatal_err = true; return NULL; }
            st.wtmp.resize((size_t)need);
            tt_utf8_to_utf16(cand.c_str(), -1, st.wtmp.data(), need);
            st.full_utf8 = cand;
        }
        for (const std::string &prev : st.tried)
            if (!strcasecmp(prev.c_str(), st.full_utf8.c_str())) return NULL;

        HANDLE h = cf(st.wtmp.data(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr,
                      3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, NULL);
        if (h == (HANDLE)(LONG_PTR)-1) return NULL;
        tt::Ref hold = tt::handle(h, TT_OBJ_FILE);
        st.tried.push_back(st.full_utf8);

        if (cb) {
            tt_retire_obj_drain();
            tt::UnwindUndo drain_h((void *)nullptr, [](void *) { tt_retire_obj_drain(); }, /*at_end=*/false);
            tt::ObjRetireGuard close_h(hold.get(), h);
            DbgGuestBuf gbuf;
            BOOL accepted = FALSE;
            if constexpr (sizeof(C) == 1) {
                const char *gp = nullptr;
                {
                    tt::UA a(st.full_utf8.c_str(), tt_file_cp());
                    gp = a.c_str() ? gbuf.copy_a(a.c_str()) : nullptr;
                }
                if (gp) { tt::AppCall ac; accepted = cb(h, gp, caller_data); }
            } else {
                const WCHAR *gp = gbuf.copy_w(st.wtmp.data());
                if (gp) { tt::AppCall ac; accepted = cb(h, gp, caller_data); }
            }
            close_h.disarm();
            drain_h.end();
            if (!accepted) {
                if (hold) tt_handle_close_if(h, hold.get());
                return NULL;
            }
        }
        bool wrote = false;
        if constexpr (sizeof(C) == 1) wrote = write_guest_str_a((char *)out_path, 260, st.full_utf8);
        else wrote = write_guest_str_w((WCHAR *)out_path, 260, st.full_utf8);
        if (!wrote) {
            if (hold) tt_handle_close_if(h, hold.get());
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            fatal_err = true;
            return NULL;
        }
        return h;
    };

    st.base = file_of_path(st.fn);
    bool has_dir = (st.fn.size() >= 2 && st.fn[1] == ':') || st.fn.find_first_of("\\/") != std::string::npos;
    DWORD dir_err = 0;
    if (has_dir) {
        if (HANDLE h = try_open(st.fn)) return h;
        if (fatal_err) return NULL;
        dir_err = tt_get_last_error();
    }
    if (!st.sp.empty()) {
        size_t pos = 0;
        while (pos <= st.sp.size()) {
            size_t semi = st.sp.find(';', pos);
            st.dir = (semi == std::string::npos) ? st.sp.substr(pos) : st.sp.substr(pos, semi - pos);
            if (!st.dir.empty()) {
                if (st.dir.back() != '\\' && st.dir.back() != '/') st.dir.push_back('\\');
                st.cand = st.dir;
                st.cand += st.base;
                if (HANDLE h = try_open(st.cand)) return h;
                if (fatal_err) return NULL;
            }
            if (semi == std::string::npos) break;
            pos = semi + 1;
        }
    }
    if (!has_dir) {
        if (HANDLE h = try_open(st.fn)) return h;
        if (fatal_err) return NULL;
    }
    if (sp && !st.base.empty()) {
        DWORD sr = 0;
        {
            tt::U16 wbase(st.base.c_str());
            if (wbase.c_str()) {
                size_t cap = std::max<size_t>(260u, st.found_w.size());
                if (tt::try_vec_grow(st.found_w, cap)) {
                    st.found_w.assign(cap, 0);
                    sr = sp(nullptr, wbase.c_str(), nullptr, (DWORD)st.found_w.size(), st.found_w.data(), nullptr);
                    if (sr >= st.found_w.size()) {
                        size_t need = (size_t)sr + 1u;
                        if (tt::try_vec_grow(st.found_w, need)) {
                            st.found_w.assign(need, 0);
                            sr = sp(nullptr, wbase.c_str(), nullptr, (DWORD)st.found_w.size(), st.found_w.data(), nullptr);
                            if (sr >= st.found_w.size()) sr = 0;
                        } else {
                            sr = 0;
                        }
                    }
                }
            }
        }
        if (sr) {
            char *u = tt_w2u(st.found_w.data(), -1);
            if (u) {
                st.sf.assign(u);
                free(u);
                if (HANDLE h = try_open(st.sf)) return h;
                if (fatal_err) return NULL;
            }
        }
    }
    tt_set_last_error(dir_err == 3 /* ERROR_PATH_NOT_FOUND */ ? 3u : ERROR_FILE_NOT_FOUND_);
    return NULL;
}

/* Symlink- and cycle-safe directory tree traversal for EnumDirTree{,W} and SearchTreeForFile{,W} */
struct dev_ino_hash {
    size_t operator()(const std::pair<uint64_t, uint64_t> &p) const {
        return std::hash<uint64_t>{}(p.first) ^ (std::hash<uint64_t>{}(p.second) * 0x9E3779B97F4A7C15ULL);
    }
};

struct tree_search_state {
    struct Frame { std::string unix_dir, win_dir; bool is_root; };
    std::string root, inp, unix_root, pattern, found_win_path;
    std::unordered_set<std::pair<uint64_t, uint64_t>, dev_ino_hash> visited;
    std::vector<Frame> stack;
    Frame cur{};
    std::vector<std::string> names;
    std::string win_prefix, unix_prefix, uchild, wchild;
    std::string tmp_a;
    std::basic_string<WCHAR> tmp_w;
    bool (*cb)(const std::string &win_path, tree_search_state &st, void *ctx) = nullptr;
    void *cb_ctx = nullptr;
};

bool walk_dir_tree(tree_search_state &st)
{
    st.stack.clear();
    if (!tt::try_vec_grow(st.stack, 1)) return false;
    st.stack.push_back({ st.unix_root, st.root, true });
    while (!st.stack.empty()) {
        st.cur = std::move(st.stack.back());
        st.stack.pop_back();
        struct stat dst;
        if ((st.cur.is_root ? stat(st.cur.unix_dir.c_str(), &dst) : lstat(st.cur.unix_dir.c_str(), &dst)) != 0 || !S_ISDIR(dst.st_mode))
            continue;
        std::pair<uint64_t, uint64_t> key = { (uint64_t)dst.st_dev, (uint64_t)dst.st_ino };
        if (st.visited.find(key) != st.visited.end()) continue;
        if (!tt::try_hash_insert_probe(st.visited)) return false;
        st.visited.insert(key);

        DIR *d = opendir(st.cur.unix_dir.c_str());
        if (!d) continue;
        st.names.clear();
        struct dirent *de;
        while ((de = readdir(d)) != nullptr) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            if (!tt::try_vec_grow(st.names, st.names.size() + 1)) { closedir(d); return false; }
            st.names.emplace_back(de->d_name);
        }
        closedir(d);
        std::sort(st.names.begin(), st.names.end());

        st.win_prefix = st.cur.win_dir;
        if (!st.win_prefix.empty() && st.win_prefix.back() != '\\' && st.win_prefix.back() != '/')
            st.win_prefix.push_back('\\');
        st.unix_prefix = st.cur.unix_dir;
        if (!st.unix_prefix.empty() && st.unix_prefix.back() != '/')
            st.unix_prefix.push_back('/');

        size_t sub_start = st.stack.size();
        for (size_t ni = 0; ni < st.names.size(); ni++) {
            st.uchild = st.unix_prefix + st.names[ni];
            struct stat cst;
            if (lstat(st.uchild.c_str(), &cst) != 0) continue;
            if (S_ISLNK(cst.st_mode)) continue; /* symlink safety */
            st.wchild = st.win_prefix + st.names[ni];
            if (S_ISDIR(cst.st_mode)) {
                if (!tt::try_vec_grow(st.stack, st.stack.size() + 1)) return false;
                st.stack.push_back({ std::move(st.uchild), std::move(st.wchild), false });
            } else if (S_ISREG(cst.st_mode)) {
                if (wild_match(st.pattern.c_str(), st.names[ni].c_str())) {
                    if (!st.cb || st.cb(st.wchild, st, st.cb_ctx)) {
                        st.found_win_path = st.wchild;
                        return true;
                    }
                }
            }
        }
        std::reverse(st.stack.begin() + (ptrdiff_t)sub_start, st.stack.end());
    }
    return false;
}

bool match_file_sig(const char *unix_path, void *id, DWORD two, DWORD flags)
{
    if (!id) return true;
    DWORD mode = flags & (SSRVOPT_DWORD_ | SSRVOPT_DWORDPTR_ | SSRVOPT_GUIDPTR_);
    if (!mode) return true;

    DWORD pdb_sig = 0, pdb_age = 0;
    uint8_t pdb_guid[16] = {};
    if (read_pdb_sig_info(unix_path, &pdb_sig, &pdb_age, pdb_guid)) {
        if (mode & SSRVOPT_GUIDPTR_) {
            uint8_t want_guid[16];
            if (!tt_mem_readable(id, 16) || !tt_peek_copy(want_guid, id, 16)) return false;
            return memcmp(pdb_guid, want_guid, 16) == 0 && (two == 0 || pdb_age == two);
        }
        DWORD want_sig = 0;
        if (mode & SSRVOPT_DWORDPTR_) {
            if (!tt_mem_readable(id, sizeof(DWORD)) || !tt_peek_copy(&want_sig, id, sizeof(DWORD))) return false;
        } else {
            want_sig = (DWORD)(uintptr_t)id;
        }
        return pdb_sig == want_sig && (two == 0 || pdb_age == two);
    }

    DWORD pe_ts = 0, pe_imgsz = 0;
    if (read_pe_sig_info(unix_path, &pe_ts, &pe_imgsz, nullptr, nullptr, nullptr, nullptr)) {
        if (mode & SSRVOPT_GUIDPTR_) return false;
        DWORD want_ts = 0;
        if (mode & SSRVOPT_DWORDPTR_) {
            if (!tt_mem_readable(id, sizeof(DWORD)) || !tt_peek_copy(&want_ts, id, sizeof(DWORD))) return false;
        } else {
            want_ts = (DWORD)(uintptr_t)id;
        }
        return pe_ts == want_ts && (two == 0 || pe_imgsz == two);
    }
    return false;
}

std::string format_pdb_symstore_key(const uint8_t guid[16], DWORD age)
{
    DWORD d1 = 0; WORD d2 = 0, d3 = 0;
    memcpy(&d1, guid, 4);
    memcpy(&d2, guid + 4, 2);
    memcpy(&d3, guid + 6, 2);
    char buf[64];
    snprintf(buf, sizeof(buf), "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X",
             d1, d2, d3, guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15], age);
    return buf;
}

} // namespace

static WINAPI HANDLE tt_FindDebugInfoFileEx(const char *file_name, const char *sym_path, char *debug_file_path,
                                            BOOL (WINAPI *cb)(HANDLE, const char *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!file_name || !debug_file_path || !read_guest_cstr(file_name, st->fn)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return NULL;
    }
    if (st->fn.empty()) return NULL;
    if (sym_path && !read_guest_cstr(sym_path, st->sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return NULL; }
    return find_file_in_path_open<char>(*st, debug_file_path, cb, caller_data);
}
static WINAPI HANDLE tt_FindDebugInfoFileExW(const WCHAR *file_name, const WCHAR *sym_path, WCHAR *debug_file_path,
                                             BOOL (WINAPI *cb)(HANDLE, const WCHAR *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!read_guest_wstr(file_name, st->fn) || st->fn.empty() || !debug_file_path) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return NULL;
    }
    if (sym_path && !read_guest_wstr(sym_path, st->sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return NULL; }
    return find_file_in_path_open<WCHAR>(*st, debug_file_path, cb, caller_data);
}
static WINAPI HANDLE tt_FindDebugInfoFile(const char *file_name, const char *sym_path, char *debug_file_path)
{
    return tt_FindDebugInfoFileEx(file_name, sym_path, debug_file_path, nullptr, nullptr);
}

static WINAPI HANDLE tt_FindExecutableImageEx(const char *file_name, const char *sym_path, char *image_file_path,
                                              BOOL (WINAPI *cb)(HANDLE, const char *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!read_guest_cstr(file_name, st->fn) || st->fn.empty() || !image_file_path) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return NULL;
    }
    if (sym_path && !read_guest_cstr(sym_path, st->sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return NULL; }
    return find_file_in_path_open<char>(*st, image_file_path, cb, caller_data);
}
static WINAPI HANDLE tt_FindExecutableImageExW(const WCHAR *file_name, const WCHAR *sym_path, WCHAR *image_file_path,
                                               BOOL (WINAPI *cb)(HANDLE, const WCHAR *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!read_guest_wstr(file_name, st->fn) || st->fn.empty() || !image_file_path) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return NULL;
    }
    if (sym_path && !read_guest_wstr(sym_path, st->sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return NULL; }
    return find_file_in_path_open<WCHAR>(*st, image_file_path, cb, caller_data);
}
static WINAPI HANDLE tt_FindExecutableImage(const char *file_name, const char *sym_path, char *image_file_path)
{
    return tt_FindExecutableImageEx(file_name, sym_path, image_file_path, nullptr, nullptr);
}

static WINAPI BOOL tt_EnumDirTree(HANDLE process, const char *root_path, const char *input_path, char *output_buf,
                                  BOOL (WINAPI *cb)(const char *, void *), void *cb_data)
{
    (void)process;
    if (cb && !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::Box<tree_search_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tree_search_state &st = *st_box;
    if (!root_path || !input_path || !read_guest_cstr(root_path, st.root) ||
        !read_guest_cstr(input_path, st.inp) ||
        (output_buf && !tt_mem_writable(output_buf, sizeof(char)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (st.root.empty() || st.inp.empty()) { tt_set_last_error(18 /* ERROR_NO_MORE_FILES */); return FALSE; }
    char *uroot = tt_win_to_unix(st.root.c_str());
    if (!uroot) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return FALSE; }
    st.unix_root.assign(uroot);
    free(uroot);
    struct stat rst;
    if (stat(st.unix_root.c_str(), &rst) != 0 || !S_ISDIR(rst.st_mode)) {
        tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */);
        return FALSE;
    }

    struct cb_wrap_a { BOOL (WINAPI *cb)(const char *, void *); void *ctx; } wrap = { cb, cb_data };
    st.pattern = file_of_path(st.inp);
    if (cb) {
        st.cb = [](const std::string &wpath, tree_search_state &s, void *ctx) -> bool {
            cb_wrap_a *w = (cb_wrap_a *)ctx;
            { tt::UA a(wpath.c_str(), tt_file_cp()); s.tmp_a = a.c_str() ? a.c_str() : ""; }
            DbgGuestBuf gbuf;
            const char *gp = gbuf.copy_a(s.tmp_a.c_str());
            if (!gp) return false;
            tt::AppCall app;
            return w->cb(gp, w->ctx) != FALSE;
        };
        st.cb_ctx = &wrap;
    }
    if (!walk_dir_tree(st)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND_);
        return FALSE;
    }
    if (output_buf && !write_guest_str_a(output_buf, 260, st.found_win_path)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EnumDirTreeW(HANDLE process, const WCHAR *root_path, const WCHAR *input_path, WCHAR *output_buf,
                                   BOOL (WINAPI *cb)(const WCHAR *, void *), void *cb_data)
{
    (void)process;
    if (cb && !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::Box<tree_search_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tree_search_state &st = *st_box;
    if (!root_path || !input_path || !read_guest_wstr(root_path, st.root) ||
        !read_guest_wstr(input_path, st.inp) ||
        (output_buf && !tt_mem_writable(output_buf, sizeof(WCHAR)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (st.root.empty() || st.inp.empty()) { tt_set_last_error(18 /* ERROR_NO_MORE_FILES */); return FALSE; }
    char *uroot = tt_win_to_unix(st.root.c_str());
    if (!uroot) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return FALSE; }
    st.unix_root.assign(uroot);
    free(uroot);
    struct stat rst;
    if (stat(st.unix_root.c_str(), &rst) != 0 || !S_ISDIR(rst.st_mode)) {
        tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */);
        return FALSE;
    }

    struct cb_wrap_w { BOOL (WINAPI *cb)(const WCHAR *, void *); void *ctx; } wrap = { cb, cb_data };
    st.pattern = file_of_path(st.inp);
    if (cb) {
        st.cb = [](const std::string &wpath, tree_search_state &s, void *ctx) -> bool {
            cb_wrap_w *w = (cb_wrap_w *)ctx;
            { tt::U16 u(wpath.c_str()); s.tmp_w = u.c_str() ? u.c_str() : (const WCHAR *)u""; }
            DbgGuestBuf gbuf;
            const WCHAR *gp = gbuf.copy_w(s.tmp_w.c_str());
            if (!gp) return false;
            tt::AppCall app;
            return w->cb(gp, w->ctx) != FALSE;
        };
        st.cb_ctx = &wrap;
    }
    if (!walk_dir_tree(st)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND_);
        return FALSE;
    }
    if (output_buf && !write_guest_str_w(output_buf, 260, st.found_win_path)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SearchTreeForFile(const char *root_path, const char *input_path, char *output_buf)
{
    if (!output_buf) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return tt_EnumDirTree(nullptr, root_path, input_path, output_buf, nullptr, nullptr);
}

static WINAPI BOOL tt_SearchTreeForFileW(const WCHAR *root_path, const WCHAR *input_path, WCHAR *output_buf)
{
    if (!output_buf) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return tt_EnumDirTreeW(nullptr, root_path, input_path, output_buf, nullptr, nullptr);
}

namespace {
template <class C>
BOOL sym_find_file_in_path_t(HANDLE process, const C *raw_search, const C *raw_file,
                             void *id, DWORD two, DWORD three, DWORD flags,
                             C *found_file, BOOL (WINAPI *cb)(const C *, void *), void *ctx)
{
    (void)three;
    if (cb && !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct find_path_state {
        std::string sp, fn, base, symstore_sub, dir, cand, tmp_a;
        std::basic_string<WCHAR> tmp_w;
    };
    tt::Box<find_path_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &st = *st_box;
    bool has_sp = false;
    if (raw_search) {
        if (!read_guest_str_t(raw_search, st.sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        has_sp = !st.sp.empty();
    }
    if (!read_guest_str_t(raw_file, st.fn) || st.fn.empty() || !found_file || !tt_mem_writable(found_file, sizeof(C))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!has_sp) {
            char *u = tt_w2u(p->search.c_str(), -1);
            if (u) {
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(st.sp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                st.sp.assign(u, ulen);
                free(u);
            }
        }
    }

    st.base = file_of_path(st.fn);
    if (st.base.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }

    uint8_t g[16];
    if (id && (flags & SSRVOPT_GUIDPTR_) && tt_mem_readable(id, 16) && tt_peek_copy(g, id, 16)) {
        st.symstore_sub = st.base + "\\" + format_pdb_symstore_key(g, two) + "\\" + st.base;
    }

    auto try_cand = [&](const std::string &win_cand) -> int {
        char *u = tt_win_to_unix(win_cand.c_str());
        if (!u) return 0;
        struct stat fst;
        bool ok = (lstat(u, &fst) == 0 && S_ISREG(fst.st_mode) && (cb || match_file_sig(u, id, two ? two : three, flags)));
        free(u);
        if (!ok) return 0;
        /* Per MSDN: PFINDFILEINPATHCALLBACK returns FALSE to accept & stop, TRUE to continue */
        if (cb) {
            DbgGuestBuf gbuf;
            BOOL keep_searching = FALSE;
            if constexpr (sizeof(C) == 1) {
                { tt::UA a(win_cand.c_str(), tt_file_cp()); st.tmp_a = a.c_str() ? a.c_str() : ""; }
                const char *gp = gbuf.copy_a(st.tmp_a.c_str());
                if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return -1; }
                tt::AppCall app;
                keep_searching = cb((const C *)gp, ctx);
            } else {
                { tt::U16 w(win_cand.c_str()); st.tmp_w = w.c_str() ? w.c_str() : (const WCHAR *)u""; }
                const WCHAR *gp = gbuf.copy_w(st.tmp_w.c_str());
                if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return -1; }
                tt::AppCall app;
                keep_searching = cb((const C *)gp, ctx);
            }
            if (keep_searching) return 0;
        }
        bool wrote = false;
        if constexpr (sizeof(C) == 1) wrote = write_guest_str_a((char *)found_file, 260, win_cand);
        else wrote = write_guest_str_w((WCHAR *)found_file, 260, win_cand);
        if (!wrote) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return -1; }
        return 1;
    };

    size_t pos = 0;
    while (pos <= st.sp.size()) {
        size_t semi = st.sp.find(';', pos);
        st.dir = (semi == std::string::npos) ? st.sp.substr(pos) : st.sp.substr(pos, semi - pos);
        if (!st.dir.empty()) {
            if (st.dir.back() != '\\' && st.dir.back() != '/') st.dir.push_back('\\');
            st.cand = st.dir + st.base;
            int r = try_cand(st.cand);
            if (r != 0) return r > 0 ? TRUE : FALSE;
            if (!st.symstore_sub.empty()) {
                st.cand = st.dir + st.symstore_sub;
                r = try_cand(st.cand);
                if (r != 0) return r > 0 ? TRUE : FALSE;
            }
        }
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
    return FALSE;
}

template <class C>
BOOL sym_get_symbol_file_t(HANDLE process, const std::string *opt_sym_path, const std::string &image_file, DWORD type,
                           C *sym_file, size_t c_sym_file, C *dbg_file, size_t c_dbg_file)
{
    if (image_file.empty() || !sym_file || c_sym_file == 0 || type > 3) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t sym_bytes = 0;
    if (__builtin_mul_overflow(c_sym_file, sizeof(C), &sym_bytes) || !tt_mem_writable(sym_file, sym_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (dbg_file && c_dbg_file > 0) {
        size_t dbg_bytes = 0;
        if (__builtin_mul_overflow(c_dbg_file, sizeof(C), &dbg_bytes) || !tt_mem_writable(dbg_file, dbg_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }

    std::string sp;
    if (opt_sym_path && !opt_sym_path->empty()) {
        sp = *opt_sym_path;
    } else if (process) {
        tt::SysvScopedLock l(sym_lock);
        if (sym_process *p = find_proc(process)) {
            char *u = tt_w2u(p->search.c_str(), -1);
            if (u) {
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(sp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                sp.assign(u, ulen);
                free(u);
            }
        }
    }
    std::string img_dir = dir_of_path(image_file);
    if (!img_dir.empty()) {
        if (!sp.empty()) sp.push_back(';');
        sp += img_dir;
    }

    std::string target = file_of_path(image_file);
    bool has_rsds = false;
    uint8_t rsds_guid[16] = {};
    DWORD rsds_age = 0;
    std::string rsds_pdb;
    if (type == 2 /* sfPdb */) {
        char *uimg = tt_win_to_unix(image_file.c_str());
        if (uimg) {
            read_pe_sig_info(uimg, nullptr, nullptr, &rsds_pdb, rsds_guid, &rsds_age, &has_rsds);
            free(uimg);
        }
        if (has_rsds && !rsds_pdb.empty()) {
            target = file_of_path(rsds_pdb);
        } else {
            size_t dot = target.rfind('.');
            if (dot != std::string::npos) target.resize(dot);
            target += ".pdb";
        }
    } else if (type == 1 /* sfDbg */) {
        size_t dot = target.rfind('.');
        if (dot != std::string::npos) target.resize(dot);
        target += ".dbg";
    }

    std::string symstore_sub;
    if (has_rsds) symstore_sub = target + "\\" + format_pdb_symstore_key(rsds_guid, rsds_age) + "\\" + target;

    auto try_cand = [&](const std::string &win_cand) -> int {
        char *u = tt_win_to_unix(win_cand.c_str());
        if (!u) return 0;
        struct stat st;
        bool ok = (lstat(u, &st) == 0 && S_ISREG(st.st_mode));
        if (ok && has_rsds && type == 2) {
            DWORD sig = 0, age = 0;
            uint8_t guid[16] = {};
            ok = read_pdb_sig_info(u, &sig, &age, guid) && memcmp(guid, rsds_guid, 16) == 0 &&
                 (rsds_age == 0 || age == rsds_age);
        }
        free(u);
        if (!ok) return 0;
        bool wrote = false;
        if constexpr (sizeof(C) == 1) wrote = write_guest_str_a((char *)sym_file, c_sym_file, win_cand);
        else wrote = write_guest_str_w((WCHAR *)sym_file, c_sym_file, win_cand);
        if (!wrote) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return -1; }
        if (dbg_file && c_dbg_file > 0) {
            bool dbg_wrote = false;
            if constexpr (sizeof(C) == 1) dbg_wrote = write_guest_str_a((char *)dbg_file, c_dbg_file, type == 1 ? win_cand : "");
            else dbg_wrote = write_guest_str_w((WCHAR *)dbg_file, c_dbg_file, type == 1 ? win_cand : "");
            if (!dbg_wrote) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return -1; }
        }
        return 1;
    };

    if (has_rsds && !rsds_pdb.empty() && rsds_pdb.find_first_of("\\/") != std::string::npos) {
        int r = try_cand(rsds_pdb);
        if (r != 0) return r > 0 ? TRUE : FALSE;
    }
    size_t pos = 0;
    while (pos <= sp.size()) {
        size_t semi = sp.find(';', pos);
        std::string dir = (semi == std::string::npos) ? sp.substr(pos) : sp.substr(pos, semi - pos);
        if (!dir.empty()) {
            if (dir.back() != '\\' && dir.back() != '/') dir.push_back('\\');
            int r = try_cand(dir + target);
            if (r != 0) return r > 0 ? TRUE : FALSE;
            if (!symstore_sub.empty()) {
                r = try_cand(dir + symstore_sub);
                if (r != 0) return r > 0 ? TRUE : FALSE;
            }
        }
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
    return FALSE;
}
} // namespace

static WINAPI BOOL tt_SymFindFileInPath(HANDLE process, const char *search_path, const char *file_name,
                                        void *id, DWORD two, DWORD three, DWORD flags,
                                        char *found_file, BOOL (WINAPI *cb)(const char *, void *), void *ctx)
{ return sym_find_file_in_path_t<char>(process, search_path, file_name, id, two, three, flags, found_file, cb, ctx); }

static WINAPI BOOL tt_SymFindFileInPathW(HANDLE process, const WCHAR *search_path, const WCHAR *file_name,
                                         void *id, DWORD two, DWORD three, DWORD flags,
                                         WCHAR *found_file, BOOL (WINAPI *cb)(const WCHAR *, void *), void *ctx)
{ return sym_find_file_in_path_t<WCHAR>(process, search_path, file_name, id, two, three, flags, found_file, cb, ctx); }

static WINAPI BOOL tt_SymGetSymbolFile(HANDLE process, const char *sym_path, const char *image_file, DWORD type,
                                       char *sym_file, size_t c_sym_file, char *dbg_file, size_t c_dbg_file)
{
    std::string sp, img;
    bool has_sp = false;
    if (sym_path) {
        if (!read_guest_cstr(sym_path, sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        has_sp = true;
    }
    if (!read_guest_cstr(image_file, img) || img.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return sym_get_symbol_file_t<char>(process, has_sp ? &sp : nullptr, img, type, sym_file, c_sym_file, dbg_file, c_dbg_file);
}

static WINAPI BOOL tt_SymGetSymbolFileW(HANDLE process, const WCHAR *sym_path, const WCHAR *image_file, DWORD type,
                                        WCHAR *sym_file, size_t c_sym_file, WCHAR *dbg_file, size_t c_dbg_file)
{
    std::string sp, img;
    bool has_sp = false;
    if (sym_path) {
        if (!read_guest_wstr(sym_path, sp)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        has_sp = true;
    }
    if (!read_guest_wstr(image_file, img) || img.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return sym_get_symbol_file_t<WCHAR>(process, has_sp ? &sp : nullptr, img, type, sym_file, c_sym_file, dbg_file, c_dbg_file);
}
static WINAPI BOOL tt_SymRegisterCallback64(HANDLE process, void *cb, ULONG64 ctx)
{
    if (!process || !cb) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    p->reg_cb = cb;
    p->reg_cb_ctx = ctx;
    p->reg_cb_wide = false;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SymRegisterCallbackW64(HANDLE process, void *cb, ULONG64 ctx)
{
    if (!process || !cb) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    p->reg_cb = cb;
    p->reg_cb_ctx = ctx;
    p->reg_cb_wide = true;
    tt_set_last_error(0);
    return TRUE;
}
#ifndef __x86_64__
static WINAPI BOOL tt_SymRegisterCallback(HANDLE process, void *cb, void *ctx)
{
    return tt_SymRegisterCallback64(process, cb, (ULONG64)(uintptr_t)ctx);
}
#endif
static WINAPI BOOL tt_SymRegisterFunctionEntryCallback64(HANDLE process, void *cb, ULONG64 ctx)
{
    if (!process || !cb) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    p->func_entry_cb = cb;
    p->func_entry_cb_ctx = ctx;
    tt_set_last_error(0);
    return TRUE;
}
#ifndef __x86_64__
static WINAPI BOOL tt_SymRegisterFunctionEntryCallback(HANDLE process, void *cb, void *ctx)
{
    return tt_SymRegisterFunctionEntryCallback64(process, cb, (ULONG64)(uintptr_t)ctx);
}
#endif

/* ------------------------------------------------------------------ Additional dbghelp symbol, type, line, scope, and symsrv APIs */

static bool sym_match_impl(const char *s, const char *p, bool case_sens)
{
    const char *star_p = nullptr, *star_s = nullptr;
    while (*s) {
        if (*p == '*') {
            while (*p == '*') p++;
            star_p = p;
            star_s = s;
            continue;
        }
        bool matched = false;
        const char *next_p = p;
        if (*p == '?') {
            matched = true;
            next_p = p + 1;
        } else if (*p == '[') {
            const char *end = strchr(p + 1, ']');
            if (end) {
                bool neg = (p[1] == '!' || p[1] == '^');
                const char *q = neg ? p + 2 : p + 1;
                unsigned char sc = (unsigned char)(case_sens ? *s : tolower((unsigned char)*s));
                bool hit = false;
                while (q < end) {
                    unsigned char lo = (unsigned char)(case_sens ? *q : tolower((unsigned char)*q));
                    if (q + 2 < end && q[1] == '-') {
                        unsigned char hi = (unsigned char)(case_sens ? q[2] : tolower((unsigned char)q[2]));
                        if (sc >= lo && sc <= hi) hit = true;
                        q += 3;
                    } else {
                        if (sc == lo) hit = true;
                        q++;
                    }
                }
                if (neg) hit = !hit;
                if (hit) {
                    matched = true;
                    next_p = end + 1;
                }
            } else {
                unsigned char a = (unsigned char)(case_sens ? *s : tolower((unsigned char)*s));
                unsigned char b = (unsigned char)(case_sens ? *p : tolower((unsigned char)*p));
                if (a == b) { matched = true; next_p = p + 1; }
            }
        } else if (*p) {
            unsigned char a = (unsigned char)(case_sens ? *s : tolower((unsigned char)*s));
            unsigned char b = (unsigned char)(case_sens ? *p : tolower((unsigned char)*p));
            if (a == b) { matched = true; next_p = p + 1; }
        }
        if (matched) {
            s++;
            p = next_p;
        } else if (star_p) {
            p = star_p;
            s = ++star_s;
        } else {
            return false;
        }
    }
    while (*p == '*') p++;
    return *p == '\0';
}

static WINAPI BOOL tt_SymMatchStringA(const char *str, const char *expr, BOOL case_sens)
{
    if (!str || !expr) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    std::string sa, ea;
    if (!read_guest_cstr(str, sa) || !read_guest_cstr(expr, ea)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return sym_match_impl(sa.c_str(), ea.c_str(), case_sens != 0) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SymMatchStringW(const WCHAR *str, const WCHAR *expr, BOOL case_sens)
{
    if (!str || !expr) { tt_set_last_error(ERROR_INVALID_HANDLE_); return FALSE; }
    std::string sa, ea;
    if (!read_guest_wstr(str, sa) || !read_guest_wstr(expr, ea)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return sym_match_impl(sa.c_str(), ea.c_str(), case_sens != 0) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SymMatchFileName(const char *file, const char *match, char **file_stop, char **match_stop)
{
    if (!file || !match) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (file_stop && !tt_mem_writable(file_stop, sizeof(char *))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (match_stop && !tt_mem_writable(match_stop, sizeof(char *))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::string fs, ms;
    if (!tt_peek_guest_astr(file, fs) || !tt_peek_guest_astr(match, ms)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t fi = fs.size(), mi = ms.size();
    auto is_sep = [](char c) { return c == '\\' || c == '/'; };
    while (fi > 0 && mi > 0) {
        char fc = fs[fi - 1], mc = ms[mi - 1];
        if (toupper((unsigned char)fc) != toupper((unsigned char)mc) && !(is_sep(fc) && is_sep(mc)))
            break;
        fi--; mi--;
    }
    if (file_stop) *file_stop = (char *)((uintptr_t)file + fi - 1);
    if (match_stop) *match_stop = (char *)((uintptr_t)match + mi - 1);
    return mi == 0 ? TRUE : FALSE;
}

static WINAPI BOOL tt_SymMatchFileNameW(const WCHAR *file, const WCHAR *match, WCHAR **file_stop, WCHAR **match_stop)
{
    if (!file || !match) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (file_stop && !tt_mem_writable(file_stop, sizeof(WCHAR *))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (match_stop && !tt_mem_writable(match_stop, sizeof(WCHAR *))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    std::u16string fs, ms;
    if (!tt_peek_guest_wstr(file, fs) || !tt_peek_guest_wstr(match, ms)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t fi = fs.size(), mi = ms.size();
    auto is_sep = [](WCHAR c) { return c == u'\\' || c == u'/'; };
    auto up = [](WCHAR c) -> WCHAR { return (c >= u'a' && c <= u'z') ? (WCHAR)(c - 32) : c; };
    while (fi > 0 && mi > 0) {
        WCHAR fc = (WCHAR)fs[fi - 1], mc = (WCHAR)ms[mi - 1];
        if (up(fc) != up(mc) && !(is_sep(fc) && is_sep(mc)))
            break;
        fi--; mi--;
    }
    if (file_stop) *file_stop = (WCHAR *)((uintptr_t)file + (fi - 1) * sizeof(WCHAR));
    if (match_stop) *match_stop = (WCHAR *)((uintptr_t)match + (mi - 1) * sizeof(WCHAR));
    return mi == 0 ? TRUE : FALSE;
}

static BOOL add_symbol_impl(HANDLE process, ULONG64 base, const std::string &name, DWORD64 addr, DWORD size, DWORD flags)
{
    if (name.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    module_info *m = module_at(p, base ? base : addr);
    if (!m || (m->slm_flags & 6u)) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    load_symbols(p, *m);
    sym ns;
    ns.addr = addr;
    if (!tt::try_str_reserve(ns.name, name.size()) || !tt::try_vec_grow(m->syms, m->syms.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ns.name.assign(name);
    ns.size = size;
    ns.flags = flags | 0x1000u /* SYMFLAG_VIRTUAL */;
    auto it = std::lower_bound(m->syms.begin(), m->syms.end(), addr, [](const sym &s, DWORD64 a) { return s.addr < a; });
    m->syms.insert(it, std::move(ns));
    invalidate_sym_name_map(*m);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_SymAddSymbol(HANDLE process, ULONG64 base, const char *name, DWORD64 addr, DWORD size, DWORD flags)
{
    std::string na;
    if (!read_guest_cstr(name, na)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return add_symbol_impl(process, base, na, addr, size, flags);
}

static WINAPI BOOL tt_SymAddSymbolW(HANDLE process, ULONG64 base, const WCHAR *name, DWORD64 addr, DWORD size, DWORD flags)
{
    std::string na;
    if (!read_guest_wstr(name, na)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return add_symbol_impl(process, base, na, addr, size, flags);
}

static WINAPI DWORD tt_SymAddrIncludeInlineTrace(HANDLE process, DWORD64 addr)
{
    if (!process) return 0;
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) { tt_set_last_error(0); return 0; }
    module_info *m = module_at(p, addr);
    if (!m) { tt_set_last_error(0); return 0; }
    load_pdb(p, *m);
    tt_set_last_error(0);
    return 0; /* 0 inline frames at addr */
}

static WINAPI BOOL tt_SymQueryInlineTrace(HANDLE process, DWORD64 start_addr, DWORD start_ctx,
                                          DWORD64 start_ret_addr, DWORD64 cur_addr,
                                          DWORD *cur_ctx, DWORD *cur_frame_idx)
{
    if (!cur_ctx || !cur_frame_idx ||
        !tt_mem_writable(cur_ctx, sizeof(DWORD)) || !tt_mem_writable(cur_frame_idx, sizeof(DWORD))) {
        tt_set_last_error(0);
        return FALSE;
    }
    if (start_ctx != 0 && start_ctx != 0xFFFFFFFFu && ((start_ctx >> 30) & 3u) == 3u) {
        tt_set_last_error(0);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) { tt_set_last_error(0); return FALSE; }
        std::string cur_n, start_n, ret_n;
        DWORD64 cur_s = 0, cur_b = 0, start_s = 0, start_b = 0, ret_s = 0, ret_b = 0;
        if (!lookup(p, cur_addr, &cur_n, &cur_s, &cur_b)) { tt_set_last_error(0); return FALSE; }
        bool ok_start = lookup(p, start_addr, &start_n, &start_s, &start_b) && start_s == cur_s && start_b == cur_b;
        bool ok_ret = !ok_start && start_ret_addr != 0 &&
                      lookup(p, start_ret_addr, &ret_n, &ret_s, &ret_b) && ret_s == cur_s && ret_b == cur_b;
        if (!ok_start && !ok_ret) {
            tt_set_last_error(0);
            return FALSE;
        }
    }
    DWORD out_ctx = 0x80000000u; /* INLINE_FRAME_CONTEXT_REGULAR (mode = 2 << 30) */
    DWORD out_idx = 0;
    if (!tt_poke_copy(cur_ctx, &out_ctx, sizeof out_ctx) || !tt_poke_copy(cur_frame_idx, &out_idx, sizeof out_idx)) {
        tt_set_last_error(0);
        return FALSE;
    }
    return TRUE;
}

template <class C> struct SOURCEFILE_T {
    DWORD64 ModBase;
    C *FileName;
};
static_assert(sizeof(SOURCEFILE_T<char>) == 16, "SOURCEFILE");
static_assert(sizeof(SOURCEFILE_T<WCHAR>) == 16, "SOURCEFILEW");

template <class C> using enum_srcfiles_cb_t = BOOL (WINAPI *)(SOURCEFILE_T<C> *, void *);

template <class C>
static BOOL enum_source_files_t(HANDLE process, ULONG64 base, const C *raw_mask, enum_srcfiles_cb_t<C> cb, void *ctx)
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct src_hit { uint64_t modbase; std::string file; };
    struct src_state { std::vector<src_hit> hits; std::string tmp_a; std::basic_string<WCHAR> tmp_w; };
    tt::Box<src_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = st_box->hits;
    {
        if constexpr (sizeof(C) == 2) {
            tt::SysvScopedLock l(sym_lock);
            if (!find_proc(process)) return FALSE;
        }
        std::string ma;
        if (raw_mask && !read_guest_str_t(raw_mask, ma)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        std::string m(!ma.empty() ? ma : "*");
        std::string modpat = "*", filepat = m;
        size_t bang = m.find('!');
        if (bang != std::string::npos) {
            modpat = m.substr(0, bang);
            filepat = m.substr(bang + 1);
            if (filepat.empty()) filepat = "*";
        }
        bool found_mod = (base == 0);
        for (auto &mod : p->mods) {
            if (base && mod.base != base) continue;
            if (!base && !wild_match(modpat.c_str(), mod.name.c_str())) continue;
            found_mod = true;
            load_pdb(p, mod);
            std::unordered_set<std::string> seen;
            auto add_if = [&](const std::string &fn) -> bool {
                if (fn.empty()) return true;
                if (!wild_match(filepat.c_str(), fn.c_str()) &&
                    !wild_match(filepat.c_str(), file_of_path(fn).c_str()))
                    return true;
                if (seen.find(fn) != seen.end()) return true;
                std::string k, hfn;
                if (!tt::try_str_reserve(k, fn.size()) || !tt::try_str_reserve(hfn, fn.size()) ||
                    !tt::try_vec_grow(hits, hits.size() + 1u))
                    return false;
                k.assign(fn);
                hfn.assign(fn);
                if (!tt::try_hash_insert_probe(seen)) return false;
                seen.insert(std::move(k));
                hits.push_back({ mod.base, std::move(hfn) });
                return true;
            };
            for (const auto &le : mod.lines) if (!add_if(le.file)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            for (const auto &se : mod.srcsrv) if (!add_if(se.file)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
        if (!found_mod) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    }
    DbgGuestBuf gbuf;
    for (const auto &h : hits) {
        SOURCEFILE_T<C> sf = {};
        sf.ModBase = h.modbase;
        BOOL cont;
        if constexpr (sizeof(C) == 1) {
            { tt::UA a(h.file.c_str(), tt_file_cp()); st_box->tmp_a = a.c_str() ? a.c_str() : ""; }
            char *gp = gbuf.copy_a(st_box->tmp_a.c_str());
            if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            sf.FileName = (C *)gp;
            { tt::AppCall app; cont = cb(&sf, ctx); }
        } else {
            { tt::U16 w(h.file.c_str()); st_box->tmp_w = w.c_str() ? w.c_str() : (const WCHAR *)u""; }
            WCHAR *gp = gbuf.copy_w(st_box->tmp_w.c_str());
            if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            sf.FileName = (C *)gp;
            { tt::AppCall app; cont = cb(&sf, ctx); }
        }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymEnumSourceFiles(HANDLE process, ULONG64 base, const char *mask, enum_srcfiles_cb_t<char> cb, void *ctx)
{ return enum_source_files_t<char>(process, base, mask, cb, ctx); }

static WINAPI BOOL tt_SymEnumSourceFilesW(HANDLE process, ULONG64 base, const WCHAR *mask, enum_srcfiles_cb_t<WCHAR> cb, void *ctx)
{ return enum_source_files_t<WCHAR>(process, base, mask, cb, ctx); }

template <class C>
static BOOL enum_source_lines_t(HANDLE process, ULONG64 base, const C *raw_obj, const C *raw_file,
                                DWORD line_num, DWORD flags, enum_lines_cb_t<C> cb, void *ctx)
{
    if (!process && !cb) return TRUE;
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct line_hit { uint64_t modbase; line_entry le; size_t idx; };
    tt::Box<std::vector<line_hit>> hits_box;
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        if constexpr (sizeof(C) == 2) {
            tt::SysvScopedLock l(sym_lock);
            if (!find_proc(process)) return FALSE;
        }
        std::string so, sf;
        if ((raw_obj && !read_guest_str_t(raw_obj, so)) ||
            (raw_file && !read_guest_str_t(raw_file, sf))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        const char *obj = raw_obj ? so.c_str() : nullptr;
        const char *file = raw_file ? sf.c_str() : nullptr;
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        const bool want_full = (flags & 0x01u /* ESLFLAG_FULLPATH */) != 0;
        const bool want_near = (flags & 0x02u /* ESLFLAG_NEAREST */) != 0;
        const bool want_prev = (flags & 0x04u /* ESLFLAG_PREV */) != 0;
        const bool want_next = (flags & 0x08u /* ESLFLAG_NEXT */) != 0;
        auto push_lhit = [&](std::vector<line_hit> &dst, size_t i) -> bool {
            const line_entry &e = m->lines[i];
            size_t extra = e.obj.size() + e.file.size() + 64u;
            if (!tt::try_vec_grow(dst, dst.size() + 1u) || !tt::try_alloc_probe(extra)) return false;
            dst.push_back({ m->base, e, i });
            return true;
        };
        std::string nq;
        bool use_idx = file && *file && !has_wild_basic(file) &&
                       norm_line_path_try(file, nq) && ensure_line_file_map(*m);
        if (use_idx) {
            bool has_sep = nq.find('\\') != std::string::npos;
            const auto &idx_map = (want_full || has_sep) ? m->lines_by_path : m->lines_by_base;
            if (auto fit = idx_map.find(nq); fit != idx_map.end()) {
                const auto &idxs = fit->second;
                auto entry_ok = [&](size_t i) {
                    const line_entry &e = m->lines[i];
                    if (obj && *obj && !wild_match(obj, e.obj.c_str())) return false;
                    if (want_full && strcasecmp(e.file.c_str(), file) != 0) return false;
                    return true;
                };
                if (line_num == 0) {
                    for (size_t i : idxs)
                        if (entry_ok(i) && !push_lhit(hits, i)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    std::sort(hits.begin(), hits.end(), [](const auto &a, const auto &b) { return a.idx < b.idx; });
                } else {
                    auto lit = std::lower_bound(idxs.begin(), idxs.end(), line_num,
                                                [&](size_t idx, DWORD ln) { return m->lines[idx].line_num < ln; });
                    for (auto it = lit; it != idxs.end() && m->lines[*it].line_num == line_num; ++it)
                        if (entry_ok(*it) && !push_lhit(hits, *it)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    if (hits.empty() && (want_near || want_prev || want_next) && !(want_prev && want_next)) {
                        bool have_prev = false, have_next = false;
                        size_t prev_idx = 0, next_idx = 0;
                        if (!want_next) {
                            for (auto it = lit; it != idxs.begin(); ) {
                                --it;
                                if (!entry_ok(*it)) continue;
                                DWORD ln = m->lines[*it].line_num;
                                prev_idx = *it;
                                have_prev = true;
                                while (it != idxs.begin()) {
                                    --it;
                                    if (m->lines[*it].line_num != ln) break;
                                    if (entry_ok(*it)) prev_idx = *it;
                                }
                                break;
                            }
                        }
                        if (!want_prev) {
                            for (auto it = lit; it != idxs.end(); ++it) {
                                if (m->lines[*it].line_num <= line_num) continue;
                                if (entry_ok(*it)) { next_idx = *it; have_next = true; break; }
                            }
                        }
                        if (have_prev && have_next) {
                            DWORD dp = line_num - m->lines[prev_idx].line_num;
                            DWORD dn = m->lines[next_idx].line_num - line_num;
                            size_t pick = (dp < dn || (dp == dn && prev_idx < next_idx)) ? prev_idx : next_idx;
                            if (!push_lhit(hits, pick)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                        } else if (have_prev) {
                            if (!push_lhit(hits, prev_idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                        } else if (have_next) {
                            if (!push_lhit(hits, next_idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                        }
                    }
                }
            }
        } else {
            std::vector<line_hit> cand;
            for (size_t i = 0; i < m->lines.size(); i++) {
                const line_entry &e = m->lines[i];
                if (obj && *obj && !wild_match(obj, e.obj.c_str())) continue;
                if (file && *file) {
                    bool ok = want_full ? (strcasecmp(e.file.c_str(), file) == 0 || wild_match(file, e.file.c_str()))
                                        : (paths_match_srcsrv(e.file, file) || wild_match(file, e.file.c_str()) ||
                                           wild_match(file, file_of_path(e.file).c_str()));
                    if (!ok) continue;
                }
                if (!push_lhit(cand, i)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
            if (line_num == 0) {
                hits = std::move(cand);
            } else {
                for (const auto &c : cand) {
                    if (c.le.line_num == line_num && !push_lhit(hits, c.idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                }
                if (hits.empty() && !cand.empty() && (want_near || want_prev || want_next)) {
                    const line_hit *best = nullptr;
                    DWORD best_d = UINT32_MAX;
                    for (const auto &c : cand) {
                        if (want_prev && c.le.line_num > line_num) continue;
                        if (want_next && c.le.line_num < line_num) continue;
                        DWORD d = c.le.line_num > line_num ? (c.le.line_num - line_num) : (line_num - c.le.line_num);
                        if (d < best_d) { best_d = d; best = &c; }
                    }
                    if (best && !push_lhit(hits, best->idx)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                }
            }
        }
    }
    for (const auto &h : hits) {
        SRCCODEINFO_T<C> sci = {};
        sci.SizeOfStruct = sizeof(sci);
        sci.Key = (void *)(uintptr_t)(h.idx + 1);
        sci.ModBase = h.modbase;
        put(sci.Obj, h.le.obj, 261);
        put(sci.FileName, h.le.file, 261);
        sci.LineNumber = h.le.line_num;
        sci.Address = h.le.addr;
        BOOL cont;
        { tt::AppCall app; cont = cb(&sci, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymEnumSourceLines(HANDLE process, ULONG64 base, const char *obj, const char *file,
                                         DWORD line, DWORD flags, enum_lines_cb_t<char> cb, void *ctx)
{ return enum_source_lines_t<char>(process, base, obj, file, line, flags, cb, ctx); }

static WINAPI BOOL tt_SymEnumSourceLinesW(HANDLE process, ULONG64 base, const WCHAR *obj, const WCHAR *file,
                                          DWORD line, DWORD flags, enum_lines_cb_t<WCHAR> cb, void *ctx)
{ return enum_source_lines_t<WCHAR>(process, base, obj, file, line, flags, cb, ctx); }

template <class C>
static BOOL enum_types_t(HANDLE process, ULONG64 base, const C *raw_mask, enum_sym_cb<C> cb, void *ctx)
{
    if (!process && !cb) return TRUE;
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct type_hit { uint64_t modbase; ULONG id; DWORD tag; ULONG size; std::string name; };
    tt::Box<std::vector<type_hit>> hits_box;
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        if constexpr (sizeof(C) == 2) {
            if (raw_mask) {
                tt::SysvScopedLock l(sym_lock);
                if (!find_proc(process)) return FALSE;
            }
        }
        std::string ma;
        if (raw_mask && !read_guest_str_t(raw_mask, ma)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        const char *mask = raw_mask ? ma.c_str() : nullptr;
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        auto push_thit = [&](const pdb_type &t) -> bool {
            if (!tt::try_vec_grow(hits, hits.size() + 1u) || !tt::try_alloc_probe(t.name.size() + 32u)) return false;
            hits.push_back({ m->base, t.id, t.tag, t.has_length ? (ULONG)t.length : 0u, t.name });
            return true;
        };
        std::string lmask;
        bool use_idx = mask && *mask && !has_wild_sym(mask) &&
                       lower_ascii_str_try(mask, lmask) && ensure_types_lname_map(*m);
        if (use_idx) {
            if (auto it = m->types_by_lname.find(lmask); it != m->types_by_lname.end()) {
                for (ULONG tid : it->second) {
                    auto tit = m->types.find(tid);
                    if (tit == m->types.end()) continue;
                    if (!push_thit(tit->second)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                }
            }
        } else {
            for (const auto &kv : m->types) {
                const pdb_type &t = kv.second;
                if (t.name.empty()) continue;
                if (mask && *mask && !sym_match_impl(t.name.c_str(), mask, false)) continue;
                if (!push_thit(t)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
            std::sort(hits.begin(), hits.end(), [](const type_hit &a, const type_hit &b) { return a.id < b.id; });
        }
    }
    struct { SYMBOL_INFO_T<C> si; C extra[512]; } buf;
    for (const auto &h : hits) {
        memset(&buf, 0, sizeof(buf.si));
        buf.si.SizeOfStruct = sizeof(SYMBOL_INFO_T<C>);
        buf.si.MaxNameLen = 512;
        buf.si.TypeIndex = h.id;
        buf.si.Index = h.id;
        buf.si.Size = h.size;
        buf.si.ModBase = h.modbase;
        buf.si.Tag = h.tag;
        buf.si.NameLen = (ULONG)std::min<size_t>(h.name.size(), 511u);
        put(buf.si.Name, h.name, 512);
        BOOL cont;
        { tt::AppCall app; cont = cb(&buf.si, h.size, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymEnumTypes(HANDLE process, ULONG64 base, enum_sym_cb<char> cb, void *ctx)
{ return enum_types_t<char>(process, base, nullptr, cb, ctx); }
static WINAPI BOOL tt_SymEnumTypesW(HANDLE process, ULONG64 base, enum_sym_cb<WCHAR> cb, void *ctx)
{ return enum_types_t<WCHAR>(process, base, nullptr, cb, ctx); }
static WINAPI BOOL tt_SymEnumTypesByName(HANDLE process, ULONG64 base, const char *mask, enum_sym_cb<char> cb, void *ctx)
{ return enum_types_t<char>(process, base, mask, cb, ctx); }
static WINAPI BOOL tt_SymEnumTypesByNameW(HANDLE process, ULONG64 base, const WCHAR *mask, enum_sym_cb<WCHAR> cb, void *ctx)
{ return enum_types_t<WCHAR>(process, base, mask, cb, ctx); }

static WINAPI BOOL tt_SymEnumerateModules64(HANDLE process, BOOL (WINAPI *cb)(const char *, DWORD64, void *), void *ctx)
{
    struct m_hit { std::string name; uint64_t base; };
    struct m_state { std::vector<m_hit> hits; std::string tmp; };
    tt::Box<m_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        if (!tt::try_vec_grow(st_box->hits, p->mods.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const auto &m : p->mods) {
            std::string nm;
            if (!tt::try_str_reserve(nm, m.name.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            nm.assign(m.name);
            st_box->hits.push_back({ std::move(nm), m.base });
        }
    }
    DbgGuestBuf gbuf;
    for (const auto &h : st_box->hits) {
        { tt::UA a(h.name.c_str(), tt_file_cp()); st_box->tmp = a.c_str() ? a.c_str() : ""; }
        const char *gp = gbuf.copy_a(st_box->tmp.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, h.base, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymEnumerateModulesW64(HANDLE process, BOOL (WINAPI *cb)(const WCHAR *, DWORD64, void *), void *ctx)
{
    struct m_hit { std::string name; uint64_t base; };
    struct m_state { std::vector<m_hit> hits; std::basic_string<WCHAR> tmp; };
    tt::Box<m_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        if (!tt::try_vec_grow(st_box->hits, p->mods.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const auto &m : p->mods) {
            std::string nm;
            if (!tt::try_str_reserve(nm, m.name.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            nm.assign(m.name);
            st_box->hits.push_back({ std::move(nm), m.base });
        }
    }
    DbgGuestBuf gbuf;
    for (const auto &h : st_box->hits) {
        { tt::U16 w(h.name.c_str()); st_box->tmp = w.c_str() ? w.c_str() : (const WCHAR *)u""; }
        const WCHAR *gp = gbuf.copy_w(st_box->tmp.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, h.base, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

#ifndef __x86_64__
static WINAPI BOOL tt_SymEnumerateModules(HANDLE process, BOOL (WINAPI *cb)(const char *, ULONG, void *), void *ctx)
{
    struct m_hit { std::string name; uint64_t base; };
    struct m_state { std::vector<m_hit> hits; std::string tmp; };
    tt::Box<m_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        if (!tt::try_vec_grow(st_box->hits, p->mods.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const auto &m : p->mods) {
            std::string nm;
            if (!tt::try_str_reserve(nm, m.name.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            nm.assign(m.name);
            st_box->hits.push_back({ std::move(nm), m.base });
        }
    }
    DbgGuestBuf gbuf;
    for (const auto &h : st_box->hits) {
        { tt::UA a(h.name.c_str(), tt_file_cp()); st_box->tmp = a.c_str() ? a.c_str() : ""; }
        const char *gp = gbuf.copy_a(st_box->tmp.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, (ULONG)h.base, ctx); }
        if (!cont) break;
    }
    return TRUE;
}
#endif

static WINAPI BOOL tt_SymEnumerateSymbols64(HANDLE process, DWORD64 base,
                                            BOOL (WINAPI *cb)(const char *, DWORD64, ULONG, void *), void *ctx)
{
    if (!process && !cb) return TRUE;
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::Box<std::vector<sym>> hits_box;
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_symbols(p, *m);
        hits = m->syms;
        for (auto &s : hits) s.name = sym_display_name(s, *m, p->options);
    }
    DbgGuestBuf gbuf;
    for (const auto &s : hits) {
        const char *gp = gbuf.copy_a(s.name.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, s.addr, s.size, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

#ifndef __x86_64__
static WINAPI BOOL tt_SymEnumerateSymbols(HANDLE process, ULONG base,
                                          BOOL (WINAPI *cb)(const char *, ULONG, ULONG, void *), void *ctx)
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::Box<std::vector<sym>> hits_box;
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, (DWORD64)base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_symbols(p, *m);
        hits = m->syms;
        for (auto &s : hits) s.name = sym_display_name(s, *m, p->options);
    }
    DbgGuestBuf gbuf;
    for (const auto &s : hits) {
        const char *gp = gbuf.copy_a(s.name.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, (ULONG)s.addr, s.size, ctx); }
        if (!cont) break;
    }
    return TRUE;
}
#endif

template <class C>
static BOOL sym_search_t(HANDLE process, ULONG64 base, DWORD index, DWORD sym_tag, const C *raw_mask,
                         DWORD64 address, enum_sym_cb<C> cb, void *ctx, DWORD options)
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct hit { uint64_t modbase; uint64_t addr; ULONG idx; ULONG type_idx; ULONG size; DWORD flags; DWORD tag; std::string name; };
    tt::Box<std::vector<hit>> hits_box;
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        if constexpr (sizeof(C) == 2) {
            tt::SysvScopedLock l(sym_lock);
            if (!find_proc(process)) return FALSE;
        }
        std::string ma;
        if (raw_mask && !read_guest_str_t(raw_mask, ma)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        const char *mask = raw_mask ? ma.c_str() : nullptr;
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        bool case_sens = (p->options & 1u /* SYMOPT_CASE_INSENSITIVE */) == 0;
        const bool all_items = (options & 0x04u /* SYMSEARCH_ALLITEMS */) != 0;
        bool found_mod = (base == 0);
        for (auto &m : p->mods) {
            if (base && m.base != base) continue;
            found_mod = true;
            load_symbols(p, m);
            if (!sym_tag || sym_tag == 10 /* SymTagPublicSymbol */ || sym_tag == 5 /* SymTagFunction */) {
                for (size_t i = 0; i < m.syms.size(); i++) {
                    const sym &s = m.syms[i];
                    ULONG sidx = (ULONG)(i + 1);
                    if (index && sidx != index) continue;
                    if (address && s.addr != address) continue;
                    if (sym_tag && s.tag != sym_tag) continue;
                    std::string dn = sym_display_name(s, m, p->options);
                    if (mask && *mask && !sym_match_impl(dn.c_str(), mask, case_sens)) continue;
                    if (!tt::try_vec_grow(hits, hits.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    hits.push_back({ m.base, s.addr, sidx, 0, s.size, s.flags, s.tag, std::move(dn) });
                }
            }
            if (all_items || (sym_tag && sym_tag != 10 && sym_tag != 5)) {
                load_pdb(p, m);
                for (const auto &kv : m.types) {
                    const pdb_type &t = kv.second;
                    if (t.name.empty()) continue;
                    if (index && t.id != index) continue;
                    if (sym_tag && t.tag != sym_tag) continue;
                    if (address) continue;
                    if (mask && *mask && !sym_match_impl(t.name.c_str(), mask, case_sens)) continue;
                    std::string tn;
                    if (!tt::try_str_reserve(tn, t.name.size()) || !tt::try_vec_grow(hits, hits.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    tn.assign(t.name);
                    hits.push_back({ m.base, 0, t.id, t.id, t.has_length ? (ULONG)t.length : 0u, 0, t.tag, std::move(tn) });
                }
            }
        }
        if (!found_mod) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    }
    struct { SYMBOL_INFO_T<C> si; C extra[512]; } buf;
    for (const auto &h : hits) {
        memset(&buf, 0, sizeof(buf.si));
        buf.si.SizeOfStruct = sizeof(SYMBOL_INFO_T<C>);
        buf.si.MaxNameLen = 512;
        buf.si.TypeIndex = h.type_idx;
        buf.si.Index = h.idx;
        buf.si.Size = h.size;
        buf.si.ModBase = h.modbase;
        buf.si.Flags = h.flags;
        buf.si.Value = h.addr;
        buf.si.Address = h.addr;
        buf.si.Tag = h.tag;
        buf.si.NameLen = (ULONG)std::min<size_t>(h.name.size(), 511u);
        put(buf.si.Name, h.name, 512);
        BOOL cont;
        { tt::AppCall app; cont = cb(&buf.si, h.size, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymSearch(HANDLE process, ULONG64 base, DWORD index, DWORD sym_tag, const char *mask,
                                DWORD64 address, enum_sym_cb<char> cb, void *ctx, DWORD options)
{ return sym_search_t<char>(process, base, index, sym_tag, mask, address, cb, ctx, options); }

static WINAPI BOOL tt_SymSearchW(HANDLE process, ULONG64 base, DWORD index, DWORD sym_tag, const WCHAR *mask,
                                 DWORD64 address, enum_sym_cb<WCHAR> cb, void *ctx, DWORD options)
{ return sym_search_t<WCHAR>(process, base, index, sym_tag, mask, address, cb, ctx, options); }

static WINAPI BOOL tt_SymSetScopeFromAddr(HANDLE process, ULONG64 addr)
{
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    module_info *m = module_at(p, addr);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    p->local_scope_pc = addr;
    std::string n; DWORD64 s = 0, b = 0; ULONG idx = 0;
    p->local_scope_idx = lookup(p, addr, &n, &s, &b, &idx) ? idx : 0;
    return TRUE;
}

static WINAPI BOOL tt_SymSetScopeFromIndex(HANDLE process, ULONG64 base, ULONG index)
{
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    if (!base) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    module_info *m = module_at(p, base);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    load_symbols(p, *m);
    if (!index || index > m->syms.size()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    p->local_scope_pc = m->syms[index - 1].addr;
    p->local_scope_idx = index;
    return TRUE;
}

static WINAPI BOOL tt_SymSetScopeFromInlineContext(HANDLE process, ULONG64 addr, ULONG inline_ctx)
{
    if (inline_ctx != 0xFFFFFFFFu && ((inline_ctx >> 30) & 3u) == 3u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return tt_SymSetScopeFromAddr(process, addr);
}

static WINAPI BOOL tt_SymSetContext(HANDLE process, IMAGEHLP_STACK_FRAME_ *frame, void *ctx)
{
    (void)ctx;
    bool ok = frame && tt_mem_readable(frame, sizeof(*frame));
    IMAGEHLP_STACK_FRAME_ f{};
    if (ok) f = *frame;
    tt::ScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    if (!ok) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (p->has_ctx_frame &&
        p->ctx_frame.ReturnOffset == f.ReturnOffset &&
        p->ctx_frame.FrameOffset == f.FrameOffset &&
        p->ctx_frame.StackOffset == f.StackOffset &&
        p->ctx_frame.InstructionOffset == f.InstructionOffset) {
        tt_set_last_error(0);
        return FALSE;
    }
    if (!f.InstructionOffset) {
        tt_set_last_error(0);
        return FALSE;
    }
    if (!tt_SymSetScopeFromAddr(process, f.InstructionOffset))
        return FALSE;
    p->ctx_frame = f;
    p->has_ctx_frame = true;
    return TRUE;
}

static bool ensure_home_dir(HomeDirBuf &h, const std::string *new_dir)
{
    std::string tmp_a;
    if (new_dir) {
        tmp_a = *new_dir;
    } else if (!h.a || h.a[0] == '\0' || !h.w || h.w[0] == 0) {
        std::basic_string<WCHAR> env_u;
        if (get_env_w((const WCHAR *)u"USERPROFILE", env_u) && !env_u.empty()) {
            char *u = tt_w2u(env_u.c_str(), (int)env_u.size());
            if (u) { tmp_a.assign(u); free(u); }
        }
        if (tmp_a.empty()) tmp_a = "C:\\";
    } else {
        return true;
    }
    tt::UA a_str(tmp_a.c_str(), tt_file_cp());
    const char *as = a_str.c_str() ? a_str.c_str() : "";
    size_t alen = strlen(as);
    int wn = tt_utf8_to_utf16(tmp_a.c_str(), -1, nullptr, 0);
    size_t wunits = wn > 0 ? (size_t)wn : 1u;
    size_t wbytes = 0;
    if (!tt::checked_mul(wunits, sizeof(WCHAR), &wbytes)) return false;
    char *na = (char *)tt_heap_alloc(alen + 1, false);
    WCHAR *nw = na ? (WCHAR *)tt_heap_alloc(wbytes, false) : nullptr;
    if (!na || !nw) {
        tt_heap_free(na);
        tt_heap_free(nw);
        return false;
    }
    memcpy(na, as, alen + 1);
    if (wn > 0) {
        int r = tt_utf8_to_utf16(tmp_a.c_str(), -1, nw, wn);
        if (r <= 0) nw[0] = 0;
        else nw[r - 1] = 0;
    } else {
        nw[0] = 0;
    }
    tt_heap_free(h.a);
    tt_heap_free(h.w);
    h.a = na;
    h.w = nw;
    return true;
}

static WINAPI char *tt_SymSetHomeDirectory(HANDLE process, const char *dir)
{
    std::string da;
    if (dir && !read_guest_cstr(dir, da)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = nullptr;
    if (process) for (sym_process *q : procs) if (q->handle == process) { p = q; break; }
    HomeDirBuf &h = p ? p->home_dir : global_home_dir;
    if (!ensure_home_dir(h, dir ? &da : nullptr)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!dir || !da.empty()) tt_set_last_error(0);
    return h.a;
}

static WINAPI WCHAR *tt_SymSetHomeDirectoryW(HANDLE process, const WCHAR *dir)
{
    std::string da;
    if (dir && !read_guest_wstr(dir, da)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = nullptr;
    if (process) for (sym_process *q : procs) if (q->handle == process) { p = q; break; }
    HomeDirBuf &h = p ? p->home_dir : global_home_dir;
    if (!ensure_home_dir(h, dir ? &da : nullptr)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return h.w;
}

static WINAPI BOOL tt_SymSetParentWindow(void *hwnd)
{
    tt::ScopedLock l(sym_lock);
    sym_parent_hwnd = hwnd;
    return TRUE;
}

struct SYMSRV_GUID_ { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; };
template <class C> struct SYMSRV_INDEX_INFO_T {
    DWORD sizeofstruct;
    C file[261];
    BOOL stripped;
    DWORD timestamp;
    DWORD size;
    C dbgfile[261];
    C pdbfile[261];
    SYMSRV_GUID_ guid;
    DWORD sig;
    DWORD age;
};
static_assert(sizeof(SYMSRV_INDEX_INFO_T<char>) == 828, "SYMSRV_INDEX_INFO");
static_assert(sizeof(SYMSRV_INDEX_INFO_T<WCHAR>) == 1608, "SYMSRV_INDEX_INFOW");

static bool read_dbg_file_info(const char *unix_path, DWORD *out_ts, DWORD *out_imgsz,
                               std::string *out_pdb_name = nullptr, uint8_t out_guid[16] = nullptr,
                               DWORD *out_sig = nullptr, DWORD *out_age = nullptr,
                               bool *out_has_rsds = nullptr, bool *out_has_nb10 = nullptr,
                               bool *out_has_dbgdir = nullptr)
{
    if (out_has_rsds) *out_has_rsds = false;
    if (out_has_nb10) *out_has_nb10 = false;
    if (out_has_dbgdir) *out_has_dbgdir = false;
    ScopedRegFd f;
    if (!f.open(unix_path, true, 48u)) return false;
    uint8_t hdr[48];
    if (!tt_pread_all(f.fd, hdr, sizeof hdr, 0)) return false;
    uint16_t sig = 0;
    memcpy(&sig, hdr, 2);
    if (sig != 0x4944u /* IMAGE_SEPARATE_DEBUG_SIGNATURE "DI" */) return false;
    DWORD ts = 0, imgsz = 0, nsec = 0, exp_sz = 0, dbg_sz = 0;
    memcpy(&ts, hdr + 8, 4);
    memcpy(&imgsz, hdr + 20, 4);
    memcpy(&nsec, hdr + 24, 4);
    memcpy(&exp_sz, hdr + 28, 4);
    memcpy(&dbg_sz, hdr + 32, 4);
    if (out_ts) *out_ts = ts;
    if (out_imgsz) *out_imgsz = imgsz;
    uint64_t dd_off = 48ull + (uint64_t)nsec * 40ull + (uint64_t)exp_sz;
    if (dbg_sz >= 28 && dd_off <= f.size && dbg_sz <= f.size - dd_off) {
        if (out_has_dbgdir) *out_has_dbgdir = true;
        uint32_t cnt = dbg_sz / 28u;
        auto read_fd = [&](uint64_t off, void *dst, size_t len) { return tt_pread_all(f.fd, dst, len, off); };
        IMAGE_DEBUG_DIRECTORY batch[32];
        for (uint32_t base_i = 0; base_i < cnt; ) {
            uint32_t n = std::min<uint32_t>(cnt - base_i, 32u);
            if (!tt_pread_all(f.fd, batch, (size_t)n * sizeof(IMAGE_DEBUG_DIRECTORY), dd_off + (uint64_t)base_i * sizeof(IMAGE_DEBUG_DIRECTORY)))
                break;
            for (uint32_t i = 0; i < n; i++) {
                const IMAGE_DEBUG_DIRECTORY &dd = batch[i];
                if (dd.Type != 2 /* CODEVIEW */ || !dd.PointerToRawData ||
                    (uint64_t)dd.PointerToRawData > f.size || (uint64_t)dd.SizeOfData > f.size - dd.PointerToRawData ||
                    dd.SizeOfData < 16)
                    continue;
                uint8_t hdr[24];
                size_t hlen = dd.SizeOfData >= 24 ? 24u : 16u;
                if (!tt_pread_all(f.fd, hdr, hlen, dd.PointerToRawData)) continue;
                if (dd.SizeOfData >= 24 && memcmp(hdr, "RSDS", 4) == 0) {
                    if (out_has_rsds) *out_has_rsds = true;
                    if (out_guid) memcpy(out_guid, hdr + 4, 16);
                    if (out_age) memcpy(out_age, hdr + 20, 4);
                    if (out_pdb_name) stream_cstr_bounded(read_fd, (uint64_t)dd.PointerToRawData + 24u, dd.SizeOfData - 24u, *out_pdb_name);
                } else if (memcmp(hdr, "NB10", 4) == 0) {
                    if (out_has_nb10) *out_has_nb10 = true;
                    if (out_sig) memcpy(out_sig, hdr + 8, 4);
                    if (out_age) memcpy(out_age, hdr + 12, 4);
                    if (out_pdb_name) stream_cstr_bounded(read_fd, (uint64_t)dd.PointerToRawData + 16u, dd.SizeOfData - 16u, *out_pdb_name);
                }
            }
            base_i += n;
        }
    }
    return true;
}

static bool read_pe_index_details(const char *unix_path, DWORD &ts, DWORD &imgsz, BOOL &stripped,
                                  std::string &dbg_name, std::string &pdb_name,
                                  uint8_t pdb_guid[16], DWORD &pdb_sig, DWORD &pdb_age,
                                  bool &has_rsds, bool &has_nb10, bool &has_debug_dir)
{
    return read_pe_file_debug_info(unix_path, &ts, &imgsz, &stripped, &dbg_name, &pdb_name,
                                   pdb_guid, &pdb_sig, &pdb_age, &has_rsds, &has_nb10, &has_debug_dir, false);
}

static void resolve_module_debug_info_unlocked(const std::basic_string<WCHAR> &search, DWORD options, module_info &mi)
{
    if (mi.loaded_image.empty() && !mi.image.empty()) {
        std::string sp;
        char *su = tt_w2u(search.c_str(), -1);
        if (su) { sp = su; free(su); }
        auto exists_win = [](const std::string &w) -> bool {
            char *u = tt_win_to_unix(w.c_str());
            if (!u) return false;
            struct stat st;
            bool ok = (stat(u, &st) == 0 && S_ISREG(st.st_mode));
            free(u);
            return ok;
        };
        if (exists_win(mi.image)) mi.loaded_image = mi.image;
        else {
            std::string fn = file_of_path(mi.image);
            size_t pos = 0;
            while (pos <= sp.size()) {
                size_t semi = sp.find(';', pos);
                std::string dir = (semi == std::string::npos) ? sp.substr(pos) : sp.substr(pos, semi - pos);
                if (!dir.empty() && dir.find('*') == std::string::npos) {
                    if (dir.back() != '\\' && dir.back() != '/') dir.push_back('\\');
                    if (exists_win(dir + fn)) { mi.loaded_image = dir + fn; break; }
                }
                if (semi == std::string::npos) break;
                pos = semi + 1;
            }
            if (mi.loaded_image.empty()) mi.loaded_image = mi.image;
        }
    }
    if (mi.loaded_image.empty()) return;
    char *uimg = tt_win_to_unix(mi.loaded_image.c_str());
    if (!uimg) return;
    DWORD ts = 0, imgsz = 0, pdb_sig = 0, pdb_age = 0;
    BOOL stripped = FALSE;
    std::string dbg_name, pdb_name;
    uint8_t guid[16] = {};
    bool has_rsds = false, has_nb10 = false, has_dbgdir = false;
    bool is_pe = read_pe_index_details(uimg, ts, imgsz, stripped, dbg_name, pdb_name, guid, pdb_sig, pdb_age, has_rsds, has_nb10, has_dbgdir);
    free(uimg);
    if (!is_pe) return;
    if (has_rsds || has_nb10) {
        mi.cv_sig = has_rsds ? 0x53445352u /* 'RSDS' */ : 0x3031424Eu /* 'NB10' */;
        mi.cv_data = pdb_name;
    }
    mi.timestamp = ts;
    if (has_rsds) {
        memcpy(mi.pdb_guid, guid, 16);
        mi.pdb_age = pdb_age;
        mi.pdb_sig = 0;
    } else if (has_nb10) {
        mi.pdb_sig = pdb_sig;
        mi.pdb_age = pdb_age;
    }
    if (mi.slm_flags & 4 /* SLMFLAG_NO_SYMBOLS */) {
        mi.sym_type = 0 /* SymNone */;
        return;
    }
    std::string target_pdb = !pdb_name.empty() ? file_of_path(pdb_name) : (base_name(mi.loaded_image.c_str()) + ".pdb");
    std::string img_ext;
    {
        std::string bfn = file_of_path(mi.loaded_image);
        size_t dot = bfn.rfind('.');
        if (dot != std::string::npos && dot + 1 < bfn.size()) img_ext = bfn.substr(dot + 1);
    }
    std::vector<std::string> cands;
    auto push_dir_cands = [&](const std::string &dir_in) {
        if (dir_in.empty() || dir_in.find('*') != std::string::npos) return;
        std::string d = dir_in;
        if (d.back() != '\\' && d.back() != '/') d.push_back('\\');
        cands.push_back(d + target_pdb);
        if (!img_ext.empty()) {
            cands.push_back(d + img_ext + "\\" + target_pdb);
            cands.push_back(d + "symbols\\" + img_ext + "\\" + target_pdb);
        }
        if (has_rsds)
            cands.push_back(d + target_pdb + "\\" + format_pdb_symstore_key(guid, pdb_age) + "\\" + target_pdb);
    };
    {
        char *su = tt_w2u(search.c_str(), -1);
        std::string sp = su ? su : "";
        free(su);
        size_t pos = 0;
        while (pos <= sp.size()) {
            size_t semi = sp.find(';', pos);
            std::string dir = (semi == std::string::npos) ? sp.substr(pos) : sp.substr(pos, semi - pos);
            if (!dir.empty()) push_dir_cands(dir);
            if (semi == std::string::npos) break;
            pos = semi + 1;
        }
    }
    std::string img_dir = dir_of_path(mi.loaded_image);
    if (!img_dir.empty()) {
        std::string d = img_dir;
        if (d.back() != '\\' && d.back() != '/') d.push_back('\\');
        cands.push_back(d + target_pdb);
    }
    /* the CodeView record's own path last: a PDB left at its build path (Windows; not under SYMOPT_IGNORE_CVREC) */
    if (has_rsds && !(options & 0x00000080u) && pdb_name.find_first_of("\\/") != std::string::npos) cands.push_back(pdb_name);
    bool first_any = false;
    std::string any_path;
    uint8_t any_guid[16] = {};
    DWORD any_age = 0;
    for (const std::string &cand : cands) {
        char *uc = tt_win_to_unix(cand.c_str());
        if (!uc) continue;
        DWORD csig = 0, cage = 0;
        uint8_t cguid[16] = {};
        bool valid_pdb = read_pdb_sig_info(uc, &csig, &cage, cguid);
        free(uc);
        if (!valid_pdb) continue;
        if (has_rsds && memcmp(cguid, guid, 16) == 0 && cage == pdb_age) {
            mi.sym_type = 3 /* SymPdb */;
            mi.loaded_pdb = cand;
            mi.pdb_path = cand;
            mi.pdb_unmatched = FALSE;
            return;
        }
        if (!first_any) {
            first_any = true;
            any_path = cand;
            memcpy(any_guid, cguid, 16);
            any_age = cage;
        }
    }
    /* Win11 loads basename-matched PDB as unmatched when PE has no RSDS record (path.c:1722 module_test 6) or SYMOPT_LOAD_ANYTHING */
    if (first_any && (!has_rsds || (options & 0x00000040u /* SYMOPT_LOAD_ANYTHING */))) {
        mi.sym_type = 3 /* SymPdb */;
        mi.loaded_pdb = any_path;
        mi.pdb_path = any_path;
        memcpy(mi.pdb_guid, any_guid, 16);
        mi.pdb_age = any_age;
        mi.pdb_unmatched = TRUE;
    }
}

template <class C>
static BOOL symsrv_get_index_info_t(const std::string &file_str, SYMSRV_INDEX_INFO_T<C> *info)
{
    if (file_str.empty() || !info || !tt_mem_writable(info, sizeof(*info)) || info->sizeofstruct < sizeof(*info)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    char *u = tt_win_to_unix(file_str.c_str());
    if (!u) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return FALSE; }
    struct stat st;
    if (stat(u, &st) != 0 || !S_ISREG(st.st_mode)) {
        DWORD err = ERROR_FILE_NOT_FOUND_;
        if (errno == ENOENT) {
            std::string us(u);
            size_t sl = us.find_last_of('/');
            if (sl != std::string::npos && sl > 0) {
                struct stat pst;
                if (stat(us.substr(0, sl).c_str(), &pst) != 0) err = 3 /* ERROR_PATH_NOT_FOUND */;
            }
        }
        free(u);
        tt_set_last_error(err);
        return FALSE;
    }
    DWORD saved_sz = info->sizeofstruct;
    memset(info, 0, sizeof(*info));
    info->sizeofstruct = saved_sz;
    put(info->file, file_of_path(file_str), 261);

    DWORD ts = 0, imgsz = 0, pdb_sig = 0, pdb_age = 0;
    BOOL stripped = FALSE;
    std::string dbg_name, pdb_name;
    uint8_t guid[16] = {};
    bool has_rsds = false, has_nb10 = false, has_dbgdir = false;
    bool ok = false;
    DWORD fail_err = 11 /* ERROR_BAD_FORMAT */;

    if (read_pe_index_details(u, ts, imgsz, stripped, dbg_name, pdb_name, guid, pdb_sig, pdb_age, has_rsds, has_nb10, has_dbgdir)) {
        info->stripped = stripped;
        info->timestamp = ts;
        info->size = imgsz;
        if (!dbg_name.empty()) put(info->dbgfile, dbg_name, 261);
        if (!pdb_name.empty()) put(info->pdbfile, file_of_path(pdb_name), 261);
        if (has_rsds) memcpy(&info->guid, guid, 16);
        if (has_nb10) info->sig = pdb_sig;
        if (has_rsds || has_nb10) info->age = pdb_age;
        if (!has_dbgdir || (stripped && dbg_name.empty())) {
            ok = false;
            fail_err = 193 /* ERROR_BAD_EXE_FORMAT */;
        } else {
            ok = true;
        }
    } else if (read_pdb_sig_info(u, nullptr, &pdb_age, guid)) {
        memcpy(&info->guid, guid, 16);
        info->age = pdb_age;
        ok = true;
    } else if (read_dbg_file_info(u, &ts, &imgsz, &pdb_name, guid, &pdb_sig, &pdb_age, &has_rsds, &has_nb10, &has_dbgdir)) {
        info->timestamp = ts;
        info->size = imgsz;
        if (!pdb_name.empty()) put(info->pdbfile, file_of_path(pdb_name), 261);
        if (has_rsds) memcpy(&info->guid, guid, 16);
        if (has_nb10) info->sig = pdb_sig;
        if (has_rsds || has_nb10) info->age = pdb_age;
        if (!has_dbgdir) {
            ok = false;
            fail_err = 193 /* ERROR_BAD_EXE_FORMAT */;
        } else {
            ok = true;
        }
    }
    free(u);
    if (!ok) { tt_set_last_error(fail_err); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_SymSrvGetFileIndexInfo(const char *file, SYMSRV_INDEX_INFO_T<char> *info, DWORD flags)
{
    (void)flags;
    std::string fa;
    if (!read_guest_cstr(file, fa)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return symsrv_get_index_info_t<char>(fa, info);
}

static WINAPI BOOL tt_SymSrvGetFileIndexInfoW(const WCHAR *file, SYMSRV_INDEX_INFO_T<WCHAR> *info, DWORD flags)
{
    (void)flags;
    std::string fa;
    if (!read_guest_wstr(file, fa)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return symsrv_get_index_info_t<WCHAR>(fa, info);
}

static BOOL symsrv_get_file_indexes_impl(const std::string &file_str, SYMSRV_GUID_ *guid, DWORD *pdw1, DWORD *pdw2)
{
    if (file_str.empty() || !guid || !pdw1 || !pdw2 ||
        !tt_mem_writable(guid, sizeof(*guid)) || !tt_mem_writable(pdw1, sizeof(DWORD)) || !tt_mem_writable(pdw2, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    SYMSRV_INDEX_INFO_T<char> ii = {};
    ii.sizeofstruct = sizeof(ii);
    if (!symsrv_get_index_info_t<char>(file_str, &ii)) return FALSE;
    SYMSRV_GUID_ out_g = {};
    DWORD d1 = 0, d2 = 0;
    if (ii.timestamp || ii.size) {
        out_g.Data1 = ii.timestamp;
        d1 = ii.size;
    } else {
        bool zero_guid = true;
        const uint8_t *gb = (const uint8_t *)&ii.guid;
        for (int i = 0; i < 16; i++) if (gb[i]) { zero_guid = false; break; }
        if (!zero_guid) {
            out_g = ii.guid;
            d1 = ii.age;
        } else {
            out_g.Data1 = ii.sig;
            d1 = ii.age;
        }
    }
    if (!tt_poke_copy(guid, &out_g, sizeof out_g) || !tt_poke(pdw1, d1) || !tt_poke(pdw2, d2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymSrvGetFileIndexes(const char *file, SYMSRV_GUID_ *guid, DWORD *pdw1, DWORD *pdw2, DWORD flags)
{
    (void)flags;
    std::string fa;
    if (!read_guest_cstr(file, fa)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return symsrv_get_file_indexes_impl(fa, guid, pdw1, pdw2);
}

static WINAPI BOOL tt_SymSrvGetFileIndexesW(const WCHAR *file, SYMSRV_GUID_ *guid, DWORD *pdw1, DWORD *pdw2, DWORD flags)
{
    (void)flags;
    std::string fa;
    if (!read_guest_wstr(file, fa)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return symsrv_get_file_indexes_impl(fa, guid, pdw1, pdw2);
}


static WINAPI BOOL tt_SymUnDName64(IMAGEHLP_SYMBOL64_ *s, char *out, DWORD max_len)
{
    if (!s || !tt_mem_readable(s, sizeof(*s))) {
        tt_set_last_error(0xC0000005u);
        return FALSE;
    }
    if (!out || !max_len || !tt_mem_writable(out, max_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::string nm;
    if (!read_guest_cstr(s->Name, nm)) {
        tt_set_last_error(0xC0000005u);
        return FALSE;
    }
    if (nm.empty()) { out[0] = '\0'; return TRUE; }
    return tt_UnDecorateSymbolName(nm.c_str(), out, max_len, 0) > 0 ? TRUE : FALSE;
}

#ifndef __x86_64__
static WINAPI BOOL tt_SymUnDName(IMAGEHLP_SYMBOL_ *s, char *out, DWORD max_len)
{
    if (!s || !tt_mem_readable(s, sizeof(*s))) {
        tt_set_last_error(0xC0000005u);
        return FALSE;
    }
    if (!out || !max_len || !tt_mem_writable(out, max_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::string nm;
    if (!read_guest_cstr(s->Name, nm)) {
        tt_set_last_error(0xC0000005u);
        return FALSE;
    }
    if (nm.empty()) { out[0] = '\0'; return TRUE; }
    return tt_UnDecorateSymbolName(nm.c_str(), out, max_len, 0) > 0 ? TRUE : FALSE;
}
#endif

struct EXT_API_VERSION_ { WORD MajorVersion, MinorVersion, Revision, Reserved; };
static_assert(sizeof(EXT_API_VERSION_) == 8, "EXT_API_VERSION");

static EXT_API_VERSION_ *guest_ext_api_version()
{
    static EXT_API_VERSION_ *g_ver = nullptr;
    EXT_API_VERSION_ *p = __atomic_load_n(&g_ver, __ATOMIC_ACQUIRE);
    if (__builtin_expect(p != nullptr, 1)) return p;
    auto *n = static_cast<EXT_API_VERSION_ *>(tt_heap_alloc(sizeof(EXT_API_VERSION_), false));
    if (!n) return nullptr;
    *n = { 5, 5, 5, 0 };
    EXT_API_VERSION_ *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_ver, &exp, n, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
        tt_heap_free(n);
        return exp;
    }
    return n;
}

static WINAPI EXT_API_VERSION_ *tt_ExtensionApiVersion(void)
{
    return guest_ext_api_version();
}

struct WINDBG_EXTENSION_APIS64_HDR_ {
    ULONG nSize;
    void (CDECL *lpOutputRoutine)(const char *, ...);
    ULONG64 (WINAPI *lpGetExpressionRoutine)(const char *);
};
static WINDBG_EXTENSION_APIS64_HDR_ windbg_ext_hdr = {};
static std::atomic<int> g_wdbg_stack_force_ebp{ 0 };
static std::atomic<int> g_wdbg_stackdbg{ 0 };
static std::atomic<int> g_wdbg_vc7fpo{ 0 };
static std::atomic<int> g_wdbg_block_flags{ 0 };

static WINAPI void tt_WinDbgExtensionDllInit(void *ext_apis, WORD major, WORD minor)
{
    WINDBG_EXTENSION_APIS64_HDR_ hdr = {};
    ULONG sz = 0;
    if (ext_apis && tt_mem_readable(ext_apis, sizeof(ULONG)) && tt_peek_copy(&sz, ext_apis, sizeof(ULONG))) {
        size_t copy = sz < sizeof(hdr) ? sz : sizeof(hdr);
        if (copy >= sizeof(ULONG) && tt_mem_readable(ext_apis, copy))
            (void)tt_peek_copy(&hdr, ext_apis, copy);
    }
    tt::SysvScopedLock l(sym_lock);
    windbg_ext_apis = ext_apis;
    windbg_ext_hdr = hdr;
    windbg_ext_major = major;
    windbg_ext_minor = minor;
}

/* UnDecorateSymbolName: undecorated names are copied; MSVC names go through the C++ runtime's undecorator */
static WINAPI DWORD tt_UnDecorateSymbolName(const char *name, char *out, DWORD n, DWORD flags)
{
    std::string in_name;
    if (!name || !out || n < 2 || !tt_peek_guest_astr(name, in_name) || !tt_mem_writable(out, 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    DWORD cap = n > 65536u ? 65536u : n;
    std::vector<char> tmp(cap, 0);
    size_t rlen = 0;
    bool done = false;
    /* Windows hands the undecorator n - 1 (at most n - 2 characters come back); "" undecorates to " ?? " */
    if (in_name.empty()) {
        snprintf(tmp.data(), cap - 1, "%s", " ?? ");
        done = true;
    } else if (in_name[0] == '?') {
        typedef char *(CDECL *und_t)(char *, const char *, int, void *, void *, unsigned short);
        und_t und = API("msvcrt", "__unDName", und_t);
        if (und) {
            if (!und(tmp.data(), in_name.c_str(), (int)cap - 1, nullptr, nullptr, (unsigned short)flags)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return 0;
            }
            rlen = strnlen(tmp.data(), cap);
            /* dbghelp prefixes truncated single-segment "?name" (no '@') with " ?? " (Win11 26100) */
            const size_t nlen = in_name.size();
            if (!(flags & (0x1000u /* UNDNAME_NAME_ONLY */ | 0x2000u /* UNDNAME_NO_ARGUMENTS */)) &&
                nlen > 1 && in_name[1] != '?' && !memchr(in_name.data() + 1, '@', nlen - 1) &&
                rlen == nlen && !memcmp(tmp.data(), in_name.data(), nlen)) {
                snprintf(tmp.data(), cap - 1, " ?? %s", in_name.c_str() + 1);
            }
            done = true;
        }
    }
    if (!done) snprintf(tmp.data(), cap - 1, "%s", in_name.c_str());
    rlen = strnlen(tmp.data(), cap);
    if (rlen >= cap) { rlen = cap - 1; tmp[rlen] = 0; }
    if (!tt_mem_writable(out, rlen + 1) || !tt_poke_copy(out, tmp.data(), rlen + 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    if (!rlen) tt_set_last_error(ERROR_INVALID_PARAMETER_);
    return (DWORD)rlen;
}
static WINAPI DWORD tt_UnDecorateSymbolNameW(const WCHAR *name, WCHAR *out, DWORD n, DWORD flags)
{
    std::u16string wname;
    if (!name || !tt_peek_guest_wstr(name, wname)) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return 0;
    }
    if (n == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    if (n == 1) {
        if (out && tt_mem_writable(out, sizeof(WCHAR))) out[0] = 0;
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    DWORD cap = n > 65536u ? 65536u : n;
    tt::U8 u(reinterpret_cast<const WCHAR *>(wname.c_str()));
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::vector<char> b;
    if (!tt::try_vec_grow(b, cap)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    b.resize(cap);
    DWORD r = tt_UnDecorateSymbolName(u.c_str(), b.data(), cap, flags);
    if (!r) return 0;
    if (!out) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return r;
    }
    int need = tt_utf8_to_utf16(b.data(), -1, nullptr, 0);
    if (need <= 0) return 0;
    DWORD wcount = (DWORD)need < cap ? (DWORD)need : cap;
    if (!tt_mem_writable(out, (size_t)wcount * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    int wrote = tt_utf8_to_utf16(b.data(), -1, out, (int)cap);
    if (wrote <= 0) { out[0] = 0; return 0; }
    if ((DWORD)wrote >= cap) out[cap - 1] = 0;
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
/* Windows' sizes on both architectures (i386: DWORD64 8-aligned, include/titania.h); StackWalkEx checks StackFrameSize */
static_assert(sizeof(KDHELP64_) == 112 && sizeof(STACKFRAME64_) == 264 && sizeof(STACKFRAME_EX_) == 272, "STACKFRAME64 ABI");
bool read_mem(HANDLE process, read_mem_t rd, DWORD64 addr, void *buf, DWORD n)
{
    if (rd) {
        if (!tt_code_callable((const void *)rd)) return false;
        DWORD got = 0;
        BOOL ok;
        { tt::AppCall app; ok = rd(process, addr, buf, n, &got); }
        return ok && got == n;
    }
    if (addr > (DWORD64)(uintptr_t)-1) return false;
    HANDLE h = is_self(process) ? (HANDLE)(LONG_PTR)-1 : process;
    DWORD saved_err = tt_get_last_error();
    SIZE_T got = 0;
    BOOL ok = tt_vm_read(h, (const void *)(uintptr_t)addr, buf, n, &got, false);
    tt_set_last_error(saved_err);
    return ok && got == n;
}
bool read_remote_pe_view(HANDLE process, read_mem_t rd, DWORD64 base, uint8_t hdr[4096], tt_pe_view &pe, bool need_sections)
{
    if (!base) return false;
    if (!read_mem(process, rd, base, hdr, 4096)) {
        if (!read_mem(process, rd, base, hdr, 1024)) return false;
        return tt_pe_parse(hdr, 1024, &pe, need_sections);
    }
    return tt_pe_parse(hdr, 4096, &pe, need_sections);
}
bool remote_addr_in_code_section(HANDLE process, read_mem_t rd, DWORD64 base, DWORD64 addr)
{
    std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[4096]);
    if (!hdr) return false;
    tt_pe_view pe{};
    if (!read_remote_pe_view(process, rd, base, hdr.get(), pe, true) || addr < base) return false;
    DWORD64 rva = addr - base;
    if (pe.size_of_image && rva >= pe.size_of_image) return false;
    for (uint16_t i = 0; i < pe.num_sections; i++) {
        IMAGE_SECTION_HEADER sh;
        memcpy(&sh, hdr.get() + pe.sections_off + (size_t)i * sizeof sh, sizeof sh);
        if (!(sh.Characteristics & 0x20000020u)) continue;
        DWORD vsz = sh.VirtualSize ? sh.VirtualSize : sh.SizeOfRawData;
        if (rva >= sh.VirtualAddress && rva < (DWORD64)sh.VirtualAddress + vsz) return true;
    }
    return false;
}
#ifdef __x86_64__
DWORD64 *rm_int_reg(CONTEXT *c, int r) { return &c->Rax + (r & 15); }
int rm_op_slots(uint8_t op, uint8_t info)
{
    switch (op) {
    case 1: return info ? 3 : 2;   /* UWOP_ALLOC_LARGE */
    case 4: case 7: case 8: return 2;
    case 5: case 9: return 3;
    default: return 1;
    }
}
bool rm_in_epilog(HANDLE process, read_mem_t rd, DWORD64 pc, DWORD64 base, const RUNTIME_FUNCTION &fe)
{
    auto rd8 = [&](DWORD64 a, uint8_t &v) { return read_mem(process, rd, a, &v, 1); };
    auto rd32 = [&](DWORD64 a, uint32_t &v) { return read_mem(process, rd, a, &v, 4); };
    uint8_t b0 = 0, b1 = 0, b2 = 0;
    if (!rd8(pc, b0)) return false;
    if ((b0 & 0xF8) == 0x48) {
        if (!rd8(pc + 1, b1)) return false;
        if ((b1 == 0x81 || b1 == 0x83) && b0 == 0x48) {
            if (!rd8(pc + 2, b2)) return false;
            if (b2 == 0xC4) pc += (b1 == 0x81) ? 7u : 4u;
        } else if (b1 == 0x8D) {
            if (!rd8(pc + 2, b2)) return false;
            if ((b0 & 0x06) || ((b2 >> 3) & 7) != 4) return false;
            uint8_t mod = b2 >> 6, rm = b2 & 7;
            if (mod == 3) return false;
            size_t step = 3;
            if (rm == 4) {
                uint8_t sib = 0;
                if (!rd8(pc + 3, sib)) return false;
                if (((sib >> 3) & 7) != 4) return false;
                if (mod == 0 && (sib & 7) == 5) return false;
                step = 4;
            } else if (mod == 0 && rm == 5) {
                return false;
            }
            if (mod == 1) step += 1;
            else if (mod == 2) step += 4;
            pc += step;
        }
    }
    for (int g = 0; g < 64; g++) {
        uint8_t rex = 0, op = 0;
        if (!rd8(pc, op)) return false;
        if ((op & 0xF0) == 0x40) { rex = op & 0x0F; pc++; if (!rd8(pc, op)) return false; }
        if (op >= 0x58 && op <= 0x5F) { pc++; continue; }
        if (op == 0xC2 || op == 0xC3) return true;
        if (op == 0xF3) { uint8_t nxt = 0; return rd8(pc + 1, nxt) && nxt == 0xC3; }
        if (op == 0xE9 || op == 0xEB) {
            DWORD64 t = 0;
            if (op == 0xE9) { uint32_t rel = 0; if (!rd32(pc + 1, rel)) return false; t = pc + 5 + (int32_t)rel; }
            else { uint8_t rel8 = 0; if (!rd8(pc + 1, rel8)) return false; t = pc + 2 + (int8_t)rel8; }
            if (t < base) return true;
            DWORD64 rva = t - base;
            return !(rva >= fe.BeginAddress && rva < fe.EndAddress);
        }
        if (op == 0xFF) {
            uint8_t modrm = 0; if (!rd8(pc + 1, modrm)) return false;
            return rex == 8 ? ((modrm >> 3) & 7) == 4 : (rex == 0 && modrm == 0x25);
        }
        return false;
    }
    return false;
}
bool rm_run_epilog(HANDLE process, read_mem_t rd, DWORD64 pc, CONTEXT *ctx)
{
    auto rd8 = [&](DWORD64 a, uint8_t &v) { return read_mem(process, rd, a, &v, 1); };
    auto rd16 = [&](DWORD64 a, uint16_t &v) { return read_mem(process, rd, a, &v, 2); };
    auto rd32 = [&](DWORD64 a, uint32_t &v) { return read_mem(process, rd, a, &v, 4); };
    auto rd64 = [&](DWORD64 a, DWORD64 &v) { return read_mem(process, rd, a, &v, 8); };
    for (int g = 0; g < 64; g++) {
        uint8_t rex = 0, op = 0;
        if (!rd8(pc, op)) return false;
        if ((op & 0xF0) == 0x40) { rex = op & 0x0F; pc++; if (!rd8(pc, op)) return false; }
        if (op >= 0x58 && op <= 0x5F) {
            DWORD64 val = 0;
            if (!rd64(ctx->Rsp, val)) return false;
            *rm_int_reg(ctx, (op - 0x58) + (rex & 1) * 8) = val;
            ctx->Rsp += 8; pc++; continue;
        }
        if (op == 0x81) { uint32_t imm = 0; if (!rd32(pc + 2, imm)) return false; ctx->Rsp += (int32_t)imm; pc += 6; continue; }
        if (op == 0x83) { uint8_t imm = 0; if (!rd8(pc + 2, imm)) return false; ctx->Rsp += (int8_t)imm; pc += 3; continue; }
        if (op == 0x8D) {
            uint8_t modrm = 0; if (!rd8(pc + 1, modrm)) return false;
            uint8_t mod = modrm >> 6, rm = modrm & 7;
            if (mod == 3) return false;
            int reg = rm + (rex & 1) * 8;
            size_t disp_off = 2;
            if (rm == 4) {
                uint8_t sib = 0; if (!rd8(pc + 2, sib)) return false;
                if (((sib >> 3) & 7) != 4 || (mod == 0 && (sib & 7) == 5)) return false;
                reg = (sib & 7) + (rex & 1) * 8; disp_off = 3;
            } else if (mod == 0 && rm == 5) {
                return false;
            }
            if (mod == 0) { ctx->Rsp = *rm_int_reg(ctx, reg); pc += disp_off; }
            else if (mod == 1) { uint8_t d8 = 0; if (!rd8(pc + disp_off, d8)) return false; ctx->Rsp = *rm_int_reg(ctx, reg) + (int8_t)d8; pc += disp_off + 1; }
            else { uint32_t d32 = 0; if (!rd32(pc + disp_off, d32)) return false; ctx->Rsp = *rm_int_reg(ctx, reg) + (int32_t)d32; pc += disp_off + 4; }
            continue;
        }
        if (op == 0xC2) {
            DWORD64 rip = 0; uint16_t imm16 = 0;
            if (!rd64(ctx->Rsp, rip) || !rd16(pc + 1, imm16)) return false;
            ctx->Rip = rip; ctx->Rsp += 8 + imm16; return true;
        }
        if (op == 0xC3 || op == 0xF3 || op == 0xFF || op == 0xE9 || op == 0xEB) {
            DWORD64 rip = 0; if (!rd64(ctx->Rsp, rip)) return false;
            ctx->Rip = rip; ctx->Rsp += 8; return true;
        }
        return false;
    }
    return false;
}
/* Unwind one x64 frame exclusively via read_mem (remote process or custom ReadMemoryRoutine) */
bool remote_virtual_unwind(HANDLE process, read_mem_t rd, DWORD64 base, DWORD64 pc, RUNTIME_FUNCTION cur_fe, CONTEXT *ctx)
{
    CONTEXT tmp = *ctx;
    DWORD64 frame = tmp.Rsp;
    bool mach_frame = false, chained = false;
    for (int chain = 0; ; chain++) {
        if (chain >= 64) return false;
        for (int hops = 0; (cur_fe.UnwindData & 1u) && hops < 32; hops++) {
            if (!read_mem(process, rd, base + (cur_fe.UnwindData & ~1u), &cur_fe, sizeof cur_fe)) return false;
        }
        if (cur_fe.UnwindData & 1u) return false;
        DWORD64 info_addr = base + cur_fe.UnwindData;
        uint32_t hdr = 0;
        if (!read_mem(process, rd, info_addr, &hdr, 4)) return false;
        uint8_t version = (uint8_t)(hdr & 7u);
        uint8_t flags = (uint8_t)((hdr >> 3) & 0x1Fu);
        uint8_t prolog = (uint8_t)((hdr >> 8) & 0xFFu);
        uint8_t ncodes = (uint8_t)((hdr >> 16) & 0xFFu);
        uint8_t frame_reg = (uint8_t)((hdr >> 24) & 0x0Fu);
        uint8_t frame_off = (uint8_t)((hdr >> 28) & 0x0Fu);
        if (version != 1 && version != 2) return false;
        uint16_t codes[256] = {};
        if (ncodes && !read_mem(process, rd, info_addr + 4, codes, (DWORD)ncodes * 2u)) return false;
        DWORD64 off = chained ? ~(DWORD64)0 : (pc - base - cur_fe.BeginAddress);
        if (!chained) {
            frame = tmp.Rsp;
            if (frame_reg) {
                bool set = off >= prolog;
                if (!set) {
                    for (int i = 0; i < (int)ncodes;) {
                        uint8_t co = (uint8_t)(codes[i] & 0xFFu), op = (uint8_t)((codes[i] >> 8) & 0x0Fu), info = (uint8_t)((codes[i] >> 12) & 0x0Fu);
                        if (op == 3 && off >= co) { set = true; break; }
                        i += rm_op_slots(op, info);
                    }
                }
                if (set) frame = *rm_int_reg(&tmp, frame_reg) - (DWORD64)frame_off * 16u;
            }
            if (ncodes > 0 && off >= prolog && rm_in_epilog(process, rd, pc, base, cur_fe)) {
                if (!rm_run_epilog(process, rd, pc, &tmp)) return false;
                *ctx = tmp;
                return true;
            }
        }
        for (int i = 0; i < (int)ncodes;) {
            uint8_t co = (uint8_t)(codes[i] & 0xFFu);
            uint8_t op = (uint8_t)((codes[i] >> 8) & 0x0Fu);
            uint8_t info = (uint8_t)((codes[i] >> 12) & 0x0Fu);
            int slots = rm_op_slots(op, info);
            if (off < prolog && off < co) { i += slots; continue; }
            switch (op) {
            case 0: { /* UWOP_PUSH_NONVOL */
                DWORD64 v = 0; if (!read_mem(process, rd, tmp.Rsp, &v, 8)) return false;
                *rm_int_reg(&tmp, info) = v; tmp.Rsp += 8; break;
            }
            case 1: /* UWOP_ALLOC_LARGE */
                if (info) { if (i + 2 >= (int)ncodes) return false; uint32_t sz = 0; memcpy(&sz, &codes[i + 1], 4); tmp.Rsp += sz; }
                else { if (i + 1 >= (int)ncodes) return false; tmp.Rsp += (DWORD64)codes[i + 1] * 8u; }
                break;
            case 2: tmp.Rsp += ((DWORD64)info + 1u) * 8u; break; /* UWOP_ALLOC_SMALL */
            case 3: tmp.Rsp = frame_reg ? (*rm_int_reg(&tmp, frame_reg) - (DWORD64)frame_off * 16u) : frame; break;
            case 4: { /* UWOP_SAVE_NONVOL */
                if (i + 1 >= (int)ncodes) return false;
                DWORD64 v = 0; if (!read_mem(process, rd, frame + (DWORD64)codes[i + 1] * 8u, &v, 8)) return false;
                *rm_int_reg(&tmp, info) = v; break;
            }
            case 5: { /* UWOP_SAVE_NONVOL_FAR */
                if (i + 2 >= (int)ncodes) return false;
                uint32_t off32 = 0; memcpy(&off32, &codes[i + 1], 4);
                DWORD64 v = 0; if (!read_mem(process, rd, frame + off32, &v, 8)) return false;
                *rm_int_reg(&tmp, info) = v; break;
            }
            case 8: { /* UWOP_SAVE_XMM128 */
                if (i + 1 >= (int)ncodes) return false;
                if (!read_mem(process, rd, frame + (DWORD64)codes[i + 1] * 16u, &tmp.FltSave.XmmRegisters[info & 15], 16)) return false;
                break;
            }
            case 9: { /* UWOP_SAVE_XMM128_FAR */
                if (i + 2 >= (int)ncodes) return false;
                uint32_t off32 = 0; memcpy(&off32, &codes[i + 1], 4);
                if (!read_mem(process, rd, frame + off32, &tmp.FltSave.XmmRegisters[info & 15], 16)) return false;
                break;
            }
            case 10: { /* UWOP_PUSH_MACHFRAME */
                DWORD64 msp = tmp.Rsp + (info ? 8u : 0u), new_rip = 0, new_rsp = 0;
                if (!read_mem(process, rd, msp, &new_rip, 8) || !read_mem(process, rd, msp + 24, &new_rsp, 8)) return false;
                tmp.Rip = new_rip; tmp.Rsp = new_rsp; mach_frame = true; break;
            }
            default: break;
            }
            i += slots;
        }
        if (!(flags & 4u /* UNW_FLAG_CHAININFO */)) break;
        DWORD64 chain_addr = info_addr + 4u + (((DWORD64)ncodes + 1u) & ~(DWORD64)1u) * 2u;
        if (!read_mem(process, rd, chain_addr, &cur_fe, sizeof cur_fe)) return false;
        chained = true;
    }
    if (!mach_frame) {
        DWORD64 new_rip = 0;
        if (!read_mem(process, rd, tmp.Rsp, &new_rip, 8)) return false;
        tmp.Rip = new_rip; tmp.Rsp += 8;
    }
    *ctx = tmp;
    return true;
}
#endif
}
#ifdef __x86_64__
static bool remote_lookup_rf(HANDLE process, read_mem_t rd, DWORD64 base, DWORD64 pc, RUNTIME_FUNCTION *out)
{
    std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[4096]);
    if (!hdr) return false;
    tt_pe_view pe{};
    if (!read_remote_pe_view(process, rd, base, hdr.get(), pe, false) || !pe.is_pe64 || pc < base) return false;
    DWORD64 limit = pe.size_of_image ? (DWORD64)pe.size_of_image : 0x100000000ULL;
    if (pc - base >= limit) return false;
    uint32_t pdata_rva = 0, pdata_sz = 0;
    if (!tt_pe_dir(&pe, 3 /* EXCEPTION */, &pdata_rva, &pdata_sz) || !pdata_rva || pdata_sz < sizeof(RUNTIME_FUNCTION)) return false;
    DWORD rva = (DWORD)(pc - base);
    DWORD count = pdata_sz / (DWORD)sizeof(RUNTIME_FUNCTION);
    DWORD lo = 0, hi = count;
    while (hi - lo > 32u) {
        DWORD mid = lo + (hi - lo) / 2u;
        RUNTIME_FUNCTION rf = {};
        if (!read_mem(process, rd, base + pdata_rva + (DWORD64)mid * sizeof(RUNTIME_FUNCTION), &rf, sizeof rf)) return false;
        if (rva < rf.BeginAddress) hi = mid;
        else if (rva >= rf.EndAddress) lo = mid + 1u;
        else { *out = rf; return true; }
    }
    DWORD n = hi - lo;
    if (!n) return false;
    RUNTIME_FUNCTION batch[32];
    if (!read_mem(process, rd, base + pdata_rva + (DWORD64)lo * sizeof(RUNTIME_FUNCTION), batch, n * (DWORD)sizeof(RUNTIME_FUNCTION))) return false;
    DWORD blo = 0, bhi = n;
    while (blo < bhi) {
        DWORD mid = blo + (bhi - blo) / 2u;
        if (rva < batch[mid].BeginAddress) bhi = mid;
        else if (rva >= batch[mid].EndAddress) blo = mid + 1u;
        else { *out = batch[mid]; return true; }
    }
    return false;
}
#endif
/* one frame per call: the first call reports the frame the context describes, later calls unwind */
static BOOL walk(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME64_ *f, void *ctxp, read_mem_t rd, void *fta_p = nullptr, void *gmb_p = nullptr)
{
    (void)thread;
    if (!f || !ctxp || !tt_mem_writable(f, sizeof *f) || !tt_mem_writable(ctxp, sizeof(CONTEXT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    const bool self = is_self(process);
    const bool remote = !self || rd != nullptr;
    gmb_t gmb = (gmb_t)gmb_p;
    const bool gmb_is_builtin = gmb && tt_builtin_thunk_target((const void *)gmb) == (const void *)tt_SymGetModuleBase64;
#ifdef __x86_64__
    fta_t fta = (fta_t)fta_p;
    const bool fta_is_builtin = fta && tt_builtin_thunk_target((const void *)fta) == (const void *)tt_SymFunctionTableAccess64;
#else
    (void)fta_p;
#endif
    tt::Box<std::vector<remote_mod_dbg>> rmods_box;
    if (!rmods_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &rmods = *rmods_box;
    bool rmods_loaded = false;
    auto find_mod_base = [&](DWORD64 addr) -> DWORD64 {
        if (!addr) return 0;
        if (gmb && tt_code_callable((const void *)gmb)) {
            DWORD64 b;
            { tt::AppCall app; b = gmb(process, addr); }
            if (b) return b;
        }
        if (self) {
            DWORD64 b = 0;
            tt::with_module_by_addr((void *)(uintptr_t)addr, [&](tt_module *m) {
                if (m && m->base) b = (DWORD64)(uintptr_t)m->base;
                return false;
            });
            if (b) return b;
        }
        if (remote && !gmb_is_builtin) {
            DWORD64 b = tt_SymGetModuleBase64(process, addr);
            if (b) return b;
        }
        if (!self) {
            if (!rmods_loaded) {
                rmods_loaded = true;
                collect_remote_modules_dbg(process, rmods, nullptr, false);
            }
            for (const auto &r : rmods) {
                if (r.base && addr >= r.base && (!r.size || addr < r.base + r.size)) return r.base;
            }
        }
        return 0;
    };
#ifdef __x86_64__
    if (machine != 0x8664) { f->AddrReturn.Offset = 0; tt_set_last_error(0); return FALSE; }   /* not this machine: no frames, ERROR_SUCCESS (Windows) */
    CONTEXT *ctx = (CONTEXT *)ctxp;
    auto in_pe = [&](DWORD64 addr) -> bool { return find_mod_base(addr) != 0; };
    auto in_pe_code = [&](DWORD64 addr) -> bool {
        if (!addr) return false;
        if (remote) {
            DWORD64 mb = find_mod_base(addr);
            return mb != 0 && remote_addr_in_code_section(process, rd, mb, addr);
        }
        void *base = nullptr;
        tt::with_module_by_addr((void *)addr, [&](tt_module *m) -> bool {
            if (m && m->base && !m->builtin) base = m->base;
            return false;
        });
        if (!base) return false;
        std::vector<IMAGE_SECTION_HEADER> secs;
        if (!peek_pe_sections(base, secs, 1024)) return false;
        DWORD64 rva = addr - (DWORD64)(uintptr_t)base;
        for (const auto &sh : secs) {
            if (!(sh.Characteristics & 0x20000020u)) continue;
            DWORD vsz = sh.VirtualSize ? sh.VirtualSize : sh.SizeOfRawData;
            if (rva >= sh.VirtualAddress && rva < (DWORD64)sh.VirtualAddress + vsz) return true;
        }
        return false;
    };
    auto bridge_host_to_pe = [&](DWORD64 sp_in, DWORD64 &out_pc, DWORD64 &out_sp) -> bool {
        DWORD64 sp = sp_in & ~(DWORD64)7;
        for (DWORD off = 0; off < 16384; off += 8) {
            DWORD64 cand = 0;
            if (!read_mem(process, rd, sp + off, &cand, 8)) break;
            if (in_pe_code(cand)) { out_pc = cand; out_sp = sp + off + 8; return true; }
        }
        return false;
    };
    auto step_x64 = [&](CONTEXT &c, DWORD64 prev_sp) -> bool {
        DWORD64 pc = c.Rip;
        DWORD64 mb = find_mod_base(pc);
        if (!mb) {
            DWORD64 pe_pc = 0, pe_sp = 0;
            if (!bridge_host_to_pe(c.Rsp, pe_pc, pe_sp)) return false;
            c.Rip = pe_pc; c.Rsp = pe_sp;
        } else if (remote || (fta && !fta_is_builtin)) {
            RUNTIME_FUNCTION rf = {};
            bool have_rf = false;
            if (fta && !fta_is_builtin && tt_code_callable((const void *)fta)) {
                void *p;
                { tt::AppCall app; p = fta(process, pc); }
                if (p && tt_mem_readable(p, sizeof rf) && tt_peek_copy(&rf, p, sizeof rf)) have_rf = true;
            }
            if (!have_rf) have_rf = remote_lookup_rf(process, rd, mb, pc, &rf);
            if (have_rf) {
                if (!remote_virtual_unwind(process, rd, mb, pc, rf, &c)) return false;
            } else {
                DWORD64 ret = 0;
                if (!read_mem(process, rd, c.Rsp, &ret, 8)) return false;
                c.Rip = ret; c.Rsp += 8;
            }
        } else {
            typedef RUNTIME_FUNCTION *(WINAPI *lookup_t)(DWORD64, DWORD64 *, void *);
            typedef void *(WINAPI *unwind_t)(DWORD, DWORD64, DWORD64, RUNTIME_FUNCTION *, CONTEXT *, void **, DWORD64 *, void *);
            DWORD64 base = 0, frame = 0; void *data = nullptr;
            static void *s_lk, *s_vu;
            RUNTIME_FUNCTION *fe = NT_API(&s_lk, "RtlLookupFunctionEntry", lookup_t)(pc, &base, nullptr);
            DWORD64 probe = 0;
            if (fe && read_mem(process, rd, c.Rsp, &probe, 8)) {
                CONTEXT tmp = c;
                NT_API(&s_vu, "RtlVirtualUnwind", unwind_t)(0, base, pc, fe, &tmp, &data, &frame, nullptr);
                c = tmp;
            } else {
                DWORD64 ret = 0;
                if (!read_mem(process, rd, c.Rsp, &ret, 8)) return false;
                c.Rip = ret; c.Rsp += 8;
            }
        }
        return c.Rip != 0 && c.Rsp > prev_sp && in_pe(c.Rip);
    };
    if (f->Reserved[0] == 0) {                                          /* first call: start where the context is */
        f->Reserved[0] = 1;
        if (f->AddrPC.Offset) ctx->Rip = f->AddrPC.Offset; else f->AddrPC.Offset = ctx->Rip;
        if (f->AddrStack.Offset) ctx->Rsp = f->AddrStack.Offset; else f->AddrStack.Offset = ctx->Rsp;
        if (f->AddrFrame.Offset) ctx->Rbp = f->AddrFrame.Offset; else f->AddrFrame.Offset = ctx->Rbp;
        if (!f->AddrPC.Offset) { f->AddrReturn.Offset = 0; return FALSE; }
    } else {
        if (!step_x64(*ctx, f->AddrStack.Offset)) { f->AddrReturn.Offset = 0; return FALSE; }
        f->AddrPC.Offset = ctx->Rip; f->AddrStack.Offset = ctx->Rsp; f->AddrFrame.Offset = ctx->Rbp;
    }
    f->AddrPC.Mode = f->AddrStack.Mode = f->AddrFrame.Mode = f->AddrReturn.Mode = 3 /* AddrModeFlat */;
    if (fta && !fta_is_builtin) {
        if (tt_code_callable((const void *)fta)) { tt::AppCall app; f->FuncTableEntry = fta(process, f->AddrPC.Offset); }
        else f->FuncTableEntry = nullptr;
    } else if (remote) {
        static thread_local RUNTIME_FUNCTION walk_rf;
        DWORD64 mb = find_mod_base(f->AddrPC.Offset);
        f->FuncTableEntry = (mb && remote_lookup_rf(process, rd, mb, f->AddrPC.Offset, &walk_rf)) ? &walk_rf : nullptr;
    } else if (fta) {
        if (tt_code_callable((const void *)fta)) { tt::AppCall app; f->FuncTableEntry = fta(process, f->AddrPC.Offset); }
        else f->FuncTableEntry = nullptr;
    } else {
        f->FuncTableEntry = lookup_func_table_entry(f->AddrPC.Offset);
    }
    /* the return address: unwind a copy one step further; clear AddrReturn when the next frame cannot unwind */
    CONTEXT next = *ctx;
    f->AddrReturn.Offset = step_x64(next, f->AddrStack.Offset) ? next.Rip : 0;
    for (int i = 0; i < 4; i++) { DWORD64 v = 0; read_mem(process, rd, next.Rsp + 8 * i, &v, 8); f->Params[i] = v; }   /* the caller's home space */
    f->Far = FALSE; f->Virtual = TRUE;
    return f->AddrPC.Offset != 0;
#else
    if (machine != 0x14C) { f->AddrReturn.Offset = 0; tt_set_last_error(0); return FALSE; }   /* not this machine: no frames, ERROR_SUCCESS (Windows) */
    CONTEXT *ctx = (CONTEXT *)ctxp;
    auto in_pe_code32 = [&](DWORD addr) -> bool {
        if (!addr) return false;
        if (remote) {
            DWORD64 mb = find_mod_base((DWORD64)addr);
            return mb != 0 && remote_addr_in_code_section(process, rd, mb, (DWORD64)addr);
        }
        void *base = nullptr;
        tt::with_module_by_addr((void *)(uintptr_t)addr, [&](tt_module *m) -> bool {
            if (m && m->base && !m->builtin) base = m->base;
            return false;
        });
        if (!base) return false;
        std::vector<IMAGE_SECTION_HEADER> secs;
        if (!peek_pe_sections(base, secs, 1024)) return false;
        DWORD64 rva = (DWORD64)addr - (DWORD64)(uintptr_t)base;
        for (const auto &sh : secs) {
            if (!(sh.Characteristics & 0x20000020u)) continue;
            DWORD vsz = sh.VirtualSize ? sh.VirtualSize : sh.SizeOfRawData;
            if (rva >= sh.VirtualAddress && rva < (DWORD64)sh.VirtualAddress + vsz) return true;
        }
        return false;
    };
    auto bridge_host_to_pe32 = [&](DWORD sp_in, DWORD limit_off, DWORD &out_pc, DWORD &out_sp) -> bool {
        DWORD sp = sp_in & ~3u;
        for (DWORD off = 0; off < limit_off; off += 4) {
            DWORD cand = 0;
            if (!read_mem(process, rd, sp + off, &cand, 4)) break;
            if (in_pe_code32(cand)) { out_pc = cand; out_sp = sp + off + 4; return true; }
        }
        return false;
    };
    if (f->Reserved[0] == 0) {
        f->Reserved[0] = 1;
        if (!f->AddrPC.Offset) f->AddrPC.Offset = ctx->Eip;
        if (!f->AddrStack.Offset) f->AddrStack.Offset = ctx->Esp;
        if (!f->AddrFrame.Offset) f->AddrFrame.Offset = ctx->Ebp;
        if (!f->AddrPC.Offset) { f->AddrReturn.Offset = 0; return FALSE; }
    } else {                                                            /* leaf/host builtin frame, then EBP chain */
        DWORD sp = (DWORD)f->AddrStack.Offset, ebp = (DWORD)f->AddrFrame.Offset, link[2];
        DWORD pe_pc = 0, pe_sp = 0;
        DWORD below_ebp = (ebp > sp && ebp - sp < 16384u) ? (ebp - sp) : 16384u;
        if (!in_pe_code32((DWORD)f->AddrPC.Offset) && sp && !(sp & 3) &&
            bridge_host_to_pe32(sp, below_ebp, pe_pc, pe_sp)) {
            f->AddrPC.Offset = pe_pc; f->AddrStack.Offset = pe_sp;
            ctx->Eip = pe_pc; ctx->Esp = pe_sp;
        } else if (ebp && !(ebp & 3) && read_mem(process, rd, ebp, link, 8) && link[0] > ebp && link[1]) {
            f->AddrPC.Offset = link[1]; f->AddrStack.Offset = ebp + 8; f->AddrFrame.Offset = link[0];
            ctx->Eip = link[1]; ctx->Esp = ebp + 8; ctx->Ebp = link[0];
        } else if (!in_pe_code32((DWORD)f->AddrPC.Offset) && bridge_host_to_pe32(sp, 16384u, pe_pc, pe_sp)) {
            f->AddrPC.Offset = pe_pc; f->AddrStack.Offset = pe_sp;
            ctx->Eip = pe_pc; ctx->Esp = pe_sp;
        } else {
            f->AddrReturn.Offset = 0;
            return FALSE;
        }
    }
    f->AddrPC.Mode = f->AddrStack.Mode = f->AddrFrame.Mode = f->AddrReturn.Mode = 3;
    DWORD sp = (DWORD)f->AddrStack.Offset, ebp = (DWORD)f->AddrFrame.Offset, link[2] = {};
    DWORD pe_pc = 0, pe_sp = 0;
    DWORD below_ebp = (ebp > sp && ebp - sp < 16384u) ? (ebp - sp) : 16384u;
    if (!in_pe_code32((DWORD)f->AddrPC.Offset) && sp && !(sp & 3) &&
        bridge_host_to_pe32(sp, below_ebp, pe_pc, pe_sp))
        f->AddrReturn.Offset = pe_pc;
    else if (ebp && !(ebp & 3) && read_mem(process, rd, ebp, link, 8) && link[0] > ebp && link[1])
        f->AddrReturn.Offset = link[1];
    else if (!in_pe_code32((DWORD)f->AddrPC.Offset) && bridge_host_to_pe32(sp, 16384u, pe_pc, pe_sp))
        f->AddrReturn.Offset = pe_pc;
    else
        f->AddrReturn.Offset = 0;
    for (int i = 0; i < 4; i++) { DWORD v = 0; read_mem(process, rd, f->AddrFrame.Offset + 8 + 4 * i, &v, 4); f->Params[i] = v; }
    f->FuncTableEntry = nullptr; f->Far = FALSE; f->Virtual = TRUE;
    return TRUE;
#endif
}
static WINAPI BOOL tt_StackWalk64(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME64_ *f, void *ctx, read_mem_t rd, void *fta, void *gmb, void *tr)
{ (void)tr; return walk(machine, process, thread, f, ctx, rd, fta, gmb); }
static WINAPI BOOL tt_StackWalkEx(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME_EX_ *f, void *ctx, read_mem_t rd, void *fta, void *gmb, void *tr, DWORD flags)
{
    (void)tr; (void)flags;
    if (!f || !ctx || !tt_mem_writable(f, sizeof *f) || !tt_mem_writable(ctx, sizeof(CONTEXT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
#ifdef __x86_64__
    if (machine != 0x8664) { f->f.AddrReturn.Offset = 0; tt_set_last_error(0); return FALSE; }
#else
    if (machine != 0x14C) { f->f.AddrReturn.Offset = 0; tt_set_last_error(0); return FALSE; }
#endif
    if (f->StackFrameSize != sizeof *f) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    BOOL r = walk(machine, process, thread, &f->f, ctx, rd, fta, gmb);
    if (r) f->InlineFrameContext = 0;
    return r;
}
#ifndef __x86_64__
/* the 32-bit StackWalk with 32-bit addresses (STACKFRAME) */
struct ADDRESS_ { DWORD Offset; WORD Segment; DWORD Mode; };
struct KDHELP_ { DWORD Thread, ThCallbackStack, NextCallback, FramePointer, KiCallUserMode, KeUserCallbackDispatcher, SystemRangeStart, ThCallbackBStore,
                 KiUserExceptionDispatcher, StackBase, StackLimit, Reserved[5]; };
struct STACKFRAME_ { ADDRESS_ AddrPC, AddrReturn, AddrFrame, AddrStack; void *FuncTableEntry; DWORD Params[4]; BOOL Far, Virtual; DWORD Reserved[3]; KDHELP_ KdHelp; ADDRESS_ AddrBStore; };
static_assert(sizeof(STACKFRAME_) == 164, "STACKFRAME ABI");
typedef BOOL (WINAPI *read_mem32_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
typedef void *(WINAPI *fta32_t)(HANDLE, DWORD);
typedef DWORD (WINAPI *gmb32_t)(HANDLE, DWORD);
static tt::FiberVal<read_mem32_t> g_sw32_rd;
static tt::FiberVal<gmb32_t> g_sw32_gmb;
static WINAPI BOOL sw32_rd_thunk(HANDLE process, DWORD64 addr, void *buf, DWORD n, DWORD *got)
{
    read_mem32_t rd = g_sw32_rd.get();
    if (!rd || !tt_code_callable((const void *)rd) || addr > 0xFFFFFFFFull) return FALSE;
    tt::AppCall ac;
    return rd(process, (DWORD)addr, buf, n, got);
}
static WINAPI DWORD64 sw32_gmb_thunk(HANDLE process, DWORD64 addr)
{
    gmb32_t gmb = g_sw32_gmb.get();
    if (!gmb || !tt_code_callable((const void *)gmb) || addr > 0xFFFFFFFFull) return 0;
    tt::AppCall ac;
    return (DWORD64)gmb(process, (DWORD)addr);
}
static WINAPI BOOL tt_StackWalk(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME_ *f, void *ctx, read_mem32_t rd, void *fta, void *gmb, void *tr)
{
    (void)tr;
    if (!f) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!tt_mem_writable(f, sizeof *f) || (ctx && !tt_mem_writable(ctx, sizeof(CONTEXT)))) {
        tt_set_last_error(0);
        return FALSE;
    }
    STACKFRAME64_ f64 = {};
    f64.AddrPC.Offset = f->AddrPC.Offset; f64.AddrFrame.Offset = f->AddrFrame.Offset; f64.AddrStack.Offset = f->AddrStack.Offset;
    f64.Reserved[0] = f->Reserved[0];
    read_mem32_t prev_rd = nullptr;
    gmb32_t prev_gmb = nullptr;
    tt::UnwindUndo rd_undo([&]() -> void * { return (void *)(prev_rd = g_sw32_rd.get()); },
                           [](void *p) { g_sw32_rd.set((read_mem32_t)p); });
    tt::UnwindUndo gmb_undo([&]() -> void * { return (void *)(prev_gmb = g_sw32_gmb.get()); },
                            [](void *p) { g_sw32_gmb.set((gmb32_t)p); });
    g_sw32_rd.set(rd);
    g_sw32_gmb.set((gmb32_t)gmb);
    BOOL r = walk(machine, process, thread, &f64, ctx,
                  rd ? sw32_rd_thunk : nullptr, nullptr,
                  gmb ? (void *)sw32_gmb_thunk : nullptr);
    gmb_undo.back();
    g_sw32_gmb.set(prev_gmb);
    g_sw32_rd.set(prev_rd);
    gmb_undo.end();
    rd_undo.end();
    f->AddrPC.Offset = (DWORD)f64.AddrPC.Offset; f->AddrFrame.Offset = (DWORD)f64.AddrFrame.Offset; f->AddrStack.Offset = (DWORD)f64.AddrStack.Offset;
    f->AddrReturn.Offset = (DWORD)f64.AddrReturn.Offset; f->AddrPC.Mode = f->AddrFrame.Mode = f->AddrStack.Mode = f->AddrReturn.Mode = 3;
    if (r && fta && tt_code_callable(fta)) { tt::AppCall ac; f->FuncTableEntry = ((fta32_t)fta)(process, (DWORD)f64.AddrPC.Offset); }
    else f->FuncTableEntry = nullptr;
    for (int i = 0; i < 4; i++) f->Params[i] = (DWORD)f64.Params[i];
    f->Reserved[0] = (DWORD)f64.Reserved[0]; f->Far = FALSE; f->Virtual = TRUE;
    return r;
}
#endif

/* ------------------------------------------------------------------ modules and images */
typedef BOOL (WINAPI *enum_mod64_t)(const char *, DWORD64, ULONG, void *);
typedef BOOL (WINAPI *enum_modw64_t)(const WCHAR *, DWORD64, ULONG, void *);
typedef BOOL (WINAPI *enum_mod32_t)(const char *, ULONG, ULONG, void *);
static WINAPI BOOL tt_EnumerateLoadedModules64(HANDLE process, enum_mod64_t cb, void *ctx)
{
    if (!process) { tt_set_last_error(0xC0000008u /* STATUS_INVALID_HANDLE */); return FALSE; }
    struct mod_list_state {
        std::vector<std::pair<std::string, std::pair<uint64_t, ULONG>>> list;
        std::string tmp;
    };
    tt::Box<mod_list_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &list = st_box->list;
    if (is_self(process)) {
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        tt::ModListRead rd;   /* FreeLibrary frees no module while it is held; the callbacks run outside it */
        TT_FOR_EACH_MODULE(m) {
            if (!m->base || (m->builtin && m->refcount <= 0)) continue;   /* (freed) */
            char *p = m->win_path ? tt_w2u(m->win_path, -1) : nullptr;
            list.push_back({ p ? p : m->name, { (DWORD64)(uintptr_t)m->base, (ULONG)m->size } });
            free(p);
        }
    } else {
        std::vector<remote_mod_dbg> rmods;
        DWORD rerr = 0;
        if (!collect_remote_modules_dbg(process, rmods, &rerr, true)) {
            tt_set_last_error(rerr ? rerr : 0xC000000Bu);
            return FALSE;
        }
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        list.reserve(rmods.size());
        for (const auto &r : rmods) list.push_back({ r.path, { r.base, r.size } });
    }
    DbgGuestBuf gbuf;
    for (auto &e : list) {
        { tt::UA a(e.first.c_str(), tt_file_cp()); st_box->tmp = a.c_str() ? a.c_str() : ""; }
        const char *gp = gbuf.copy_a(st_box->tmp.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, e.second.first, e.second.second, ctx); }
        if (!cont) break;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumerateLoadedModulesW64(HANDLE process, enum_modw64_t cb, void *ctx)
{
    if (!process) { tt_set_last_error(0xC0000008u); return FALSE; }
    if (!is_self(process)) {
        tt::Box<std::vector<remote_mod_dbg>> rmods_box;
        if (!rmods_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        auto &rmods = *rmods_box;
        DWORD rerr = 0;
        if (!collect_remote_modules_dbg(process, rmods, &rerr, true)) {
            tt_set_last_error(rerr ? rerr : 0xC000000Bu);
            return FALSE;
        }
        if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        DbgGuestBuf gbuf;
        for (const auto &r : rmods) {
            const WCHAR *gp = gbuf.copy_w(r.wpath.c_str());
            if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            BOOL cont;
            { tt::AppCall app; cont = cb(gp, r.base, r.size, ctx); }
            if (!cont) break;
        }
        return TRUE;
    }
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::Box<std::vector<std::pair<std::basic_string<WCHAR>, std::pair<uint64_t, ULONG>>>> list_box;
    if (!list_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &list = *list_box;
    {
        tt::ModListRead rd;
        TT_FOR_EACH_MODULE(m) {
            if (!m->base || (m->builtin && m->refcount <= 0)) continue;
            std::basic_string<WCHAR> wp;
            if (m->win_path) wp.assign(m->win_path);
            else { tt::U16 u(m->name); if (u.c_str()) wp.assign(u.c_str()); }
            list.push_back({ std::move(wp), { (DWORD64)(uintptr_t)m->base, (ULONG)m->size } });
        }
    }
    DbgGuestBuf gbuf;
    for (auto &e : list) {
        const WCHAR *gp = gbuf.copy_w(e.first.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, e.second.first, e.second.second, ctx); }
        if (!cont) break;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumerateLoadedModulesEx(HANDLE process, enum_mod64_t cb, void *ctx)
{ return tt_EnumerateLoadedModules64(process, cb, ctx); }
static WINAPI BOOL tt_EnumerateLoadedModulesExW(HANDLE process, enum_modw64_t cb, void *ctx)
{ return tt_EnumerateLoadedModulesW64(process, cb, ctx); }
#ifdef __x86_64__
static WINAPI BOOL tt_EnumerateLoadedModules(HANDLE process, enum_mod64_t cb, void *ctx)
{ return tt_EnumerateLoadedModules64(process, cb, ctx); }
#else
namespace { struct m32ctx { enum_mod32_t cb; void *ctx; }; BOOL WINAPI to_m32(const char *n, DWORD64 b, ULONG s, void *c)
{ m32ctx *m = (m32ctx *)c; return m->cb(n, (ULONG)b, s, m->ctx); } }
static WINAPI BOOL tt_EnumerateLoadedModules(HANDLE process, enum_mod32_t cb, void *ctx)
{
    if (!process) { tt_set_last_error(0xC0000008u); return FALSE; }
    bool cb_ok = tt_code_callable((const void *)cb);
    if (!cb_ok && is_self(process)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    m32ctx m = { cb, ctx };
    return tt_EnumerateLoadedModules64(process, cb_ok ? to_m32 : nullptr, &m);
}
#endif
static WINAPI IMAGE_NT_HEADERS *tt_ImageNtHeader(void *base)
{
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)tt_pe_probe_nt(base);
    if (!nt) tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */);
    return nt;
}
/* Windows: an entry past NumberOfRvaAndSizes or with no data is NULL with *size 0, no error; FoundHeader is
 * NULL for data at base + rva (a mapped image, the headers, the certificates) and untouched if no section has it */
static WINAPI void *tt_ImageDirectoryEntryToDataEx(void *base, BOOLEAN mapped, USHORT entry, ULONG *size, IMAGE_SECTION_HEADER **found)
{
    if (size && !tt_mem_writable(size, sizeof *size)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    if (found && !tt_mem_writable(found, sizeof *found)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    if (size) *size = 0;
    if (!base) { tt_set_last_error(ERROR_INVALID_HANDLE_); return nullptr; }
    const uint8_t *nt = tt_pe_probe_nt(base);
    if (!nt) { tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */); return nullptr; }
    uint32_t rva = 0, sz = 0, hdrs = 0;
    if (!tt_pe_probe_dir(nt, entry, &rva, &sz, &hdrs) || !rva) return nullptr;
    if (size) *size = sz;
    if (mapped || entry == 4 /* IMAGE_DIRECTORY_ENTRY_SECURITY: a file offset */ || rva < hdrs) {
        if (found) *found = nullptr;
        return (uint8_t *)base + rva;
    }
    IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER *)tt_pe_probe_rva_section(nt, rva);
    if (!s) return nullptr;
    if (found) *found = s;
    return (uint8_t *)base + s->PointerToRawData + (rva - s->VirtualAddress);
}
static WINAPI void *tt_ImageDirectoryEntryToData(void *base, BOOLEAN mapped, USHORT entry, ULONG *size)
{ return tt_ImageDirectoryEntryToDataEx(base, mapped, entry, size, nullptr); }
/* no section: NULL without an error (Windows); only a NULL header is ERROR_INVALID_PARAMETER */
static WINAPI IMAGE_SECTION_HEADER *tt_ImageRvaToSection(IMAGE_NT_HEADERS *nt, void *base, ULONG rva)
{
    (void)base;
    if (!nt) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return nullptr; }
    return (IMAGE_SECTION_HEADER *)tt_pe_probe_rva_section((const uint8_t *)nt, rva);
}
/* a file-layout image (MapViewOfFile of the file): RVA -> pointer into the raw data */
static WINAPI void *tt_ImageRvaToVa(IMAGE_NT_HEADERS *nt, void *base, ULONG rva, IMAGE_SECTION_HEADER **last)
{
    IMAGE_SECTION_HEADER *s = tt_ImageRvaToSection(nt, base, rva);
    if (!s) return nullptr;
    if (last && tt_mem_writable(last, sizeof(*last))) *last = s;
    return (uint8_t *)base + s->PointerToRawData + (rva - s->VirtualAddress);
}
static WINAPI DWORD tt_GetTimestampForLoadedLibrary(HMODULE m)
{
    const IMAGE_NT_HEADERS *nt = nt_of(m);
    if (!nt) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return 0; }
    return nt->FileHeader.TimeDateStamp;
}
static WINAPI BOOL tt_MakeSureDirectoryPathExists(const char *path)
{
    std::string raw;
    if (!path || !tt_peek_guest_astr(path, raw) || raw.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::A16 wp(raw.c_str(), -1, tt_file_cp());
    if (!wp.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::basic_string<WCHAR> w(wp.c_str());
    ptrdiff_t rlen = tt_win_path_root_len(w.c_str(), w.size());
    if (rlen == -2) { tt_set_last_error(ERROR_INVALID_NAME); return FALSE; }
    size_t start = 1u;
    if (rlen > 0) {
        start = (size_t)rlen;
        if (start < w.size() && (w[start] == (WCHAR)'\\' || w[start] == (WCHAR)'/')) start++;
    }
    typedef BOOL (WINAPI *cd_t)(const WCHAR *, void *);
    typedef DWORD (WINAPI *ga_t)(const WCHAR *);
    for (size_t i = start; i < w.size(); i++) {
        if (w[i] != (WCHAR)'\\' && w[i] != (WCHAR)'/') continue;
        std::basic_string<WCHAR> part = w.substr(0, i);
        DWORD a = API("kernel32", "GetFileAttributesW", ga_t)(part.c_str());
        if (a != 0xFFFFFFFF) { if (!(a & 0x10)) { tt_set_last_error(183 /* ERROR_ALREADY_EXISTS */); return FALSE; } continue; }
        if (!API("kernel32", "CreateDirectoryW", cd_t)(part.c_str(), nullptr)) return FALSE;
    }
    return TRUE;                                                         /* the part after the last separator is a file name */
}
struct API_VERSION_ { USHORT MajorVersion, MinorVersion, Revision, Reserved; };
static API_VERSION_ *guest_api_version()
{
    static API_VERSION_ *g_ver = nullptr;
    API_VERSION_ *p = __atomic_load_n(&g_ver, __ATOMIC_ACQUIRE);
    if (__builtin_expect(p != nullptr, 1)) return p;
    auto *n = static_cast<API_VERSION_ *>(tt_heap_alloc(sizeof(API_VERSION_), false));
    if (!n) return nullptr;
    *n = { 6, 3, 11, 0 };
    API_VERSION_ *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_ver, &exp, n, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
        tt_heap_free(n);
        return exp;
    }
    return n;
}
static WINAPI API_VERSION_ *tt_ImagehlpApiVersion(void) { return guest_api_version(); }
static WINAPI API_VERSION_ *tt_ImagehlpApiVersionEx(API_VERSION_ *v)
{
    API_VERSION_ *p = guest_api_version();
    if (!p) return nullptr;
    API_VERSION_ in = {};
    if (v && tt_peek_copy(&in, v, sizeof(in))) {
        __atomic_store_n(&p->MajorVersion, in.MajorVersion, __ATOMIC_RELAXED);
        __atomic_store_n(&p->MinorVersion, in.MinorVersion, __ATOMIC_RELAXED);
    }
    return p;
}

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
struct MD_THREAD_NAME { ULONG32 ThreadId; ULONG64 RvaOfThreadName; };
struct MD_THREAD_INFO_LIST { ULONG32 SizeOfHeader, SizeOfEntry, NumberOfEntries; };
struct MD_THREAD_INFO { ULONG32 ThreadId, DumpFlags, DumpError, ExitStatus; ULONG64 CreateTime, ExitTime, KernelTime, UserTime, StartAddress, Affinity; };
struct MD_TOKEN_INFO_LIST { ULONG32 TokenListSize, TokenListEntries, ListHeaderSize, ElementHeaderSize; };
struct MD_SYS_MEM_INFO { USHORT Revision, Flags; ULONG32 TimerResolution, PageSize, NumberOfPhysicalPages; uint8_t Rest[472]; };
#pragma pack(pop)
static_assert(sizeof(MD_MODULE) == 108 && sizeof(MD_THREAD) == 48 && sizeof(MD_SYSINFO) == 56 &&
              sizeof(MD_EXC_STREAM) == 168 && sizeof(MD_HEADER) == 32 && sizeof(MD_THREAD_NAME) == 12 &&
              sizeof(MD_THREAD_INFO_LIST) == 12 && sizeof(MD_THREAD_INFO) == 64 && sizeof(MD_TOKEN_INFO_LIST) == 16 &&
              sizeof(MD_SYS_MEM_INFO) == 488 && offsetof(MD_SYS_MEM_INFO, PageSize) == 8 &&
              offsetof(MD_SYS_MEM_INFO, NumberOfPhysicalPages) == 12);
#pragma pack(push, 4)                                   /* the SDK packs these API structures to 4 too */
struct MINIDUMP_EXCEPTION_INFORMATION_ { DWORD ThreadId; EXCEPTION_POINTERS *ExceptionPointers; BOOL ClientPointers; };
struct MINIDUMP_USER_STREAM_ { ULONG32 Type; ULONG BufferSize; void *Buffer; };
struct MINIDUMP_USER_STREAM_INFORMATION_ { ULONG UserStreamCount; MINIDUMP_USER_STREAM_ *UserStreamArray; };
#pragma pack(pop)
static_assert(sizeof(MINIDUMP_EXCEPTION_INFORMATION_) == (TT_64 ? 16 : 12) && sizeof(MINIDUMP_USER_STREAM_INFORMATION_) == (TT_64 ? 12 : 8));

struct dump_writer {
    tt::TryBuf buf;
    bool failed = false;
    ULONG32 add(const void *p, size_t n)
    {
        if (failed) return 0;
        static const uint8_t z[4] = {};
        size_t pad = (4u - (buf.size() & 3u)) & 3u;
        if (pad && !buf.append(z, pad)) { failed = true; return 0; }
        uint64_t need = 0;
        if (__builtin_add_overflow((uint64_t)buf.size(), (uint64_t)n, &need) || need > 0xFFFFFFFFull) {
            failed = true;
            return 0;
        }
        ULONG32 rva = (ULONG32)buf.size();
        if (n && !buf.append(p, n)) { failed = true; return 0; }
        return rva;
    }
    ULONG32 add_zeros(size_t n)
    {
        if (failed) return 0;
        static const uint8_t z[4096] = {};
        size_t pad = (4u - (buf.size() & 3u)) & 3u;
        if (pad && !buf.append(z, pad)) { failed = true; return 0; }
        uint64_t need = 0;
        if (__builtin_add_overflow((uint64_t)buf.size(), (uint64_t)n, &need) || need > 0xFFFFFFFFull) {
            failed = true;
            return 0;
        }
        ULONG32 rva = (ULONG32)buf.size();
        while (n) {
            size_t chunk = n < sizeof z ? n : sizeof z;
            if (!buf.append(z, chunk)) { failed = true; return 0; }
            n -= chunk;
        }
        return rva;
    }
    ULONG32 add_string(const std::string &s)
    {
        std::vector<WCHAR> w(s.size() + 1);
        int n = tt_utf8_to_utf16(s.c_str(), -1, w.data(), (int)w.size());
        ULONG32 len = (ULONG32)((n > 0 ? n - 1 : 0) * 2);
        ULONG32 rva = add(&len, 4);
        add(w.data(), len + 2);
        return rva;
    }
    ULONG32 add_u16string(const std::u16string &s)
    {
        ULONG32 len = (ULONG32)(s.size() * 2);
        std::vector<WCHAR> w(s.size() + 1, 0);
        if (!s.empty()) memcpy(w.data(), s.data(), len);
        ULONG32 rva = add(&len, 4);
        add(w.data(), len + 2);
        return rva;
    }
    template <class T> T *at(ULONG32 rva) { return (T *)(const_cast<char *>(buf.data()) + rva); }
};
struct thread_dump { DWORD id; ULONG64 teb; CONTEXT ctx; ULONG64 stack_lo; tt::TryBuf stack; std::u16string name; };
void cpuid(unsigned leaf, unsigned r[4]) { __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(0)); }
#if defined(__SANITIZE_ADDRESS__)
/* a thread's raw stack, red zones of make asan's instrumented frames included: copied byte by byte without ASan */
__attribute__((no_sanitize_address)) void copy_raw(uint8_t *d, const uint8_t *s, size_t n) { for (size_t i = 0; i < n; i++) d[i] = ((const volatile uint8_t *)s)[i]; }
#endif
void read_stack(thread_dump &t, ULONG64 sp, ULONG64 base)
{
    if (!sp || sp > base || base > (ULONG64)(uintptr_t)-1) return;
    ULONG64 lo = sp & ~(ULONG64)15, len = base - lo;
    if (!len) return;
    t.stack_lo = lo;
    t.stack.drop_front(t.stack.size());
    uint8_t pg[1024];
    ULONG64 ok = 0;
    while (ok < len) {
        size_t chunk = (size_t)std::min<ULONG64>(len - ok, std::min<ULONG64>(sizeof pg, 4096 - ((lo + ok) & 4095)));
        const void *src = (const void *)(uintptr_t)(lo + ok);
#if defined(__SANITIZE_ADDRESS__)
        if (!tt_mem_readable(src, chunk)) break;
        copy_raw(pg, (const uint8_t *)src, chunk);
#else
        if (!tt_mem_readable(src, chunk) || !tt_peek_copy(pg, src, chunk)) break;
#endif
        if (!t.stack.append(pg, chunk)) break;
        ok += chunk;
    }
}
struct module_dump { ULONG64 base; ULONG32 size, checksum, stamp; std::string name; tt::TryBuf cv; };

template <class ReadFn>
void read_codeview_from_dir(ReadFn &&read_at, ULONG64 base, uint32_t drva, uint32_t dsz, tt::TryBuf &cv_out)
{
    ULONG64 dd_base = 0;
    DWORD total = dsz / (DWORD)sizeof(IMAGE_DEBUG_DIRECTORY);
    if (!drva || !total || __builtin_add_overflow(base, (ULONG64)drva, &dd_base)) return;
    IMAGE_DEBUG_DIRECTORY dd[32];
    for (DWORD idx = 0; idx < total; ) {
        DWORD batch = std::min<DWORD>(total - idx, 32u);
        ULONG64 ent_addr = 0;
        if (__builtin_add_overflow(dd_base, (ULONG64)idx * sizeof(IMAGE_DEBUG_DIRECTORY), &ent_addr) ||
            !read_at(ent_addr, dd, (size_t)batch * sizeof(IMAGE_DEBUG_DIRECTORY)))
            break;
        for (DWORD k = 0; k < batch; k++) {
            if (dd[k].Type == 2 /* CODEVIEW */ && dd[k].AddressOfRawData && dd[k].SizeOfData > 0) {
                ULONG64 cv_addr = 0, cv_end = 0;
                if (__builtin_add_overflow(base, (ULONG64)dd[k].AddressOfRawData, &cv_addr) ||
                    __builtin_add_overflow(cv_addr, (ULONG64)dd[k].SizeOfData, &cv_end))
                    return;
                const size_t chunk_cap = std::min<size_t>(dd[k].SizeOfData, 65536u);
                tt::Malloc<uint8_t> chunk((uint8_t *)malloc(chunk_cap));
                if (!chunk) return;
                cv_out.drop_front(cv_out.size());
                uint32_t off = 0;
                while (off < dd[k].SizeOfData) {
                    size_t want = std::min<size_t>(dd[k].SizeOfData - off, chunk_cap);
                    if (!read_at(cv_addr + off, chunk.get(), want) || !cv_out.append(chunk.get(), want)) {
                        cv_out.drop_front(cv_out.size());
                        return;
                    }
                    off += (uint32_t)want;
                }
                return;
            }
        }
        idx += batch;
    }
}

/* ---- another process (a debugger dumping its debuggee): everything through tt_vm_read(..., false), its threads by id */
bool rread(HANDLE p, ULONG64 a, void *buf, size_t n)
{
    if (!a || a > (ULONG64)(uintptr_t)-1) return false;
    SIZE_T got = 0;
    return tt_vm_read(p, (const void *)(uintptr_t)a, buf, n, &got, false) && got == n;
}
/* its stack from sp up to the TEB's StackBase; a partly unreadable range: what reads from sp on */
void read_stack_remote(HANDLE p, thread_dump &t, ULONG64 sp, ULONG64 base)
{
    if (!sp || sp > base) return;
    ULONG64 lo = sp & ~(ULONG64)15, len = base - lo;
    if (!len) return;
    t.stack_lo = lo;
    t.stack.drop_front(t.stack.size());
    uint8_t pg[1024];
    ULONG64 ok = 0;
    while (ok < len) {
        size_t chunk = (size_t)std::min<ULONG64>(len - ok, std::min<ULONG64>(sizeof pg, 4096 - ((lo + ok) & 4095)));
        if (!rread(p, lo + ok, pg, chunk) || !t.stack.append(pg, chunk)) break;
        ok += chunk;
    }
}
[[gnu::noinline]] void remote_threads(HANDLE p, DWORD pid, std::vector<thread_dump> &out)
{
    if (p && p != (HANDLE)(LONG_PTR)-1 && tt_spawn_ended(p)) return;
    typedef HANDLE (WINAPI *ot_t)(DWORD, BOOL, DWORD);
    typedef DWORD (WINAPI *sr_t)(HANDLE);
    std::vector<tt_rthread_ent> ids;
    for (uint32_t skip = 0;;) {   /* its Windows threads, in pages */
        tt_rthread_ent page[63]; uint32_t n = 63;
        if (tt_hbroker_tthread(tt_linux_id(pid), 0, TT_MT_LIST, skip, nullptr, 0, 0, nullptr, nullptr, page, &n) || !n) break;
        ids.insert(ids.end(), page, page + n);
        skip += n;
        if (n < 63) break;
    }
    (void)p;
    bool names = true;   /* (a process that gave no name is not asked for every other thread's) */
    for (const tt_rthread_ent &e : ids) {
        thread_dump t = {}; t.id = tt_win_id(e.tid); t.teb = e.teb;
        HANDLE h = API("kernel32", "OpenThread", ot_t)(0x1FFFFF /* THREAD_ALL_ACCESS */, FALSE, tt_win_id(e.tid));
        if (!h) continue;
        tt::Ref o = tt::handle(h, TT_OBJ_THREAD);
        alignas(16) CONTEXT c = {};
        c.ContextFlags = TT_64 ? 0x10001Fu : 0x1003Fu;   /* CONTEXT_ALL */
        bool susp = API("kernel32", "SuspendThread", sr_t)(h) != (DWORD)-1;
        bool got = susp && tt_nt_get_context_thread_internal(h, &c) == 0;
        if (susp) API("kernel32", "ResumeThread", sr_t)(h);
        if (got && names && o && tt_thread_obj_remote(o.get())) {
            std::string s;
            names = !tt_rthread_value(o.get(), false, TT_RT_NAME, s);
            t.name.resize(s.size() / 2);
            memcpy(t.name.data(), s.data(), t.name.size() * 2);
        }
        if (o) tt_handle_close_if(h, o.get());
        if (!got) continue;
        t.ctx = c;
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
    if (tt_nt_query_info_process_internal(p, 0, &pbi, sizeof pbi, nullptr) || !pbi.PebBaseAddress) return;
    ULONG_PTR ldr = 0;
    if (!rread(p, (ULONG64)(uintptr_t)pbi.PebBaseAddress + PEB_Ldr, &ldr, sizeof ldr) || !ldr) return;
    ULONG64 head = ldr + offsetof(PEB_LDR_DATA, InLoadOrderModuleList);
    std::vector<tt_ldr_mod> found; bool moving;   /* (a list that never holds still: what the last reading had) */
    tt_ldr_walk<LDR_DATA_TABLE_ENTRY, LIST_ENTRY>([&](const tt_ldr_part *part, int n) {
        for (int i = 0; i < n; i++) if (!rread(p, part[i].at, part[i].to, part[i].n)) return false;
        return true;
    }, head, found, &moving);
    for (const tt_ldr_mod &f : found) {
        module_dump m = {}; m.base = f.base; m.size = f.size;
        if (char *u = f.full.empty() ? nullptr : tt_w2u((const WCHAR *)f.full.c_str(), -1)) { m.name = u; free(u); }
        IMAGE_DOS_HEADER dos{};
        ULONG64 nt_addr = 0;
        DWORD sig = 0;
        IMAGE_FILE_HEADER fh{};
        WORD magic = 0;
        if (rread(p, m.base, &dos, sizeof dos) && dos.e_magic == 0x5A4Du && dos.e_lfanew >= 0x40 &&
            !__builtin_add_overflow(m.base, (ULONG64)(uint32_t)dos.e_lfanew, &nt_addr) &&
            rread(p, nt_addr, &sig, sizeof sig) && sig == 0x00004550u &&
            rread(p, nt_addr + 4u, &fh, sizeof fh) && fh.SizeOfOptionalHeader >= 2u &&
            rread(p, nt_addr + 24u, &magic, sizeof magic) && (magic == 0x10Bu || magic == 0x20Bu)) {
            m.stamp = fh.TimeDateStamp;
            if (fh.SizeOfOptionalHeader >= 68u) {
                DWORD pe_sz = 0, pe_cs = 0;
                if (!m.size && rread(p, nt_addr + 24u + 56u, &pe_sz, sizeof pe_sz)) m.size = pe_sz;
                if (rread(p, nt_addr + 24u + 64u, &pe_cs, sizeof pe_cs)) m.checksum = pe_cs;
            }
            const uint32_t dd_off = (magic == 0x20Bu) ? 112u : 96u;
            DWORD num_dirs = 0;
            IMAGE_DATA_DIRECTORY d{};
            if (fh.SizeOfOptionalHeader >= dd_off + 7u * 8u &&
                rread(p, nt_addr + 24u + dd_off - 4u, &num_dirs, sizeof num_dirs) && num_dirs > 6u &&
                rread(p, nt_addr + 24u + dd_off + 6u * 8u, &d, sizeof d) && d.VirtualAddress && d.Size) {
                read_codeview_from_dir(
                    [&](ULONG64 a, void *dst, size_t n) { return rread(p, a, dst, n); },
                    m.base, d.VirtualAddress, d.Size, m.cv);
            }
        }
        out.push_back(std::move(m));
    }
}
#pragma pack(push, 4)
struct MINIDUMP_CALLBACK_INPUT_ {
    ULONG ProcessId;
    HANDLE ProcessHandle;
    ULONG CallbackType;
    union {
        LONG Status;
        struct {
            ULONG ThreadId;
            HANDLE ThreadHandle;
            uint8_t Context[sizeof(CONTEXT)];
            ULONG SizeOfContext;
            ULONG64 StackBase;
            ULONG64 StackEnd;
        } Thread;
        struct {
            WCHAR *FullPath;
            ULONG64 BaseOfImage;
            ULONG SizeOfImage;
            ULONG CheckSum;
            ULONG TimeDateStamp;
            VS_FFI VersionInfo;
            void *CvRecord;
            ULONG SizeOfCvRecord;
            void *MiscRecord;
            ULONG SizeOfMiscRecord;
        } Module;
        struct { ULONG ThreadId; } IncludeThread;
        struct { ULONG64 BaseOfImage; } IncludeModule;
        ULONG SecondaryFlags;
        uint8_t raw[1536];
    };
};
struct MINIDUMP_CALLBACK_OUTPUT_ {
    union {
        ULONG ModuleWriteFlags;
        ULONG ThreadWriteFlags;
        ULONG SecondaryFlags;
        struct { ULONG64 MemoryBase; ULONG MemorySize; };
        struct { BOOL CheckCancel; BOOL Cancel; };
        HANDLE Handle;
        LONG Status;
        uint8_t raw[128];
    };
};
typedef BOOL (WINAPI *MINIDUMP_CB_FN)(void *, MINIDUMP_CALLBACK_INPUT_ *, MINIDUMP_CALLBACK_OUTPUT_ *);
struct MINIDUMP_CB_INFO_ {
    MINIDUMP_CB_FN CallbackRoutine;
    void *CallbackParam;
};
#pragma pack(pop)
} // namespace

static WINAPI BOOL tt_MiniDumpWriteDump(HANDLE process, DWORD pid, HANDLE file, int type, MINIDUMP_EXCEPTION_INFORMATION_ *exc,
                                        MINIDUMP_USER_STREAM_INFORMATION_ *user, void *callback)
{
    /* failures are HRESULTs in the last error (documented): HRESULT_FROM_WIN32 of the Win32 code */
    auto fail = [](DWORD e) { tt_set_last_error(0x80070000u | e); return FALSE; };
    if (!file || file == INVALID_HANDLE_VALUE) return fail(ERROR_INVALID_HANDLE_);
    DWORD hpid = API("kernel32", "GetProcessId", DWORD (WINAPI *)(HANDLE))(process);
    if (!hpid || hpid != pid) return fail(hpid ? ERROR_INVALID_PARAMETER_ : ERROR_INVALID_HANDLE_);   /* the handle and the id name one process */
    bool remote = tt_linux_id(pid) != getpid();
    if (remote) {
        extern int tt_process_is_32bit(HANDLE h);
        if (tt_process_is_32bit(process) != (TT_64 ? 0 : 1)) return fail(ERROR_NOT_SUPPORTED_);   /* the other architecture */
    }
    MINIDUMP_CB_FN cb_fn = nullptr;
    void *cb_param = nullptr;
    if (callback && tt_mem_readable(callback, sizeof(MINIDUMP_CB_INFO_))) {
        const MINIDUMP_CB_INFO_ *cbi = (const MINIDUMP_CB_INFO_ *)callback;
        if (cbi->CallbackRoutine) { cb_fn = cbi->CallbackRoutine; cb_param = cbi->CallbackParam; }
    }
    auto invoke_cb = [&](ULONG cb_type, ULONG cb_pid, HANDLE cb_proc, MINIDUMP_CALLBACK_INPUT_ &in, MINIDUMP_CALLBACK_OUTPUT_ &out) -> BOOL {
        if (!cb_fn || !tt_code_callable((const void *)cb_fn)) return TRUE;
        in.ProcessId = cb_pid;
        in.ProcessHandle = cb_proc;
        in.CallbackType = cb_type;
        tt::AppCall app;
        return cb_fn(cb_param, &in, &out);
    };
    struct CbBuf { MINIDUMP_CALLBACK_INPUT_ in; MINIDUMP_CALLBACK_OUTPUT_ out; };
    DbgGuestBuf cb_guest;
    CbBuf *cb_buf = nullptr;
    auto reset_cb = [&]() { memset(cb_buf, 0, sizeof *cb_buf); };
    if (cb_fn) {
        cb_buf = (CbBuf *)cb_guest.reserve(sizeof(CbBuf));
        if (!cb_buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        reset_cb();
        invoke_cb(16 /* IsProcessSnapshotCallback */, 0, process, cb_buf->in, cb_buf->out);
        reset_cb();
        invoke_cb(17 /* VmStartCallback */, 0, process, cb_buf->in, cb_buf->out);
        reset_cb();
        invoke_cb(7 /* WriteKernelMinidumpCallback */, 0, nullptr, cb_buf->in, cb_buf->out);
        reset_cb(); cb_buf->out.Status = (LONG)0x80004001u /* E_NOTIMPL */;
        invoke_cb(11 /* IoStartCallback */, 0, nullptr, cb_buf->in, cb_buf->out);
        reset_cb();
        invoke_cb(15 /* SecondaryFlagsCallback */, pid, process, cb_buf->in, cb_buf->out);
        reset_cb();
        invoke_cb(6 /* CancelCallback */, pid, process, cb_buf->in, cb_buf->out);
        if (cb_buf->out.Cancel) return fail(1223 /* ERROR_CANCELLED */);
    }
    struct user_stream_snap { ULONG32 type = 0; MsfBuf data; };
    struct md_state {
        alignas(16) CONTEXT exc_ctx = {};
        alignas(16) CONTEXT tmp_ctx = {};
        EXCEPTION_RECORD exc_rec = {};
        thread_dump tmp_thr = {};
        user_stream_snap *user_streams = nullptr;
        size_t user_stream_cnt = 0;
        std::vector<thread_dump> threads;
        std::vector<module_dump> modules;
        std::vector<module_dump> kept_mods;
        std::vector<thread_dump> kept_threads;
        std::basic_string<WCHAR> tmp_wname;
        ~md_state() { delete[] user_streams; }
    };
    tt::Box<md_state> md_box;
    if (!md_box) return fail(ERROR_NOT_ENOUGH_MEMORY);
    /* Snapshot guest exception info and user streams upfront (probed, single-read, overflow-safe). */
    bool has_exc = false;
    MINIDUMP_EXCEPTION_INFORMATION_ exc_snap = {};
    EXCEPTION_RECORD &exc_rec = md_box->exc_rec;
    CONTEXT &exc_ctx = md_box->exc_ctx;
    const EXCEPTION_RECORD *exc_recp = nullptr; const CONTEXT *exc_ctxp = nullptr;
    if (exc) {
        if (!tt_mem_readable(exc, sizeof exc_snap) || !tt_peek_copy(&exc_snap, exc, sizeof exc_snap))
            return fail(ERROR_INVALID_PARAMETER_);
        has_exc = true;
        if (exc_snap.ExceptionPointers) {
            if (remote && exc_snap.ClientPointers) {
                EXCEPTION_POINTERS ep = {};
                if (rread(process, (ULONG64)(uintptr_t)exc_snap.ExceptionPointers, &ep, sizeof ep)) {
                    if (ep.ExceptionRecord && rread(process, (ULONG64)(uintptr_t)ep.ExceptionRecord, &exc_rec, sizeof exc_rec)) exc_recp = &exc_rec;
                    if (ep.ContextRecord && rread(process, (ULONG64)(uintptr_t)ep.ContextRecord, &exc_ctx, sizeof exc_ctx)) exc_ctxp = &exc_ctx;
                }
            } else {
                EXCEPTION_POINTERS ep = {};
                if (!tt_mem_readable(exc_snap.ExceptionPointers, sizeof ep) || !tt_peek_copy(&ep, exc_snap.ExceptionPointers, sizeof ep))
                    return fail(ERROR_INVALID_PARAMETER_);
                if (ep.ExceptionRecord) {
                    if (!tt_mem_readable(ep.ExceptionRecord, sizeof exc_rec) || !tt_peek_copy(&exc_rec, ep.ExceptionRecord, sizeof exc_rec))
                        return fail(ERROR_INVALID_PARAMETER_);
                    exc_recp = &exc_rec;
                }
                if (ep.ContextRecord) {
                    if (!tt_mem_readable(ep.ContextRecord, sizeof exc_ctx) || !tt_peek_copy(&exc_ctx, ep.ContextRecord, sizeof exc_ctx))
                        return fail(ERROR_INVALID_PARAMETER_);
                    exc_ctxp = &exc_ctx;
                }
            }
        }
    }
    if (user) {
        MINIDUMP_USER_STREAM_INFORMATION_ ui = {};
        if (!tt_mem_readable(user, sizeof ui) || !tt_peek_copy(&ui, user, sizeof ui))
            return fail(ERROR_INVALID_PARAMETER_);
        if (ui.UserStreamCount > 0) {
            size_t arr_bytes = 0;
            if (!ui.UserStreamArray || !tt::checked_mul((size_t)ui.UserStreamCount, sizeof(MINIDUMP_USER_STREAM_), &arr_bytes) ||
                !tt_mem_readable(ui.UserStreamArray, arr_bytes))
                return fail(ERROR_INVALID_PARAMETER_);
            MsfBuf arr_buf;
            if (!arr_buf.alloc(arr_bytes)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (!tt_peek_copy(arr_buf.data(), ui.UserStreamArray, arr_bytes))
                return fail(ERROR_INVALID_PARAMETER_);
            const MINIDUMP_USER_STREAM_ *arr = (const MINIDUMP_USER_STREAM_ *)arr_buf.data();
            md_box->user_streams = new (std::nothrow) user_stream_snap[ui.UserStreamCount];
            if (!md_box->user_streams) return fail(ERROR_NOT_ENOUGH_MEMORY);
            uint64_t total_user_bytes = 0;
            for (ULONG i = 0; i < ui.UserStreamCount; i++) {
                const MINIDUMP_USER_STREAM_ &u = arr[i];
                if (u.BufferSize > 0) {
                    if (!u.Buffer || !tt::checked_add<uint64_t>(total_user_bytes, (uint64_t)u.BufferSize, &total_user_bytes) ||
                        total_user_bytes > 0xFFFFFFFFull ||
                        !tt_mem_readable(u.Buffer, u.BufferSize))
                        return fail(ERROR_INVALID_PARAMETER_);
                }
                user_stream_snap &s = md_box->user_streams[md_box->user_stream_cnt++];
                s.type = u.Type;
                if (u.BufferSize > 0) {
                    if (!s.data.alloc(u.BufferSize)) return fail(ERROR_NOT_ENOUGH_MEMORY);
                    if (!tt_peek_copy(s.data.data(), u.Buffer, u.BufferSize))
                        return fail(ERROR_INVALID_PARAMETER_);
                }
            }
        }
    }
    typedef DWORD (WINAPI *gct_t)(void);
    DWORD self_tid = API("kernel32", "GetCurrentThreadId", gct_t)();
    /* threads: this one from its own context (or the exception's), the others suspended briefly */
    auto &threads = md_box->threads;
    auto &modules = md_box->modules;
    if (remote) { remote_threads(process, pid, threads); remote_modules(process, modules); }
    else {
        typedef HANDLE (WINAPI *snap_t)(DWORD, DWORD);
        struct THREADENTRY32_ { DWORD dwSize, cntUsage, th32ThreadID, th32OwnerProcessID; LONG tpBasePri, tpDeltaPri; DWORD dwFlags; };
        typedef BOOL (WINAPI *t32_t)(HANDLE, THREADENTRY32_ *);
        HANDLE snap = API("kernel32", "CreateToolhelp32Snapshot", snap_t)(4 /* TH32CS_SNAPTHREAD */, 0);
        THREADENTRY32_ te = { sizeof te };
        std::vector<DWORD> ids;
        if (snap != INVALID_HANDLE_VALUE) {
            tt::Ref snap_ref = tt::handle(snap, TT_OBJ_CUSTOM);
            for (BOOL ok = API("kernel32", "Thread32First", t32_t)(snap, &te); ok; ok = API("kernel32", "Thread32Next", t32_t)(snap, &te))
                if (te.th32OwnerProcessID == tt_win_id(getpid())) ids.push_back(te.th32ThreadID);
            if (snap_ref) tt_handle_close_if(snap, snap_ref.get());
        }
        if (std::find(ids.begin(), ids.end(), self_tid) == ids.end()) ids.push_back(self_tid);
        typedef HANDLE (WINAPI *ot_t)(DWORD, BOOL, DWORD);
        typedef DWORD (WINAPI *sr_t)(HANDLE);
        for (DWORD id : ids) {
            thread_dump &t = md_box->tmp_thr;
            t = thread_dump(); t.id = id;
            struct TBI { LONG ExitStatus; void *TebBaseAddress; ULONG_PTR p, tid, aff; LONG pr, bpr; } tbi = {};
            HANDLE h = API("kernel32", "OpenThread", ot_t)(0x1FFFFF /* THREAD_ALL_ACCESS */, FALSE, id);
            if (!h) continue;
            tt::Ref h_ref = tt::handle(h, TT_OBJ_THREAD);
            tt_nt_query_info_thread_internal(h, 0, &tbi, sizeof tbi, nullptr);
            t.teb = (ULONG64)(uintptr_t)tbi.TebBaseAddress;
            {
                typedef LONG (WINAPI *gtd_t)(HANDLE, WCHAR **);
                WCHAR *desc = nullptr;
                if (auto gtd = API("kernel32", "GetThreadDescription", gtd_t)) {
                    if (gtd(h, &desc) >= 0 && desc) {
                        if (*desc) t.name.assign((const char16_t *)desc);
                        tt_LocalFree(desc);
                    }
                }
            }
            auto read_stack_base = [](void *teb_addr) -> ULONG64 {
                if (!teb_addr) return 0;
                const void *sbp = (const uint8_t *)teb_addr + (TT_64 ? 8 : 4);
                ULONG_PTR sb = 0;
                return (tt_mem_readable(sbp, sizeof sb) && tt_peek_copy(&sb, sbp, sizeof sb)) ? (ULONG64)sb : 0;
            };
            ULONG64 stack_base = 0;
            if (id == self_tid) {
                stack_base = read_stack_base(tbi.TebBaseAddress);
                CONTEXT &c = md_box->tmp_ctx;
                memset(&c, 0, sizeof c);
                c.ContextFlags = TT_64 ? 0x10001Fu : 0x1003Fu;
                tt_capture_context_self(&c);
                c.ContextFlags |= TT_64 ? 0x10001Fu : 0x1003Fu;     /* CONTEXT_ALL */
                t.ctx = c;
            } else {
                CONTEXT &c = md_box->tmp_ctx;
                memset(&c, 0, sizeof c);
                c.ContextFlags = TT_64 ? 0x10001Fu : 0x1003Fu;          /* CONTEXT_ALL */
                if (API("kernel32", "SuspendThread", sr_t)(h) == (DWORD)-1) { if (h_ref) tt_handle_close_if(h, h_ref.get()); continue; }
                bool got = tt_nt_get_context_thread_internal(h, &c) == 0;
                t.ctx = c;
                if (got) stack_base = read_stack_base(tbi.TebBaseAddress);
                API("kernel32", "ResumeThread", sr_t)(h);
                if (!got) { if (h_ref) tt_handle_close_if(h, h_ref.get()); continue; }
            }
            if (h_ref) tt_handle_close_if(h, h_ref.get());
#ifdef __x86_64__
            read_stack(t, t.ctx.Rsp, stack_base);
#else
            read_stack(t, t.ctx.Esp, stack_base);
#endif
            threads.push_back(std::move(t));
        }
        /* Snapshot module metadata under ModListRead, then read guest PE headers & CodeView off-lock via tt_peek_copy. */
        std::vector<bool> mod_builtin;
        {
            tt::ModListRead rd;   /* FreeLibrary frees no module while it is held */
            TT_FOR_EACH_MODULE(m) {
                if (!m->base || (m->builtin && m->refcount <= 0)) continue;   /* (freed) */
                module_dump r = {};
                r.base = (ULONG64)(uintptr_t)m->base; r.size = (ULONG32)m->size;
                char *path = m->win_path ? tt_w2u(m->win_path, -1) : nullptr;
                r.name = path ? path : m->name;
                free(path);
                modules.push_back(std::move(r));
                mod_builtin.push_back(m->builtin);
            }
        }
        for (size_t i = 0; i < modules.size(); i++) {
            module_dump &r = modules[i];
            const uintptr_t b = (uintptr_t)r.base;
            DWORD pe_sz = 0;
            if (peek_pe_hdr_fields((const void *)b, &r.stamp, &r.checksum, &pe_sz) && !r.size) r.size = pe_sz;
            if (mod_builtin[i]) continue;
            uint32_t drva = 0, dsz = 0;
            if (peek_pe_dir((const void *)b, 6 /* DEBUG */, &drva, &dsz)) {
                read_codeview_from_dir(
                    [](ULONG64 a, void *dst, size_t n) {
                        uintptr_t end = 0;
                        if (a > (ULONG64)(uintptr_t)-1 || tt::checked_add<uintptr_t>((uintptr_t)a, n, &end) == false) return false;
                        return tt_peek_copy(dst, (const void *)(uintptr_t)a, n);
                    },
                    (ULONG64)b, drva, dsz, r.cv);
            }
        }
    }
    if (cb_fn) {
        ULONG mod_flags = 0x0001 /* ModuleWriteModule */ | 0x0004 /* ModuleWriteMiscRecord */ | 0x0008 /* ModuleWriteCvRecord */;
        if (type & 0x0001 /* MiniDumpWithDataSegs */) mod_flags |= 0x0002 /* ModuleWriteDataSeg */;
        if (type & 0x2000 /* MiniDumpWithCodeSegs */) mod_flags |= 0x0040 /* ModuleWriteCodeSegs */;
        ULONG thr_flags = 0x0001 /* ThreadWriteThread */ | 0x0002 /* ThreadWriteStack */ |
                          0x0004 /* ThreadWriteContext */ | 0x0010 /* ThreadWriteInstructionWindow */;
        if (type & 0x1000 /* MiniDumpWithThreadInfo */) thr_flags |= 0x0040 /* ThreadWriteThreadInfo */;
        auto &kept_mods = md_box->kept_mods;
        DbgGuestBuf g_fullpath, g_cv;
        for (module_dump &m : modules) {
            reset_cb();
            cb_buf->in.IncludeModule.BaseOfImage = m.base;
            cb_buf->out.ModuleWriteFlags = mod_flags;
            if (!invoke_cb(4 /* IncludeModuleCallback */, pid, process, cb_buf->in, cb_buf->out)) continue;
            { tt::U16 wname(m.name.c_str()); md_box->tmp_wname = wname.c_str() ? wname.c_str() : (const WCHAR *)u""; }
            WCHAR *g_fp = g_fullpath.copy_w(md_box->tmp_wname.c_str());
            if (!g_fp) return fail(ERROR_NOT_ENOUGH_MEMORY);
            void *g_cvp = nullptr;
            if (m.cv.size()) {
                g_cvp = g_cv.copy_bytes(m.cv.data(), m.cv.size());
                if (!g_cvp) return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            reset_cb();
            cb_buf->in.Module.FullPath = g_fp;
            cb_buf->in.Module.BaseOfImage = m.base;
            cb_buf->in.Module.SizeOfImage = m.size;
            cb_buf->in.Module.CheckSum = m.checksum;
            cb_buf->in.Module.TimeDateStamp = m.stamp;
            cb_buf->in.Module.CvRecord = g_cvp;
            cb_buf->in.Module.SizeOfCvRecord = (ULONG)m.cv.size();
            cb_buf->out.ModuleWriteFlags = mod_flags;
            if (!invoke_cb(0 /* ModuleCallback */, pid, process, cb_buf->in, cb_buf->out)) continue;
            kept_mods.push_back(std::move(m));
        }
        modules = std::move(kept_mods);
        auto &kept_threads = md_box->kept_threads;
        for (thread_dump &t : threads) {
            reset_cb();
            cb_buf->in.IncludeThread.ThreadId = t.id;
            cb_buf->out.ThreadWriteFlags = thr_flags;
            if (!invoke_cb(3 /* IncludeThreadCallback */, pid, process, cb_buf->in, cb_buf->out)) continue;
            reset_cb();
            cb_buf->in.Thread.ThreadId = t.id;
            memcpy(cb_buf->in.Thread.Context, &t.ctx, sizeof(CONTEXT));
            cb_buf->in.Thread.SizeOfContext = sizeof(CONTEXT);
            cb_buf->in.Thread.StackBase = t.stack_lo;
            cb_buf->in.Thread.StackEnd = t.stack_lo + t.stack.size();
            cb_buf->out.ThreadWriteFlags = thr_flags;
            if (!invoke_cb(1 /* ThreadCallback */, pid, process, cb_buf->in, cb_buf->out)) continue;
            kept_threads.push_back(std::move(t));
        }
        threads = std::move(kept_threads);
        reset_cb();
        invoke_cb(5 /* MemoryCallback */, pid, process, cb_buf->in, cb_buf->out);
        reset_cb();
        invoke_cb(9 /* RemoveMemoryCallback */, pid, process, cb_buf->in, cb_buf->out);
    }
    dump_writer w;
    MD_HEADER hdr = { 0x504D444D /* "MDMP" */, 0xA793, 0, 0, 0, (ULONG32)time(nullptr), (ULONG64)(ULONG32)type };
    w.add(&hdr, sizeof hdr);
    std::vector<MD_DIR> dirs;
    bool want_thread_info = (type & 0x1000 /* MiniDumpWithThreadInfo */) != 0;
    bool want_token = (type & 0x40000 /* MiniDumpWithTokenInformation */) != 0;
    size_t nstreams = 8u + (want_thread_info ? 1u : 0u) + (want_token ? 1u : 0u) + (has_exc ? 1u : 0u) + md_box->user_stream_cnt;
    size_t dir_bytes = 0;
    if (!tt::checked_mul(nstreams, sizeof(MD_DIR), &dir_bytes)) return fail(ERROR_INVALID_PARAMETER_);
    ULONG32 dir_rva = w.add_zeros(dir_bytes);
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
        if (API("kernel32", "GetProcessTimes", gpt_t)(remote ? process : (HANDLE)(LONG_PTR)-1, &ct, &et, &kt, &ut)) {
            mi.ProcessCreateTime = (ULONG32)tt_ft100_to_unix_sec(tt_filetime_to_ft100(ct));
            mi.ProcessUserTime = (ULONG32)(tt_filetime_to_ft100(ut) / TT_FT_TICKS_PER_SEC);
            mi.ProcessKernelTime = (ULONG32)(tt_filetime_to_ft100(kt) / TT_FT_TICKS_PER_SEC);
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
            if (m.cv.size()) { r.CvRecord.Rva = w.add(m.cv.data(), m.cv.size()); r.CvRecord.DataSize = (ULONG32)m.cv.size(); }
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
            if (has_exc && exc_snap.ThreadId == t.id) exc_ctx_rva = r.ThreadContext.Rva;
            if (t.stack.size() > 0) {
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
        if (type & 0x2000 /* MiniDumpWithCodeSegs */) {
            for (const module_dump &m : modules) {
                if (!m.base || m.base > (ULONG64)(uintptr_t)-1) continue;
                if (!remote) {
                    std::vector<IMAGE_SECTION_HEADER> secs;
                    if (!peek_pe_sections((const void *)(uintptr_t)m.base, secs, 65535)) continue;
                    for (const auto &sh : secs) {
                        if (!(sh.Characteristics & 0x20000020u /* IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE */)) continue;
                        DWORD vsz = sh.VirtualSize ? sh.VirtualSize : sh.SizeOfRawData;
                        if (!vsz) continue;
                        uintptr_t sec_addr = 0, sec_end = 0;
                        if (!tt::checked_add<uintptr_t>((uintptr_t)m.base, sh.VirtualAddress, &sec_addr) ||
                            !tt::checked_add<uintptr_t>(sec_addr, vsz, &sec_end)) continue;
                        std::unique_ptr<uint8_t, decltype(&free)> tmp((uint8_t *)malloc(vsz), free);
                        if (!tmp || !tt_peek_copy(tmp.get(), (const void *)sec_addr, vsz)) continue;
                        MD_MEM cm = {};
                        cm.Start = m.base + sh.VirtualAddress;
                        cm.Memory.Rva = w.add(tmp.get(), vsz);
                        cm.Memory.DataSize = vsz;
                        mems.push_back(cm);
                    }
                }
            }
        }
        ULONG32 mcount = (ULONG32)mems.size();
        ULONG32 mrva = w.add(&mcount, 4);
        if (!mems.empty()) w.add(mems.data(), mems.size() * sizeof(MD_MEM));
        dirs.push_back({ 5 /* MemoryListStream */, { (ULONG32)(4 + mems.size() * sizeof(MD_MEM)), mrva } });
    }
    /* ThreadNamesStream (24): emitted on Win10+ whenever SetThreadDescription is supported */
    {
        std::vector<MD_THREAD_NAME> names;
        for (const thread_dump &t : threads) {
            if (t.name.empty()) continue;
            MD_THREAD_NAME tn = { t.id, (ULONG64)w.add_u16string(t.name) };
            names.push_back(tn);
        }
        ULONG32 count = (ULONG32)names.size();
        ULONG32 rva = w.add(&count, 4);
        if (!names.empty()) w.add(names.data(), names.size() * sizeof(MD_THREAD_NAME));
        dirs.push_back({ 24 /* ThreadNamesStream */, { (ULONG32)(4 + names.size() * sizeof(MD_THREAD_NAME)), rva } });
    }
    /* SystemMemoryInfoStream (21) & ProcessVmCountersStream (22) */
    {
        MD_SYS_MEM_INFO smi = {};
        smi.Revision = 1;
        smi.PageSize = 4096;
        long phys = sysconf(_SC_PHYS_PAGES);
        smi.NumberOfPhysicalPages = phys > 0 ? ((uint64_t)phys > 0xFFFFFFFFull ? 0xFFFFFFFFu : (ULONG32)(uint64_t)phys) : 0;
        ULONG32 srva = w.add(&smi, sizeof smi);
        dirs.push_back({ 21 /* SystemMemoryInfoStream */, { (ULONG32)sizeof smi, srva } });

        uint8_t vmc[96] = {};
        USHORT rev = 1;
        memcpy(vmc + 0, &rev, 2);
        ULONG32 vrva = w.add(vmc, sizeof vmc);
        dirs.push_back({ 22 /* ProcessVmCountersStream */, { (ULONG32)sizeof vmc, vrva } });
    }
    if (want_thread_info) {
        MD_THREAD_INFO_LIST hdr_ti = { sizeof(MD_THREAD_INFO_LIST), sizeof(MD_THREAD_INFO), (ULONG32)threads.size() };
        std::vector<MD_THREAD_INFO> ti(threads.size());
        for (size_t i = 0; i < threads.size(); i++) { ti[i] = {}; ti[i].ThreadId = threads[i].id; }
        ULONG32 rva = w.add(&hdr_ti, sizeof hdr_ti);
        if (!ti.empty()) w.add(ti.data(), ti.size() * sizeof(MD_THREAD_INFO));
        dirs.push_back({ 17 /* ThreadInfoListStream */, { (ULONG32)(sizeof hdr_ti + ti.size() * sizeof(MD_THREAD_INFO)), rva } });
    }
    if (want_token) {
        MD_TOKEN_INFO_LIST tok = { sizeof(MD_TOKEN_INFO_LIST), 0, sizeof(MD_TOKEN_INFO_LIST), 16 };
        ULONG32 rva = w.add(&tok, sizeof tok);
        dirs.push_back({ 19 /* TokenStream */, { (ULONG32)sizeof tok, rva } });
    }
    if (has_exc) {
        MD_EXC_STREAM es = {};
        es.ThreadId = exc_snap.ThreadId;
        if (exc_recp) {
            const EXCEPTION_RECORD *er = exc_recp;
            es.ExceptionRecord.ExceptionCode = er->ExceptionCode; es.ExceptionRecord.ExceptionFlags = er->ExceptionFlags;
            es.ExceptionRecord.ExceptionRecord = (ULONG64)(ULONG_PTR)er->ExceptionRecord; es.ExceptionRecord.ExceptionAddress = (ULONG64)(ULONG_PTR)er->ExceptionAddress;
            es.ExceptionRecord.NumberParameters = er->NumberParameters > 15 ? 15 : er->NumberParameters;
            for (ULONG32 i = 0; i < es.ExceptionRecord.NumberParameters; i++) es.ExceptionRecord.ExceptionInformation[i] = er->ExceptionInformation[i];
        }
        ULONG32 e_ctx_rva = exc_ctxp ? w.add(exc_ctxp, sizeof(CONTEXT)) : exc_ctx_rva;
        es.ThreadContext.Rva = e_ctx_rva; es.ThreadContext.DataSize = e_ctx_rva ? sizeof(CONTEXT) : 0;
        ULONG32 rva = w.add(&es, sizeof es);
        dirs.push_back({ 6 /* ExceptionStream */, { (ULONG32)sizeof es, rva } });
    }
    for (size_t ui_i = 0; ui_i < md_box->user_stream_cnt; ui_i++) {
        const user_stream_snap &u = md_box->user_streams[ui_i];
        ULONG32 rva = !u.data.empty() ? w.add(u.data.data(), u.data.size()) : (ULONG32)w.buf.size();
        dirs.push_back({ u.type, { (ULONG32)u.data.size(), rva } });
    }
    if (w.failed) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (dirs.size() > nstreams || w.buf.size() > 0xFFFFFFFFu) return fail(ERROR_INVALID_PARAMETER_);
    MD_HEADER *h = w.at<MD_HEADER>(0);
    h->NumberOfStreams = (ULONG32)dirs.size(); h->StreamDirectoryRva = dir_rva;
    memcpy(const_cast<char *>(w.buf.data()) + dir_rva, dirs.data(), dirs.size() * sizeof(MD_DIR));
    DWORD written = 0;
    if (!tt_file_write_host(file, w.buf.data(), (DWORD)w.buf.size(), &written, nullptr)) return fail(tt_get_last_error());
    if (written != w.buf.size()) return fail(29 /* ERROR_WRITE_FAULT */);
    return TRUE;
}
static WINAPI BOOL tt_MiniDumpReadDumpStream(void *base, ULONG type, MD_DIR **dir, void **stream, ULONG *size)
{
    if ((dir && !tt_mem_writable(dir, sizeof(*dir))) ||
        (stream && !tt_mem_writable(stream, sizeof(*stream))) ||
        (size && !tt_mem_writable(size, sizeof(*size)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    auto clear_out = [&]() {
        if (dir) (void)tt_poke(dir, (MD_DIR *)nullptr);
        if (stream) (void)tt_poke(stream, (void *)nullptr);
        if (size) (void)tt_poke(size, (ULONG)0);
    };
    MD_HEADER hdr = {};
    if (!base || !tt_mem_readable(base, sizeof hdr) || !tt_peek_copy(&hdr, base, sizeof hdr)) {
        clear_out();
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (hdr.Signature != 0x504D444D) {
        clear_out();
        tt_set_last_error(13 /* ERROR_INVALID_DATA */);
        return FALSE;
    }
    uintptr_t baddr = (uintptr_t)base;
    uintptr_t daddr = baddr + (uintptr_t)hdr.StreamDirectoryRva;
    size_t dir_bytes = 0;
    if (daddr < baddr || !tt::checked_mul((size_t)hdr.NumberOfStreams, sizeof(MD_DIR), &dir_bytes) ||
        (dir_bytes > 0 && (daddr + dir_bytes < daddr || !tt_mem_readable((const void *)daddr, dir_bytes)))) {
        clear_out();
        tt_set_last_error(13 /* ERROR_INVALID_DATA */);
        return FALSE;
    }
    MD_DIR *d = (MD_DIR *)daddr;
    for (ULONG32 i = 0; i < hdr.NumberOfStreams; i++) {
        MD_DIR cur = {};
        if (!tt_peek_copy(&cur, &d[i], sizeof cur)) {
            clear_out();
            tt_set_last_error(13 /* ERROR_INVALID_DATA */);
            return FALSE;
        }
        if (cur.StreamType == type) {
            uintptr_t saddr = baddr + (uintptr_t)cur.Location.Rva;
            if (saddr < baddr) {
                clear_out();
                tt_set_last_error(13 /* ERROR_INVALID_DATA */);
                return FALSE;
            }
            MD_DIR *dp = &d[i];
            void *sp = (void *)saddr;
            ULONG szv = cur.Location.DataSize;
            if ((dir && !tt_poke(dir, dp)) || (stream && !tt_poke(stream, sp)) || (size && !tt_poke(size, szv))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
            return TRUE;
        }
    }
    clear_out();
    return FALSE;
}

/* ------------------------------------------------------------------ imagehlp: PE checksums */

/* CheckSumMappedFile: the checksum of FileLength bytes at base; the NT headers when they are a PE
 * image's (HeaderSum = the checksum they carry), else NULL with HeaderSum 0 (CheckSum is computed either way) */
static WINAPI void *tt_CheckSumMappedFile(void *base, DWORD len, DWORD *header_sum, DWORD *check_sum)
{
    if (!base || !len || !header_sum || !check_sum ||
        !tt_mem_writable(header_sum, sizeof(*header_sum)) ||
        !tt_mem_writable(check_sum, sizeof(*check_sum)) ||
        !tt_mem_readable(base, len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    const uint8_t *b = (const uint8_t *)base;
    uint32_t stored = 0;
    *header_sum = 0;
    void *nt = nullptr;
    if (len >= 0x40 && b[0] == 'M' && b[1] == 'Z') {
        uint32_t e = 0;
        memcpy(&e, b + 0x3C, sizeof e);
        if ((uint64_t)e + 24 + 0x44 <= len && !memcmp(b + e, "PE\0\0", 4)) {
            const uint8_t *cs = b + e + 24 + 64;   /* OptionalHeader.CheckSum (PE32 and PE32+) */
            memcpy(&stored, cs, sizeof stored);
            *header_sum = stored;
            nt = (void *)(b + e);
        }
    }
    *check_sum = tt_pe_checksum(b, len, stored);
    return nt;
}
/* MapFileAndCheckSumA/W: CHECKSUM_SUCCESS 0, CHECKSUM_OPEN_FAILURE 1, CHECKSUM_MAP_FAILURE 2 */
DWORD tt_path_error(const char *unix_path, int e);   /* src/file.cpp */
/* CHECKSUM_OPEN_FAILURE carries CreateFile's error (Win11: a missing directory 3, a directory named with a
 * trailing separator 3, a plain directory ERROR_ACCESS_DENIED) */
static DWORD map_and_sum(const char *unix_path, DWORD *header_sum, DWORD *check_sum, bool trailing_sep)
{
    int fd = -1;
    if (unix_path) {
        do { fd = open(unix_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    }
    if (fd < 0) { tt_set_last_error(unix_path ? tt_path_error(unix_path, errno) : 3 /* ERROR_PATH_NOT_FOUND */); return 1; }
    struct stat st = {};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) {
        tt_set_last_error(S_ISDIR(st.st_mode) && trailing_sep ? 3 /* ERROR_PATH_NOT_FOUND */ : 5 /* ERROR_ACCESS_DENIED */);
        close(fd);
        return 1;
    }
    /* Stream via read() so concurrent disk truncation never causes SIGBUS and large files need no huge allocation */
    uint8_t buf[2048], dos[0x40] = {}, pe_sig[4] = {}, cs_raw[4] = {};
    uint64_t pe_off = 0, cs_off = 0, off = 0;
    bool have_dos = false, want_pe = false;
    uint32_t sig_mask = 0, cs_mask = 0, sum = 0;
    auto capture = [](uint64_t chunk_off, const uint8_t *p, size_t n, uint64_t target, uint8_t dst[4], uint32_t &mask) {
        uint64_t chunk_end = chunk_off + n;
        if (chunk_end <= target || chunk_off >= target + 4u) return;
        uint64_t lo = chunk_off > target ? chunk_off : target;
        uint64_t hi = chunk_end < target + 4u ? chunk_end : target + 4u;
        for (uint64_t a = lo; a < hi; a++) {
            uint32_t idx = (uint32_t)(a - target);
            dst[idx] = p[a - chunk_off];
            mask |= 1u << idx;
        }
    };
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, buf, sizeof buf);
        if (r < 0) { close(fd); return 2; }
        if (r == 0) break;
        size_t n = (size_t)r;
        if (!have_dos && off < sizeof dos) {
            size_t take = std::min<size_t>(n, sizeof dos - (size_t)off);
            memcpy(dos + off, buf, take);
            if (off + take >= sizeof dos) {
                have_dos = true;
                if (dos[0] == 'M' && dos[1] == 'Z') {
                    uint32_t e = 0;
                    memcpy(&e, dos + 0x3C, sizeof e);
                    if ((uint64_t)e + 24ull + 0x44ull <= 0xFFFFFFFFull) {
                        pe_off = e;
                        cs_off = pe_off + 24ull + 64ull;
                        want_pe = true;
                        if (pe_off < sizeof dos) capture(0, dos, sizeof dos, pe_off, pe_sig, sig_mask);
                        if (cs_off < sizeof dos) capture(0, dos, sizeof dos, cs_off, cs_raw, cs_mask);
                    }
                }
            }
        }
        if (want_pe) {
            capture(off, buf, n, pe_off, pe_sig, sig_mask);
            capture(off, buf, n, cs_off, cs_raw, cs_mask);
        }
        sum = tt_pe_checksum_update(sum, (size_t)(off & 1u), buf, n);
        off += n;
    }
    close(fd);
    uint32_t stored = 0;
    if (want_pe && sig_mask == 0xFu && cs_mask == 0xFu && memcmp(pe_sig, "PE\0\0", 4) == 0 && pe_off + 24ull + 0x44ull <= off)
        memcpy(&stored, cs_raw, sizeof stored);
    *header_sum = stored;
    *check_sum = off ? tt_pe_checksum_finalize(sum, (size_t)(off & 0xFFFFFFFFu), stored) : 0;
    return 0;
}
static DWORD map_file_and_checksum_u8(const char *u8_path, DWORD *header_sum, DWORD *check_sum)
{
    if (!u8_path) return 1;
    size_t l = strlen(u8_path);
    char *u = tt_win_to_unix(u8_path);
    DWORD r = map_and_sum(u, header_sum, check_sum, l && (u8_path[l - 1] == '\\' || u8_path[l - 1] == '/'));
    free(u);
    return r;
}
static WINAPI DWORD tt_MapFileAndCheckSumA(const char *file, DWORD *header_sum, DWORD *check_sum)
{
    if (!file || !header_sum || !check_sum ||
        !tt_mem_writable(header_sum, sizeof(*header_sum)) ||
        !tt_mem_writable(check_sum, sizeof(*check_sum))) return 1;
    std::string raw;
    if (!tt_peek_guest_astr(file, raw)) return 1;
    tt::AU u8(raw.c_str(), tt_file_cp());
    if (!u8.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 1; }
    return map_file_and_checksum_u8(u8.c_str(), header_sum, check_sum);
}
static WINAPI DWORD tt_MapFileAndCheckSumW(const WCHAR *file, DWORD *header_sum, DWORD *check_sum)
{
    if (!file || !header_sum || !check_sum ||
        !tt_mem_writable(header_sum, sizeof(*header_sum)) ||
        !tt_mem_writable(check_sum, sizeof(*check_sum))) return 1;
    std::u16string raw;
    if (!tt_peek_guest_wstr(file, raw)) return 1;
    char *a = tt_w2u(reinterpret_cast<const WCHAR *>(raw.c_str()), (int)raw.size());
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 1; }
    DWORD r = map_file_and_checksum_u8(a, header_sum, check_sum);
    free(a);
    return r;
}
/* ---- Remaining dbghelp.dll exports (100% Windows/Wine .spec coverage) ---- */

static WINAPI BOOL tt_DbgHelpCreateUserDumpW(const WCHAR *file_name, void *cb, void *user_data)
{
    (void)cb; (void)user_data;
    std::string fname = "user.dmp";
    if (file_name) {
        if (!read_guest_wstr(file_name, fname) || fname.empty()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    tt::U16 wpath(fname.c_str());
    if (!wpath.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto create_file = API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto close_handle = API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    if (!create_file || !close_handle) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    HANDLE hf = create_file(wpath.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr, 2 /* CREATE_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (!hf || hf == (HANDLE)(LONG_PTR)-1) return FALSE;
    BOOL ok = tt_MiniDumpWriteDump((HANDLE)(LONG_PTR)-1, tt_win_id(getpid()), hf, 0 /* MiniDumpNormal */, nullptr, nullptr, nullptr);
    close_handle(hf);
    return ok;
}

static WINAPI BOOL tt_DbgHelpCreateUserDump(const char *file_name, void *cb, void *user_data)
{
    if (!file_name) return tt_DbgHelpCreateUserDumpW(nullptr, cb, user_data);
    std::string fa;
    if (!read_guest_cstr(file_name, fa) || fa.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::U16 w(fa.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_DbgHelpCreateUserDumpW(w.c_str(), cb, user_data);
}

static WINAPI BOOL tt_FindFileInPath(HANDLE process, const char *search_path, const char *file_name,
                                     void *id, DWORD two, DWORD three, DWORD flags, char *file_path)
{
    return tt_SymFindFileInPath(process, search_path, file_name, id, two, three, flags, file_path, nullptr, nullptr);
}

static WINAPI BOOL tt_FindFileInSearchPath(HANDLE process, const char *search_path, const char *file_name,
                                           DWORD one, DWORD two, DWORD three, char *file_path)
{
    return tt_SymFindFileInPath(process, search_path, file_name, (void *)(uintptr_t)one, two, three, SSRVOPT_DWORD_, file_path, nullptr, nullptr);
}

namespace {
struct IMAGE_DEBUG_INFORMATION_ {
    void *ListFlink;
    void *ListBlink;
    DWORD ReservedSize;
    void *ReservedMappedBase;
    WORD  ReservedMachine;
    WORD  ReservedCharacteristics;
    DWORD ReservedCheckSum;
    DWORD ImageBase;
    DWORD SizeOfImage;
    DWORD ReservedNumberOfSections;
    void *ReservedSections;
    DWORD ReservedExportedNamesSize;
    char *ReservedExportedNames;
    DWORD ReservedNumberOfFunctionTableEntries;
    void *ReservedFunctionTableEntries;
    DWORD ReservedLowestFunctionStartingAddress;
    DWORD ReservedHighestFunctionEndingAddress;
    DWORD ReservedNumberOfFpoTableEntries;
    void *ReservedFpoTableEntries;
    DWORD SizeOfCoffSymbols;
    void *CoffSymbols;
    DWORD ReservedSizeOfCodeViewSymbols;
    void *ReservedCodeViewSymbols;
    char *ImageFilePath;
    char *ImageFileName;
    char *ReservedDebugFilePath;
    DWORD ReservedTimeDateStamp;
    BOOL  ReservedRomImage;
    void *ReservedDebugDirectory;
    DWORD ReservedNumberOfDebugDirectories;
    DWORD ReservedOriginalFunctionTableBaseAddress;
    DWORD Reserved[2];
};
std::unordered_set<void *> mapped_dbg_infos;
} // namespace

static WINAPI void *tt_MapDebugInformation(HANDLE file_handle, char *file_name, char *sym_path, DWORD image_base)
{
    std::string fa, sa;
    if (file_name && !read_guest_cstr(file_name, fa)) return nullptr;
    if (sym_path && !read_guest_cstr(sym_path, sa)) return nullptr;
    if (fa.empty() && !file_handle) return nullptr;
    char resolved[MAX_PATH] = {};
    if (!fa.empty()) {
        DWORD saved_gle = tt_get_last_error();
        find_file_state st;
        st.fn = std::move(fa);
        st.sp = std::move(sa);
        HANDLE h = find_file_in_path_open<char>(st, resolved, nullptr, nullptr);
        if (!h) { tt_set_last_error(saved_gle); return nullptr; }
        auto close_handle = API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
        if (close_handle) close_handle(h);
    } else {
        return nullptr;
    }
    size_t plen = strlen(resolved);
    size_t total = sizeof(IMAGE_DEBUG_INFORMATION_) + plen + 1;
    auto *info = (IMAGE_DEBUG_INFORMATION_ *)calloc(1, total);
    if (!info) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    info->ReservedSize = (DWORD)total;
    info->ImageBase = image_base;
    char *pstr = (char *)(info + 1);
    memcpy(pstr, resolved, plen + 1);
    info->ImageFilePath = pstr;
    const char *bn = strrchr(pstr, '\\');
    const char *bn2 = strrchr(pstr, '/');
    if (bn2 && (!bn || bn2 > bn)) bn = bn2;
    info->ImageFileName = bn ? (char *)(bn + 1) : pstr;
    if (resolved[0]) {
        tt::AU ru(resolved, tt_file_cp());
        char *up = ru.c_str() ? tt_win_to_unix(ru.c_str()) : nullptr;
        if (up) {
            DWORD ts = 0, imgsz = 0;
            if (read_pe_sig_info(up, &ts, &imgsz, nullptr, nullptr, nullptr, nullptr)) {
                info->ReservedTimeDateStamp = ts;
                info->SizeOfImage = imgsz;
            }
            free(up);
        }
    }
    bool inserted = false;
    {
        tt::SysvScopedLock l(sym_lock);
        if (tt::try_hash_insert_probe(mapped_dbg_infos)) {
            mapped_dbg_infos.insert(info);
            inserted = true;
        }
    }
    if (!inserted) {
        free(info);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return info;
}

static WINAPI BOOL tt_UnmapDebugInformation(void *debug_info)
{
    if (!debug_info) return TRUE;
    {
        tt::ScopedLock l(sym_lock);
        if (!mapped_dbg_infos.erase(debug_info)) return FALSE;
    }
    free(debug_info);
    return TRUE;
}

static BOOL add_source_stream_impl(HANDLE process, ULONG64 base, const std::string *stream_file, const BYTE *buf, size_t size)
{
    MsfBuf data;
    if (buf && size > 0) {
        if (!tt_mem_readable(buf, size)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        if (!data.alloc(size)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(data.data(), buf, size)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    } else if (stream_file && !stream_file->empty()) {
        char *up = tt_win_to_unix(stream_file->c_str());
        if (!up) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return FALSE; }
        int fd;
        do { fd = open(up, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
        free(up);
        if (fd < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return FALSE; }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
            close(fd);
            tt_set_last_error(ERROR_INVALID_DATA);
            return FALSE;
        }
        if (!data.alloc((size_t)st.st_size)) {
            close(fd);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        size_t got = 0;
        while (got < data.size()) {
            ssize_t r = read(fd, data.data() + got, data.size() - got);
            if (r < 0) { if (errno == EINTR) continue; break; }
            if (r == 0) break;
            got += (size_t)r;
        }
        close(fd);
        data.shrink(got);
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    module_info *m = module_at(p, base);
    if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    parse_srcsrv_stream(data.data(), data.size(), *m);
    return TRUE;
}

static WINAPI BOOL tt_SymAddSourceStream(HANDLE process, ULONG64 base, const char *stream_file, BYTE *buf, size_t size)
{
    std::string sf;
    if (stream_file && !read_guest_cstr(stream_file, sf)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return add_source_stream_impl(process, base, stream_file ? &sf : nullptr, buf, size);
}

static WINAPI BOOL tt_SymAddSourceStreamA(HANDLE process, ULONG64 base, const char *stream_file, BYTE *buf, size_t size)
{ return tt_SymAddSourceStream(process, base, stream_file, buf, size); }

static WINAPI BOOL tt_SymAddSourceStreamW(HANDLE process, ULONG64 base, const WCHAR *stream_file, BYTE *buf, size_t size)
{
    std::string sf;
    if (stream_file && !read_guest_wstr(stream_file, sf)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return add_source_stream_impl(process, base, stream_file ? &sf : nullptr, buf, size);
}

static WINAPI DWORD tt_SymCompareInlineTrace(HANDLE process, DWORD64 start_addr, DWORD start_ctx,
                                             DWORD64 start_ret_addr, DWORD64 next_addr, DWORD64 next_ret_addr)
{
    (void)start_ctx; (void)start_ret_addr; (void)next_ret_addr;
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return 0; /* SYMCIT_NOT_INLINE */
    std::string n1, n2; DWORD64 s1 = 0, b1 = 0, s2 = 0, b2 = 0;
    if (!lookup(p, start_addr, &n1, &s1, &b1) || !lookup(p, next_addr, &n2, &s2, &b2)) return 0;
    return (s1 == s2 && b1 == b2) ? 1u /* SYMCIT_SAME_CONTEXT */ : 2u /* SYMCIT_DIFFERENT_CONTEXT */;
}

static BOOL delete_symbol_impl(HANDLE process, ULONG64 base, const std::string *name, DWORD64 addr, DWORD flags)
{
    (void)flags;
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    bool removed = false;
    bool has_name = (name && !name->empty());
    auto delete_in_mod = [&](module_info &m) {
        load_symbols(p, m);
        size_t before = m.syms.size();
        if (addr != 0) {
            auto lo = std::lower_bound(m.syms.begin(), m.syms.end(), addr,
                                       [](const sym &s, DWORD64 a) { return s.addr < a; });
            auto hi = std::upper_bound(lo, m.syms.end(), addr,
                                       [](DWORD64 a, const sym &s) { return a < s.addr; });
            if (lo != hi) {
                if (!has_name) {
                    m.syms.erase(lo, hi);
                } else {
                    auto keep = std::remove_if(lo, hi, [&](const sym &s) {
                        return strcasecmp(sym_display_name(s, m, p->options).c_str(), name->c_str()) == 0;
                    });
                    if (keep != hi) m.syms.erase(keep, hi);
                }
            }
        } else if (has_name) {
            auto keep = std::remove_if(m.syms.begin(), m.syms.end(), [&](const sym &s) {
                return strcasecmp(sym_display_name(s, m, p->options).c_str(), name->c_str()) == 0;
            });
            if (keep != m.syms.end()) m.syms.erase(keep, m.syms.end());
        }
        if (m.syms.size() != before) {
            removed = true;
            invalidate_sym_name_map(m);
        }
    };
    if (base) {
        if (module_info *m = find_mod_by_base(p, base)) delete_in_mod(*m);
    } else {
        for (auto &m : p->mods) delete_in_mod(m);
    }
    if (!removed) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SymDeleteSymbol(HANDLE process, ULONG64 base, const char *name, DWORD64 addr, DWORD flags)
{
    std::string na;
    if (name && !read_guest_cstr(name, na)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (na.empty() && addr == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return delete_symbol_impl(process, base, name ? &na : nullptr, addr, flags);
}

static WINAPI BOOL tt_SymDeleteSymbolW(HANDLE process, ULONG64 base, const WCHAR *name, DWORD64 addr, DWORD flags)
{
    std::string na;
    if (name && !read_guest_wstr(name, na)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (na.empty() && addr == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return delete_symbol_impl(process, base, name ? &na : nullptr, addr, flags);
}

static WINAPI BOOL tt_SymEnumProcesses(BOOL (WINAPI *cb)(HANDLE, void *), void *ctx)
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::Box<std::vector<HANDLE>> handles_box;
    if (!handles_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &handles = *handles_box;
    {
        tt::SysvScopedLock l(sym_lock);
        if (!tt::try_vec_grow(handles, procs.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (sym_process *p : procs) handles.push_back(p->handle);
    }
    for (HANDLE h : handles) {
        BOOL cont;
        { tt::AppCall app; cont = cb(h, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymEnumSourceFileTokens(HANDLE process, ULONG64 base, BOOL (WINAPI *cb)(void *, size_t))
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    tt::Box<std::vector<std::string>> toks_box;
    if (!toks_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &toks = *toks_box;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        if (!tt::try_vec_grow(toks, m->srcsrv.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (const auto &e : m->srcsrv) {
            std::string tk;
            if (!tt::try_str_reserve(tk, e.token_a.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            tk.assign(e.token_a);
            toks.push_back(std::move(tk));
        }
    }
    DbgGuestBuf gbuf;
    for (const auto &t : toks) {
        void *gp = gbuf.copy_bytes(t.c_str(), t.size() + 1);
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, t.size() + 1); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymEnumSym(HANDLE process, ULONG64 base, enum_sym_cb<char> cb, void *ctx)
{
    return tt_SymEnumSymbols(process, base, nullptr, cb, ctx);
}

template <class C>
static BOOL enum_symbols_for_addr_t(HANDLE process, DWORD64 addr, enum_sym_cb<C> cb, void *ctx)
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct hit { uint64_t modbase; uint64_t saddr; ULONG idx; ULONG size; DWORD flags; DWORD tag; std::string name; };
    tt::Box<std::vector<hit>> hits_box;
    if (!hits_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = *hits_box;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, addr);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_symbols(p, *m);
        if (!m->max_sym_size_valid) {
            ULONG mx = 0;
            for (const sym &s : m->syms) if (s.size > mx) mx = s.size;
            m->max_sym_size = mx;
            m->max_sym_size_valid = true;
        }
        auto hi = std::upper_bound(m->syms.begin(), m->syms.end(), addr,
                                   [](DWORD64 a, const sym &s) { return a < s.addr; });
        DWORD64 lo_addr = (addr > m->max_sym_size) ? (addr - m->max_sym_size) : 0;
        auto lo = std::lower_bound(m->syms.begin(), hi, lo_addr,
                                   [](const sym &s, DWORD64 a) { return s.addr < a; });
        for (size_t i = (size_t)(lo - m->syms.begin()), end = (size_t)(hi - m->syms.begin()); i < end; i++) {
            const sym &s = m->syms[i];
            if (s.addr == addr || (s.addr <= addr && s.size > 0 && addr < s.addr + s.size)) {
                std::string dn = sym_display_name(s, *m, p->options);
                if (!tt::try_vec_grow(hits, hits.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                hits.push_back({ m->base, s.addr, (ULONG)(i + 1), s.size, s.flags, s.tag, std::move(dn) });
            }
        }
        if (hits.empty()) {
            std::string n; DWORD64 sa = 0, mb = 0; ULONG idx = 0; const sym *hs = nullptr;
            if (lookup(p, addr, &n, &sa, &mb, &idx, &hs)) {
                if (!tt::try_vec_grow(hits, hits.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                hits.push_back({ mb, sa, idx, hs ? hs->size : 0, hs ? hs->flags : 0, hs ? hs->tag : 10u, std::move(n) });
            }
        }
    }
    struct { SYMBOL_INFO_T<C> si; C extra[512]; } buf;
    for (const auto &h : hits) {
        memset(&buf, 0, sizeof(buf.si));
        buf.si.SizeOfStruct = sizeof(SYMBOL_INFO_T<C>);
        buf.si.MaxNameLen = 512;
        buf.si.Index = h.idx;
        buf.si.Size = h.size;
        buf.si.ModBase = h.modbase;
        buf.si.Flags = h.flags;
        buf.si.Value = h.saddr;
        buf.si.Address = h.saddr;
        buf.si.Tag = h.tag;
        buf.si.NameLen = (ULONG)std::min<size_t>(h.name.size(), 511u);
        put(buf.si.Name, h.name, 512);
        BOOL cont;
        { tt::AppCall app; cont = cb(&buf.si, h.size, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymEnumSymbolsForAddr(HANDLE process, DWORD64 addr, enum_sym_cb<char> cb, void *ctx)
{ return enum_symbols_for_addr_t<char>(process, addr, cb, ctx); }
static WINAPI BOOL tt_SymEnumSymbolsForAddrW(HANDLE process, DWORD64 addr, enum_sym_cb<WCHAR> cb, void *ctx)
{ return enum_symbols_for_addr_t<WCHAR>(process, addr, cb, ctx); }

static WINAPI BOOL tt_SymEnumerateSymbolsW64(HANDLE process, DWORD64 base,
                                             BOOL (WINAPI *cb)(const WCHAR *, DWORD64, ULONG, void *), void *ctx)
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct sw_state { std::vector<sym> hits; std::basic_string<WCHAR> tmp; };
    tt::Box<sw_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = st_box->hits;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_symbols(p, *m);
        hits = m->syms;
        for (auto &s : hits) s.name = sym_display_name(s, *m, p->options);
    }
    DbgGuestBuf gbuf;
    for (const auto &s : hits) {
        { tt::U16 w(s.name.c_str()); st_box->tmp = w.c_str() ? w.c_str() : (const WCHAR *)u""; }
        const WCHAR *gp = gbuf.copy_w(st_box->tmp.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, s.addr, s.size, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

#ifndef __x86_64__
static WINAPI BOOL tt_SymEnumerateSymbolsW(HANDLE process, ULONG base,
                                           BOOL (WINAPI *cb)(const WCHAR *, ULONG, ULONG, void *), void *ctx)
{
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    struct sw_state { std::vector<sym> hits; std::basic_string<WCHAR> tmp; };
    tt::Box<sw_state> st_box;
    if (!st_box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &hits = st_box->hits;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, (DWORD64)base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_symbols(p, *m);
        hits = m->syms;
        for (auto &s : hits) s.name = sym_display_name(s, *m, p->options);
    }
    DbgGuestBuf gbuf;
    for (const auto &s : hits) {
        { tt::U16 w(s.name.c_str()); st_box->tmp = w.c_str() ? w.c_str() : (const WCHAR *)u""; }
        const WCHAR *gp = gbuf.copy_w(st_box->tmp.c_str());
        if (!gp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        BOOL cont;
        { tt::AppCall app; cont = cb(gp, (ULONG)s.addr, s.size, ctx); }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_SymGetLineFromAddrW(HANDLE process, DWORD addr, DWORD *disp, IMAGEHLP_LINEW_ *line)
{ if (!validate_line_w(line)) return FALSE; return line_from_addr_t(process, (DWORD64)addr, disp, line); }
#endif

static WINAPI HANDLE tt_SymFindDebugInfoFile(HANDLE process, const char *file_name, char *debug_file_path,
                                             BOOL (WINAPI *cb)(HANDLE, const char *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!file_name || !debug_file_path || !read_guest_cstr(file_name, st->fn)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return nullptr;
        if (!p->search.empty()) {
            char *u = tt_w2u(p->search.c_str(), -1);
            if (u) {
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(st->sp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                st->sp.assign(u, ulen);
                free(u);
            }
        }
    }
    if (st->fn.empty()) return nullptr;
    return find_file_in_path_open<char>(*st, debug_file_path, cb, caller_data);
}

static WINAPI HANDLE tt_SymFindDebugInfoFileW(HANDLE process, const WCHAR *file_name, WCHAR *debug_file_path,
                                              BOOL (WINAPI *cb)(HANDLE, const WCHAR *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return nullptr;
        if (!p->search.empty()) {
            char *u = tt_w2u(p->search.c_str(), -1);
            if (u) {
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(st->sp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                st->sp.assign(u, ulen);
                free(u);
            }
        }
    }
    if (!read_guest_wstr(file_name, st->fn) || st->fn.empty() || !debug_file_path) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    return find_file_in_path_open<WCHAR>(*st, debug_file_path, cb, caller_data);
}

static WINAPI HANDLE tt_SymFindExecutableImage(HANDLE process, const char *file_name, char *image_file_path,
                                               BOOL (WINAPI *cb)(HANDLE, const char *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!read_guest_cstr(file_name, st->fn) || st->fn.empty() || !image_file_path) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return nullptr;
        if (!p->search.empty()) {
            char *u = tt_w2u(p->search.c_str(), -1);
            if (u) {
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(st->sp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                st->sp.assign(u, ulen);
                free(u);
            }
        }
    }
    return find_file_in_path_open<char>(*st, image_file_path, cb, caller_data);
}

static WINAPI HANDLE tt_SymFindExecutableImageW(HANDLE process, const WCHAR *file_name, WCHAR *image_file_path,
                                                BOOL (WINAPI *cb)(HANDLE, const WCHAR *, void *), void *caller_data)
{
    tt::Box<find_file_state> st;
    if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return nullptr;
        if (!p->search.empty()) {
            char *u = tt_w2u(p->search.c_str(), -1);
            if (u) {
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(st->sp, ulen)) { free(u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                st->sp.assign(u, ulen);
                free(u);
            }
        }
    }
    if (!read_guest_wstr(file_name, st->fn) || st->fn.empty() || !image_file_path) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    return find_file_in_path_open<WCHAR>(*st, image_file_path, cb, caller_data);
}

static WINAPI BOOL tt_SymFromToken(HANDLE process, DWORD64 base, DWORD token, SYMBOL_INFO_T<char> *si)
{ return sym_from_index(process, base, token, si); }
static WINAPI BOOL tt_SymFromTokenW(HANDLE process, DWORD64 base, DWORD token, SYMBOL_INFO_T<WCHAR> *si)
{ return sym_from_index(process, base, token, si); }

static WINAPI ULONG tt_SymGetFileLineOffsets64(HANDLE process, const char *mod_name, const char *file_name,
                                               DWORD64 *buf, ULONG buf_lines)
{
    constexpr ULONG LINE_ERROR = 0xFFFFFFFFu;
    std::string ma, fa;
    if (mod_name && !read_guest_cstr(mod_name, ma)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return LINE_ERROR; }
    if (!read_guest_cstr(file_name, fa) || fa.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return LINE_ERROR; }
    size_t nbytes = 0;
    if (buf_lines > 0) {
        if (!buf || !tt::checked_mul((size_t)buf_lines, sizeof(DWORD64), &nbytes) || !tt_mem_writable(buf, nbytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return LINE_ERROR;
        }
    }
    std::vector<std::pair<ULONG, uint64_t>> hits;
    ULONG max_line = 0;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return LINE_ERROR;
        for (auto &m : p->mods) {
            if (!ma.empty() && strcasecmp(m.name.c_str(), ma.c_str()) != 0) continue;
            load_pdb(p, m);
            for (const auto &le : m.lines) {
                if (!paths_match_srcsrv(le.file, fa)) continue;
                if (le.line_num > 0 && le.line_num <= buf_lines && buf) {
                    if (!tt::try_vec_grow(hits, hits.size() + 1)) {
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return LINE_ERROR;
                    }
                    hits.emplace_back(le.line_num - 1, le.addr);
                }
                if (le.line_num > max_line) max_line = le.line_num;
            }
        }
    }
    if (buf_lines > 0) {
        static const DWORD64 zeros[512] = {};
        uint8_t *dst = (uint8_t *)buf;
        size_t rem = nbytes;
        while (rem > 0) {
            size_t chunk = rem < sizeof(zeros) ? rem : sizeof(zeros);
            if (!tt_poke_copy(dst, zeros, chunk)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return LINE_ERROR;
            }
            dst += chunk;
            rem -= chunk;
        }
        for (const auto &kv : hits) {
            if (!tt_poke_copy(&buf[kv.first], &kv.second, sizeof(kv.second))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return LINE_ERROR;
            }
        }
    }
    return max_line;
}

static WINAPI char *tt_SymGetHomeDirectory(DWORD type, char *dir, size_t size)
{
    if (type > 2u || !dir || size == 0 || !tt_mem_writable(dir, size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    std::string out;
    {
        tt::SysvScopedLock l(sym_lock);
        if (!ensure_home_dir(global_home_dir, nullptr) || !global_home_dir.a) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        out = global_home_dir.a;
    }
    if (type == 1u /* hdSym */) { if (!out.empty() && out.back() != '\\') out += '\\'; out += "sym"; }
    else if (type == 2u /* hdSrc */) { if (!out.empty() && out.back() != '\\') out += '\\'; out += "src"; }
    if (out.size() + 1 > size) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return nullptr;
    }
    if (!tt_poke_copy(dir, out.c_str(), out.size() + 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    return dir;
}

static WINAPI WCHAR *tt_SymGetHomeDirectoryW(DWORD type, WCHAR *dir, size_t size)
{
    size_t nbytes = 0;
    if (type > 2u || !dir || size == 0 || !tt::checked_mul(size, sizeof(WCHAR), &nbytes) || !tt_mem_writable(dir, nbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    std::basic_string<WCHAR> out;
    {
        tt::SysvScopedLock l(sym_lock);
        if (!ensure_home_dir(global_home_dir, nullptr) || !global_home_dir.w) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        out = global_home_dir.w;
    }
    if (type == 1u /* hdSym */) { if (!out.empty() && out.back() != (WCHAR)'\\') out += (WCHAR)'\\'; out.append((const WCHAR *)u"sym"); }
    else if (type == 2u /* hdSrc */) { if (!out.empty() && out.back() != (WCHAR)'\\') out += (WCHAR)'\\'; out.append((const WCHAR *)u"src"); }
    if (out.size() + 1 > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return nullptr; }
    if (!tt_poke_copy(dir, out.c_str(), (out.size() + 1) * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    return dir;
}

static WINAPI BOOL tt_SymGetOmapBlockBase(HANDLE process, DWORD64 base, DWORD64 *omap_base)
{
    if (!omap_base || !tt_mem_writable(omap_base, sizeof(*omap_base)) || !tt_poke_zero(omap_base, sizeof(*omap_base))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(process);
    if (!p) return FALSE;
    if (!module_at(p, base)) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return FALSE;
}

template <class C>
static BOOL sym_get_scope_t(HANDLE process, ULONG64 base, DWORD index, SYMBOL_INFO_T<C> *si)
{
    ULONG eff_idx = index;
    if (eff_idx == 0) {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        eff_idx = p->local_scope_idx;
    }
    if (!eff_idx) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    return sym_from_index(process, base, eff_idx, si);
}

static WINAPI BOOL tt_SymGetScope(HANDLE process, ULONG64 base, DWORD index, SYMBOL_INFO_T<char> *si)
{ return sym_get_scope_t(process, base, index, si); }
static WINAPI BOOL tt_SymGetScopeW(HANDLE process, ULONG64 base, DWORD index, SYMBOL_INFO_T<WCHAR> *si)
{ return sym_get_scope_t(process, base, index, si); }

static bool resolve_srcsrv_token_var(sym_process *p, const std::string &tok, const std::string &var_name, std::string &val_out)
{
    std::string vu = var_name;
    for (char &c : vu) c = (char)toupper((unsigned char)c);
    if (vu.compare(0, 3, "VAR") == 0 && vu.size() > 3) {
        char *endp = nullptr;
        unsigned long idx = strtoul(vu.c_str() + 3, &endp, 10);
        if (endp && *endp == '\0' && idx >= 1 && idx <= 64) {
            size_t cur = 1, pos = 0;
            while (pos <= tok.size()) {
                size_t star = tok.find('*', pos);
                if (cur == idx) {
                    val_out = (star == std::string::npos) ? tok.substr(pos) : tok.substr(pos, star - pos);
                    return true;
                }
                if (star == std::string::npos) break;
                pos = star + 1;
                cur++;
            }
            return false;
        }
    }
    for (const auto &m : p->mods) {
        auto it = m.srcsrv_vars.find(vu);
        if (it != m.srcsrv_vars.end()) { val_out = it->second; return true; }
    }
    return false;
}

static WINAPI BOOL tt_SymGetSourceVarFromToken(HANDLE process, void *token, const char *params, const char *var_name,
                                               char *value, DWORD size)
{
    (void)params;
    std::string tok, vn;
    if (!token || !read_guest_cstr((const char *)token, tok) ||
        !read_guest_cstr(var_name, vn) || !value || size == 0 || !tt_mem_writable(value, size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::string val;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!resolve_srcsrv_token_var(p, tok, vn, val)) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    }
    tt::UA a(val.c_str(), tt_file_cp());
    const char *s = a.c_str();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t al = strlen(s);
    if (al + 1 > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_poke_copy(value, s, al + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SymGetSourceVarFromTokenW(HANDLE process, void *token, const WCHAR *params, const WCHAR *var_name,
                                                WCHAR *value, DWORD size)
{
    (void)params;
    std::string tok, vn;
    size_t nbytes = 0;
    if (!token || !read_guest_wstr((const WCHAR *)token, tok) ||
        !read_guest_wstr(var_name, vn) || !value || size == 0 ||
        !tt::checked_mul((size_t)size, sizeof(WCHAR), &nbytes) || !tt_mem_writable(value, nbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::string val;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        if (!resolve_srcsrv_token_var(p, tok, vn, val)) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    }
    tt::U16 w(val.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t wl = tt_wcslen(w.c_str());
    if (wl + 1 > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_poke_copy(value, w.c_str(), (wl + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SymGetSourceFileFromToken(HANDLE process, void *token, const char *params, char *file_path, DWORD size)
{
    (void)params;
    std::string tok;
    if (!token || !read_guest_cstr((const char *)token, tok) || !file_path || size == 0 || !tt_mem_writable(file_path, size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        if (!find_proc(process)) return FALSE;
    }
    size_t star = tok.find('*');
    std::string f = (star == std::string::npos) ? tok : tok.substr(0, star);
    if (f.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    tt::UA a(f.c_str(), tt_file_cp());
    const char *s = a.c_str();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t al = strlen(s);
    if (al + 1 > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_poke_copy(file_path, s, al + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SymGetSourceFileFromTokenW(HANDLE process, void *token, const WCHAR *params, WCHAR *file_path, DWORD size)
{
    (void)params;
    std::string tok;
    size_t nbytes = 0;
    if (!token || !read_guest_wstr((const WCHAR *)token, tok) || !file_path || size == 0 ||
        !tt::checked_mul((size_t)size, sizeof(WCHAR), &nbytes) || !tt_mem_writable(file_path, nbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        if (!find_proc(process)) return FALSE;
    }
    size_t star = tok.find('*');
    std::string f = (star == std::string::npos) ? tok : tok.substr(0, star);
    if (f.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
    tt::U16 w(f.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t wl = tt_wcslen(w.c_str());
    if (wl + 1 > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_poke_copy(file_path, w.c_str(), (wl + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

static bool sym_get_source_file_u8(HANDLE process, ULONG64 base, const std::string &fs, std::string &out)
{
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return false;
        module_info *m = module_at(p, base);
        if (m) {
            load_pdb(p, *m);
            for (const auto &e : m->srcsrv) {
                if (paths_match_srcsrv(e.file, fs)) {
                    size_t star = e.token_a.find('*');
                    out = (star == std::string::npos) ? e.token_a : e.token_a.substr(0, star);
                    if (!out.empty()) return true;
                    break;
                }
            }
        }
    }
    char *up = tt_win_to_unix(fs.c_str());
    bool exists = up && access(up, R_OK) == 0;
    free(up);
    if (exists) { out = fs; return true; }
    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
    return false;
}

static WINAPI BOOL tt_SymGetSourceFile(HANDLE process, ULONG64 base, const char *params, const char *file_spec,
                                       char *file_path, DWORD size)
{
    (void)params;
    std::string fs, out;
    if (!read_guest_cstr(file_spec, fs) || fs.empty() || !file_path || size == 0 || !tt_mem_writable(file_path, size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!sym_get_source_file_u8(process, base, fs, out)) return FALSE;
    if (!write_guest_str_a(file_path, size, out)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SymGetSourceFileW(HANDLE process, ULONG64 base, const WCHAR *params, const WCHAR *file_spec,
                                        WCHAR *file_path, DWORD size)
{
    std::string fs, pa, out;
    size_t nbytes = 0;
    if (!read_guest_wstr(file_spec, fs) || fs.empty() || !file_path || size == 0 ||
        !tt::checked_mul((size_t)size, sizeof(WCHAR), &nbytes) || !tt_mem_writable(file_path, nbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (params && !read_guest_wstr(params, pa)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!sym_get_source_file_u8(process, base, fs, out)) return FALSE;
    if (!write_guest_str_w(file_path, size, out)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SymGetTypeFromNameW(HANDLE process, ULONG64 base, const WCHAR *name, SYMBOL_INFO_T<WCHAR> *si)
{
    std::string na;
    SYMBOL_INFO_T<WCHAR> in_si = {};
    if (!read_guest_wstr(name, na) || na.empty() || !si || !tt_mem_writable(si, sizeof(*si)) ||
        !tt_peek_copy(&in_si, si, offsetof(SYMBOL_INFO_T<WCHAR>, Name)) ||
        in_si.SizeOfStruct != sizeof(SYMBOL_INFO_T<WCHAR>)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    ULONG max_n = in_si.MaxNameLen;
    ULONG t_id = 0, t_size = 0, t_tag = 0;
    DWORD64 mod_base = 0;
    std::string t_name;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        auto it = m->types_by_name.find(na);
        if (it == m->types_by_name.end()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        auto tit = m->types.find(it->second);
        if (tit == m->types.end()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        const pdb_type &t = tit->second;
        t_id = t.id;
        t_size = t.has_length ? (ULONG)t.length : 0u;
        mod_base = m->base;
        t_tag = t.tag;
        t_name = t.name;
    }
    tt::U16 wname(max_n > 0 ? t_name.c_str() : nullptr);
    size_t wlen = 0;
    if (max_n > 0) {
        if (!wname.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        wlen = tt_wcslen(wname.c_str());
        size_t write_chars = std::min<size_t>(wlen, (size_t)(max_n - 1)) + 1;
        size_t write_bytes = 0;
        if (!tt::checked_mul(write_chars, sizeof(WCHAR), &write_bytes) ||
            !tt_mem_writable(si->Name, write_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    SYMBOL_INFO_T<WCHAR> out_si = {};
    out_si.SizeOfStruct = sizeof(out_si);
    out_si.MaxNameLen = max_n;
    out_si.TypeIndex = t_id;
    out_si.Index = t_id;
    out_si.Size = t_size;
    out_si.ModBase = mod_base;
    out_si.Tag = t_tag;
    out_si.NameLen = (ULONG)t_name.size();
    if (!tt_poke_copy(si, &out_si, offsetof(SYMBOL_INFO_T<WCHAR>, Name))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (max_n > 0) {
        size_t copy = std::min<size_t>(wlen, (size_t)(max_n - 1));
        WCHAR nul = 0;
        if ((copy && !tt_poke_copy(si->Name, wname.c_str(), copy * sizeof(WCHAR))) ||
            !tt_poke_copy(si->Name + copy, &nul, sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    return TRUE;
}

struct IMAGEHLP_GET_TYPE_INFO_PARAMS_ {
    ULONG SizeOfStruct;
    ULONG Flags;
    ULONG NumIds;
    ULONG *TypeIds;
    alignas(8) ULONG64 TagFilter;
    ULONG NumReqs;
    DWORD *ReqKinds;
    ULONG_PTR *ReqOffsets;
    ULONG *ReqSizes;
    ULONG_PTR ReqStride;
    ULONG_PTR BufferSize;
    void *Buffer;
    ULONG EntriesMatched;
    ULONG EntriesFilled;
    alignas(8) ULONG64 TagsFound;
    alignas(8) ULONG64 AllReqsValid;
    ULONG NumReqsValid;
    ULONG64 *ReqsValid;
};

static WINAPI BOOL tt_SymGetTypeInfoEx(HANDLE process, DWORD64 mod_base, IMAGEHLP_GET_TYPE_INFO_PARAMS_ *params)
{
    IMAGEHLP_GET_TYPE_INFO_PARAMS_ p = {};
    if (!params || !tt_mem_writable(params, sizeof(p)) || !tt_peek_copy(&p, params, sizeof(p))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (p.SizeOfStruct != sizeof(p) || p.NumIds == 0 || !p.TypeIds || p.NumReqs == 0 ||
        !p.ReqKinds || !p.ReqOffsets || !p.ReqSizes) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t id_bytes = 0, req_bytes = 0, off_bytes = 0;
    if (!tt::checked_mul((size_t)p.NumIds, sizeof(ULONG), &id_bytes) || !tt_mem_readable(p.TypeIds, id_bytes) ||
        !tt::checked_mul((size_t)p.NumReqs, sizeof(DWORD), &req_bytes) || !tt_mem_readable(p.ReqKinds, req_bytes) ||
        !tt::checked_mul((size_t)p.NumReqs, sizeof(ULONG_PTR), &off_bytes) || !tt_mem_readable(p.ReqOffsets, off_bytes) ||
        !tt_mem_readable(p.ReqSizes, req_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (p.Buffer && p.BufferSize > 0 && !tt_mem_writable(p.Buffer, p.BufferSize)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    ULONG reqs_valid_cap = p.NumReqsValid;
    if (p.ReqsValid && reqs_valid_cap > 0) {
        size_t rv_bytes = 0;
        if (!tt::checked_mul((size_t)reqs_valid_cap, sizeof(ULONG64), &rv_bytes) ||
            !tt_mem_writable(p.ReqsValid, rv_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    /* Snapshot guest input arrays once to prevent TOCTOU re-reads */
    ULONG *type_ids = (ULONG *)malloc(id_bytes);
    if (!type_ids) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ULONG nreqs = p.NumReqs < 64u ? p.NumReqs : 64u;
    DWORD req_kinds[64];
    ULONG_PTR req_offs[64];
    ULONG req_sizes[64];
    if (!tt_peek_copy(type_ids, p.TypeIds, id_bytes) ||
        !tt_peek_copy(req_kinds, p.ReqKinds, (size_t)nreqs * sizeof(DWORD)) ||
        !tt_peek_copy(req_offs, p.ReqOffsets, (size_t)nreqs * sizeof(ULONG_PTR)) ||
        !tt_peek_copy(req_sizes, p.ReqSizes, (size_t)nreqs * sizeof(ULONG))) {
        free(type_ids);
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }

    ULONG entries_matched = 0;
    ULONG filled = 0;
    ULONG64 tags_found = 0;
    ULONG64 all_reqs_valid = 0;
    ULONG num_reqs_valid = 0;
    auto ti_output_size = [](DWORD kind) -> size_t {
        switch (kind) {
        case 0: case 3: case 4: case 5: case 6: case 8: case 10:
        case 12: case 13: case 14: case 20: case 24: case 26: case 31:
            return sizeof(DWORD);
        case 1:  return sizeof(WCHAR *);
        case 2:  return sizeof(DWORD64);
        case 11: return TT_64 ? 24u : 16u;
        default: return 0u;
        }
    };
    for (ULONG i = 0; i < p.NumIds; i++) {
        ULONG tid = type_ids[i];
        DWORD tag = 0;
        if (!tt_SymGetTypeInfo(process, mod_base, tid, 0 /* TI_GET_SYMTAG */, &tag)) continue;
        if (p.TagFilter && tag < 64 && !(p.TagFilter & (1ull << tag))) continue;
        entries_matched++;
        if (tag < 64) tags_found |= (1ull << tag);
        size_t row_end = 0;
        if (!p.Buffer || !p.ReqStride || filled == UINT32_MAX ||
            !tt::checked_mul((size_t)filled + 1u, (size_t)p.ReqStride, &row_end) ||
            row_end > (size_t)p.BufferSize)
            continue;
        BYTE *row = (BYTE *)p.Buffer + (size_t)filled * (size_t)p.ReqStride;
        ULONG64 mask = 0;
        for (ULONG r = 0; r < nreqs; r++) {
            size_t needed_sz = ti_output_size(req_kinds[r]);
            size_t roff = (size_t)req_offs[r];
            size_t rsz = (size_t)req_sizes[r];
            size_t rend = 0;
            if (needed_sz == 0 || rsz < needed_sz ||
                !tt::checked_add(roff, needed_sz, &rend) || rend > (size_t)p.ReqStride)
                continue;
            alignas(8) BYTE scratch[32] = {};
            if (tt_SymGetTypeInfo(process, mod_base, tid, req_kinds[r], scratch)) {
                if (!tt_poke_copy(row + roff, scratch, needed_sz)) {
                    if (req_kinds[r] == 1) {
                        WCHAR *w = nullptr;
                        memcpy(&w, scratch, sizeof w);
                        tt_LocalFree(w);
                    }
                    free(type_ids);
                    tt_set_last_error(ERROR_INVALID_PARAMETER_);
                    return FALSE;
                }
                mask |= (1ull << r);
            }
        }
        if (p.ReqsValid && filled < reqs_valid_cap) {
            if (!tt_poke_copy(&p.ReqsValid[filled], &mask, sizeof mask)) {
                free(type_ids);
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
            num_reqs_valid = filled + 1;
        }
        all_reqs_valid = (filled == 0) ? mask : (all_reqs_valid & mask);
        filled++;
    }
    free(type_ids);
    p.EntriesMatched = entries_matched;
    p.EntriesFilled = filled;
    p.TagsFound = tags_found;
    p.AllReqsValid = all_reqs_valid;
    p.NumReqsValid = num_reqs_valid;
    if (!tt_poke_copy(params, &p, sizeof p)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return filled > 0 ? TRUE : FALSE;
}

static WINAPI BOOL tt_SymGetUnwindInfo(HANDLE process, DWORD64 addr, void *buf, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD64 mod_base = 0;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, addr);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        mod_base = m->base;
    }
#ifdef __x86_64__
    struct rf_t { DWORD Begin, End, UnwindData; };
    const rf_t *rf = (const rf_t *)tt_SymFunctionTableAccess64(process, addr);
    if (rf && rf->UnwindData) {
        const bool self_proc = is_self(process);
        auto rd_target = [&](DWORD64 a, void *dst, ULONG n) -> bool {
            if (!self_proc) return read_mem(process, nullptr, a, dst, n);
            if (a > (DWORD64)UINTPTR_MAX || !tt_mem_readable((const void *)(uintptr_t)a, n)) return false;
            return tt_peek_copy(dst, (const void *)(uintptr_t)a, n);
        };
        DWORD ud = rf->UnwindData;
        for (int hop = 0; hop < 8 && (ud & 1u); hop++) {
            rf_t primary = {};
            if (!rd_target(mod_base + (ud & ~1u), &primary, sizeof(rf_t))) { ud = 0; break; }
            ud = primary.UnwindData;
        }
        BYTE uw_hdr[4] = {};
        if (ud && !(ud & 1u) && rd_target(mod_base + ud, uw_hdr, sizeof uw_hdr)) {
            BYTE flags = (BYTE)(uw_hdr[0] >> 3);
            BYTE codes = uw_hdr[2];
            ULONG uw_sz = 4u + ((ULONG)((codes + 1u) & ~1u) * 2u);
            if (flags & 0x4u /* UNW_FLAG_CHAININFO */) uw_sz += 12u; /* RUNTIME_FUNCTION */
            else if (flags & 0x3u /* UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER */) uw_sz += 4u; /* ExceptionHandler RVA */
            if (!buf) {
                if (!tt_poke(size, uw_sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
                return TRUE;
            }
            ULONG in_sz = 0;
            if (!tt_peek_copy(&in_sz, size, sizeof in_sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
            if (in_sz < uw_sz) { (void)tt_poke(size, uw_sz); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
            if (!tt_mem_writable(buf, uw_sz)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
            BYTE tmp[528]; /* max uw_sz: 4 + 256*2 + 12 = 528 */
            if (uw_sz > sizeof tmp || !rd_target(mod_base + ud, tmp, uw_sz)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
            if (!tt_poke_copy(buf, tmp, uw_sz) || !tt_poke(size, uw_sz)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
            return TRUE;
        }
    }
#else
    (void)mod_base;
#endif
    (void)tt_poke(size, (ULONG)0);
    tt_set_last_error(ERROR_NOT_FOUND_);
    return FALSE;
}

template <class C>
static BOOL sym_step_info_t(HANDLE process, SYMBOL_INFO_T<C> *si, bool next)
{
    SYMBOL_INFO_T<C> in_si = {};
    if (!si || !tt_mem_writable(si, sizeof(*si)) ||
        !tt_peek_copy(&in_si, si, offsetof(SYMBOL_INFO_T<C>, Name)) ||
        in_si.SizeOfStruct != sizeof(*si)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD64 in_base = in_si.ModBase, in_addr = in_si.Address;
    ULONG in_index = in_si.Index, max_n = in_si.MaxNameLen;
    size_t idx = 0;
    DWORD64 mod_base = 0, sym_addr = 0;
    ULONG sym_size = 0, sym_flags = 0, sym_tag = 10;
    std::string sym_name;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, in_base ? in_base : in_addr);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_symbols(p, *m);
        if (m->syms.empty()) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        idx = m->syms.size();
        if (in_index >= 1 && in_index <= m->syms.size()) {
            idx = (size_t)(in_index - 1);
        } else {
            auto it = std::lower_bound(m->syms.begin(), m->syms.end(), in_addr,
                                       [](const sym &s, DWORD64 a) { return s.addr < a; });
            if (it != m->syms.end()) idx = (size_t)(it - m->syms.begin());
            else if (!next) idx = m->syms.size();
        }
        if (next) {
            if (idx + 1 >= m->syms.size()) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
            idx++;
        } else {
            if (idx == 0 || idx > m->syms.size()) { tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
            idx--;
        }
        const sym &s = m->syms[idx];
        mod_base = m->base;
        sym_addr = s.addr;
        sym_size = s.size;
        sym_flags = s.flags;
        sym_tag = s.tag;
        sym_name = sym_display_name(s, *m, p->options);
    }
    tt::U16 wname((sizeof(C) != 1 && max_n > 0) ? sym_name.c_str() : nullptr);
    size_t wlen = 0;
    if (max_n > 0) {
        size_t slen = 0;
        if constexpr (sizeof(C) == 1) {
            slen = sym_name.size();
        } else {
            if (!wname.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            wlen = tt_wcslen(wname.c_str());
            slen = wlen;
        }
        size_t write_chars = std::min<size_t>(slen, (size_t)(max_n - 1)) + 1;
        size_t write_bytes = 0;
        if (!tt::checked_mul(write_chars, sizeof(C), &write_bytes) ||
            !tt_mem_writable(si->Name, write_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    SYMBOL_INFO_T<C> out_si = {};
    out_si.SizeOfStruct = sizeof(out_si);
    out_si.MaxNameLen = max_n;
    out_si.Index = (ULONG)(idx + 1);
    out_si.Size = sym_size;
    out_si.ModBase = mod_base;
    out_si.Flags = sym_flags;
    out_si.Value = sym_addr;
    out_si.Address = sym_addr;
    out_si.Tag = sym_tag;
    out_si.NameLen = (ULONG)sym_name.size();
    if (!tt_poke_copy(si, &out_si, offsetof(SYMBOL_INFO_T<C>, Name))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (max_n > 0) {
        if constexpr (sizeof(C) == 1) {
            size_t copy = std::min<size_t>(sym_name.size(), (size_t)(max_n - 1));
            char nul = 0;
            if ((copy && !tt_poke_copy(si->Name, sym_name.data(), copy)) || !tt_poke_copy(si->Name + copy, &nul, 1)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
        } else {
            size_t copy = std::min<size_t>(wlen, (size_t)(max_n - 1));
            WCHAR nul = 0;
            if ((copy && !tt_poke_copy(si->Name, wname.c_str(), copy * sizeof(WCHAR))) ||
                !tt_poke_copy(si->Name + copy, &nul, sizeof(WCHAR))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SymNext(HANDLE process, SYMBOL_INFO_T<char> *si) { return sym_step_info_t(process, si, true); }
static WINAPI BOOL tt_SymNextW(HANDLE process, SYMBOL_INFO_T<WCHAR> *si) { return sym_step_info_t(process, si, true); }
static WINAPI BOOL tt_SymPrev(HANDLE process, SYMBOL_INFO_T<char> *si) { return sym_step_info_t(process, si, false); }
static WINAPI BOOL tt_SymPrevW(HANDLE process, SYMBOL_INFO_T<WCHAR> *si) { return sym_step_info_t(process, si, false); }

static WINAPI BOOL tt_SymSetSymWithAddr64(HANDLE process, DWORD64 addr, DWORD64 *disp, IMAGEHLP_SYMBOL64_ *s)
{ return tt_SymGetSymFromAddr64(process, addr, disp, s); }

static BOOL sym_srv_is_store_u8(const std::string &pa)
{
    if (!strncasecmp(pa.c_str(), "srv*", 4) || !strncasecmp(pa.c_str(), "symsrv*", 7) ||
        !strncasecmp(pa.c_str(), "http://", 7) || !strncasecmp(pa.c_str(), "https://", 8))
        return TRUE;
    char *up = tt_win_to_unix(pa.c_str());
    if (!up) return FALSE;
    std::string u(up); free(up);
    struct stat st;
    if (stat((u + "/pingme.txt").c_str(), &st) == 0 || stat((u + "/000Admin").c_str(), &st) == 0)
        return TRUE;
    return FALSE;
}

static WINAPI BOOL tt_SymSrvIsStore(HANDLE process, const char *path)
{
    (void)process;
    std::string pa;
    if (!read_guest_cstr(path, pa) || pa.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return sym_srv_is_store_u8(pa);
}

static WINAPI BOOL tt_SymSrvIsStoreW(HANDLE process, const WCHAR *path)
{
    (void)process;
    std::string pa;
    if (!read_guest_wstr(path, pa) || pa.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return sym_srv_is_store_u8(pa);
}

/* a file's symbol-store index (symstore's directory name): an image or .dbg by TimeDateStamp and SizeOfImage
 * (whether or not it has a debug directory), a .pdb by GUID (or NB10 signature) and age */
static bool symsrv_index_string(const std::string &file, char *buf, size_t n)
{
    SYMSRV_INDEX_INFO_T<char> info = {};
    info.sizeofstruct = sizeof(info);
    BOOL ok = symsrv_get_index_info_t<char>(file, &info);
    if (info.timestamp || info.size) {
        snprintf(buf, n, "%08X%x", (unsigned)info.timestamp, (unsigned)info.size);
    } else if (!ok) {
        return false;   /* last error: symsrv_get_index_info_t's */
    } else if (info.guid.Data1 || info.guid.Data2 || info.guid.Data3 || info.guid.Data4[0]) {
        snprintf(buf, n, "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X",
                 (unsigned)info.guid.Data1, (unsigned)info.guid.Data2, (unsigned)info.guid.Data3,
                 info.guid.Data4[0], info.guid.Data4[1], info.guid.Data4[2], info.guid.Data4[3],
                 info.guid.Data4[4], info.guid.Data4[5], info.guid.Data4[6], info.guid.Data4[7],
                 (unsigned)info.age);
    } else {
        snprintf(buf, n, "%08X%X", (unsigned)info.sig, (unsigned)info.age);
    }
    tt_set_last_error(0);
    return true;
}

static WINAPI BOOL tt_SymSrvGetFileIndexString(HANDLE process, const char *srv_path, const char *file,
                                               char *index_out, size_t size, DWORD flags)
{
    (void)process; (void)srv_path; (void)flags;
    std::string fa;
    if (!read_guest_cstr(file, fa) || fa.empty() || !index_out || size == 0 || !tt_mem_writable(index_out, size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    char buf[96];
    if (!symsrv_index_string(fa, buf, sizeof buf)) return FALSE;
    size_t blen = strlen(buf);
    if (blen + 1 > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_poke_copy(index_out, buf, blen + 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SymSrvGetFileIndexStringW(HANDLE process, const WCHAR *srv_path, const WCHAR *file,
                                                WCHAR *index_out, size_t size, DWORD flags)
{
    (void)process; (void)flags;
    std::string sa, fa;
    size_t nbytes = 0;
    if (srv_path && !read_guest_wstr(srv_path, sa)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (!read_guest_wstr(file, fa) || fa.empty() || !index_out || size == 0 ||
        !tt::checked_mul(size, sizeof(WCHAR), &nbytes) || !tt_mem_writable(index_out, nbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    char tmp[96] = {};
    if (!symsrv_index_string(fa, tmp, sizeof tmp)) return FALSE;
    tt::U16 w(tmp);
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t wl = tt_wcslen(w.c_str());
    if (wl + 1 > size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_poke_copy(index_out, w.c_str(), (wl + 1) * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI const char *tt_SymSrvDeltaName(HANDLE process, const char *sym_path, const char *type, const char *file1, const char *file2)
{
    (void)process;
    std::string sp, tp, f1, f2;
    if ((sym_path && !read_guest_cstr(sym_path, sp)) || !read_guest_cstr(type, tp) ||
        !read_guest_cstr(file1, f1) || !read_guest_cstr(file2, f2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED_);
    return nullptr;
}
static WINAPI const WCHAR *tt_SymSrvDeltaNameW(HANDLE process, const WCHAR *sym_path, const WCHAR *type, const WCHAR *file1, const WCHAR *file2)
{
    (void)process;
    std::string sp, tp, f1, f2;
    if ((sym_path && !read_guest_wstr(sym_path, sp)) || !read_guest_wstr(type, tp) ||
        !read_guest_wstr(file1, f1) || !read_guest_wstr(file2, f2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED_);
    return nullptr;
}
/* Extract local (non-HTTP) symbol store directories from a symsrv path */
static std::vector<std::string> symsrv_local_stores(const std::string &srv)
{
    std::vector<std::string> out;
    for (size_t semi_pos = 0; semi_pos <= srv.size();) {
        size_t semi = srv.find(';', semi_pos);
        std::string entry = srv.substr(semi_pos, semi == std::string::npos ? std::string::npos : semi - semi_pos);
        std::vector<std::string> parts;
        for (size_t pos = 0;;) {
            size_t star = entry.find('*', pos);
            parts.push_back(entry.substr(pos, star == std::string::npos ? std::string::npos : star - pos));
            if (star == std::string::npos) break;
            pos = star + 1;
        }
        size_t first = 0;
        if (parts.size() > 1 && !strcasecmp(parts[0].c_str(), "srv")) first = 1;
        else if (parts.size() > 2 && !strcasecmp(parts[0].c_str(), "symsrv")) first = 2;
        for (size_t i = first; i < parts.size(); i++) {
            std::string st = parts[i];
            if (st.empty() || !strncasecmp(st.c_str(), "http://", 7) || !strncasecmp(st.c_str(), "https://", 8)) continue;
            while (st.size() > 3 && (st.back() == '\\' || st.back() == '/')) st.pop_back();
            if (!st.empty()) out.push_back(std::move(st));
        }
        if (semi == std::string::npos) break;
        semi_pos = semi + 1;
    }
    return out;
}

static bool symsrv_ensure_dirs(const std::string &dir)
{
    auto create_dir = API("kernel32", "CreateDirectoryW", BOOL (WINAPI *)(const WCHAR *, void *));
    auto get_attrs = API("kernel32", "GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
    if (!create_dir || !get_attrs) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }
    for (size_t i = 1; i <= dir.size(); i++) {
        if (i < dir.size() && dir[i] != '\\' && dir[i] != '/') continue;
        if (i == 2 && dir[1] == ':') continue;
        tt::U16 w(dir.substr(0, i).c_str());
        if (!w.c_str()) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return false; }
        DWORD a = get_attrs(w.c_str());
        if (a != 0xFFFFFFFFu) {
            if (!(a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */)) { tt_set_last_error(183 /* ERROR_ALREADY_EXISTS */); return false; }
            continue;
        }
        if (!create_dir(w.c_str(), nullptr) && tt_get_last_error() != 183 /* ERROR_ALREADY_EXISTS */) return false;
    }
    return true;
}

static uint32_t cab_csum(const uint8_t *p, size_t n, uint32_t seed)
{
    uint32_t c = seed;
    size_t n4 = n / 4u;
    for (size_t i = 0; i < n4; i++) {
        c ^= tt_rd32_le(p + i * 4u);
    }
    size_t rem = n & 3u;
    const uint8_t *tail = p + n4 * 4u;
    uint32_t v = 0;
    if (rem == 3) v = ((uint32_t)tail[0] << 16) | ((uint32_t)tail[1] << 8) | (uint32_t)tail[2];
    else if (rem == 2) v = ((uint32_t)tail[0] << 8) | (uint32_t)tail[1];
    else if (rem == 1) v = (uint32_t)tail[0];
    return c ^ v;
}

/* Stream `src_win` into a single-file MS-CAB archive at `dst_win` using MSZIP (32 KiB blocks) */
static bool symsrv_write_cab(const std::string &src_win, const std::string &dst_win, const std::string &inner_name, bool overwrite, bool pass_if_exists)
{
    auto cf = API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto sp = API("kernel32", "SetFilePointerEx", BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD));
    auto gs = API("kernel32", "GetFileSizeEx", BOOL (WINAPI *)(HANDLE, LONGLONG *));
    auto df = API("kernel32", "DeleteFileW", BOOL (WINAPI *)(const WCHAR *));
    if (!cf || !sp || !gs) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }

    tt::U16 wsrc(src_win.c_str()), wdst(dst_win.c_str());
    if (!wsrc.c_str() || !wdst.c_str()) { tt_set_last_error(8); return false; }

    HANDLE hsrc = cf(wsrc.c_str(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (hsrc == INVALID_HANDLE_VALUE) return false;
    tt::Ref hsrc_ref = tt::handle(hsrc, TT_OBJ_FILE);
    LONGLONG fsz = 0;
    if (!gs(hsrc, &fsz) || fsz < 0 || (uint64_t)fsz > 0x7FFFFFFFull) {
        if (hsrc_ref) tt_handle_close_if(hsrc, hsrc_ref.get());
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return false;
    }
    HANDLE hdst = cf(wdst.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr,
                     overwrite ? 2u /* CREATE_ALWAYS */ : 1u /* CREATE_NEW */, 0x80 /* NORMAL */, nullptr);
    if (hdst == INVALID_HANDLE_VALUE) {
        DWORD err = tt_get_last_error();
        if (hsrc_ref) tt_handle_close_if(hsrc, hsrc_ref.get());
        if (pass_if_exists && err == 80 /* ERROR_FILE_EXISTS */) { tt_set_last_error(0); return true; }
        tt_set_last_error(err);
        return false;
    }
    tt::Ref hdst_ref = tt::handle(hdst, TT_OBJ_FILE);

    auto write_all = [&](const void *buf, DWORD len) -> bool {
        const BYTE *p = (const BYTE *)buf;
        while (len > 0) {
            DWORD w = 0;
            if (!tt_file_write_host(hdst, p, len, &w, nullptr) || w == 0) return false;
            p += w; len -= w;
        }
        return true;
    };

    const uint32_t cb_files_off = 36u + 8u; /* CFHEADER(36) + CFFOLDER(8) */
    const uint32_t cffile_sz = 16u + (uint32_t)inner_name.size() + 1u;
    const uint32_t coff_cab_start = cb_files_off + cffile_sz;
    std::vector<uint8_t> hdr(coff_cab_start, 0);
    bool ok = write_all(hdr.data(), (DWORD)hdr.size());

    std::vector<uint8_t> in_blk(32768), out_blk(32768 + 4096), prev_dict;
    uint32_t total_cab_sz = coff_cab_start;
    uint16_t ccf_data = 0;
    uint64_t rem = (uint64_t)fsz;
    bool wrote_any = false;

    while (ok && (rem > 0 || !wrote_any)) {
        wrote_any = true;
        DWORD want = rem > 32768u ? 32768u : (DWORD)rem;
        DWORD got = 0;
        while (got < want) {
            DWORD r = 0;
            if (!tt_file_read_host(hsrc, in_blk.data() + got, want - got, &r, nullptr) || r == 0) break;
            got += r;
        }
        if (got != want) { ok = false; break; }
        rem -= got;

        /* MSZIP raw deflate block with "CK" signature and previous block as 32 KiB preset dictionary */
        z_stream zs{};
        uint16_t comp_len = 0;
        bool use_mszip = false;
        if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) == Z_OK) {
            if (!prev_dict.empty()) deflateSetDictionary(&zs, prev_dict.data(), (uInt)prev_dict.size());
            out_blk[0] = 'C'; out_blk[1] = 'K';
            zs.next_in = in_blk.data();
            zs.avail_in = got;
            zs.next_out = out_blk.data() + 2;
            zs.avail_out = (uInt)(out_blk.size() - 2);
            int zr = deflate(&zs, Z_FINISH);
            if (zr == Z_STREAM_END && zs.total_out + 2 <= 32768u + 12u) {
                comp_len = (uint16_t)(zs.total_out + 2u);
                use_mszip = true;
            }
            deflateEnd(&zs);
        }
        if (!use_mszip) {
            /* Stored-block fallback inside valid MSZIP raw deflate stream (uncompressed deflate block) */
            out_blk[0] = 'C'; out_blk[1] = 'K';
            out_blk[2] = 0x01; /* BFINAL=1, BTYPE=00 */
            tt_wr16_le(out_blk.data() + 3, (uint16_t)got);
            tt_wr16_le(out_blk.data() + 5, (uint16_t)(~(uint16_t)got));
            if (got) memcpy(out_blk.data() + 7, in_blk.data(), got);
            comp_len = (uint16_t)(7u + got);
        }
        prev_dict.assign(in_blk.data(), in_blk.data() + got);

        uint8_t cfdata_hdr[8];
        tt_wr16_le(cfdata_hdr + 4, comp_len);
        tt_wr16_le(cfdata_hdr + 6, (uint16_t)got);
        uint32_t cs = cab_csum(out_blk.data(), comp_len, 0);
        cs = cab_csum(cfdata_hdr + 4, 4, cs);
        tt_wr32_le(cfdata_hdr + 0, cs);

        if (total_cab_sz > 0xFFFFFFFFu - (8u + comp_len) || ccf_data == 0xFFFFu) { ok = false; break; }
        ok = write_all(cfdata_hdr, 8) && write_all(out_blk.data(), comp_len);
        total_cab_sz += 8u + comp_len;
        ccf_data++;
    }
    if (hsrc_ref) tt_handle_close_if(hsrc, hsrc_ref.get());

    if (ok) {
        /* Fill CFHEADER (36), CFFOLDER (8), CFFILE (16 + name + 1) */
        memcpy(hdr.data(), "MSCF", 4);
        tt_wr32_le(hdr.data() + 8, total_cab_sz);
        tt_wr32_le(hdr.data() + 16, cb_files_off);
        hdr[24] = 3; hdr[25] = 1; /* version 1.3 */
        tt_wr16_le(hdr.data() + 26, 1); /* cFolders */
        tt_wr16_le(hdr.data() + 28, 1); /* cFiles */
        /* CFFOLDER at 36 */
        tt_wr32_le(hdr.data() + 36, coff_cab_start);
        tt_wr16_le(hdr.data() + 40, ccf_data);
        tt_wr16_le(hdr.data() + 42, 1 /* tcompTYPE_MSZIP */);
        /* CFFILE at 44 */
        tt_wr32_le(hdr.data() + 44, (uint32_t)fsz);
        tt_wr32_le(hdr.data() + 48, 0); /* uoffFolderStart */
        tt_wr16_le(hdr.data() + 52, 0); /* iFolder */
        tt_wr16_le(hdr.data() + 54, 0x0021); /* date */
        tt_wr16_le(hdr.data() + 56, 0);      /* time */
        tt_wr16_le(hdr.data() + 58, 0x20);   /* _A_ARCH */
        memcpy(hdr.data() + 60, inner_name.c_str(), inner_name.size() + 1);

        ok = sp(hdst, 0, nullptr, 0 /* FILE_BEGIN */) && write_all(hdr.data(), (DWORD)hdr.size());
    }
    if (hdst_ref) tt_handle_close_if(hdst, hdst_ref.get());
    if (!ok) {
        if (df) df(wdst.c_str());
        tt_set_last_error(29u /* ERROR_WRITE_FAULT */);
        return false;
    }
    return true;
}

static bool symsrv_resolve_node_subpath(const std::string &node, std::string &subpath)
{
    if (node.empty()) return false;
    char index[96];
    if (symsrv_index_string(node, index, sizeof index)) {
        size_t sep = node.find_last_of("\\/:");
        std::string name = sep == std::string::npos ? node : node.substr(sep + 1);
        if (name.empty()) return false;
        subpath = name + "\\" + index;
        return true;
    }
    /* Relative node key (e.g. "foo.pdb\\<index>"): reject absolute paths and traversal */
    if (node.find(':') != std::string::npos || node.find("..") != std::string::npos) return false;
    if (node[0] == '\\' || node[0] == '/') return false;
    subpath = node;
    while (!subpath.empty() && (subpath.back() == '\\' || subpath.back() == '/')) subpath.pop_back();
    return !subpath.empty();
}

static bool symsrv_get_supplement_impl(const std::string &sym_path, const std::string &node, const std::string &file, std::string &out)
{
    if (sym_path.empty() || node.empty() || file.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    std::string sub;
    if (!symsrv_resolve_node_subpath(node, sub)) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return false; }
    size_t fsep = file.find_last_of("\\/:");
    std::string fname = fsep == std::string::npos ? file : file.substr(fsep + 1);
    if (fname.empty() || fname == "." || fname == "..") { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    auto get_attrs = API("kernel32", "GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
    if (!get_attrs) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }
    for (const auto &store : symsrv_local_stores(sym_path)) {
        std::string cand = store + "\\" + sub + "\\" + fname;
        tt::U16 wc(cand.c_str());
        if (!wc.c_str()) continue;
        DWORD a = get_attrs(wc.c_str());
        if (a != 0xFFFFFFFFu && !(a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */)) {
            out = std::move(cand);
            tt_set_last_error(0);
            return true;
        }
    }
    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
    return false;
}

static bool symsrv_store_supplement_impl(const std::string &sym_path, const std::string &node, const std::string &file, DWORD flags, std::string &out)
{
    enum : DWORD { OVERWRITE = 0x02, PASS_IF_EXISTS = 0x40 };
    if (sym_path.empty() || node.empty() || file.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    auto stores = symsrv_local_stores(sym_path);
    if (stores.empty()) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return false; }
    std::string sub;
    if (!symsrv_resolve_node_subpath(node, sub)) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return false; }
    size_t fsep = file.find_last_of("\\/:");
    std::string fname = fsep == std::string::npos ? file : file.substr(fsep + 1);
    if (fname.empty() || fname == "." || fname == "..") { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    std::string dir = stores[0] + "\\" + sub;
    if (!symsrv_ensure_dirs(dir)) return false;
    std::string dest = dir + "\\" + fname;
    tt::U16 wsrc(file.c_str()), wdst(dest.c_str());
    if (!wsrc.c_str() || !wdst.c_str()) { tt_set_last_error(8); return false; }
    if (!tt_copy_file_over(wsrc.c_str(), wdst.c_str(), !(flags & OVERWRITE))) {
        if (!((flags & PASS_IF_EXISTS) && tt_get_last_error() == 80 /* ERROR_FILE_EXISTS */))
            return false;
    }
    out = std::move(dest);
    tt_set_last_error(0);
    return true;
}

struct SymSrvTls {
    void *slots[6];
    size_t caps[6];
    bool armed;
};
static thread_local SymSrvTls g_symsrv_tls = {};
static pthread_once_t g_symsrv_tls_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_symsrv_tls_key;
static bool g_symsrv_tls_key_ok = false;

static void symsrv_tls_dtor(void *arg)
{
    auto *t = static_cast<SymSrvTls *>(arg);
    for (size_t i = 0; i < 6; i++) {
        if (t->slots[i]) { tt_heap_free(t->slots[i]); t->slots[i] = nullptr; }
        t->caps[i] = 0;
    }
    t->armed = false;
}
static void symsrv_tls_key_init(void)
{
    g_symsrv_tls_key_ok = (pthread_key_create(&g_symsrv_tls_key, symsrv_tls_dtor) == 0);
}
static void *symsrv_tls_slot(unsigned idx, size_t need)
{
    if (!g_symsrv_tls.armed) {
        pthread_once(&g_symsrv_tls_once, symsrv_tls_key_init);
        if (!g_symsrv_tls_key_ok || pthread_setspecific(g_symsrv_tls_key, &g_symsrv_tls) != 0) {
            tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return nullptr;
        }
        g_symsrv_tls.armed = true;
    }
    size_t alloc_sz = need ? need : 1u;
    if (!g_symsrv_tls.slots[idx] || g_symsrv_tls.caps[idx] < alloc_sz) {
        void *p = tt_heap_alloc(alloc_sz, false);
        if (!p) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return nullptr; }
        if (g_symsrv_tls.slots[idx]) tt_heap_free(g_symsrv_tls.slots[idx]);
        g_symsrv_tls.slots[idx] = p;
        g_symsrv_tls.caps[idx] = alloc_sz;
    }
    return g_symsrv_tls.slots[idx];
}
static const char *symsrv_tls_copy_a(unsigned idx, const char *s)
{
    const char *src = s ? s : "";
    size_t bytes = strlen(src) + 1u;
    char *dst = static_cast<char *>(symsrv_tls_slot(idx, bytes));
    if (!dst) return nullptr;
    memcpy(dst, src, bytes);
    return dst;
}
static const WCHAR *symsrv_tls_copy_w(unsigned idx, const WCHAR *s)
{
    if (!s) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return nullptr; }
    size_t n = 0;
    while (s[n]) n++;
    size_t bytes = 0;
    if (!tt::checked_mul(n + 1u, sizeof(WCHAR), &bytes)) { tt_set_last_error(8); return nullptr; }
    WCHAR *dst = static_cast<WCHAR *>(symsrv_tls_slot(idx, bytes));
    if (!dst) return nullptr;
    memcpy(dst, s, bytes);
    return dst;
}

static WINAPI const char *tt_SymSrvGetSupplement(HANDLE process, const char *sym_path, const char *node, const char *file)
{
    (void)process;
    std::string sp, nd, fl, out;
    if (!read_guest_cstr(sym_path, sp) || !read_guest_cstr(node, nd) || !read_guest_cstr(file, fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    if (!symsrv_get_supplement_impl(sp, nd, fl, out)) return nullptr;
    tt::UA a(out.c_str(), tt_file_cp());
    return symsrv_tls_copy_a(0, a.c_str());
}
static WINAPI const WCHAR *tt_SymSrvGetSupplementW(HANDLE process, const WCHAR *sym_path, const WCHAR *node, const WCHAR *file)
{
    (void)process;
    std::string sp, nd, fl, out;
    if (!read_guest_wstr(sym_path, sp) || !read_guest_wstr(node, nd) || !read_guest_wstr(file, fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    if (!symsrv_get_supplement_impl(sp, nd, fl, out)) return nullptr;
    tt::U16 w(out.c_str());
    return symsrv_tls_copy_w(1, w.c_str());
}
/* SymSrvStoreFile: copies, compresses (.ex_ CAB), or writes a file.ptr pointer into <store>\<name>\<index>\ */
static bool symsrv_store_file(const std::string &srv, const std::string &file, DWORD flags, std::string &out)
{
    enum : DWORD { COMPRESS = 0x01, OVERWRITE = 0x02, RETURNINDEX = 0x04, POINTER = 0x08, ALT_INDEX = 0x10, PASS_IF_EXISTS = 0x40 };
    if (srv.empty() || file.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    if ((flags & COMPRESS) && (flags & POINTER)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    if (flags & ALT_INDEX) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return false; }
    auto stores = symsrv_local_stores(srv);
    if (stores.empty()) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return false; }
    std::string store = stores[0];

    char index[96];
    if (!symsrv_index_string(file, index, sizeof index)) return false;
    if (flags & RETURNINDEX) { out = index; tt_set_last_error(0); return true; }

    size_t sep = file.find_last_of("\\/:");
    std::string name = sep == std::string::npos ? file : file.substr(sep + 1);
    if (name.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return false; }
    std::string dir = store + "\\" + name + "\\" + index;
    if (!symsrv_ensure_dirs(dir)) return false;

    if (flags & POINTER) {
        std::string dest = dir + "\\file.ptr";
        auto cf = API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
        if (!cf) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }
        tt::U16 wdst(dest.c_str());
        if (!wdst.c_str()) { tt_set_last_error(8); return false; }
        HANDLE h = cf(wdst.c_str(), 0x40000000u, 0, nullptr, (flags & OVERWRITE) ? 2u : 1u, 0x80, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            if ((flags & PASS_IF_EXISTS) && tt_get_last_error() == 80) { out = dest; tt_set_last_error(0); return true; }
            return false;
        }
        tt::Ref h_ref = tt::handle(h, TT_OBJ_FILE);
        tt::UA ap(file.c_str(), tt_file_cp());
        const char *ptr_txt = ap.c_str() ? ap.c_str() : file.c_str();
        DWORD len = (DWORD)strlen(ptr_txt), wr = 0;
        BOOL ok = tt_file_write_host(h, ptr_txt, len, &wr, nullptr) && wr == len;
        if (h_ref) tt_handle_close_if(h, h_ref.get());
        if (!ok) return false;
        out = std::move(dest);
        tt_set_last_error(0);
        return true;
    }

    if (flags & COMPRESS) {
        std::string cname = name;
        size_t dot = cname.find_last_of('.');
        if (dot != std::string::npos && dot + 1 < cname.size()) cname.back() = '_';
        else cname.push_back('_');
        std::string dest = dir + "\\" + cname;
        if (!symsrv_write_cab(file, dest, name, (flags & OVERWRITE) != 0, (flags & PASS_IF_EXISTS) != 0))
            return false;
        out = std::move(dest);
        tt_set_last_error(0);
        return true;
    }

    std::string dest = dir + "\\" + name;
    tt::U16 wsrc(file.c_str()), wdst(dest.c_str());
    if (!wsrc.c_str() || !wdst.c_str()) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return false; }
    if (!tt_copy_file_over(wsrc.c_str(), wdst.c_str(), !(flags & OVERWRITE))) {
        if (!((flags & PASS_IF_EXISTS) && tt_get_last_error() == 80 /* ERROR_FILE_EXISTS */))
            return false;
    }
    out = dest;
    tt_set_last_error(0);
    return true;
}
static WINAPI const char *tt_SymSrvStoreFile(HANDLE process, const char *srv_path, const char *file, DWORD flags)
{
    (void)process;
    std::string sp, fl, out;
    if (!read_guest_cstr(srv_path, sp) || !read_guest_cstr(file, fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    if (!symsrv_store_file(sp, fl, flags, out)) return nullptr;
    tt::UA a(out.c_str(), tt_file_cp());
    return symsrv_tls_copy_a(2, a.c_str());
}
static WINAPI const WCHAR *tt_SymSrvStoreFileW(HANDLE process, const WCHAR *srv_path, const WCHAR *file, DWORD flags)
{
    (void)process;
    std::string sp, fl, out;
    if (!read_guest_wstr(srv_path, sp) || !read_guest_wstr(file, fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    if (!symsrv_store_file(sp, fl, flags, out)) return nullptr;
    tt::U16 w(out.c_str());
    return symsrv_tls_copy_w(3, w.c_str());
}
static WINAPI const char *tt_SymSrvStoreSupplement(HANDLE process, const char *sym_path, const char *node, const char *file, DWORD flags)
{
    (void)process;
    std::string sp, nd, fl, out;
    if (!read_guest_cstr(sym_path, sp) || !read_guest_cstr(node, nd) || !read_guest_cstr(file, fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    if (!symsrv_store_supplement_impl(sp, nd, fl, flags, out)) return nullptr;
    tt::UA a(out.c_str(), tt_file_cp());
    return symsrv_tls_copy_a(4, a.c_str());
}
static WINAPI const WCHAR *tt_SymSrvStoreSupplementW(HANDLE process, const WCHAR *sym_path, const WCHAR *node, const WCHAR *file, DWORD flags)
{
    (void)process;
    std::string sp, nd, fl, out;
    if (!read_guest_wstr(sym_path, sp) || !read_guest_wstr(node, nd) || !read_guest_wstr(file, fl)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return nullptr;
    }
    if (!symsrv_store_supplement_impl(sp, nd, fl, flags, out)) return nullptr;
    tt::U16 w(out.c_str());
    return symsrv_tls_copy_w(5, w.c_str());
}

/* WinDbg debugger extension command entry points exported by dbghelp.dll */
static void wdbg_emit(const char *text)
{
    if (!text) return;
    void (CDECL *out_fn)(const char *, ...) = nullptr;
    {
        tt::SysvScopedLock l(sym_lock);
        out_fn = windbg_ext_hdr.lpOutputRoutine;
    }
    if (tt_code_callable((const void *)out_fn)) {
        DbgGuestBuf g_fmt, g_txt;
        const char *fmt = g_fmt.copy_a("%s");
        const char *txt = g_txt.copy_a(text);
        if (fmt && txt) {
            tt::AppCall app;
            out_fn(fmt, txt);
        }
    }
}

static bool wdbg_read_args(const char *args, std::string &out)
{
    out.clear();
    if (!args) return true;
    if (!read_guest_cstr(args, out)) return false;
    size_t s = 0;
    while (s < out.size() && (out[s] == ' ' || out[s] == '\t' || out[s] == '\r' || out[s] == '\n')) s++;
    size_t e = out.size();
    while (e > s && (out[e - 1] == ' ' || out[e - 1] == '\t' || out[e - 1] == '\r' || out[e - 1] == '\n')) e--;
    out = out.substr(s, e - s);
    return true;
}

static bool wdbg_parse_addr(const std::string &tok, ULONG64 &val)
{
    if (tok.empty()) return false;
    const char *p = tok.c_str();
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    if (!*p) return false;
    char *end = nullptr;
    unsigned long long v = strtoull(p, &end, 16);
    if (!end || (*end != '\0' && *end != ' ' && *end != '\t')) return false;
    val = (ULONG64)v;
    return true;
}

static ULONG64 wdbg_eval_addr(const std::string &arg, ULONG64 fallback_pc)
{
    ULONG64 v = 0;
    if (wdbg_parse_addr(arg, v)) return v;
    if (!arg.empty()) {
        ULONG64 (WINAPI *eval_fn)(const char *) = nullptr;
        {
            tt::SysvScopedLock l(sym_lock);
            eval_fn = windbg_ext_hdr.lpGetExpressionRoutine;
        }
        if (tt_code_callable((const void *)eval_fn)) {
            DbgGuestBuf g_arg;
            const char *ga = g_arg.copy_a(arg.c_str());
            if (ga) {
                tt::AppCall app;
                v = eval_fn(ga);
                if (v) return v;
            }
        }
    }
    return fallback_pc;
}

static bool wdbg_snapshot_mod(HANDLE proc, const std::string &arg, ULONG64 pc,
                              std::string &name, std::string &img, std::string &pdb,
                              DWORD64 &base, DWORD &size, DWORD &ts, DWORD &csum,
                              DWORD &sym_type, BOOL &pdb_unmatched, size_t &sym_cnt)
{
    ULONG64 addr = wdbg_eval_addr(arg, pc);
    tt::SysvScopedLock l(sym_lock);
    sym_process *p = find_proc(proc);
    if (!p) return false;
    module_info *m = nullptr;
    if (!arg.empty()) {
        for (auto &cand : p->mods) {
            if (!strcasecmp(cand.name.c_str(), arg.c_str()) ||
                (!cand.alias.empty() && !strcasecmp(cand.alias.c_str(), arg.c_str()))) {
                m = &cand;
                break;
            }
        }
    }
    if (!m && addr) m = module_at(p, addr);
    if (!m && !p->mods.empty() && arg.empty()) m = &p->mods[0];
    if (!m) return false;
    name = m->name;
    img = !m->loaded_image.empty() ? m->loaded_image : m->image;
    pdb = !m->loaded_pdb.empty() ? m->loaded_pdb : m->pdb_path;
    base = m->base;
    size = m->size;
    ts = m->timestamp;
    csum = m->checksum;
    sym_type = m->sym_type;
    pdb_unmatched = m->pdb_unmatched;
    sym_cnt = m->syms.size();
    return true;
}

static bool wdbg_toggle_flag(std::atomic<int> &flag, const std::string &arg, const char *label)
{
    if (arg == "1" || !strcasecmp(arg.c_str(), "on") || !strcasecmp(arg.c_str(), "true"))
        flag.store(1, std::memory_order_relaxed);
    else if (arg == "0" || !strcasecmp(arg.c_str(), "off") || !strcasecmp(arg.c_str(), "false"))
        flag.store(0, std::memory_order_relaxed);
    else if (arg == "toggle")
        flag.store(flag.load(std::memory_order_relaxed) ? 0 : 1, std::memory_order_relaxed);
    char msg[128];
    snprintf(msg, sizeof(msg), "%s: %s\n", label, flag.load(std::memory_order_relaxed) ? "on" : "off");
    wdbg_emit(msg);
    return flag.load(std::memory_order_relaxed) != 0;
}

static WINAPI HRESULT tt_wdbg_dbghelp(void *client, const char *args)
{
    /* Win11 26100 dbghelp!dbghelp returns S_OK for NULL/any args without invoking WinDbgExtensionDllInit lpOutputRoutine. */
    (void)client; (void)args;
    return 0 /* S_OK */;
}

static WINAPI void tt_wdbg_homedir(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)pc; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    if (!a.empty()) {
        tt_SymSetHomeDirectory(nullptr, a.c_str());
        if (proc) tt_SymSetHomeDirectory(proc, a.c_str());
    }
    char hd[1024] = {};
    tt_SymGetHomeDirectory(0, hd, sizeof(hd));
    char msg[1100];
    snprintf(msg, sizeof(msg), "homedir: %s\n", hd[0] ? hd : "(unset)");
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_sym(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)proc; (void)thread; (void)pc; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    DWORD opt = tt_SymGetOptions();
    bool set = true;
    if (!strcasecmp(a.c_str(), "noisy")) opt |= 0x80000000u /* SYMOPT_DEBUG */;
    else if (!strcasecmp(a.c_str(), "quiet")) opt &= ~0x80000000u;
    else if (!strcasecmp(a.c_str(), "deferred")) opt |= 0x00000004u;
    else if (!strcasecmp(a.c_str(), "undname")) opt |= 0x00000002u;
    else set = false;
    if (set) opt = sym_set_options_t<tt::SysvScopedLock>(opt);
    char msg[128];
    snprintf(msg, sizeof(msg), "SYMOPT=0x%08x (noisy=%d)\n", (unsigned)opt, (opt & 0x80000000u) ? 1 : 0);
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_symsrv(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)pc; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    char sp[1024] = {};
    if (!a.empty()) {
        BOOL is_store = tt_SymSrvIsStore(proc, a.c_str());
        char msg[1100];
        snprintf(msg, sizeof(msg), "symsrv: %s store=%d\n", a.c_str(), is_store ? 1 : 0);
        wdbg_emit(msg);
        return;
    }
    tt_SymGetSearchPath(proc, sp, sizeof(sp));
    char msg[1100];
    snprintf(msg, sizeof(msg), "symsrv path: %s\n", sp[0] ? sp : "(none)");
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_lmi(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    std::string name, img, pdb;
    DWORD64 base = 0; DWORD size = 0, ts = 0, csum = 0, sym_type = 0; BOOL unmatched = FALSE; size_t syms = 0;
    if (!wdbg_snapshot_mod(proc, a, pc, name, img, pdb, base, size, ts, csum, sym_type, unmatched, syms)) {
        wdbg_emit("lmi: module not found\n");
        return;
    }
    char msg[512];
    snprintf(msg, sizeof(msg), "Loaded Module Info: %s base=0x%llx size=0x%x ts=0x%x csum=0x%x symtype=%u syms=%zu\n",
             name.c_str(), (unsigned long long)base, (unsigned)size, (unsigned)ts, (unsigned)csum, (unsigned)sym_type, syms);
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_lminfo(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)pc; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    std::vector<std::string> lines;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(proc);
        if (p) {
            for (const auto &m : p->mods) {
                if (!a.empty() && strcasecmp(m.name.c_str(), a.c_str())) continue;
                char row[256];
                int rn = snprintf(row, sizeof(row), "%016llx %016llx %s (syms=%zu)\n",
                         (unsigned long long)m.base, (unsigned long long)(m.base + m.size), m.name.c_str(), m.syms.size());
                size_t rlen = rn > 0 ? std::min<size_t>((size_t)rn, sizeof(row) - 1u) : 0u;
                std::string rs;
                if (!tt::try_str_reserve(rs, rlen) || !tt::try_vec_grow(lines, lines.size() + 1u)) break;
                rs.assign(row, rlen);
                lines.push_back(std::move(rs));
            }
        }
    }
    if (lines.empty()) { wdbg_emit("lminfo: no matching modules\n"); return; }
    for (const auto &row : lines) wdbg_emit(row.c_str());
}

static WINAPI void tt_wdbg_dh(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    DWORD64 base = wdbg_eval_addr(a, pc);
    if (!base) {
        std::string n, i, p; DWORD sz = 0, ts = 0, cs = 0, st = 0; BOOL um = FALSE; size_t sc = 0;
        wdbg_snapshot_mod(proc, a, pc, n, i, p, base, sz, ts, cs, st, um, sc);
    }
    const IMAGE_NT_HEADERS *nt = base ? nt_of((const void *)(uintptr_t)base) : nullptr;
    if (!nt) { wdbg_emit("dh: invalid PE header\n"); return; }
    char msg[256];
    snprintf(msg, sizeof(msg), "PE Header @0x%llx: machine=0x%x sections=%u ts=0x%x sizeOfImage=0x%x\n",
             (unsigned long long)base, (unsigned)nt->FileHeader.Machine, (unsigned)nt->FileHeader.NumberOfSections,
             (unsigned)nt->FileHeader.TimeDateStamp, (unsigned)nt->OptionalHeader.SizeOfImage);
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_chksym(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    std::string name, img, pdb;
    DWORD64 base = 0; DWORD size = 0, ts = 0, csum = 0, sym_type = 0; BOOL unmatched = FALSE; size_t syms = 0;
    if (!wdbg_snapshot_mod(proc, a, pc, name, img, pdb, base, size, ts, csum, sym_type, unmatched, syms)) {
        wdbg_emit("chksym: module not found\n");
        return;
    }
    char msg[320];
    snprintf(msg, sizeof(msg), "chksym: %s ts=0x%x size=0x%x pdb=%s %s\n",
             name.c_str(), (unsigned)ts, (unsigned)size, pdb.empty() ? "(none)" : pdb.c_str(),
             unmatched ? "MISMATCH" : "MATCH");
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_itoldyouso(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    std::string name, img, pdb;
    DWORD64 base = 0; DWORD size = 0, ts = 0, csum = 0, sym_type = 0; BOOL unmatched = FALSE; size_t syms = 0;
    if (!wdbg_snapshot_mod(proc, a, pc, name, img, pdb, base, size, ts, csum, sym_type, unmatched, syms)) {
        wdbg_emit("itoldyouso: module not found\n");
        return;
    }
    char msg[320];
    snprintf(msg, sizeof(msg), "itoldyouso: %s base=0x%llx ts=0x%x %s\n",
             name.c_str(), (unsigned long long)base, (unsigned)ts,
             unmatched ? "PDB does not match image" : "image and symbol metadata consistent");
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_srcfiles(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)pc; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    std::vector<std::string> files;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(proc);
        if (p) {
            bool oom = false;
            for (const auto &m : p->mods) {
                for (const auto &se : m.srcsrv) {
                    if (a.empty() || strcasestr(se.file.c_str(), a.c_str())) {
                        std::string sf;
                        if (!tt::try_str_reserve(sf, se.file.size()) || !tt::try_vec_grow(files, files.size() + 1u)) { oom = true; break; }
                        sf.assign(se.file);
                        files.push_back(std::move(sf));
                    }
                }
                if (oom) break;
            }
        }
    }
    char hdr[128];
    snprintf(hdr, sizeof(hdr), "srcfiles: %zu file(s)\n", files.size());
    wdbg_emit(hdr);
    for (const auto &f : files) {
        std::string line = "  " + f + "\n";
        wdbg_emit(line.c_str());
    }
}

static WINAPI void tt_wdbg_omap(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    DWORD64 addr = wdbg_eval_addr(a, pc);
    DWORD64 blk = 0;
    BOOL ok = addr ? tt_SymGetOmapBlockBase(proc, addr, &blk) : FALSE;
    char msg[160];
    snprintf(msg, sizeof(msg), "omap: addr=0x%llx block=0x%llx ok=%d\n",
             (unsigned long long)addr, (unsigned long long)blk, ok ? 1 : 0);
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_block(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    if (a == "on" || a == "off" || a == "1" || a == "0") {
        wdbg_toggle_flag(g_wdbg_block_flags, a, "block");
        return;
    }
    DWORD64 addr = wdbg_eval_addr(a, pc);
    struct { SYMBOL_INFO_T<char> si; char pad[256]; } buf{};
    buf.si.SizeOfStruct = sizeof(buf.si);
    buf.si.MaxNameLen = 256;
    DWORD64 disp = 0;
    BOOL ok = addr ? tt_SymFromAddr(proc, addr, &disp, &buf.si) : FALSE;
    char msg[384];
    if (ok)
        snprintf(msg, sizeof(msg), "block: %s+0x%llx addr=0x%llx size=0x%x\n",
                 buf.si.Name, (unsigned long long)disp, (unsigned long long)buf.si.Address, (unsigned)buf.si.Size);
    else
        snprintf(msg, sizeof(msg), "block: no symbol at 0x%llx\n", (unsigned long long)addr);
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_fptr(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    DWORD64 addr = wdbg_eval_addr(a, pc);
    void *fte = addr ? tt_SymFunctionTableAccess64(proc, addr) : nullptr;
    ULONG uw_sz = 0;
    BOOL has_uw = addr ? tt_SymGetUnwindInfo(proc, addr, nullptr, &uw_sz) : FALSE;
    char msg[192];
    snprintf(msg, sizeof(msg), "fptr: addr=0x%llx fte=%p unwind_bytes=%u\n",
             (unsigned long long)addr, fte, has_uw ? (unsigned)uw_sz : 0u);
    wdbg_emit(msg);
}

static WINAPI void tt_wdbg_stack_force_ebp(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)proc; (void)thread; (void)pc; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    wdbg_toggle_flag(g_wdbg_stack_force_ebp, a, "stack_force_ebp");
}

static WINAPI void tt_wdbg_stackdbg(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)proc; (void)thread; (void)pc; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    wdbg_toggle_flag(g_wdbg_stackdbg, a, "stackdbg");
}

static WINAPI void tt_wdbg_vc7fpo(HANDLE proc, HANDLE thread, ULONG64 pc, ULONG cpu, const char *args)
{
    (void)thread; (void)cpu;
    std::string a;
    if (!wdbg_read_args(args, a)) return;
    if (a == "on" || a == "off" || a == "1" || a == "0" || a == "toggle") {
        wdbg_toggle_flag(g_wdbg_vc7fpo, a, "vc7fpo");
        return;
    }
    DWORD64 addr = wdbg_eval_addr(a, pc);
    void *fte = addr ? tt_SymFunctionTableAccess64(proc, addr) : nullptr;
    char msg[192];
    snprintf(msg, sizeof(msg), "vc7fpo: enabled=%d addr=0x%llx fte=%p\n",
             g_wdbg_vc7fpo.load(std::memory_order_relaxed), (unsigned long long)addr, fte);
    wdbg_emit(msg);
}

/* ================================================================== Win26100 DBGHELP Extensions (40) */

namespace {
thread_local DWORD g_sym_load_error = 0;
struct RangeEntry_ { uint64_t addr; MsfBuf data; };
struct RangeMapObj_ { std::vector<RangeEntry_> ranges; };
std::unordered_map<uintptr_t, RangeMapObj_> g_rangemaps;
uintptr_t g_rangemap_seq = 1;
}

static WINAPI DWORD tt_GetSymLoadError(void) { return g_sym_load_error; }
static WINAPI void tt_SetSymLoadError(DWORD error) { g_sym_load_error = error; }

static WINAPI BOOL tt_SymGetParentWindow(void **hwnd)
{
    if (!hwnd || !tt_mem_writable(hwnd, sizeof(*hwnd))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    void *cur;
    {
        tt::SysvScopedLock l(sym_lock);
        cur = sym_parent_hwnd;
    }
    if (!tt_poke_copy(hwnd, &cur, sizeof cur)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_StackWalk2(DWORD machine, HANDLE process, HANDLE thread, STACKFRAME_EX_ *f, void *ctx,
    read_mem_t rd, void *fta, void *gmb, void *tr, void *get_ts, DWORD flags)
{
    (void)get_ts;
    return tt_StackWalkEx(machine, process, thread, f, ctx, rd, fta, gmb, tr, flags);
}

static WINAPI BOOL tt_SymEnumSymbolsEx(HANDLE process, DWORD64 base, const char *mask, enum_sym_cb<char> cb, void *ctx, DWORD options)
{
    (void)options;
    return tt_SymEnumSymbols(process, base, mask, cb, ctx);
}
static WINAPI BOOL tt_SymEnumSymbolsExW(HANDLE process, DWORD64 base, const WCHAR *mask, enum_sym_cb<WCHAR> cb, void *ctx, DWORD options)
{
    (void)options;
    return tt_SymEnumSymbolsW(process, base, mask, cb, ctx);
}

static WINAPI void *tt_SymFunctionTableAccess64AccessRoutines(HANDLE process, DWORD64 addr, read_mem_t rd, void *gmb)
{
    return sym_func_table_access_impl(process, addr, rd, (gmb_t)gmb);
}

static WINAPI WCHAR *tt_SymAllocDiaString(const WCHAR *str)
{
    if (!str) return nullptr;
    return tt_SysAllocString(str);
}
static WINAPI void tt_SymFreeDiaString(WCHAR *str)
{
    if (!str) return;
    tt_SysFreeString(str);
}

static WINAPI BOOL tt_SymGetDiaSession(HANDLE process, DWORD64 base, void **session)
{
    if (!session || !tt_mem_writable(session, sizeof(void *)) || !tt_poke(session, (void *)nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    void *s = nullptr;
    tt::ComBox<tt::IUnknown> pin;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        /* Win11 26100 (S147-RP-11): unmapped module base sets E_INVALIDARG (0x80070057). */
        if (!m) { tt_set_last_error(0x80070057u /* E_INVALIDARG */); return FALSE; }
        if (!m->dia_session && !m->dia_session_box) { tt_set_last_error(1168u /* ERROR_NOT_FOUND */); return FALSE; }
        pin = m->dia_session_box;
        s = pin ? static_cast<void *>(pin.get()) : m->dia_session;
    }
    bool added_ref = false;
    if (pin) {
        if (!tt::com_addref_safe(pin.get())) {
            pin.reset();
            tt_set_last_error(ERROR_INVALID_PARAMETER_);
            return FALSE;
        }
        added_ref = true;
    }
    pin.reset();
    if (!tt_poke(session, s)) {
        if (added_ref) tt::com_release_safe(static_cast<tt::IUnknown *>(s));
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SymSetDiaSession(HANDLE process, DWORD64 base, void *session)
{
    tt::ComBox<tt::IUnknown> new_box;
    void *raw_s = nullptr;
    if (session) {
        if (tt_probe_com_iface(static_cast<tt::IUnknown *>(session), 3, true)) {
            auto *node = tt::ComBoxNode<tt::IUnknown>::retain(static_cast<tt::IUnknown *>(session));
            if (!node) {
                tt_set_last_error(ERROR_INVALID_PARAMETER_);
                return FALSE;
            }
            new_box = tt::ComBox<tt::IUnknown>(node);
        } else {
            raw_s = session;
        }
    }
    tt::ComBox<tt::IUnknown> old_box;
    DWORD fail_err = 0;
    bool ok = false;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) {
            fail_err = 0x80070057u /* E_INVALIDARG */;
        } else {
            module_info *m = module_at(p, base);
            if (!m) {
                fail_err = ERROR_MOD_NOT_FOUND_;
            } else {
                old_box = std::move(m->dia_session_box);
                m->dia_session_box = std::move(new_box);
                m->dia_session = raw_s;
                ok = true;
            }
        }
    }
    new_box.reset();
    old_box.reset();
    if (!ok) {
        tt_set_last_error(fail_err);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SymGetDiaSource(HANDLE process, DWORD64 base, void **source)
{
    (void)process; (void)base;
    if (!source || !tt_mem_writable(source, sizeof(void *)) || !tt_poke(source, (void *)nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_SymSetServiceManager(HANDLE process, void *svc_mgr)
{
    (void)process; (void)svc_mgr;
    return TRUE;
}
static WINAPI BOOL tt_SymGetOmaps(HANDLE process, DWORD64 base, void **omapTo, DWORD64 *cOmapTo, void **omapFrom, DWORD64 *cOmapFrom)
{
    if ((omapTo && !tt_mem_writable(omapTo, sizeof(void *))) ||
        (cOmapTo && !tt_mem_writable(cOmapTo, sizeof(DWORD64))) ||
        (omapFrom && !tt_mem_writable(omapFrom, sizeof(void *))) ||
        (cOmapFrom && !tt_mem_writable(cOmapFrom, sizeof(DWORD64)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (omapTo) *omapTo = nullptr;
    if (cOmapTo) *cOmapTo = 0;
    if (omapFrom) *omapFrom = nullptr;
    if (cOmapFrom) *cOmapFrom = 0;

    void *to_ptr = nullptr, *from_ptr = nullptr;
    DWORD64 to_cnt = 0, from_cnt = 0;
    {
        tt::SysvScopedLock l(sym_lock);
        sym_process *p = find_proc(process);
        if (!p) return FALSE;
        module_info *m = module_at(p, base);
        if (!m) { tt_set_last_error(ERROR_MOD_NOT_FOUND_); return FALSE; }
        load_pdb(p, *m);
        if (m->omap_to.empty() && m->omap_from.empty()) {
            tt_set_last_error(1168u /* ERROR_NOT_FOUND */);
            return FALSE;
        }
        auto ensure_guest = [](const std::vector<omap_entry> &src, std::shared_ptr<void> &cache) -> void * {
            if (src.empty()) return nullptr;
            if (!cache) {
                size_t bytes = 0;
                if (!tt::checked_mul<size_t>(src.size(), sizeof(omap_entry), &bytes)) return nullptr;
                void *g = tt_heap_alloc(bytes, false);
                if (!g) return nullptr;
                memcpy(g, src.data(), bytes);
                cache = std::shared_ptr<void>(g, tt_heap_free);
            }
            return cache.get();
        };
        to_cnt = m->omap_to.size();
        from_cnt = m->omap_from.size();
        if (to_cnt) {
            to_ptr = ensure_guest(m->omap_to, m->omap_to_guest);
            if (!to_ptr) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
        }
        if (from_cnt) {
            from_ptr = ensure_guest(m->omap_from, m->omap_from_guest);
            if (!from_ptr) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
        }
    }
    if (omapTo) *omapTo = to_ptr;
    if (cOmapTo) *cOmapTo = to_cnt;
    if (omapFrom) *omapFrom = from_ptr;
    if (cOmapFrom) *cOmapFrom = from_cnt;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SymGetSourceFileChecksum(HANDLE process, DWORD64 base, const char *file, DWORD *algo, BYTE *csum, DWORD csum_sz, DWORD *actual_sz)
{
    (void)process; (void)base; (void)file; (void)csum; (void)csum_sz;
    if (algo && tt_mem_writable(algo, sizeof(DWORD))) *algo = 0;
    if (actual_sz && tt_mem_writable(actual_sz, sizeof(DWORD))) *actual_sz = 0;
    tt_set_last_error(1168u /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_SymGetSourceFileChecksumW(HANDLE process, DWORD64 base, const WCHAR *file, DWORD *algo, BYTE *csum, DWORD csum_sz, DWORD *actual_sz)
{
    (void)process; (void)base; (void)file; (void)csum; (void)csum_sz;
    if (algo && tt_mem_writable(algo, sizeof(DWORD))) *algo = 0;
    if (actual_sz && tt_mem_writable(actual_sz, sizeof(DWORD))) *actual_sz = 0;
    tt_set_last_error(1168u /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_SymGetSourceFileFromTokenByTokenName(HANDLE process, void *token, const char *token_name, const char *params, char *file_path, DWORD size)
{
    (void)token_name;
    return tt_SymGetSourceFileFromToken(process, token, params, file_path, size);
}
static WINAPI BOOL tt_SymGetSourceFileFromTokenByTokenNameW(HANDLE process, void *token, const WCHAR *token_name, const WCHAR *params, WCHAR *file_path, DWORD size)
{
    (void)token_name;
    return tt_SymGetSourceFileFromTokenW(process, token, params, file_path, size);
}
static WINAPI BOOL tt_SymGetSourceFileTokenByTokenName(HANDLE process, DWORD64 base, const char *file, const char *token_name, const char *token_params, void **token, DWORD *size)
{
    (void)token_name; (void)token_params;
    return tt_SymGetSourceFileToken(process, base, file, token, size);
}
static WINAPI BOOL tt_SymGetSourceFileTokenByTokenNameW(HANDLE process, DWORD64 base, const WCHAR *file, const WCHAR *token_name, const WCHAR *token_params, void **token, DWORD *size)
{
    (void)token_name; (void)token_params;
    return tt_SymGetSourceFileTokenW(process, base, file, token, size);
}
static WINAPI HRESULT tt_EFN_DumpImage(void *client, void *info, DWORD flags)
{
    (void)client; (void)info; (void)flags;
    return (HRESULT)0x80004001u /* E_NOTIMPL */;
}
static WINAPI BOOL tt_SymRegisterGetSourcePathPartCallback(void *cb, void *ctx) { (void)cb; (void)ctx; return TRUE; }
static WINAPI BOOL tt_SymRegisterSourceFileUrlListCallback(void *cb, void *ctx) { (void)cb; (void)ctx; return TRUE; }
static WINAPI BOOL tt_SetCheckUserInterruptShared(void *fn) { (void)fn; return TRUE; }
static WINAPI void tt_RemoveInvalidModuleList(HANDLE process) { (void)process; }
static WINAPI BOOL tt_ReportSymbolLoadSummary(HANDLE process, const WCHAR *pdb, void *summary)
{
    (void)process; (void)pdb; (void)summary;
    return TRUE;
}

/* ---- RangeMap* (6, opaque monotonic handle table) ---- */
static WINAPI void *tt_RangeMapCreate(void)
{
    tt::SysvScopedLock l(sym_lock);
    if (!tt::try_hash_insert_probe(g_rangemaps)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t h = (__atomic_fetch_add(&g_rangemap_seq, 1, __ATOMIC_RELAXED) << 2) | 2u;
    g_rangemaps.emplace(h, RangeMapObj_{});
    return (void *)h;
}
static WINAPI void tt_RangeMapFree(void *rm)
{
    if (!rm) return;
    tt::SysvScopedLock l(sym_lock);
    g_rangemaps.erase((uintptr_t)rm);
}
static WINAPI BOOL tt_RangeMapWrite(void *rm, ULONG64 offset, void *buf, DWORD size, DWORD flags, DWORD *written)
{
    (void)flags;
    bool written_ok = written && tt_mem_writable(written, sizeof(DWORD)) && tt_poke(written, (DWORD)0);
    if (!rm || (size && (!buf || !tt_mem_readable(buf, size)))) return FALSE;
    RangeEntry_ ent{};
    ent.addr = offset;
    if (size) {
        if (!ent.data.alloc(size)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(ent.data.data(), buf, size)) return FALSE;
    }
    {
        tt::SysvScopedLock l(sym_lock);
        auto it = g_rangemaps.find((uintptr_t)rm);
        if (it == g_rangemaps.end()) return FALSE;
        if (!tt::try_vec_grow(it->second.ranges, it->second.ranges.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        it->second.ranges.push_back(std::move(ent));
    }
    if (written_ok) (void)tt_poke(written, size);
    return TRUE;
}
static WINAPI BOOL tt_RangeMapRead(void *rm, ULONG64 offset, void *buf, DWORD size, DWORD flags, DWORD *read_out)
{
    (void)flags;
    bool read_ok = read_out && tt_mem_writable(read_out, sizeof(DWORD)) && tt_poke(read_out, (DWORD)0);
    if (!rm || (size && (!buf || !tt_mem_writable(buf, size)))) return FALSE;
    MsfBuf out_data;
    bool found = false;
    {
        tt::SysvScopedLock l(sym_lock);
        auto it = g_rangemaps.find((uintptr_t)rm);
        if (it == g_rangemaps.end()) return FALSE;
        for (auto rit = it->second.ranges.rbegin(); rit != it->second.ranges.rend(); ++rit) {
            if (offset >= rit->addr && offset - rit->addr < rit->data.size()) {
                size_t off = (size_t)(offset - rit->addr);
                size_t avail = rit->data.size() - off;
                size_t cp = size < avail ? size : avail;
                if (cp) {
                    if (!out_data.alloc(cp)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    memcpy(out_data.data(), rit->data.data() + off, cp);
                }
                found = true;
                break;
            }
        }
    }
    if (!found) return FALSE;
    if (!out_data.empty() && !tt_poke_copy(buf, out_data.data(), out_data.size())) return FALSE;
    if (read_ok) (void)tt_poke(read_out, (DWORD)out_data.size());
    return TRUE;
}
static WINAPI BOOL tt_RangeMapRemove(void *rm, ULONG64 offset)
{
    if (!rm) return FALSE;
    tt::SysvScopedLock l(sym_lock);
    auto it = g_rangemaps.find((uintptr_t)rm);
    if (it == g_rangemaps.end()) return FALSE;
    for (size_t i = 0; i < it->second.ranges.size(); i++) {
        if (it->second.ranges[i].addr == offset) {
            it->second.ranges.erase(it->second.ranges.begin() + (long)i);
            return TRUE;
        }
    }
    return FALSE;
}
static WINAPI BOOL tt_RangeMapAddPeImageSections(void *rm, WCHAR *img_name, void *mapped, DWORD mapped_sz,
    ULONG64 base, ULONG64 rva_base, DWORD flags)
{
    (void)img_name; (void)mapped; (void)mapped_sz; (void)base; (void)rva_base; (void)flags;
    if (!rm) return FALSE;
    tt::ScopedLock l(sym_lock);
    return g_rangemaps.find((uintptr_t)rm) != g_rangemaps.end() ? TRUE : FALSE;
}

TT_EXPORTS("imagehlp", imagehlp, TT_X(CheckSumMappedFile), TT_X(MapFileAndCheckSumA), TT_X(MapFileAndCheckSumW))

TT_EXPORTS("dbghelp", dbghelp,
    TT_X(SymInitialize), TT_X(SymInitializeW), TT_X(SymCleanup), TT_X(SymSetOptions), TT_X(SymGetOptions),
    TT_X(SymGetExtendedOption), TT_X(SymSetExtendedOption), TT_X(SymSetSearchPath),
    TT_X(SymSetSearchPathW), TT_X(SymGetSearchPath), TT_X(SymGetSearchPathW), TT_X(SymRefreshModuleList), TT_X(SymLoadModuleExW),
    TT_X(SymLoadModuleEx), TT_X(SymLoadModule64), TT_X(SymLoadModule), TT_X(SymUnloadModule64), TT_X(SymUnloadModule),
    TT_X(SymGetModuleBase64), TT_X(SymGetModuleBase), TT_X(SymGetModuleInfo64), TT_X(SymGetModuleInfoW64), TT_X(SymFunctionTableAccess64),
    TT_X(SymFunctionTableAccess), TT_X(SymFunctionTableAccess64AccessRoutines), TT_X(SymFromAddr), TT_X(SymFromAddrW), TT_X(SymFromName), TT_X(SymFromNameW),
    TT_X(SymFromIndex), TT_X(SymFromIndexW), TT_X(SymFromInlineContext), TT_X(SymFromInlineContextW),
    TT_X(SymGetSymFromAddr64), TT_X(SymGetSymFromName64), TT_X(SymGetSymNext64), TT_X(SymGetSymPrev64),
    TT_X(SymEnumSymbols), TT_X(SymEnumSymbolsW), TT_X(SymEnumSymbolsEx), TT_X(SymEnumSymbolsExW), TT_X(SymGetLineFromAddr64),
    TT_X(SymGetLineFromAddrW64), TT_X(SymGetSymFromAddr),
    TT_X(SymEnumLines), TT_X(SymEnumLinesW),
    TT_X(SymGetLineFromName64), TT_X(SymGetLineFromNameW64), TT_X(SymGetLineNext64), TT_X(SymGetLineNextW64),
    TT_X(SymGetLinePrev64), TT_X(SymGetLinePrevW64), TT_X(SymGetLineFromInlineContext), TT_X(SymGetLineFromInlineContextW),
    TT_X(FindDebugInfoFile), TT_X(FindDebugInfoFileEx), TT_X(FindDebugInfoFileExW),
    TT_X(FindExecutableImage), TT_X(FindExecutableImageEx), TT_X(FindExecutableImageExW),
    TT_X(EnumDirTree), TT_X(EnumDirTreeW), TT_X(SearchTreeForFile), TT_X(SearchTreeForFileW),
    TT_X(SymFindFileInPath), TT_X(SymFindFileInPathW), TT_X(SymGetSymbolFile), TT_X(SymGetSymbolFileW),
    TT_X(SymRegisterCallback64), TT_X(SymRegisterCallbackW64), TT_X(SymRegisterFunctionEntryCallback64),
    TT_X(UnDecorateSymbolName), TT_X(UnDecorateSymbolNameW), TT_X(SymUnDName64),
    TT_X(SymAddSymbol), TT_X(SymAddSymbolW),
    TT_X(SymAddrIncludeInlineTrace), TT_X(SymQueryInlineTrace),
    TT_X(SymEnumSourceFiles), TT_X(SymEnumSourceFilesW),
    TT_X(SymEnumSourceLines), TT_X(SymEnumSourceLinesW),
    TT_X(SymEnumTypes), TT_X(SymEnumTypesW), TT_X(SymEnumTypesByName), TT_X(SymEnumTypesByNameW),
    TT_X(SymEnumerateModules64), TT_X(SymEnumerateModulesW64),
    TT_X(SymEnumerateSymbols64), TT_X(SymEnumerateSymbolsW64),
    TT_X(SymMatchFileName), TT_X(SymMatchFileNameW),
    { "SymMatchString", (void *)tt_SymMatchStringA }, TT_X(SymMatchStringA), TT_X(SymMatchStringW),
    TT_X(SymSearch), TT_X(SymSearchW),
    TT_X(SymSetContext), TT_X(SymSetHomeDirectory), TT_X(SymSetHomeDirectoryW), TT_X(SymSetParentWindow), TT_X(SymGetParentWindow),
    TT_X(SymSetScopeFromAddr), TT_X(SymSetScopeFromIndex), TT_X(SymSetScopeFromInlineContext),
    TT_X(SymSrvGetFileIndexInfo), TT_X(SymSrvGetFileIndexInfoW),
    TT_X(SymSrvGetFileIndexes), TT_X(SymSrvGetFileIndexesW),
    TT_X(ExtensionApiVersion), TT_X(WinDbgExtensionDllInit),
    TT_X(StackWalk64), TT_X(StackWalkEx), TT_X(StackWalk2),
    TT_X(SymGetModuleInfo), TT_X(SymGetModuleInfoW), TT_X(SymGetSymFromName), TT_X(SymGetSymNext), TT_X(SymGetSymPrev),
    TT_X(SymGetTypeInfo), TT_X(SymGetTypeFromName), TT_X(SymGetSourceFileToken), TT_X(SymGetSourceFileTokenW),
    TT_X(DbgHelpCreateUserDump), TT_X(DbgHelpCreateUserDumpW),
    TT_X(FindFileInPath), TT_X(FindFileInSearchPath),
    TT_X(MapDebugInformation), TT_X(UnmapDebugInformation),
    TT_X(SymAddSourceStream), TT_X(SymAddSourceStreamA), TT_X(SymAddSourceStreamW),
    TT_X(SymCompareInlineTrace), TT_X(SymDeleteSymbol), TT_X(SymDeleteSymbolW),
    TT_X(SymEnumProcesses), TT_X(SymEnumSourceFileTokens), TT_X(SymEnumSym),
    TT_X(SymEnumSymbolsForAddr), TT_X(SymEnumSymbolsForAddrW),
    TT_X(SymFindDebugInfoFile), TT_X(SymFindDebugInfoFileW),
    TT_X(SymFindExecutableImage), TT_X(SymFindExecutableImageW),
    TT_X(SymFromToken), TT_X(SymFromTokenW),
    TT_X(SymGetFileLineOffsets64), TT_X(SymGetHomeDirectory), TT_X(SymGetHomeDirectoryW),
    TT_X(SymGetOmapBlockBase), TT_X(SymGetScope), TT_X(SymGetScopeW),
    TT_X(SymGetSourceFile), TT_X(SymGetSourceFileW),
    TT_X(SymGetSourceFileFromToken), TT_X(SymGetSourceFileFromTokenW),
    TT_X(SymGetSourceVarFromToken), TT_X(SymGetSourceVarFromTokenW),
    TT_X(SymGetTypeFromNameW), TT_X(SymGetTypeInfoEx), TT_X(SymGetUnwindInfo),
    TT_X(SymNext), TT_X(SymNextW), TT_X(SymPrev), TT_X(SymPrevW),
    TT_X(SymSetSymWithAddr64),
    TT_X(SymSrvDeltaName), TT_X(SymSrvDeltaNameW),
    TT_X(SymSrvGetFileIndexString), TT_X(SymSrvGetFileIndexStringW),
    TT_X(SymSrvGetSupplement), TT_X(SymSrvGetSupplementW),
    TT_X(SymSrvIsStore), TT_X(SymSrvIsStoreW),
    TT_X(SymSrvStoreFile), TT_X(SymSrvStoreFileW),
    TT_X(SymSrvStoreSupplement), TT_X(SymSrvStoreSupplementW),
    TT_X(GetSymLoadError), TT_X(SetSymLoadError),
    TT_X(SymAllocDiaString), TT_X(SymFreeDiaString),
    TT_X(SymGetDiaSession), TT_X(SymSetDiaSession), TT_X(SymGetDiaSource),
    TT_X(SymSetServiceManager), TT_X(SymGetOmaps),
    TT_X(SymGetSourceFileChecksum), TT_X(SymGetSourceFileChecksumW),
    TT_X(SymGetSourceFileFromTokenByTokenName), TT_X(SymGetSourceFileFromTokenByTokenNameW),
    TT_X(SymGetSourceFileTokenByTokenName), TT_X(SymGetSourceFileTokenByTokenNameW),
    TT_X(SymRegisterGetSourcePathPartCallback), TT_X(SymRegisterSourceFileUrlListCallback),
    TT_X(SetCheckUserInterruptShared), TT_X(RemoveInvalidModuleList), TT_X(ReportSymbolLoadSummary),
    TT_X(RangeMapCreate), TT_X(RangeMapFree), TT_X(RangeMapAddPeImageSections),
    TT_X(RangeMapRead), TT_X(RangeMapRemove), TT_X(RangeMapWrite),
    { "dbghelp", (void *)tt_wdbg_dbghelp },
    { "block", (void *)tt_wdbg_block }, { "chksym", (void *)tt_wdbg_chksym },
    { "dh", (void *)tt_wdbg_dh }, { "fptr", (void *)tt_wdbg_fptr },
    { "homedir", (void *)tt_wdbg_homedir }, { "itoldyouso", (void *)tt_wdbg_itoldyouso },
    { "lmi", (void *)tt_wdbg_lmi }, { "lminfo", (void *)tt_wdbg_lminfo },
    { "omap", (void *)tt_wdbg_omap }, { "srcfiles", (void *)tt_wdbg_srcfiles },
    { "stack_force_ebp", (void *)tt_wdbg_stack_force_ebp }, { "stackdbg", (void *)tt_wdbg_stackdbg },
    { "sym", (void *)tt_wdbg_sym }, { "symsrv", (void *)tt_wdbg_symsrv },
    { "vc7fpo", (void *)tt_wdbg_vc7fpo },
    { "_EFN_DumpImage", (void *)tt_EFN_DumpImage }, { "inlinedbg", (void *)tt_wdbg_block },
    { "lmsourcesinfo", (void *)tt_wdbg_srcfiles }, { "optdbgdump", (void *)tt_wdbg_lmi },
    { "optdbgdumpaddr", (void *)tt_wdbg_block },
#ifndef __x86_64__
    TT_X(SymGetLineFromAddr), TT_X(SymGetLineFromAddrW), TT_X(SymGetLineFromName), TT_X(SymGetLineNext), TT_X(SymGetLinePrev),
    { "SymGetLineFromAddrEx", (void *)tt_SymGetLineFromAddr },
    { "SymGetLineFromNameEx", (void *)tt_SymGetLineFromName },
    { "SymGetLineNextEx", (void *)tt_SymGetLineNext },
    { "SymGetLinePrevEx", (void *)tt_SymGetLinePrev },
    TT_X(SymEnumerateModules), TT_X(SymEnumerateSymbols), TT_X(SymEnumerateSymbolsW),
    TT_X(SymRegisterCallback), TT_X(SymRegisterFunctionEntryCallback), TT_X(SymUnDName),
    TT_X(StackWalk),
#else
    { "SymGetLineFromAddr", (void *)tt_SymGetLineFromAddr64 },
    { "SymGetLineFromAddrW", (void *)tt_SymGetLineFromAddrW64 },
    { "SymGetLineFromAddrEx", (void *)tt_SymGetLineFromAddr64 },
    { "SymGetLineFromName", (void *)tt_SymGetLineFromName64 },
    { "SymGetLineFromNameEx", (void *)tt_SymGetLineFromName64 },
    { "SymGetLineNext", (void *)tt_SymGetLineNext64 },
    { "SymGetLineNextEx", (void *)tt_SymGetLineNext64 },
    { "SymGetLinePrev", (void *)tt_SymGetLinePrev64 },
    { "SymGetLinePrevEx", (void *)tt_SymGetLinePrev64 },
    { "SymEnumerateModules", (void *)tt_SymEnumerateModules64 },
    { "SymEnumerateSymbols", (void *)tt_SymEnumerateSymbols64 },
    { "SymEnumerateSymbolsW", (void *)tt_SymEnumerateSymbolsW64 },
    { "SymRegisterCallback", (void *)tt_SymRegisterCallback64 },
    { "SymRegisterFunctionEntryCallback", (void *)tt_SymRegisterFunctionEntryCallback64 },
    { "SymUnDName", (void *)tt_SymUnDName64 },
    { "StackWalk", (void *)tt_StackWalk64 },
#endif
    TT_X(EnumerateLoadedModules64), TT_X(EnumerateLoadedModulesW64), TT_X(EnumerateLoadedModulesEx), TT_X(EnumerateLoadedModulesExW), TT_X(EnumerateLoadedModules), TT_X(ImageNtHeader),
    TT_X(ImageDirectoryEntryToDataEx), TT_X(ImageDirectoryEntryToData), TT_X(ImageRvaToSection), TT_X(ImageRvaToVa),
    TT_X(GetTimestampForLoadedLibrary), TT_X(MakeSureDirectoryPathExists), TT_X(ImagehlpApiVersion), TT_X(ImagehlpApiVersionEx),
    TT_X(MiniDumpWriteDump), TT_X(MiniDumpReadDumpStream))

TT_EXPORTS("dbgcore", dbgcore, TT_X(MiniDumpReadDumpStream), TT_X(MiniDumpWriteDump))
