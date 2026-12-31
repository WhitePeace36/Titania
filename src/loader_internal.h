/* loader_internal.h: declarations shared by the loader.cpp group (loader, loader_builtin, loader_image,
 * loader_api; see loader.cpp) */
#pragma once

#include "titania.h"
#include "module_lookup.h"
#include "util/fiber_tls.h"
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <limits.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <fcntl.h>
#include <unistd.h>
#include <strings.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <wctype.h>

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
} IMAGE_OPTIONAL_HEADER_N;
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
} IMAGE_OPTIONAL_HEADER_N;
#endif
typedef struct { DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER_N OptionalHeader; } IMAGE_NT_HEADERS_N;
typedef struct { BYTE Name[8]; DWORD VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData, PointerToRelocations, PointerToLinenumbers; WORD NumberOfRelocations, NumberOfLinenumbers; DWORD Characteristics; } IMAGE_SECTION_HEADER;
typedef struct { DWORD OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk; } IMAGE_IMPORT_DESCRIPTOR;
typedef struct { DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion; DWORD Name, Base, NumberOfFunctions, NumberOfNames, AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals; } IMAGE_EXPORT_DIRECTORY;
typedef struct { PE_ULONG_PTR StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks; DWORD SizeOfZeroFill, Characteristics; } IMAGE_TLS_DIRECTORY_N;
#pragma pack(pop)

#define DIR_EXPORT 0
#define DIR_IMPORT 1
#define DIR_RESOURCE 2
#define DIR_EXCEPTION 3
#define DIR_BASERELOC 5
#define DIR_TLS 9
#define DIR_IAT 12
#define SCN_MEM_EXECUTE 0x20000000
#define SCN_MEM_READ    0x40000000
#define SCN_MEM_WRITE   0x80000000
#define DLL_PROCESS_DETACH 0
#define DLL_PROCESS_ATTACH 1
#define DLL_THREAD_ATTACH  2
#define DLL_THREAD_DETACH  3

typedef BOOL (WINAPI *dllmain_t)(HINSTANCE, DWORD, LPVOID);
typedef void (WINAPI *tls_cb_t)(PVOID, DWORD, PVOID);

extern bool tt_builtin_stub_file(const char *unix_path);   /* src/builtin_programs.cpp */
extern std::vector<uint8_t> tt_version_synth(const char *file);   /* src/version.cpp */
extern std::vector<uint8_t> tt_builtin_messagetable(const char *lname);   /* src/formatmsg.cpp */
static inline IMAGE_NT_HEADERS_N *nt_headers(uint8_t *base) { return ((IMAGE_NT_HEADERS_N*)(void *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew)); }
static inline void *rva(tt_module *m, DWORD r) { return m->base + r; }
/* data directory i of a mapped image, or an empty one: Windows (RtlImageDirectoryEntryToData) treats a VirtualAddress
 * of 0 and an index past NumberOfRvaAndSizes as no directory. Bug (review 116 F6): the directories were read whatever
 * NumberOfRvaAndSizes said, and one with a Size but VA 0 was followed into the DOS header. */
static inline const IMAGE_DATA_DIRECTORY *pe_dir(uint8_t *base, unsigned i)
{
    static const IMAGE_DATA_DIRECTORY none = {};
    const IMAGE_OPTIONAL_HEADER_N *oh = &nt_headers(base)->OptionalHeader;
    return i < oh->NumberOfRvaAndSizes && i < 16 && oh->DataDirectory[i].VirtualAddress ? &oh->DataDirectory[i] : &none;
}
/* What the image's own headers point at is checked before it is followed (review R1: a malformed image
 * wrote outside its mapping or read past it): [r, r + len) inside an image of size bytes, overflow-safe on
 * 32-bit too, and a NUL-terminated string at r. Once per directory where the format allows it. */
static inline bool rva_in(size_t size, uint64_t r, uint64_t len) { return r <= size && len <= size - r; }
static inline bool rva_str(const uint8_t *base, size_t size, uint64_t r) { return r < size && memchr(base + r, 0, size - (size_t)r); }
static inline bool module_dying(const tt_module *m)
{
    return !m || __atomic_load_n(&m->unloading, __ATOMIC_ACQUIRE) ||
           (!m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0);
}
#define LDRP_LOAD_NOTIFICATIONS_SENT 0x00000008u /* LDR_DATA_TABLE_ENTRY.Flags.LoadNotificationsSent */
#define LDRP_PROCESS_STATIC_IMPORT   0x00000020u /* LDR_DATA_TABLE_ENTRY.Flags.ProcessStaticImport */
#define LDRP_IN_LEGACY_LISTS         0x00000040u /* LDR_DATA_TABLE_ENTRY.Flags.InLegacyLists */
#define LDRP_IN_INDEXES              0x00000080u /* LDR_DATA_TABLE_ENTRY.Flags.InIndexes */
#define LDRP_IN_EXCEPTION_TABLE      0x00000200u /* LDR_DATA_TABLE_ENTRY.Flags.InExceptionTable */
#define LDRP_PROCESS_ATTACH_FAILED   0x00100000u /* LDR_DATA_TABLE_ENTRY.Flags.ProcessAttachFailed: DllMain returned FALSE */
#define LDRP_REDIRECTED              0x10000000u /* LDR_DATA_TABLE_ENTRY.Flags.Redirected: loaded through an activation context */
enum {
    LdrModulesInitError = -4,
    LdrModulesUnloading = -1,
};
namespace tt_loader { bool in_system_dir(const char *unix_path); }
/* a DLL an activation context redirected is not that name outside the context (Windows: LoadLibrary of the bare name
 * there is ERROR_MOD_NOT_FOUND, not the redirected module); a load under the context finds it by its file */
static inline tt_module *find_live_module_by_name_locked(const char *name, bool sys_only = false)
{
    char want[tt::module_name_max];
    tt::module_lname_normalize(name, want, sizeof want);
    size_t wl = strlen(want);
    TT_FOR_EACH_MODULE(m) {
        if (module_dying(m) || (tt_module_ldr_flags(m) & LDRP_REDIRECTED)) continue;
        if (m->builtin && !m->pinned && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) continue;
        if (sys_only && !m->builtin && !(m->unix_path && tt_loader::in_system_dir(m->unix_path))) continue;
        if (tt::module_lname_eq(tt::module_full_name(m), want, wl)) return m;
    }
    return NULL;
}

/* declared inside functions that are tt_loader::name now (a block-scope extern there would name tt_loader::x) */
extern bool tt_mscoree_present(void);
extern bool tt_amd_gpu_installed(void);
extern bool tt_gameinput_present(void);
extern void tt_share_image_add(const void *key, const char *path);
extern bool tt_share_image_can_map(const char *path);
extern const void *tt_share_image_by_inode(const char *path);   /* the module of this file */
extern __thread bool tt_fwd_loop_err;
namespace tt { class UnwindUndo; }
struct tt_load_call_save { char *dir; const char *prev_dir; DWORD prev_flags; NTSTATUS prev_img; };
extern tt_module *tt_load_library_impl(const char *name, DWORD *err, bool *keep_locked, bool dependency = false, const tt_load_call_save *call_save = nullptr, tt::UnwindUndo *keep_locked_undo = nullptr);   /* keep_locked: gets whether the loader lock is still held for a native module */

namespace tt_loader {
/* defined in one file of the loader.cpp group and used by the others */
const char *apiset_resolve_host(const char *lname);       /* lowercase host name without .dll, or NULL */
const char *apiset_resolve_host_dll(const char *lname);   /* static lowercase "<host>.dll", or NULL */
bool is_apiset_name(const char *lname);
void base_name_lower(const char *in, char *out, size_t outsz, bool strip_ext);
const char *const *builtin_deps(const char *lname);   /* what Windows loads with the builtin, null-terminated; null: nothing recorded */
const char *builtin_group(const char *lname /* lowercase, no .dll */, bool present = true);
BOOL call_dllmain(tt_module *m, DWORD reason, void *reserved);
void call_tls_callbacks(tt_module *m, DWORD reason);
char dll_override(const char *lname);
bool export_dir_ok(const uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *dd);
/* An export of the program's DLL m, by name or ordinal: 1 with its RVA, 0 not there, -1 a page of the header or of the tables
 * cannot be read (export_fault). hint: the index an import gives, looked at first, as Windows does; -1: none */
int native_export(const tt_module *m, const char *name, int hint, uint32_t *f, bool *forwarder);
int native_export_ord(const tt_module *m, WORD ordinal, uint32_t *f, bool *forwarder);
int native_export_cmp(const tt_module *m, const char *name, uint32_t r);   /* name against the string at r: < 0, 0, > 0; EXPORT_UNREADABLE */
struct export_dir { uint32_t at, size, base, nfuncs, nnames, funcs, names, ords; };   /* at 0: none; the counts 0 when a table lies outside the image (review R1) */
bool native_export_dir(const tt_module *m, export_dir *d);   /* false: unreadable */
/* The page that this thread could not read last. A load fails with ERROR_NOACCESS then; the fault is raised in the program once no
 * lock is held (closed_page, loader_api.cpp). */
struct export_fault_t { uintptr_t at; int vm; bool header; };
extern __thread export_fault_t export_fault;
int export_unreadable(bool header);   /* notes the fault of the tt_peek_* just before; -1 */
constexpr int EXPORT_UNREADABLE = 2, EXPORT_OUTSIDE = 3;
extern tt_export_table *export_tables;
extern tt_image_proc_table *image_proc_tables;   /* fixed once the constructors ran */
bool hidden_export(const char *n);
bool is_per_dll_export(const char *n);
bool msvcrt_debug_name(const char *n);   /* msvcrt.dll's debug-CRT exports, which its CRT siblings lack */
bool i386_only_export(const char *lname, const char *n);
const char *import_dll_name(tt_module *m, const char *dll);
bool in_system_dir(const char *unix_path);
bool wow64_system_dll(const char *name);
char *dll_unix_path(const char *name, bool current_only = false);   /* a by-path DLL name as a Unix path, ".dll" added as Windows does */
std::string in_program_dir(const char *name, bool load = false);   /* a relative path as the full one of the file in the program's folder; empty: not there, or (load) of the other architecture */
bool is_builtin_only(const char *lname);
bool ntdll_has_zw_alias(const char *nt_name);
const char *ordinal_name(const char *lname, const char *func);
extern __thread const char *load_dir;
void loader_mirror_enter(void);
void loader_mirror_leave(void);
extern tt::FiberVal<int> tl_loader_callout_depth;
void loader_callout_dec_undo(void *);
extern __thread DWORD load_flags;
constexpr DWORD LOAD_CURRENT_FIRST = 0x10000;   /* a load_flags bit of our own: a relative path is not looked for in the program's folder first */
bool lsteamclient_enabled(void);
void *make_stub(const char *dll, const char *func);
#ifndef __x86_64__
void *make_delay_fail_stub(const char *dll, const char *func);
#endif
tt_module *map_pe(const char *path, DWORD *err);
tt_module *module_alloc(const char *path);   /* zeroed, with its name (tt::module_full_name); NULL: no memory */
extern __thread NTSTATUS image_status;   /* map_pe's NtCreateSection status when it failed with ERROR_BAD_EXE_FORMAT */
bool pe_image_ok(const uint8_t *file, size_t fsize);
void modlist_synchronize(void);
void *module_base_by_addr(const void *addr);
WINAPI void *module_base_by_addr_unchanged(const void *addr);
void *module_base_by_name(const char *name, bool *redirected, bool sys_only = false);   /* *redirected: a match was skipped as LDRP_REDIRECTED */
tt_module *module_by_file(const char *real);
tt_module *module_of_gone_file(const char *path);   /* loaded from there, the file was renamed or deleted since; path: any case */
void module_unlink(tt_module *m);
void builtin_listed(tt_module *m, bool on);
void notify_dll(tt_module *m, ULONG reason);
void protect_sections(tt_module *m);
bool release_module(tt_module *m);   /* false: it was the last reference, m is gone (a builtin: unloaded) */
void module_free(tt_module *m);   /* free an unlinked module's struct (poisoned and kept under TITANIA_LOADER_POISON) */
void drop_refs_to(tt_module *m);   /* m unlinked, about to be freed: remove it from every live module's import_deps/fwd_deps */
void release_and_collect(tt_module *m);   /* release_module, then unload a cycle the reference alone kept */
extern unsigned module_releases;   /* release_module calls (loader lock): did a callback give a reference back? */
void release_snapshot(const std::vector<tt_module *> &snap, unsigned rel0);
struct ldr_dep_sle { ldr_dep_sle *Next; };
struct ldr_dep_edge {
    ldr_dep_sle to_entry;
    LDR_DDAG_NODE *to;
    ldr_dep_sle from_entry;
    LDR_DDAG_NODE *from;
};
/* A module's references: from and to 0 only under the loader lock, but a count above 0 also changes without it
 * (ref_unlocked), so every change is atomic. module_ref returns the count before, module_unref the one after. */
static inline int module_ref(tt_module *m) { return __atomic_fetch_add(&m->refcount, 1, __ATOMIC_SEQ_CST); }
static inline int module_unref(tt_module *m) { return __atomic_sub_fetch(&m->refcount, 1, __ATOMIC_SEQ_CST); }
static inline bool module_ref_above_0(tt_module *m, int d)   /* false, nothing changed: the count is 0 or would be */
{
    int n = __atomic_load_n(&m->refcount, __ATOMIC_ACQUIRE);
    do if (n < 1 || n + d < 1) return false;
    while (!__atomic_compare_exchange_n(&m->refcount, &n, n + d, true, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE));
    return true;
}
/* not 0 (changed under the loader lock): a snapshot holds references for a moment (release_snapshot), or a builtin has its
 * reference but is not on the lists yet. Counts change under the lock then, as FreeLibrary must have unloaded the module
 * and LoadLibrary must have it loaded when they return. */
extern int refs_unsettled;
extern bool forwarder_unattached;   /* a forwarder ever named a DLL whose DllMain had not run yet: LoadLibrary of a builtin looks for such ones */
extern bool import_cycles;
void forwarder_edge(const tt_module *owner, tt_module *t);   /* before t joins owner->fwd_deps: does that close a cycle? */
bool ref_unlocked(tt_module *m, int d);   /* one reference more (1) or less (-1) without the lock, in a read section; false: not possible */
void refs_settle(void);                   /* after it, outside the read section */
extern bool refs_left;                    /* tt_module_free gave a reference back while another thread had the loader lock: DLLs may have to go */
WINAPI __attribute__((noinline, cold)) void refs_left_go(void);
/* after an unlock of the loader lock: whoever found it taken has set the flag before */
static inline void refs_left_check(void) { if (__builtin_expect(__atomic_load_n(&refs_left, __ATOMIC_SEQ_CST), 0)) refs_left_go(); }
/* the loader entry's counts after m->refcount or m->pinned changed (pinned: -1 for good). A builtin's LoadCount says
 * nothing about its references, as Windows' system DLLs' (module_link): only its LDR_DDAG_NODE's follows them. Written
 * again until they are the count: another thread may have changed it and written its own first. */
static inline void ldr_sync_refs(tt_module *m)
{
    if (!m->ldr) return;
    auto count = [m]() -> LONG {
        if (__atomic_load_n(&m->pinned, __ATOMIC_RELAXED) || (!m->builtin && m == tt_main_module)) return -1;
        int n = __atomic_load_n(&m->refcount, __ATOMIC_RELAXED);
        return n > 0 ? n : 0;
    };
    for (LONG n = count(), again;; n = again) {
        if (!m->builtin) {
            __atomic_store_n(&m->ldr->LoadCount, (USHORT)(n < 0 || n > 0xFFFF ? 0xFFFF : n), __ATOMIC_RELEASE);
            __atomic_store_n(&m->ldr->ReferenceCount, n < 0 ? 1u : (ULONG)n, __ATOMIC_RELEASE);
        }
        if (m->ldr->DdagNode) __atomic_store_n(&m->ldr->DdagNode->LoadCount, n, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if ((again = count()) == n) return;
    }
}
void ddag_unlink_and_free(LDR_DDAG_NODE *dag);
void reverse_init_order(std::vector<tt_module *> &v);
bool resolve_imports(tt_module *m, DWORD *err = nullptr);
bool search_dll(const char *name, char *out, size_t outsz, bool system = false, bool skip_stub = true);
bool steam_redirect(tt_module *m, const char *path);
bool tls_dir_ok(const uint8_t *base, size_t size, const IMAGE_DATA_DIRECTORY *td);
bool tls_register(tt_module *m);
} // namespace tt_loader
using namespace tt_loader;
extern DWORD tt_file_own_dacl_denies(const char *upath, DWORD desired);   /* security_objects.cpp */
