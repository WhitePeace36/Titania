/*
 * ntdll's loader calls that sit on the kernel32 loader (tests/rtl.c test_ldr):
 *
 *   modules     LdrAddRefDll (PIN), LdrFindEntryForAddress, LdrEnumerateLoadedModules,
 *               LdrQueryProcessModuleInformation
 *   search      LdrAddDllDirectory/LdrRemoveDllDirectory, LdrSetDefaultDllDirectories,
 *               LdrSetDllDirectory/LdrGetDllDirectory
 *   images      LdrProcessRelocationBlock
 *   options     LdrQueryImageFileExecutionOptions (HKLM\...\Image File Execution Options\<exe>)
 * loader.cpp has the resource calls (LdrFindResource_U, LdrFindResourceDirectory_U,
 * LdrAccessResource), LdrLockLoaderLock/LdrUnlockLoaderLock and the DLL notifications.
 */
#include "titania.h"
#include "util/acp_cut.h"
#include "util/exit_code.h"
#include "util/unwind_undo.h"
#include "console_session.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/host_name.h"
#include "util/pe_view.h"
#include "util/res_lang.h"
#include "util/unwind_lock.h"
#include "nt_internal.h"
#include "module_lookup.h"
#include "nls.h"
#include <algorithm>
#include <stdio.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <wctype.h>

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_NO_MORE_ENTRIES = (NTSTATUS)0x8000001A, ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005,
    ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    ST_INVALID_HANDLE = (NTSTATUS)0xC0000008, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D,
    ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_ACCESS_DENIED = (NTSTATUS)0xC0000022,
    ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024,
    ST_INVALID_IMAGE_FORMAT = (NTSTATUS)0xC000007B, ST_RESOURCE_DATA_NOT_FOUND = (NTSTATUS)0xC0000089,
    ST_RESOURCE_TYPE_NOT_FOUND = (NTSTATUS)0xC000008A, ST_RESOURCE_NAME_NOT_FOUND = (NTSTATUS)0xC000008B,
    ST_NOT_SUPPORTED = (NTSTATUS)0xC00000BB, ST_DLL_NOT_FOUND = (NTSTATUS)0xC0000135,
    ST_RESOURCE_LANG_NOT_FOUND = (NTSTATUS)0xC0000204, ST_IMAGE_CHECKSUM_MISMATCH = (NTSTATUS)0xC0000221,
    ST_MUI_FILE_NOT_FOUND = (NTSTATUS)0xC00B0001, ST_SXS_KEY_NOT_FOUND = (NTSTATUS)0xC0150008;

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)
struct KeepLastError { DWORD e; KeepLastError() : e(tt_get_last_error()) {} ~KeepLastError() { tt_set_last_error(e); } };

/* "X:\..." or "\\server\..." */
bool absolute_path(const std::u16string &p)
{
    if (p.size() >= 3 && ((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':' && (p[2] == '\\' || p[2] == '/')) return true;
    return p.size() >= 2 && (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/');
}

} // namespace

/* ================================================================== modules */

/* flags: LDR_ADDREF_DLL_PIN (1); the handle must be a module's base */
static WINAPI NTSTATUS tt_LdrAddRefDll(ULONG flags, HMODULE h)
{
    if (flags & ~1u) return ST_INVALID_PARAMETER;
    if (!tt::with_module_by_addr(h, [h](tt_module *m) { return m && m->base == (uint8_t *)h && !(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0); }))
        return ST_DLL_NOT_FOUND;
    API(gmh, "kernel32", GetModuleHandleExW, BOOL (WINAPI *GetModuleHandleExW_t)(DWORD, const void *, HMODULE *));
    KeepLastError keep;
    HMODULE out;
    return gmh(4 /* FROM_ADDRESS */ | (flags & 1 ? 1 /* PIN */ : 0), h, &out) ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
namespace tt_loader { void *module_base_by_addr(const void *addr); void release_snapshot(const std::vector<tt_module *> &snap, unsigned rel0); extern unsigned module_releases; extern int refs_unsettled; }   /* loader.cpp, loader_api.cpp */
static WINAPI NTSTATUS tt_LdrFindEntryForAddress(const void *addr, LDR_DATA_TABLE_ENTRY **out)
{
    NTSTATUS pst = 0;
    if (!out || !tt_probe_write_range(out, sizeof *out, &pst))
        return out ? pst : ST_ACCESS_VIOLATION;
    /* Resolve outside ModListRead: module_base_by_addr may take relay_lock for TITANIA_RELAY trampolines. */
    void *base = tt_loader::module_base_by_addr(addr);
    if (!base) return ST_DLL_NOT_FOUND;
    LDR_DATA_TABLE_ENTRY *ldr = tt::with_module_by_addr(base, [](tt_module *m) {
        return (m && !(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0)) ? m->ldr : nullptr;
    });
    if (!ldr) return ST_DLL_NOT_FOUND;
    *out = ldr;
    return ST_SUCCESS;
}
/* callback(entry, context, &stop) for each module in load order, the loader lock held (Windows) */
extern uint8_t *tt_current_peb(void);
static WINAPI NTSTATUS tt_LdrEnumerateLoadedModules(void *reserved, void (WINAPI *cb)(LDR_DATA_TABLE_ENTRY *, void *, BOOLEAN *), void *ctx)
{
    if (reserved || !cb) return ST_INVALID_PARAMETER;
    tt::UnwindLock l(tt_loader_lock);   /* (bug: an exception that left cb kept the lock, every other thread's next loader call hung) */
    uint8_t *peb = tt_current_peb();
    void *ldr_raw = nullptr;
    if (!peb || !tt_peek_ptr(peb + PEB_Ldr, &ldr_raw) || !ldr_raw) return ST_SUCCESS;
    PEB_LDR_DATA *ldr = (PEB_LDR_DATA *)ldr_raw;
    /* Pin dynamic modules before invoking cb so re-entrant FreeLibrary inside cb cannot free LDR_DATA_TABLE_ENTRY mid-walk. */
    struct walk { std::vector<LDR_DATA_TABLE_ENTRY *> all; std::vector<tt_module *> pinned; unsigned rel0; } *w = new (std::nothrow) walk{ {}, {}, tt_loader::module_releases };
    if (!w) return ST_NO_MEMORY;
    __atomic_add_fetch(&tt_loader::refs_unsettled, 1, __ATOMIC_SEQ_CST);   /* release_snapshot: over */
    void *list_head = &ldr->InLoadOrderModuleList;
    void *cur = nullptr;
    if (tt_peek_ptr(&ldr->InLoadOrderModuleList.Flink, &cur)) {
        for (int steps = 0; cur && cur != list_head && steps < 4096; steps++) {
            LDR_DATA_TABLE_ENTRY *d = (LDR_DATA_TABLE_ENTRY *)cur;
            void *next = nullptr, *dll_base = nullptr;
            if (!tt_peek_ptr(&((LIST_ENTRY *)cur)->Flink, &next) || !tt_peek_ptr(&d->DllBase, &dll_base)) break;
            tt_module *m = dll_base ? tt::find_module_by_addr_locked(dll_base) : nullptr;
            if (m && m->ldr == d && !m->builtin && !m->pinned && !m->unloading && m != tt_main_module && m->refcount > 0) { __atomic_add_fetch(&m->refcount, 1, __ATOMIC_SEQ_CST); w->pinned.push_back(m); }
            w->all.push_back(d);
            cur = next;
        }
    }
    BOOLEAN stop = FALSE;
    auto done = [](void *p) { walk *w = (walk *)p; tt_loader::release_snapshot(w->pinned, w->rel0); delete w; };
    {
        tt::UnwindUndo on_unwind(w, done);
        for (LDR_DATA_TABLE_ENTRY *d : w->all) { tt::AppCall app; cb(d, ctx, &stop); if (stop) break; }
    }
    done(w);
    return ST_SUCCESS;
}
/* RTL_PROCESS_MODULES { NumberOfModules; RTL_PROCESS_MODULE_INFORMATION Modules[] } */
struct RTL_PROCESS_MODULE_INFORMATION_ {
    HANDLE Section; void *MappedBaseAddress, *ImageBaseAddress; ULONG ImageSize, Flags;
    USHORT LoadOrderIndex, InitOrderIndex, LoadCount, NameOffset; char FullPathName[256];
};
TT_ASSERT64(sizeof(RTL_PROCESS_MODULE_INFORMATION_) == 296, "RTL_PROCESS_MODULE_INFORMATION");
static WINAPI NTSTATUS tt_LdrQueryProcessModuleInformation(void *info, ULONG size, ULONG *ret)
{
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) return pst;
    if (size && info && !tt_probe_write_range(info, size, &pst)) return pst;
    const ULONG head = sizeof(void *), E = sizeof(RTL_PROCESS_MODULE_INFORMATION_);
    std::vector<RTL_PROCESS_MODULE_INFORMATION_> mods;
    {
        tt::ScopedLock l(tt_loader_lock);
        uint8_t *peb = tt_current_peb();
        void *ldr_raw = nullptr;
        if (peb && tt_peek_ptr(peb + PEB_Ldr, &ldr_raw) && ldr_raw) {
            PEB_LDR_DATA *ldr = (PEB_LDR_DATA *)ldr_raw;
            void *list_head = &ldr->InLoadOrderModuleList;
            void *cur = nullptr;
            if (tt_peek_ptr(&ldr->InLoadOrderModuleList.Flink, &cur)) {
                USHORT i = 0;
                for (int steps = 0; cur && cur != list_head && steps < 4096; steps++, i++) {
                    LDR_DATA_TABLE_ENTRY *d = (LDR_DATA_TABLE_ENTRY *)cur;
                    void *next = nullptr, *dll_base = nullptr, *name_buf = nullptr;
                    uint32_t img_sz = 0;
                    uint16_t load_cnt = 0;
                    if (!tt_peek_ptr(&((LIST_ENTRY *)cur)->Flink, &next) ||
                        !tt_peek_ptr(&d->DllBase, &dll_base) ||
                        !tt_peek_u32(&d->SizeOfImage, &img_sz) ||
                        !tt_peek_u16(&d->LoadCount, &load_cnt))
                        break;
                    RTL_PROCESS_MODULE_INFORMATION_ m = {};
                    m.MappedBaseAddress = m.ImageBaseAddress = dll_base;
                    m.ImageSize = img_sz;
                    m.LoadOrderIndex = m.InitOrderIndex = i;
                    m.LoadCount = load_cnt;
                    if (tt_peek_ptr(&d->FullDllName.Buffer, &name_buf) && name_buf) {
                        size_t wlen = 0;
                        if (tt_safe_wcsnlen((const WCHAR *)name_buf, 32768, &wlen) && wlen < 32768)
                            tt_utf16_to_acp_cut((const WCHAR *)name_buf, wlen, m.FullPathName, sizeof m.FullPathName);
                    }
                    /* by characters: the second byte of one can be a '\\' (932, 936) */
                    for (const char *c = m.FullPathName; *c; c = tt_cp_next_char(tt_acp, c))
                        if (*c == '\\') m.NameOffset = (USHORT)(c + 1 - m.FullPathName);
                    mods.push_back(m);
                    cur = next;
                }
            }
        }
    }
    ULONG need = head + E * (ULONG)mods.size();
    if (ret) *ret = need;
    if (size < need) return ST_INFO_LENGTH_MISMATCH;
    if (!info) return ST_ACCESS_VIOLATION;
    memset(info, 0, head);
    ULONG count = (ULONG)mods.size();
    memcpy(info, &count, sizeof count);
    if (!mods.empty()) memcpy((BYTE *)info + head, mods.data(), E * mods.size());
    return ST_SUCCESS;
}

/* ================================================================== DLL search */

static WINAPI NTSTATUS tt_LdrAddDllDirectory(const UNICODE_STRING *dir, void **cookie)
{
    if (!dir || !cookie) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(dir, &u, &pst)) return pst;
    if (!tt_probe_write_range(cookie, sizeof *cookie, &pst)) return pst;
    if (u.Length && (!u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &pst)))
        return u.Buffer ? pst : ST_ACCESS_VIOLATION;
    std::u16string d = u.Length ? std::u16string((const char16_t *)u.Buffer, u.Length / 2) : std::u16string();
    if (!absolute_path(d)) return ST_INVALID_PARAMETER;
    API(add, "kernel32", AddDllDirectory, void *(WINAPI *AddDllDirectory_t)(const WCHAR *));
    KeepLastError keep;
    void *c = add((const WCHAR *)d.c_str());
    if (!c) return ST_NO_MEMORY;
    *cookie = c;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_LdrRemoveDllDirectory(void *cookie)
{
    API(rm, "kernel32", RemoveDllDirectory, BOOL (WINAPI *RemoveDllDirectory_t)(void *));
    KeepLastError keep;
    return rm(cookie) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
static WINAPI NTSTATUS tt_LdrSetDefaultDllDirectories(ULONG flags)
{
    API(sd, "kernel32", SetDefaultDllDirectories, BOOL (WINAPI *SetDefaultDllDirectories_t)(DWORD));
    KeepLastError keep;
    return sd(flags) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
static WINAPI NTSTATUS tt_LdrSetDllDirectory(const UNICODE_STRING *dir)
{
    std::u16string d;
    if (dir) {
        NTSTATUS pst = 0;
        UNICODE_STRING u = {};
        if (!tt_probe_read_val(dir, &u, &pst)) return pst;
        if (u.Length && (!u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &pst)))
            return u.Buffer ? pst : ST_ACCESS_VIOLATION;
        if (u.Length) d.assign((const char16_t *)u.Buffer, u.Length / 2);
    }
    API(sd, "kernel32", SetDllDirectoryW, BOOL (WINAPI *SetDllDirectoryW_t)(const WCHAR *));
    KeepLastError keep;
    return sd(dir ? (const WCHAR *)d.c_str() : NULL) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
/* too small: Length is the size needed (with the NUL), STATUS_BUFFER_TOO_SMALL */
static WINAPI NTSTATUS tt_LdrGetDllDirectory(UNICODE_STRING *dir)
{
    NTSTATUS pst = 0;
    if (!dir || !tt_probe_write_range(dir, sizeof *dir, &pst))
        return dir ? pst : ST_ACCESS_VIOLATION;
    UNICODE_STRING d = {};
    if (!tt_probe_read_val(dir, &d, &pst)) return pst;
    API(gd, "kernel32", GetDllDirectoryW, DWORD (WINAPI *GetDllDirectoryW_t)(DWORD, WCHAR *));
    KeepLastError keep;
    WCHAR buf[1024];
    DWORD n = gd(1024, buf);
    if (n >= 1024) n = 0;
    USHORT need = (USHORT)((n + 1) * 2);
    if (d.MaximumLength < need) {
        dir->Length = need;
        if (d.MaximumLength >= sizeof(WCHAR) && d.Buffer) {
            if (!tt_probe_write_range(d.Buffer, sizeof(WCHAR), &pst)) return pst;
            d.Buffer[0] = 0;
        }
        return ST_BUFFER_TOO_SMALL;
    }
    if (!d.Buffer || !tt_probe_write_range(d.Buffer, need, &pst))
        return d.Buffer ? pst : ST_ACCESS_VIOLATION;
    memcpy(d.Buffer, buf, n * 2);
    d.Buffer[n] = 0;
    dir->Length = (USHORT)(n * 2);
    return ST_SUCCESS;
}

extern std::vector<std::string> tt_dll_dirs_copy(void);
extern DWORD tt_default_dll_dirs(void);

static void append_search_dir(std::u16string &out, std::u16string d)
{
    while (d.size() > 3 && (d.back() == u'\\' || d.back() == u'/')) d.pop_back();
    if (d.empty()) return;
    if (!out.empty()) out.push_back(u';');
    out += d;
}
static std::u16string dir_of_wpath(const WCHAR *p, bool allow_fwd = true)
{
    if (!p || !*p) return {};
    const WCHAR *last = nullptr;
    for (const WCHAR *q = p; *q; q++) if (*q == '\\' || (allow_fwd && *q == '/')) last = q;
    if (!last) return {};
    size_t n = (size_t)(last - p);
    if (n == 2 && p[1] == ':') n = 3;   /* keep "C:\" */
    return std::u16string((const char16_t *)p, n);
}

static bool same_wdir(std::u16string a, std::u16string b)
{
    while (a.size() > 3 && (a.back() == u'\\' || a.back() == u'/')) a.pop_back();
    while (b.size() > 3 && (b.back() == u'\\' || b.back() == u'/')) b.pop_back();
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i] == u'/' ? u'\\' : a[i];
        char16_t cb = b[i] == u'/' ? u'\\' : b[i];
        if (ca >= u'A' && ca <= u'Z') ca += 32;
        if (cb >= u'A' && cb <= u'Z') cb += 32;
        if (ca != cb) return false;
    }
    return true;
}

/* LdrGetDllPath: returns a semicolon-separated UTF-16 DLL search path allocated on the process heap
 * (freed via RtlReleasePath / RtlFreeHeap), matching Windows / Titania's loader search order. */
static WINAPI NTSTATUS tt_LdrGetDllPath(const WCHAR *module, ULONG flags, WCHAR **path, WCHAR **unknown)
{
    if (!path || !tt_mem_writable(path, sizeof *path)) return ST_ACCESS_VIOLATION;
    if (unknown && !tt_mem_writable(unknown, sizeof *unknown)) return ST_ACCESS_VIOLATION;

    constexpr ULONG kAltered = 0x00000008u;     /* LOAD_WITH_ALTERED_SEARCH_PATH */
    constexpr ULONG kDllDir  = 0x00000100u;     /* LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR */
    constexpr ULONG kAppDir  = 0x00000200u;     /* LOAD_LIBRARY_SEARCH_APPLICATION_DIR */
    constexpr ULONG kUserDir = 0x00000400u;     /* LOAD_LIBRARY_SEARCH_USER_DIRS */
    constexpr ULONG kSysDir  = 0x00000800u;     /* LOAD_LIBRARY_SEARCH_SYSTEM32 */
    constexpr ULONG kDefDirs = 0x00001000u;     /* LOAD_LIBRARY_SEARCH_DEFAULT_DIRS */
    constexpr ULONG kSearchMask = kDllDir | kAppDir | kUserDir | kSysDir | kDefDirs;

    std::u16string mod_str = module ? std::u16string((const char16_t *)module) : std::u16string();
    bool mod_abs = absolute_path(mod_str);
    std::u16string mod_dir = dir_of_wpath(module, !(flags & kAltered));

    ULONG def_flags = tt_default_dll_dirs();
    if (flags & kAltered) {
        if (flags & kSearchMask) return ST_INVALID_PARAMETER;
        if (def_flags) flags |= def_flags | (mod_abs ? kDllDir : 0u);
    } else if (!(flags & kSearchMask)) {
        flags |= def_flags;
    }

    if ((flags & kDllDir) && (!mod_abs || mod_dir.empty())) return ST_INVALID_PARAMETER;

    KeepLastError keep;
    API(gsys, "kernel32", GetSystemDirectoryW, UINT (WINAPI *GetSystemDirectoryW_t)(WCHAR *, UINT));
    API(gwin, "kernel32", GetWindowsDirectoryW, UINT (WINAPI *GetWindowsDirectoryW_t)(WCHAR *, UINT));
    API(gdll, "kernel32", GetDllDirectoryW, DWORD (WINAPI *GetDllDirectoryW_t)(DWORD, WCHAR *));
    API(genv, "kernel32", GetEnvironmentVariableW, DWORD (WINAPI *GetEnvironmentVariableW_t)(const WCHAR *, WCHAR *, DWORD));
    API(gph, "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
    API(halloc, "ntdll", RtlAllocateHeap, void *(WINAPI *RtlAllocateHeap_t)(HANDLE, ULONG, SIZE_T));

    WCHAR sys[512] = {}, win[512] = {}, dlldir[1024] = {};
    UINT sys_n = gsys ? gsys(sys, 512) : 0;
    UINT win_n = gwin ? gwin(win, 512) : 0;
    DWORD dll_n = gdll ? gdll(1024, dlldir) : 0;
    if (dll_n >= 1024) dll_n = 0;

    std::u16string app_dir;
    {
        tt::ScopedLock l(tt_loader_lock);
        if (tt_main_module && tt_main_module->win_path) app_dir = dir_of_wpath(tt_main_module->win_path);
    }

    std::u16string result;
    if (flags & kSearchMask) {
        ULONG eff = flags;
        if (eff & kDefDirs) eff |= kAppDir | kUserDir | kSysDir;
        if (eff & kDllDir) append_search_dir(result, mod_dir);
        if (eff & kAppDir) append_search_dir(result, app_dir);
        if (eff & kUserDir) {
            /* AddDllDirectory's (newest first), then SetDllDirectory's: search_dll's order */
            std::vector<std::u16string> seen_user;
            for (const std::string &u : tt_dll_dirs_copy()) {
                std::string wp = tt_host_to_dos_path(u);
                if (!wp.empty()) {
                    WCHAR *w16 = tt_u2w(wp.c_str(), -1);
                    if (w16) {
                        std::u16string cand((const char16_t *)w16);
                        bool dup = false;
                        for (const auto &s : seen_user) if (same_wdir(s, cand)) { dup = true; break; }
                        if (!dup) { append_search_dir(result, cand); seen_user.push_back(cand); }
                        free(w16);
                    }
                }
            }
            if (dll_n) {
                std::u16string dd((const char16_t *)dlldir, dll_n);
                bool dup = false;
                for (const auto &s : seen_user) if (same_wdir(s, dd)) { dup = true; break; }
                if (!dup) append_search_dir(result, dd);
            }
        }
        if ((eff & kSysDir) && sys_n) append_search_dir(result, std::u16string((const char16_t *)sys, sys_n));
    } else {
        if ((flags & kAltered) && !mod_dir.empty()) append_search_dir(result, mod_dir);
        else append_search_dir(result, app_dir);
        if (dll_n) append_search_dir(result, std::u16string((const char16_t *)dlldir, dll_n));
        if (sys_n) append_search_dir(result, std::u16string((const char16_t *)sys, sys_n));
        if (win_n) {
            std::u16string wdir((const char16_t *)win, win_n);
            append_search_dir(result, wdir + u"\\system");
            append_search_dir(result, wdir);
        }
        if (!dll_n) append_search_dir(result, u".");
        if (genv) {
            static const WCHAR kPathVar[] = { 'P', 'A', 'T', 'H', 0 };
            DWORD pn = genv(kPathVar, nullptr, 0);
            if (pn > 1) {
                std::vector<WCHAR> env_path(pn);
                DWORD got = genv(kPathVar, env_path.data(), pn);
                if (got > 0 && got < pn) append_search_dir(result, std::u16string((const char16_t *)env_path.data(), got));
            }
        }
    }

    SIZE_T bytes = (result.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (halloc && gph) ? (WCHAR *)halloc(gph(), 0, bytes) : nullptr;
    if (!buf) return ST_NO_MEMORY;
    if (!result.empty()) memcpy(buf, result.data(), result.size() * sizeof(WCHAR));
    buf[result.size()] = 0;
    *path = buf;
    if (unknown) *unknown = nullptr;
    return ST_SUCCESS;
}

static LONG g_path_safe_mode = 0; /* 0 = off, 1 = on, 2 = permanently on */

bool tt_safe_search_mode(void)
{
    return __atomic_load_n(&g_path_safe_mode, __ATOMIC_ACQUIRE) != 0;
}

static WINAPI NTSTATUS tt_RtlSetSearchPathMode(ULONG flags)
{
    LONG val = 0;
    switch (flags) {
    case 0x00000001u: /* BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE */
        val = 1;
        break;
    case 0x00010000u: /* BASE_SEARCH_PATH_DISABLE_SAFE_SEARCHMODE */
        val = 0;
        break;
    case 0x00008001u: /* ENABLE | BASE_SEARCH_PATH_PERMANENT */
        __atomic_store_n(&g_path_safe_mode, 2, __ATOMIC_SEQ_CST);
        return ST_SUCCESS;
    default:
        return ST_INVALID_PARAMETER;
    }
    for (;;) {
        LONG prev = __atomic_load_n(&g_path_safe_mode, __ATOMIC_ACQUIRE);
        if (prev == 2) return (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED */
        if (__atomic_compare_exchange_n(&g_path_safe_mode, &prev, val, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
            return ST_SUCCESS;
    }
}

static NTSTATUS build_search_path(bool exe_mode, const WCHAR *exe_name, WCHAR **out_path)
{
    NTSTATUS pst = 0;
    if (!out_path) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_val(out_path, (WCHAR *)nullptr, &pst)) return pst;
    KeepLastError keep;
    API(gsys, "kernel32", GetSystemDirectoryW, UINT (WINAPI *GetSystemDirectoryW_t)(WCHAR *, UINT));
    API(gwin, "kernel32", GetWindowsDirectoryW, UINT (WINAPI *GetWindowsDirectoryW_t)(WCHAR *, UINT));
    API(genv, "kernel32", GetEnvironmentVariableW, DWORD (WINAPI *GetEnvironmentVariableW_t)(const WCHAR *, WCHAR *, DWORD));
    API(gph,  "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
    API(halloc, "ntdll", RtlAllocateHeap, void *(WINAPI *RtlAllocateHeap_t)(HANDLE, ULONG, SIZE_T));

    WCHAR sys[512] = {}, win[512] = {};
    UINT sys_n = gsys ? gsys(sys, 512) : 0;
    UINT win_n = gwin ? gwin(win, 512) : 0;
    std::u16string app_dir;
    {
        tt::ScopedLock l(tt_loader_lock);
        if (tt_main_module && tt_main_module->win_path) app_dir = dir_of_wpath(tt_main_module->win_path);
    }
    bool include_cwd = true;
    bool safe_mode = !exe_mode && (__atomic_load_n(&g_path_safe_mode, __ATOMIC_ACQUIRE) != 0);
    if (exe_mode && exe_name) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(exe_name, 32768, &n)) return (NTSTATUS)0xC0000005;
        bool has_slash = false;
        for (size_t i = 0; i < n; i++) if (exe_name[i] == '\\') { has_slash = true; break; }
        if (!has_slash && genv) {
            static const char16_t kNoCwd[] = u"NoDefaultCurrentDirectoryInExePath";
            if (genv((const WCHAR *)kNoCwd, nullptr, 0) > 0 || tt_get_last_error() != ERROR_ENVVAR_NOT_FOUND)
                include_cwd = false;
        }
    }

    std::u16string result;
    append_search_dir(result, app_dir);
    if (include_cwd && !safe_mode) append_search_dir(result, u".");
    if (sys_n) append_search_dir(result, std::u16string((const char16_t *)sys, sys_n));
    if (win_n) {
        std::u16string wdir((const char16_t *)win, win_n);
        append_search_dir(result, wdir + u"\\system");
        append_search_dir(result, wdir);
    }
    if (include_cwd && safe_mode) append_search_dir(result, u".");
    if (genv) {
        static const WCHAR kPathVar[] = { 'P', 'A', 'T', 'H', 0 };
        DWORD pn = genv(kPathVar, nullptr, 0);
        if (pn > 1) {
            std::vector<WCHAR> env_path(pn);
            DWORD got = genv(kPathVar, env_path.data(), pn);
            if (got > 0 && got < pn) append_search_dir(result, std::u16string((const char16_t *)env_path.data(), got));
        }
    }
    SIZE_T bytes = (result.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (halloc && gph) ? (WCHAR *)halloc(gph(), 0, bytes) : nullptr;
    if (!buf) return ST_NO_MEMORY;
    if (!result.empty()) memcpy(buf, result.data(), result.size() * sizeof(WCHAR));
    buf[result.size()] = 0;
    *out_path = buf;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlGetExePath(const WCHAR *name, WCHAR **path)
{
    return build_search_path(true, name, path);
}

static WINAPI NTSTATUS tt_RtlGetSearchPath(WCHAR **path)
{
    return build_search_path(false, nullptr, path);
}

static WINAPI void tt_RtlReleasePath(WCHAR *path)
{
    if (!path) return;
    KeepLastError keep;
    API(gph, "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
    API(hfree, "ntdll", RtlFreeHeap, BOOLEAN (WINAPI *RtlFreeHeap_t)(HANDLE, ULONG, void *));
    if (gph && hfree) hfree(gph(), 0, path);
}

/* ================================================================== images */

/* applies one IMAGE_BASE_RELOCATION block's entries to page (also the loader's, loader.cpp); returns what follows them, NULL for a
 * relocation type it does not know (as Windows) */
WINAPI USHORT *tt_LdrProcessRelocationBlock(void *page, UINT count, USHORT *relocs, INT_PTR delta)
{
    if (!relocs || (count && !page)) return NULL;
    BYTE *p = (BYTE *)page;
    while (count--) {
        USHORT ent = tt_rd16_le(relocs);
        USHORT off = ent & 0xFFF;
        switch (ent >> 12) {
        case 0: break;                                                                                         /* ABSOLUTE */
        case 1: tt_wr16_le(p + off, (uint16_t)(tt_rd16_le(p + off) + (uint16_t)((ULONG_PTR)delta >> 16))); break; /* HIGH */
        case 2: tt_wr16_le(p + off, (uint16_t)(tt_rd16_le(p + off) + (uint16_t)(delta & 0xFFFF))); break;     /* LOW */
        case 3: tt_wr32_le(p + off, tt_rd32_le(p + off) + (uint32_t)delta); break;                             /* HIGHLOW */
        case 4: {                                                                                              /* HIGHADJ: the next entry is the low half */
            if (!count) return NULL;
            ULONG v = ((ULONG)tt_rd16_le(p + off) << 16) + (ULONG)(LONG)(SHORT)tt_rd16_le(relocs + 1) + (ULONG)delta + 0x8000;
            tt_wr16_le(p + off, (uint16_t)(v >> 16));
            relocs++; count--;
            break;
        }
        case 10: tt_wr64_le(p + off, tt_rd64_le(p + off) + (uint64_t)delta); break;                            /* DIR64 */
        default: return NULL;
        }
        relocs++;
    }
    return relocs;
}

/* ================================================================== options */

/* key: the image path (its base name names the key); type REG_DWORD reads a number (a string value
 * as hex, as Windows), else the raw data */
static WINAPI NTSTATUS tt_LdrQueryImageFileExecutionOptions(const UNICODE_STRING *key, const WCHAR *value, ULONG type, void *data, ULONG in_size, ULONG *out_size)
{
    if (!key || !value) return ST_INVALID_PARAMETER;
    if ((uintptr_t)value > tt_probe_user_max()) return ST_ACCESS_VIOLATION;
    size_t vn = 0;
    NTSTATUS pst = 0;
    std::u16string k;
    if (!tt_probe_unicode_string(key, k, &pst)) return pst;
    if (out_size && !tt_probe_write_range(out_size, sizeof(*out_size), &pst)) return pst;
    if (!tt_safe_wcsnlen(value, 32768, &vn) || vn >= 32768) return ST_ACCESS_VIOLATION;
    if (!tt_probe_read_range(value, (vn + 1) * sizeof(WCHAR), &pst)) return pst;
    struct OA { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SD, *SQOS; };
    API(close, "ntdll", NtClose, NTSTATUS (WINAPI *NtClose_t)(HANDLE));
    size_t bs = k.find_last_of(u'\\');
    std::u16string path = u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" +
                          (bs == std::u16string::npos ? k : k.substr(bs + 1));
    UNICODE_STRING ps = {}; ps.Length = ps.MaximumLength = (USHORT)(path.size() * 2); ps.Buffer = (WCHAR *)path.c_str();
    OA oa = { sizeof oa, NULL, &ps, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hk = NULL;
    if (NTSTATUS st = tt_nt_open_key_ex_internal(&hk, 1 /* KEY_QUERY_VALUE */, &oa, 0, false)) return st;
    UNICODE_STRING vs = {}; vs.Length = vs.MaximumLength = (USHORT)(vn * 2); vs.Buffer = (WCHAR *)value;
    /* KEY_VALUE_PARTIAL_INFORMATION { TitleIndex, Type, DataLength, Data[] } */
    ULONG cap = in_size > (1u << 20) ? (1u << 20) : in_size;
    std::vector<BYTE> buf(12 + (type == 4 ? 128 : cap) + 2);
    ULONG got = 0;
    NTSTATUS st;
    if (type == 4 /* REG_DWORD */) {
        if (out_size) *out_size = sizeof(ULONG);
        if (in_size < sizeof(ULONG)) st = ST_BUFFER_OVERFLOW;
        else if (!(st = tt_nt_query_value_key_internal(hk, &vs, 2 /* KeyValuePartialInformation */, buf.data(), (ULONG)buf.size() - 2, &got))) {
            ULONG vt = *(ULONG *)(buf.data() + 4), len = *(ULONG *)(buf.data() + 8);
            ULONG v = 0;
            if (vt == 4 && len >= 4) memcpy(&v, buf.data() + 12, 4);
            else {   /* a string: hex digits */
                const char16_t *s = (const char16_t *)(buf.data() + 12);
                for (ULONG i = 0; i < len / 2 && s[i]; i++) {
                    char16_t c = s[i]; int d = c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1;
                    if (d < 0) break;
                    v = v * 16 + (ULONG)d;
                }
            }
            if (!data) st = ST_ACCESS_VIOLATION;
            else if (!tt_probe_write_range(data, sizeof v, &pst)) st = pst;
            else memcpy(data, &v, sizeof v);
        }
    } else {
        st = tt_nt_query_value_key_internal(hk, &vs, 2, buf.data(), (ULONG)buf.size() - 2, &got);
        if (!st || st == ST_BUFFER_OVERFLOW) {
            ULONG len = *(ULONG *)(buf.data() + 8);
            if (out_size) *out_size = len;
            if (!st && len) {
                if (!data) st = ST_ACCESS_VIOLATION;
                else if (!tt_probe_write_range(data, len, &pst)) st = pst;
                else memcpy(data, buf.data() + 12, len);
            }
        }
    }
    close(hk);
    return st;
}

/* ================================================================== PE checksum & import hash */

extern bool tt_loader_lock_held(void); /* src/loader.cpp */

namespace {

struct MappedRegularFile {
    uint8_t *owned = nullptr;
    const uint8_t *data = nullptr;
    size_t size = 0;
    ~MappedRegularFile() { free(owned); }
};

/* H7P-15: Read regular PE files into a bounded fallible heap buffer via pread (never live disk mmap)
 * so concurrent SetEndOfFile/ftruncate cannot kill the process with SIGBUS. Preserves fd seek offset. */
NTSTATUS map_regular_file_handle(HANDLE file, MappedRegularFile *out)
{
    LONG_PTR v = (LONG_PTR)file;
    if (v == -1 || v == -2 || v == -4 || v == -5 || v == -6) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref obj = tt::handle(file, 0);
    if (!obj) return ST_INVALID_HANDLE;
    if (obj->type != TT_OBJ_FILE) return ST_OBJECT_TYPE_MISMATCH;
    if (obj->u.file.fd < 0 || obj->u.file.pipe || obj->u.file.sock || obj->u.file.hid || obj->u.file.comm)
        return ST_INVALID_HANDLE;
    struct stat st = {};
    if (fstat(obj->u.file.fd, &st) != 0 || !S_ISREG(st.st_mode)) return ST_INVALID_IMAGE_FORMAT;
    if (st.st_size < 0x40 || (uint64_t)st.st_size > 0xFFFFFFFFull) return ST_INVALID_IMAGE_FORMAT;
    constexpr size_t kMaxPeRead = TT_64 ? (256u * 1024u * 1024u) : (64u * 1024u * 1024u);
    size_t sz = (size_t)st.st_size;
    if (sz > kMaxPeRead) return ST_NO_MEMORY;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return ST_NO_MEMORY;
    ssize_t got = tt_pread_some(obj->u.file.fd, buf, sz, 0);
    if (got < 0 || (size_t)got < 0x40u) { free(buf); return ST_INVALID_IMAGE_FORMAT; }
    free(out->owned);
    out->owned = buf;
    out->data = buf;
    out->size = (size_t)got;
    return ST_SUCCESS;
}

bool parse_pe_buffer(const uint8_t *b, size_t len, tt_pe_view *pe, bool probe_guest = false)
{
    if (probe_guest) {
        NTSTATUS pst = 0;
        if (!b || len < 0x40u || !tt_probe_read_range(b, 0x40u, &pst)) return false;
        uint32_t e = tt_pe_rd32(b + 0x3Cu);
        size_t opt_off = 0, sec_off = 0, sec_bytes = 0;
        if (!e || __builtin_add_overflow((size_t)e, (size_t)24u, &opt_off) || opt_off > len || len - opt_off < 2u ||
            !tt_probe_read_range(b + e, 24u + 2u, &pst)) return false;
        uint16_t nsec = tt_pe_rd16(b + e + 6u), opt_sz = tt_pe_rd16(b + e + 20u);
        if (__builtin_add_overflow(opt_off, (size_t)opt_sz, &sec_off) ||
            __builtin_mul_overflow((size_t)nsec, (size_t)40u, &sec_bytes) ||
            sec_off > len || sec_bytes > len - sec_off ||
            !tt_probe_read_range(b + opt_off, (size_t)opt_sz + sec_bytes, &pst))
            return false;
    }
    return tt_pe_parse(b, len, pe);
}

uint32_t compute_pe_checksum(const tt_pe_view &pe)
{
    return tt_pe_checksum(pe.base, pe.len, pe.checksum);
}

bool read_file_cstr(const tt_pe_view &pe, uint32_t rva, std::string *out, size_t max_len = 512)
{
    size_t off = tt_pe_rva_to_off(&pe, rva, 1u);
    if (off == TT_PE_NO_OFF) return false;
    size_t avail = pe.len - off;
    if (avail > max_len) avail = max_len;
    const char *s = (const char *)(pe.base + off);
    size_t n = 0;
    while (n < avail && s[n] != '\0') n++;
    if (n == avail && (off + n >= pe.len || s[n] != '\0')) return false;
    out->assign(s, n);
    return true;
}

void walk_pe_imports(const tt_pe_view &pe, void (WINAPI *cb)(void *, const char *), void *cb_param,
                     std::vector<std::string> *dlls_out, std::vector<std::pair<std::string, std::string>> *pairs_out)
{
    uint32_t imp_rva = 0, imp_sz = 0;
    if (!tt_pe_dir(&pe, 1u, &imp_rva, &imp_sz) || !imp_rva || !imp_sz) return;
    size_t imp_off = tt_pe_rva_to_off(&pe, imp_rva, 0u);
    if (imp_off == TT_PE_NO_OFF) return;
    constexpr size_t kMaxDescs = 4096;
    for (size_t idx = 0; idx < kMaxDescs; idx++) {
        size_t d_off = 0;
        if (__builtin_add_overflow(imp_off, idx * 20, &d_off) || d_off > pe.len || pe.len - d_off < 20)
            break;
        uint32_t oft = 0, name_rva = 0, ft = 0;
        memcpy(&oft, pe.base + d_off, 4);
        memcpy(&name_rva, pe.base + d_off + 12, 4);
        memcpy(&ft, pe.base + d_off + 16, 4);
        if (!oft && !name_rva && !ft) break;
        std::string dll_name;
        if (!name_rva || !read_file_cstr(pe, name_rva, &dll_name)) continue;
        if (dlls_out) dlls_out->push_back(dll_name);
        if (cb) {
            tt::AppCall app;
            cb(cb_param, dll_name.c_str());
        }
        if (pairs_out) {
            uint32_t thunk_rva = oft ? oft : ft;
            size_t t_off = thunk_rva ? tt_pe_rva_to_off(&pe, thunk_rva, 0u) : TT_PE_NO_OFF;
            if (t_off != TT_PE_NO_OFF) {
                size_t stride = pe.is_pe64 ? 8 : 4;
                std::string dll_low = dll_name;
                for (char &c : dll_low) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                constexpr size_t kMaxThunks = 65536;
                for (size_t ti = 0; ti < kMaxThunks; ti++) {
                    size_t cur = 0;
                    if (__builtin_add_overflow(t_off, ti * stride, &cur) || cur > pe.len || pe.len - cur < stride)
                        break;
                    uint64_t val = 0;
                    if (pe.is_pe64) {
                        memcpy(&val, pe.base + cur, 8);
                        if (!val) break;
                        if (val & (1ull << 63)) {
                            char obuf[32];
                            snprintf(obuf, sizeof obuf, "#%llu", (unsigned long long)(val & 0xFFFFu));
                            pairs_out->emplace_back(dll_low, obuf);
                            continue;
                        }
                    } else {
                        uint32_t v32 = 0;
                        memcpy(&v32, pe.base + cur, 4);
                        if (!v32) break;
                        if (v32 & 0x80000000u) {
                            char obuf[32];
                            snprintf(obuf, sizeof obuf, "#%u", (unsigned)(v32 & 0xFFFFu));
                            pairs_out->emplace_back(dll_low, obuf);
                            continue;
                        }
                        val = v32;
                    }
                    if (val > 0xFFFFFFFFull - 2) continue;
                    std::string fn;
                    if (read_file_cstr(pe, (uint32_t)(val + 2), &fn)) {
                        for (char &c : fn) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                        pairs_out->emplace_back(dll_low, std::move(fn));
                    }
                }
            }
        }
    }
}

struct LDR_IMPORT_CALLBACK_INFO_ {
    void (WINAPI *ImportCallbackRoutine)(void *, const char *);
    void *ImportCallbackParameter;
};
struct LDR_SECTION_INFO_ {
    HANDLE SectionHandle;
    DWORD DesiredAccess;
    void *ObjA;
    ULONG SectionPageProtection;
    ULONG AllocationAttributes;
};
struct LDR_VERIFY_IMAGE_INFO_ {
    ULONG Size;
    ULONG Flags;
    LDR_IMPORT_CALLBACK_INFO_ CallbackInfo;
    LDR_SECTION_INFO_ SectionInfo;
    USHORT ImageCharacteristics;
};
static_assert(sizeof(LDR_VERIFY_IMAGE_INFO_) == (TT_64 ? 0x40 : 0x28), "LDR_VERIFY_IMAGE_INFO size");
static_assert(offsetof(LDR_VERIFY_IMAGE_INFO_, ImageCharacteristics) == (TT_64 ? 0x38 : 0x24), "LDR_VERIFY_IMAGE_INFO.ImageCharacteristics");

NTSTATUS verify_image_checksum_impl(HANDLE file, void (WINAPI *cb)(void *, const char *), void *cb_param, USHORT *chars_out)
{
    NTSTATUS pst = 0;
    if (chars_out && !tt_probe_write_range(chars_out, sizeof(USHORT), &pst)) return pst;
    MappedRegularFile mf;
    if (NTSTATUS st = map_regular_file_handle(file, &mf)) return st;
    tt_pe_view pe{};
    if (!parse_pe_buffer(mf.data, mf.size, &pe)) return ST_INVALID_IMAGE_FORMAT;
    if (chars_out) *chars_out = pe.characteristics;
    uint32_t computed = compute_pe_checksum(pe);
    if (pe.checksum != computed) return ST_IMAGE_CHECKSUM_MISMATCH;
    if (cb) walk_pe_imports(pe, cb, cb_param, nullptr, nullptr);
    return ST_SUCCESS;
}

} // namespace

static WINAPI NTSTATUS tt_LdrVerifyImageMatchesChecksum(HANDLE file, void (WINAPI *cb)(void *, const char *), void *cb_param, USHORT *characteristics)
{
    return verify_image_checksum_impl(file, cb, cb_param, characteristics);
}

static WINAPI NTSTATUS tt_LdrVerifyImageMatchesChecksumEx(HANDLE file, LDR_VERIFY_IMAGE_INFO_ *info)
{
    NTSTATUS pst = 0;
    if (!info) return ST_INVALID_PARAMETER;
    ULONG sz = 0;
    if (!tt_probe_read_val(&info->Size, &sz, &pst)) return pst;
    if (sz < sizeof(LDR_VERIFY_IMAGE_INFO_)) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(info, sizeof(LDR_VERIFY_IMAGE_INFO_), &pst)) return pst;
    return verify_image_checksum_impl(file, info->CallbackInfo.ImportCallbackRoutine,
                                      info->CallbackInfo.ImportCallbackParameter, &info->ImageCharacteristics);
}

static WINAPI NTSTATUS tt_RtlComputeImportTableHash(HANDLE file, char *hash16, ULONG revision)
{
    NTSTATUS pst = 0;
    if (revision != 1) return ST_INVALID_PARAMETER;
    if (!hash16) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(hash16, 16, &pst)) return pst;
    MappedRegularFile mf;
    if (NTSTATUS st = map_regular_file_handle(file, &mf)) return st;
    tt_pe_view pe{};
    if (!parse_pe_buffer(mf.data, mf.size, &pe)) return ST_INVALID_IMAGE_FORMAT;

    std::vector<std::pair<std::string, std::string>> pairs;
    walk_pe_imports(pe, nullptr, nullptr, nullptr, &pairs);
    std::sort(pairs.begin(), pairs.end());

    API(md5_init, "ntdll", MD5Init, void (WINAPI *MD5Init_t)(void *));
    API(md5_upd,  "ntdll", MD5Update, void (WINAPI *MD5Update_t)(void *, const unsigned char *, unsigned int));
    API(md5_fin,  "ntdll", MD5Final, void (WINAPI *MD5Final_t)(void *));
    if (!md5_init || !md5_upd || !md5_fin) return ST_NOT_SUPPORTED;
    alignas(8) uint8_t ctx[104] = {};
    md5_init(ctx);
    for (const auto &p : pairs) {
        if (!p.first.empty()) md5_upd(ctx, (const unsigned char *)p.first.data(), (unsigned int)p.first.size());
        static const unsigned char sep = '.';
        md5_upd(ctx, &sep, 1);
        if (!p.second.empty()) md5_upd(ctx, (const unsigned char *)p.second.data(), (unsigned int)p.second.size());
        static const unsigned char nul = 0;
        md5_upd(ctx, &nul, 1);
    }
    md5_fin(ctx);
    memcpy(hash16, ctx + 88, 16);
    return ST_SUCCESS;
}

/* ================================================================== resources & out-of-process images */

namespace {

struct RES_DIR_ {
    DWORD Characteristics, TimeDateStamp;
    WORD MajorVersion, MinorVersion, NumberOfNamedEntries, NumberOfIdEntries;
};
struct RES_ENTRY_ { DWORD Name, OffsetToData; };
struct RES_DATA_ { DWORD OffsetToData, Size, CodePage, Reserved; };
static_assert(sizeof(RES_DIR_) == 16, "IMAGE_RESOURCE_DIRECTORY");
static_assert(sizeof(RES_ENTRY_) == 8, "IMAGE_RESOURCE_DIRECTORY_ENTRY");
static_assert(sizeof(RES_DATA_) == 16, "IMAGE_RESOURCE_DATA_ENTRY");

struct LDR_ENUM_RESOURCE_ENTRY_ {
    union {
        ULONG_PTR NameOrId;
        void *Name;
        struct {
            USHORT Id;
            USHORT NameIsPresent;
        };
    } Path[3];
    void *Data;
    ULONG Size;
    ULONG Reserved;
};
static_assert(sizeof(LDR_ENUM_RESOURCE_ENTRY_) == (TT_64 ? 0x28 : 0x18), "LDR_ENUM_RESOURCE_ENTRY size");

struct RTL_BUFFER_ {
    uint8_t *Buffer;
    uint8_t *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
};
static_assert(sizeof(RTL_BUFFER_) == (TT_64 ? 0x30 : 0x18), "RTL_BUFFER size");

struct LDR_OUT_OF_PROCESS_IMAGE_ {
    RTL_BUFFER_ HeadersBuffer;
    HANDLE ProcessHandle;
    alignas(8) uint64_t DllHandle;
    ULONG Flags;
};
static_assert(offsetof(LDR_OUT_OF_PROCESS_IMAGE_, DllHandle) == (TT_64 ? 0x38 : 0x20), "LDR_OUT_OF_PROCESS_IMAGE.DllHandle");
static_assert(sizeof(LDR_OUT_OF_PROCESS_IMAGE_) == (TT_64 ? 0x48 : 0x30), "LDR_OUT_OF_PROCESS_IMAGE size");

struct ResView {
    const uint8_t *base = nullptr;
    size_t img_size = 0;
    const uint8_t *root = nullptr;
    size_t lim = 0;
};

bool resolve_module_image(HMODULE h, const uint8_t **base_out, size_t *size_out)
{
    if (!h) return false;
    if ((uintptr_t)h & 3u) {
        const uint8_t *b = (const uint8_t *)((uintptr_t)h & ~(uintptr_t)3u);
        NTSTATUS pst = 0;
        if (!tt_probe_read_range(b, 0x40, &pst) || b[0] != 'M' || b[1] != 'Z') return false;
        /* Use actual mapped region size (never trust PE header SizeOfImage for datafiles) */
        struct MBI_ { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; TT_PAD64(p0) SIZE_T RegionSize; DWORD State, Protect, Type; TT_PAD64(p1) };
        KeepLastError keep;
        API(vq, "kernel32", VirtualQuery, SIZE_T (WINAPI *VirtualQuery_t)(const void *, MBI_ *, SIZE_T));
        MBI_ mbi = {};
        if (!vq || !vq(b, &mbi, sizeof(mbi)) || mbi.State != 0x1000u /* MEM_COMMIT */ || mbi.RegionSize < 0x40)
            return false;
        size_t mapped_sz = (size_t)mbi.RegionSize;
        *base_out = b;
        *size_out = mapped_sz;
        return true;
    }
    size_t sz = 0;
    const uint8_t *b = tt::with_module_by_addr(h, [h, &sz](tt_module *m) -> const uint8_t * {
        if (!m || m->base != (uint8_t *)h || (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0)) return nullptr;
        sz = m->size;
        return m->base;
    });
    if (b && sz) {
        *base_out = b;
        *size_out = sz;
        return true;
    }
    /* Fallback: in-memory PE buffer not registered in module list (e.g. manually-mapped PE / test PE).
     * Probe ONLY DOS + NT + OptionalHeader — NEVER the full SizeOfImage, because manually-mapped PEs
     * can have unmapped / PAGE_NOACCESS gaps between sections. */
    const uint8_t *raw = (const uint8_t *)h;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(raw, 0x40, &pst) || raw[0] != 'M' || raw[1] != 'Z') return false;
    uint32_t e = 0;
    memcpy(&e, raw + 0x3C, 4);
    if (e == 0 || e > 0x10000000u) return false;
    uintptr_t umax = tt_probe_user_max();
    uintptr_t raddr = (uintptr_t)raw;
    if (raddr > umax || (uint64_t)e > (uint64_t)(umax - raddr) || (uint64_t)(umax - raddr) - e < 24u + 68u)
        return false;
    if (!tt_probe_read_range(raw + e, 24u + 68u, &pst)) return false;
    if (memcmp(raw + e, "PE\0\0", 4) != 0) return false;
    uint16_t opt_sz = 0, opt_magic = 0;
    memcpy(&opt_sz, raw + e + 20, 2);
    memcpy(&opt_magic, raw + e + 24, 2);
    bool pe64 = (opt_magic == 0x020Bu);
    if (!pe64 && opt_magic != 0x010Bu) return false;
    size_t min_opt = pe64 ? 112u : 96u;
    if (opt_sz < min_opt) return false;
    uint32_t soi = 0;
    memcpy(&soi, raw + e + 24 + 56, 4);
    if (soi < 0x100u || (uint64_t)soi - 1u > (uint64_t)(umax - raddr)) return false;
    if ((uint64_t)e + 24u + (uint64_t)opt_sz > (uint64_t)soi) return false;
    if (!tt_probe_read_range(raw + e + 24, opt_sz, &pst)) return false;
    *base_out = raw;
    *size_out = soi;
    return true;
}

bool res_view_from_base(const uint8_t *base, size_t size, ResView *rv)
{
    tt_pe_view pe{};
    uint32_t rva = 0, rsz = 0;
    if (!parse_pe_buffer(base, size, &pe, true) || !tt_pe_dir(&pe, 2u, &rva, &rsz)) return false;
    if (!rva || !rsz || rva >= size || size - rva < sizeof(RES_DIR_)) return false;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(base + rva, sizeof(RES_DIR_), &pst)) return false;
    rv->base = base;
    rv->img_size = size;
    rv->root = base + rva;
    rv->lim = size - rva;
    return true;
}

const RES_DIR_ *res_dir_at(const ResView &rv, uint32_t off, uint32_t *count_out)
{
    if (off > rv.lim || rv.lim - off < sizeof(RES_DIR_)) return nullptr;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(rv.root + off, sizeof(RES_DIR_), &pst)) return nullptr;
    const RES_DIR_ *d = (const RES_DIR_ *)(rv.root + off);
    uint32_t n = (uint32_t)d->NumberOfNamedEntries + (uint32_t)d->NumberOfIdEntries;
    size_t need = 0;
    if (__builtin_mul_overflow((size_t)n, sizeof(RES_ENTRY_), &need) || need > rv.lim - off - sizeof(RES_DIR_))
        return nullptr;
    if (need && !tt_probe_read_range(rv.root + off + sizeof(RES_DIR_), need, &pst)) return nullptr;
    *count_out = n;
    return d;
}

const WORD *res_name_at(const ResView &rv, uint32_t name_field)
{
    uint32_t off = name_field & 0x7FFFFFFFu;
    if (off > rv.lim || rv.lim - off < 2) return nullptr;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(rv.root + off, 2, &pst)) return nullptr;
    const WORD *s = (const WORD *)(rv.root + off);
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)s[0], (size_t)2, &bytes) || bytes > rv.lim - off - 2)
        return nullptr;
    if (bytes && !tt_probe_read_range(rv.root + off + 2, bytes, &pst)) return nullptr;
    return s;
}

bool res_id_matches(const ResView &rv, const RES_ENTRY_ &e, ULONG_PTR target, bool *faulted)
{
    if ((target >> 16) != 0) {
        if (!(e.Name & 0x80000000u)) return false;
        const WCHAR *w = (const WCHAR *)target;
        size_t len = 0;
        if (!tt_safe_wcsnlen(w, 32768, &len)) { *faulted = true; return false; }
        const WORD *s = res_name_at(rv, e.Name);
        if (!s || s[0] != len) return false;
        for (size_t i = 0; i < len; i++) {
            uint16_t ch = 0;
            if (!tt_peek_u16(w + i, &ch)) { *faulted = true; return false; }
            if (tt_upcase16(s[1 + i]) != tt_upcase16(ch)) return false;
        }
        return true;
    }
    return !(e.Name & 0x80000000u) && (e.Name & 0xFFFFu) == (target & 0xFFFFu);
}

NTSTATUS res_find_ex(const ResView &rv, const ULONG_PTR *path, ULONG level, bool want_dir, bool exact_lang, void **out)
{
    if (level > 3 || (want_dir && level == 3)) return ST_INVALID_PARAMETER;
    if (level == 0) { *out = (void *)rv.root; return ST_SUCCESS; }
    uint32_t cur_off = 0;
    for (ULONG depth = 0; depth < level; depth++) {
        uint32_t n = 0;
        const RES_DIR_ *d = res_dir_at(rv, cur_off, &n);
        if (!d) return depth == 0 ? ST_RESOURCE_TYPE_NOT_FOUND : depth == 1 ? ST_RESOURCE_NAME_NOT_FOUND : ST_RESOURCE_LANG_NOT_FOUND;
        const RES_ENTRY_ *ents = (const RES_ENTRY_ *)(d + 1);
        const RES_ENTRY_ *hit = nullptr;
        if (depth < 2) {
            bool faulted = false;
            for (uint32_t i = 0; i < n; i++) {
                if (res_id_matches(rv, ents[i], path[depth], &faulted)) { hit = &ents[i]; break; }
                if (faulted) return ST_ACCESS_VIOLATION;
            }
            if (!hit || !(hit->OffsetToData & 0x80000000u))
                return depth == 0 ? ST_RESOURCE_TYPE_NOT_FOUND : ST_RESOURCE_NAME_NOT_FOUND;
            cur_off = hit->OffsetToData & 0x7FFFFFFFu;
            uint32_t dummy = 0;
            if (!res_dir_at(rv, cur_off, &dummy))
                return depth == 0 ? ST_RESOURCE_TYPE_NOT_FOUND : ST_RESOURCE_NAME_NOT_FOUND;
        } else {
            if (!n) return ST_RESOURCE_LANG_NOT_FOUND;
            WORD lang = (WORD)(path[2] & 0xFFFFu);
            if (exact_lang) {
                for (uint32_t i = 0; i < n && !hit; i++)
                    if (!(ents[i].Name & 0x80000000u) && (WORD)ents[i].Name == lang) hit = &ents[i];
            } else hit = tt::res_pick_language(ents, n, lang);
            if (!hit) return ST_RESOURCE_LANG_NOT_FOUND;
            if (hit->OffsetToData & 0x80000000u) return ST_RESOURCE_DATA_NOT_FOUND;
            if (hit->OffsetToData > rv.lim || rv.lim - hit->OffsetToData < sizeof(RES_DATA_)) return ST_RESOURCE_DATA_NOT_FOUND;
            NTSTATUS dpst = 0;
            if (!tt_probe_read_range(rv.root + hit->OffsetToData, sizeof(RES_DATA_), &dpst)) return ST_RESOURCE_DATA_NOT_FOUND;
            const RES_DATA_ *de = (const RES_DATA_ *)(rv.root + hit->OffsetToData);
            if (de->OffsetToData > rv.img_size || de->Size > rv.img_size - de->OffsetToData) return ST_RESOURCE_DATA_NOT_FOUND;
            *out = (void *)de;
            return ST_SUCCESS;
        }
    }
    *out = (void *)(rv.root + cur_off);
    return ST_SUCCESS;
}

void res_enum_walk(const ResView &rv, uint32_t dir_off, ULONG depth, const ULONG_PTR *filter, ULONG filter_len,
                   ULONG_PTR cur_path[3], std::vector<LDR_ENUM_RESOURCE_ENTRY_> &out, bool *faulted)
{
    if (out.size() >= 65536) return;
    uint32_t n = 0;
    const RES_DIR_ *d = res_dir_at(rv, dir_off, &n);
    if (!d) return;
    const RES_ENTRY_ *ents = (const RES_ENTRY_ *)(d + 1);
    for (uint32_t i = 0; i < n && out.size() < 65536; i++) {
        const RES_ENTRY_ &e = ents[i];
        if (depth < filter_len) {
            if (!res_id_matches(rv, e, filter[depth], faulted)) {
                if (*faulted) return;
                continue;
            }
        }
        ULONG_PTR id_val = 0;
        if (e.Name & 0x80000000u) {
            const WORD *s = res_name_at(rv, e.Name);
            if (!s) continue;
            id_val = (ULONG_PTR)s;
        } else {
            id_val = (ULONG_PTR)(e.Name & 0xFFFFu);
        }
        cur_path[depth] = id_val;
        if (depth < 2) {
            if (!(e.OffsetToData & 0x80000000u)) continue;
            res_enum_walk(rv, e.OffsetToData & 0x7FFFFFFFu, depth + 1, filter, filter_len, cur_path, out, faulted);
            if (*faulted) return;
        } else {
            if (e.OffsetToData & 0x80000000u) continue;
            if (e.OffsetToData > rv.lim || rv.lim - e.OffsetToData < sizeof(RES_DATA_)) continue;
            NTSTATUS dpst = 0;
            if (!tt_probe_read_range(rv.root + e.OffsetToData, sizeof(RES_DATA_), &dpst)) continue;
            const RES_DATA_ *de = (const RES_DATA_ *)(rv.root + e.OffsetToData);
            if (de->OffsetToData > rv.img_size || de->Size > rv.img_size - de->OffsetToData) continue;
            LDR_ENUM_RESOURCE_ENTRY_ rec = {};
            rec.Path[0].NameOrId = cur_path[0];
            rec.Path[1].NameOrId = cur_path[1];
            rec.Path[2].NameOrId = cur_path[2];
            rec.Data = (void *)(rv.base + de->OffsetToData);
            rec.Size = de->Size;
            rec.Reserved = 0;
            out.push_back(rec);
        }
    }
}

} // namespace

static WINAPI NTSTATUS tt_LdrFindResourceEx_U(ULONG flags, HMODULE h, const ULONG_PTR *path, ULONG level, void **entry)
{
    NTSTATUS pst = 0;
    if (!entry) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(entry, sizeof(void *), &pst)) return pst;
    if (!h) return ST_RESOURCE_DATA_NOT_FOUND;
    bool want_dir = (flags & 0x00000002u) != 0;
    bool exact_lang = (flags & 0x00000004u) != 0;
    if (level > 3 || (want_dir && level == 3)) return ST_INVALID_PARAMETER;
    ULONG_PTR local_path[3] = {};
    if (level > 0) {
        if (!path || !tt_probe_read_range(path, (size_t)level * sizeof(ULONG_PTR), &pst))
            return path ? pst : ST_ACCESS_VIOLATION;
        memcpy(local_path, path, (size_t)level * sizeof(ULONG_PTR));
    }
    const uint8_t *base = nullptr;
    size_t img_size = 0;
    if (!resolve_module_image(h, &base, &img_size)) return ST_RESOURCE_DATA_NOT_FOUND;
    ResView rv;
    if (!res_view_from_base(base, img_size, &rv)) return ST_RESOURCE_DATA_NOT_FOUND;
    void *found = nullptr;
    NTSTATUS st = res_find_ex(rv, local_path, level, want_dir, exact_lang, &found);
    if (!st) *entry = found;
    return st;
}

static WINAPI NTSTATUS tt_LdrEnumResources(HMODULE h, const ULONG_PTR *path, ULONG level, ULONG *count, LDR_ENUM_RESOURCE_ENTRY_ *entries)
{
    NTSTATUS pst = 0;
    if (!count) return ST_ACCESS_VIOLATION;
    ULONG in_cap = 0;
    if (!tt_probe_read_val(count, &in_cap, &pst) || !tt_probe_write_range(count, sizeof(ULONG), &pst)) return pst;
    if (level > 3) return ST_INVALID_PARAMETER;
    ULONG_PTR local_path[3] = {};
    if (level > 0) {
        if (!path || !tt_probe_read_range(path, (size_t)level * sizeof(ULONG_PTR), &pst))
            return path ? pst : ST_ACCESS_VIOLATION;
        memcpy(local_path, path, (size_t)level * sizeof(ULONG_PTR));
    }
    if (!h) return ST_RESOURCE_DATA_NOT_FOUND;
    const uint8_t *base = nullptr;
    size_t img_size = 0;
    if (!resolve_module_image(h, &base, &img_size)) return ST_RESOURCE_DATA_NOT_FOUND;
    ResView rv;
    if (!res_view_from_base(base, img_size, &rv)) return ST_RESOURCE_DATA_NOT_FOUND;

    std::vector<LDR_ENUM_RESOURCE_ENTRY_> collected;
    ULONG_PTR cur_path[3] = {};
    bool faulted = false;
    res_enum_walk(rv, 0, 0, local_path, level, cur_path, collected, &faulted);
    if (faulted) return ST_ACCESS_VIOLATION;

    ULONG total = (ULONG)collected.size();
    *count = total;
    if (!entries) {
        if (in_cap > 0) return ST_ACCESS_VIOLATION;
        return total ? ST_INFO_LENGTH_MISMATCH : ST_SUCCESS;
    }
    ULONG to_copy = in_cap < total ? in_cap : total;
    if (to_copy) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)to_copy, sizeof(LDR_ENUM_RESOURCE_ENTRY_), &bytes))
            return ST_INVALID_PARAMETER;
        if (!tt_probe_write_range(entries, bytes, &pst)) return pst;
        memcpy(entries, collected.data(), bytes);
    }
    return in_cap < total ? ST_INFO_LENGTH_MISMATCH : ST_SUCCESS;
}

static bool is_self_process_handle(HANDLE h, NTSTATUS *err_out)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    LONG_PTR v = (LONG_PTR)h;
    if (v == -2 || v == -4 || v == -5 || v == -6) { *err_out = ST_OBJECT_TYPE_MISMATCH; return false; }
    tt::Ref r = tt::handle(h, 0);
    if (!r) { *err_out = ST_INVALID_HANDLE; return false; }
    if (r->type != TT_OBJ_PROCESS) { *err_out = ST_OBJECT_TYPE_MISMATCH; return false; }
    if (!tt_process_is_self(r.get())) { *err_out = ST_ACCESS_DENIED; return false; }
    return true;
}

static pthread_mutex_t g_oop_img_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_oop_img_bufs;

static WINAPI NTSTATUS tt_LdrCreateOutOfProcessImage(ULONG flags, HANDLE process, uint64_t dll_handle, LDR_OUT_OF_PROCESS_IMAGE_ *image)
{
    NTSTATUS pst = 0;
    if (!image) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(image, sizeof(LDR_OUT_OF_PROCESS_IMAGE_), &pst)) return pst;
    if (flags & ~0x3u) return ST_INVALID_PARAMETER;
    if (!dll_handle) return ST_INVALID_PARAMETER;
#if !TT_64
    if ((dll_handle >> 32) != 0) return ST_INVALID_PARAMETER;
#endif
    NTSTATUS proc_err = ST_SUCCESS;
    if (!is_self_process_handle(process, &proc_err)) return proc_err;

    HMODULE hmod = (HMODULE)(uintptr_t)dll_handle;
    const uint8_t *base = nullptr;
    size_t img_size = 0;
    if (!resolve_module_image(hmod, &base, &img_size)) return ST_INVALID_IMAGE_FORMAT;
    tt_pe_view pe{};
    if (!parse_pe_buffer(base, img_size, &pe, true)) return ST_INVALID_IMAGE_FORMAT;
    size_t hdr_sz = pe.size_of_headers ? (size_t)pe.size_of_headers : (pe.sections_off + (size_t)pe.num_sections * 40);
    if (hdr_sz > img_size) hdr_sz = img_size;
    if (hdr_sz > 1024u * 1024u) hdr_sz = 1024u * 1024u;
    if (!tt_probe_read_range(base, hdr_sz, &pst)) return ST_INVALID_IMAGE_FORMAT;
    uint8_t *copy = (uint8_t *)malloc(hdr_sz);
    if (!copy) return ST_NO_MEMORY;
    memcpy(copy, base, hdr_sz);
    { tt::ScopedLock l(g_oop_img_lock); g_oop_img_bufs.insert(copy); }

    memset(image, 0, sizeof(*image));
    image->HeadersBuffer.Buffer = copy;
    image->HeadersBuffer.Size = hdr_sz;
    image->HeadersBuffer.ReservedForAllocatedSize = hdr_sz;
    image->ProcessHandle = process;
    image->DllHandle = dll_handle;
    image->Flags = flags;
    return ST_SUCCESS;
}

static WINAPI void tt_LdrDestroyOutOfProcessImage(LDR_OUT_OF_PROCESS_IMAGE_ *image)
{
    NTSTATUS pst = 0;
    if (!image || !tt_probe_write_range(image, sizeof(LDR_OUT_OF_PROCESS_IMAGE_), &pst)) return;
    void *buf = image->HeadersBuffer.Buffer;
    if (buf && buf != image->HeadersBuffer.StaticBuffer) {
        bool owned = false;
        { tt::ScopedLock l(g_oop_img_lock); owned = (g_oop_img_bufs.erase(buf) != 0); }
        if (owned) free(buf);
    }
    memset(image, 0, sizeof(*image));
}

static WINAPI NTSTATUS tt_LdrFindCreateProcessManifest(ULONG flags, LDR_OUT_OF_PROCESS_IMAGE_ *image,
                                                       const ULONG_PTR *path, ULONG level, RES_DATA_ *out_entry)
{
    NTSTATUS pst = 0;
    if (flags & ~0x3u) return ST_INVALID_PARAMETER;
    if (!image || !out_entry) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(image, sizeof(*image), &pst)) return pst;
    if (!tt_probe_write_range(out_entry, sizeof(*out_entry), &pst)) return pst;
    if (!image->DllHandle) return ST_INVALID_PARAMETER;
#if !TT_64
    if ((image->DllHandle >> 32) != 0) return ST_INVALID_PARAMETER;
#endif

    ULONG_PTR local_path[3] = { 24 /* RT_MANIFEST */, 1 /* CREATEPROCESS_MANIFEST_RESOURCE_ID */, 0 };
    ULONG eff_level = level;
    if (level > 3) return ST_INVALID_PARAMETER;
    if (level > 0) {
        if (!path || !tt_probe_read_range(path, (size_t)level * sizeof(ULONG_PTR), &pst))
            return path ? pst : ST_INVALID_PARAMETER;
        memcpy(local_path, path, (size_t)level * sizeof(ULONG_PTR));
    }
    if (eff_level < 3) eff_level = 3;

    const uint8_t *base = nullptr;
    size_t img_size = 0;
    if (!resolve_module_image((HMODULE)(uintptr_t)image->DllHandle, &base, &img_size))
        return ST_RESOURCE_DATA_NOT_FOUND;
    ResView rv;
    if (!res_view_from_base(base, img_size, &rv)) return ST_RESOURCE_DATA_NOT_FOUND;
    void *found = nullptr;
    NTSTATUS st = res_find_ex(rv, local_path, eff_level, false, false, &found);
    if (st) return st;
    memcpy(out_entry, found, sizeof(*out_entry));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrAccessOutOfProcessResource(ULONG flags, LDR_OUT_OF_PROCESS_IMAGE_ *image,
                                                        const RES_DATA_ *entry, uint64_t *out_addr, ULONG *out_size)
{
    NTSTATUS pst = 0;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!image || !entry) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(image, sizeof(*image), &pst)) return pst;
    if (!tt_probe_read_range(entry, sizeof(*entry), &pst)) return pst;
    if (out_addr && !tt_probe_write_range(out_addr, sizeof(uint64_t), &pst)) return pst;
    if (out_size && !tt_probe_write_range(out_size, sizeof(ULONG), &pst)) return pst;
    if (!image->DllHandle) return ST_INVALID_PARAMETER;
#if !TT_64
    if ((image->DllHandle >> 32) != 0) return ST_INVALID_PARAMETER;
#endif

    const uint8_t *base = nullptr;
    size_t img_size = 0;
    if (!resolve_module_image((HMODULE)(uintptr_t)image->DllHandle, &base, &img_size))
        return ST_RESOURCE_DATA_NOT_FOUND;
    if (entry->OffsetToData > img_size || entry->Size > img_size - entry->OffsetToData)
        return ST_RESOURCE_DATA_NOT_FOUND;
    if (out_addr) *out_addr = (uint64_t)(uintptr_t)(base + entry->OffsetToData);
    if (out_size) *out_size = entry->Size;
    return ST_SUCCESS;
}

/* ================================================================== alternate resource modules (MUI) */

namespace {

struct AltResEntry {
    HMODULE alt_mod;
    const uint8_t *base;
    SIZE_T size;
    bool raw_file;
    USHORT lang_id;
    ULONG flags;
};

struct AltResModState {
    std::unordered_map<USHORT, AltResEntry> loaded;   /* lang_id (0 = auto/preferred) -> loaded satellite */
    std::unordered_set<USHORT> missed;                /* primary lang (or 0 for auto) already probed & missing */
};

pthread_mutex_t g_alt_res_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HMODULE, AltResModState> g_alt_res_map;

extern "C" bool tt_res_mui_config(HMODULE h, WCHAR *fallback_buf, size_t fallback_cap);   /* loader_api.cpp */

void free_alt_mod(HMODULE alt)
{
    if (!alt) return;
    KeepLastError keep;
    API(fl, "kernel32", FreeLibrary, BOOL (WINAPI *FreeLibrary_t)(HMODULE));
    if (fl) fl(alt);
}

std::u16string langid_to_folder(USHORT lid)
{
    if (const tt_nls_locale *loc = tt_nls_from_lcid(lid)) {
        const WCHAR *nm = tt_nls_name(loc);
        if (nm && nm[0]) return std::u16string((const char16_t *)nm);
    }
    return {};
}

HMODULE try_load_mui_candidates(HMODULE h, USHORT lang_id, ULONG flags, bool require_mui_res,
                                const uint8_t **out_img_base, SIZE_T *out_img_size, bool *out_raw)
{
    std::u16string mod_path;
    tt::with_module_by_addr(h, [h, &mod_path](tt_module *m) {
        if (m && m->base == (uint8_t *)h && !(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) && m->win_path)
            mod_path.assign((const char16_t *)m->win_path);
    });
    if (mod_path.empty()) return nullptr;

    size_t slash = mod_path.find_last_of(u"\\/");
    std::u16string dir = (slash == std::u16string::npos) ? std::u16string() : mod_path.substr(0, slash + 1);
    std::u16string fname = (slash == std::u16string::npos) ? mod_path : mod_path.substr(slash + 1);
    bool mun_mode = (flags & 0x01000000u) != 0; /* LDR_LOAD_ALT_RESOURCE_MUN_MODE */
    std::vector<std::u16string> candidates;
    auto push_unique = [&](const std::u16string &cand) {
        for (const auto &c : candidates) if (c == cand) return;
        candidates.push_back(cand);
    };
    if (mun_mode) {
        push_unique(dir + fname + u".mun");
    } else if (lang_id & 0x3FFu) {
        std::u16string folder = langid_to_folder(lang_id);
        if (!folder.empty()) push_unique(dir + folder + u"\\" + fname + u".mui");
    } else {
        const WORD *ui = nullptr;
        int k = tt_ui_languages(&ui);
        for (int i = 0; i < k; i++) {
            std::u16string folder = langid_to_folder(ui[i]);
            if (!folder.empty()) push_unique(dir + folder + u"\\" + fname + u".mui");
        }
        WCHAR fb[64] = {};
        if (tt_res_mui_config(h, fb, 64) && fb[0])
            push_unique(dir + std::u16string((const char16_t *)fb) + u"\\" + fname + u".mui");
        push_unique(dir + u"en-US\\" + fname + u".mui");
        if (!require_mui_res) push_unique(dir + fname + u".mui");
    }

    KeepLastError keep;
    API(lle, "kernel32", LoadLibraryExW, HMODULE (WINAPI *LoadLibraryExW_t)(const WCHAR *, HANDLE, DWORD));
    if (!lle) return nullptr;

    for (const auto &cand : candidates) {
        HMODULE alt = lle((const WCHAR *)cand.c_str(), nullptr, 0x00000022u /* LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE */);
        if (!alt) continue;
        if (require_mui_res && !tt_res_mui_config(alt, nullptr, 0)) {
            free_alt_mod(alt);
            continue;
        }
        const uint8_t *b = nullptr;
        size_t sz = 0;
        resolve_module_image(alt, &b, &sz);
        if (out_img_base) *out_img_base = b;
        if (out_img_size) *out_img_size = sz;
        if (out_raw) *out_raw = (((uintptr_t)alt & 3u) == 1u);
        return alt;
    }
    return nullptr;
}

bool is_live_alt_res_owner(HMODULE h)
{
    if (!h || ((uintptr_t)h & 3u)) return false;
    return tt::with_module_by_addr(h, [h](tt_module *m) {
        return m && m->base == (uint8_t *)h && !m->unloading &&
               !(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0);
    });
}

} // namespace

void tt_cursoricon_module_gone(HMODULE m);   /* cursoricon.cpp */
/* what is kept by module address ends with the module (every module and data file comes through here before it is unmapped) */
extern "C" void tt_alt_res_unload(HMODULE h)
{
    if (!h) return;
    tt_cursoricon_module_gone(h);
    std::vector<HMODULE> to_free;
    {
        tt::ScopedLock l(g_alt_res_lock);
        auto it = g_alt_res_map.find(h);
        if (it != g_alt_res_map.end()) {
            for (const auto &kv : it->second.loaded) to_free.push_back(kv.second.alt_mod);
            g_alt_res_map.erase(it);
        }
    }
    for (HMODULE alt : to_free) free_alt_mod(alt);
}

/* NLS2-2 (Win11 26100 RUN23 GI 4): resolve MUI satellite for resource lookup on a module with a MUI config.
 * Returns true with *out_alt on hit; false with *out_err = 15100 (first miss) or 15105 (cached miss). */
extern "C" bool tt_alt_res_resolve(HMODULE h, WORD lang_id, HMODULE *out_alt, DWORD *out_err)
{
    if (out_alt) *out_alt = nullptr;
    if (out_err) *out_err = 0;
    if (!h) return false;
    USHORT key = (lang_id & 0x3FFu) ? lang_id : 0u;
    USHORT miss_key = (lang_id & 0x3FFu) ? (USHORT)(lang_id & 0x3FFu) : 0u;
    {
        tt::ScopedLock l(g_alt_res_lock);
        auto it = g_alt_res_map.find(h);
        if (it != g_alt_res_map.end()) {
            auto lit = it->second.loaded.find(key);
            if (lit != it->second.loaded.end()) {
                if (out_alt) *out_alt = lit->second.alt_mod;
                return true;
            }
            if (it->second.missed.count(miss_key)) {
                if (out_err) *out_err = 15105u /* ERROR_MUI_FILE_NOT_LOADED */;
                return false;
            }
        }
    }
    const uint8_t *b = nullptr;
    SIZE_T sz = 0;
    bool raw = false;
    HMODULE alt = try_load_mui_candidates(h, key, 0, true, &b, &sz, &raw);
    if (!alt) {
        bool already_missed = false;
        {
            tt::ScopedLock l(g_alt_res_lock);
            if (is_live_alt_res_owner(h)) {
                auto &st = g_alt_res_map[h];
                already_missed = !st.missed.insert(miss_key).second;
            }
        }
        if (out_err) *out_err = already_missed ? 15105u : 15100u /* ERROR_MUI_FILE_NOT_FOUND */;
        return false;
    }
    HMODULE dup = nullptr;
    HMODULE res_mod = nullptr;
    {
        tt::ScopedLock l(g_alt_res_lock);
        if (!is_live_alt_res_owner(h)) {
            dup = alt;
        } else {
            auto &st = g_alt_res_map[h];
            auto lit = st.loaded.find(key);
            if (lit != st.loaded.end()) {
                dup = alt;
                res_mod = lit->second.alt_mod;
            } else {
                st.loaded[key] = { alt, b, sz, raw, key, 0 };
                res_mod = alt;
            }
        }
    }
    if (dup) free_alt_mod(dup);
    if (!res_mod) {
        if (out_err) *out_err = 15100u /* ERROR_MUI_FILE_NOT_FOUND */;
        return false;
    }
    if (out_alt) *out_alt = res_mod;
    return true;
}

/* NLS2-2: check if a resource data entry pointer `res` belongs to one of `h`'s loaded MUI satellites. */
extern "C" bool tt_alt_res_find_entry(HMODULE h, const void *res, uint8_t **out_base, size_t *out_size, bool *out_raw)
{
    if (!h || !res) return false;
    uintptr_t p = (uintptr_t)res;
    tt::ScopedLock l(g_alt_res_lock);
    auto it = g_alt_res_map.find(h);
    if (it == g_alt_res_map.end()) return false;
    for (const auto &kv : it->second.loaded) {
        uintptr_t lo = (uintptr_t)kv.second.base;
        if (lo && kv.second.size && p >= lo && p - lo < kv.second.size) {
            if (out_base) *out_base = (uint8_t *)kv.second.base;
            if (out_size) *out_size = kv.second.size;
            if (out_raw) *out_raw = kv.second.raw_file;
            return true;
        }
    }
    return false;
}

static WINAPI NTSTATUS tt_LdrLoadAlternateResourceModuleEx(HMODULE h, USHORT lang_id, void **out_base, SIZE_T *out_size, ULONG flags)
{
    NTSTATUS pst = 0;
    if (!h) return ST_INVALID_PARAMETER;
    if (!out_base) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out_base, sizeof(void *), &pst)) return pst;
    if (out_size && !tt_probe_write_range(out_size, sizeof(SIZE_T), &pst)) return pst;
    *out_base = nullptr;
    if (out_size) *out_size = 0;

    USHORT key = (lang_id & 0x3FFu) ? lang_id : 0u;
    /* Check cache first */
    {
        void *hit_base = nullptr;
        SIZE_T hit_size = 0;
        bool hit = false;
        {
            tt::ScopedLock l(g_alt_res_lock);
            auto it = g_alt_res_map.find(h);
            if (it != g_alt_res_map.end()) {
                auto lit = it->second.loaded.find(key);
                if (lit == it->second.loaded.end() && key == 0 && !it->second.loaded.empty())
                    lit = it->second.loaded.begin();
                if (lit != it->second.loaded.end()) {
                    hit_base = (void *)lit->second.alt_mod;
                    hit_size = lit->second.size;
                    hit = true;
                }
            }
        }
        if (hit) {
            *out_base = hit_base;
            if (out_size) *out_size = hit_size;
            return ST_SUCCESS;
        }
    }

    const uint8_t *b = nullptr;
    SIZE_T sz = 0;
    bool raw = false;
    HMODULE alt = try_load_mui_candidates(h, key, flags, false, &b, &sz, &raw);
    if (!alt) return ST_MUI_FILE_NOT_FOUND;

    HMODULE duplicate_to_free = nullptr;
    void *res_base = nullptr;
    SIZE_T res_size = 0;
    {
        tt::ScopedLock l(g_alt_res_lock);
        if (!is_live_alt_res_owner(h)) {
            duplicate_to_free = alt;
        } else {
            auto &st = g_alt_res_map[h];
            auto lit = st.loaded.find(key);
            if (lit != st.loaded.end()) {
                duplicate_to_free = alt;
                res_base = (void *)lit->second.alt_mod;
                res_size = lit->second.size;
            } else {
                st.loaded[key] = { alt, b, sz, raw, key, flags };
                res_base = (void *)alt;
                res_size = sz;
            }
        }
    }
    if (duplicate_to_free) free_alt_mod(duplicate_to_free);
    if (!res_base) return ST_MUI_FILE_NOT_FOUND;
    *out_base = res_base;
    if (out_size) *out_size = res_size;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrLoadAlternateResourceModule(HMODULE h, void **out_base, SIZE_T *out_size, ULONG flags)
{
    return tt_LdrLoadAlternateResourceModuleEx(h, 0, out_base, out_size, flags);
}

static WINAPI BOOLEAN tt_LdrUnloadAlternateResourceModuleEx(HMODULE h, ULONG flags)
{
    (void)flags;
    if (!h) return FALSE;
    std::vector<HMODULE> to_free;
    {
        tt::ScopedLock l(g_alt_res_lock);
        auto it = g_alt_res_map.find(h);
        if (it == g_alt_res_map.end() || it->second.loaded.empty()) return FALSE;
        for (const auto &kv : it->second.loaded) to_free.push_back(kv.second.alt_mod);
        g_alt_res_map.erase(it);
    }
    for (HMODULE m : to_free) free_alt_mod(m);
    return TRUE;
}

static WINAPI BOOLEAN tt_LdrUnloadAlternateResourceModule(HMODULE h)
{
    return tt_LdrUnloadAlternateResourceModuleEx(h, 0);
}

static WINAPI BOOLEAN tt_LdrFlushAlternateResourceModules(void)
{
    std::vector<HMODULE> mods;
    {
        tt::ScopedLock l(g_alt_res_lock);
        for (const auto &kv : g_alt_res_map)
            for (const auto &skv : kv.second.loaded) mods.push_back(skv.second.alt_mod);
        g_alt_res_map.clear();
    }
    for (HMODULE m : mods) free_alt_mod(m);
    return TRUE;
}

/* ================================================================== shim, hotpatch, callbacks & SxS redirection */

namespace {

pthread_mutex_t g_ldr_cb_lock = PTHREAD_MUTEX_INITIALIZER;
void *g_shim_engine_base = nullptr;
void *g_appcompat_redir_cb = nullptr;
void *g_appcompat_redir_ctx = nullptr;
void *g_manifest_prober = nullptr;
void *g_manifest_create_lang = nullptr;
void *g_manifest_release_actctx = nullptr;

NTSTATUS write_or_alloc_ustr(const std::u16string &src, UNICODE_STRING *dst)
{
    if (src.size() > 0x7FFEu) return ST_BUFFER_OVERFLOW;
    USHORT need_bytes = (USHORT)(src.size() * 2);
    USHORT need_total = (USHORT)((src.size() + 1) * 2);
    if (dst->Buffer) {
        NTSTATUS pst = 0;
        if (dst->MaximumLength < need_total) {
            dst->Length = need_bytes;
            return ST_BUFFER_TOO_SMALL;
        }
        if (!tt_probe_write_range(dst->Buffer, need_total, &pst)) return pst;
        if (need_bytes) memcpy(dst->Buffer, src.data(), need_bytes);
        dst->Buffer[src.size()] = 0;
        dst->Length = need_bytes;
        return ST_SUCCESS;
    }
    KeepLastError keep;
    API(gph, "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
    API(halloc, "ntdll", RtlAllocateHeap, void *(WINAPI *RtlAllocateHeap_t)(HANDLE, ULONG, SIZE_T));
    if (!gph || !halloc) return ST_NO_MEMORY;
    WCHAR *buf = (WCHAR *)halloc(gph(), 0, need_total);
    if (!buf) return ST_NO_MEMORY;
    if (need_bytes) memcpy(buf, src.data(), need_bytes);
    buf[src.size()] = 0;
    dst->Buffer = buf;
    dst->Length = need_bytes;
    dst->MaximumLength = need_total;
    return ST_SUCCESS;
}

} // namespace

static WINAPI NTSTATUS tt_LdrHotPatchRoutine(void *hotpatch_info)
{
    NTSTATUS pst = 0;
    if (!hotpatch_info) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(hotpatch_info, sizeof(ULONG), &pst)) return pst;
    TT_TRACE("LdrHotPatchRoutine(%p) -> STATUS_NOT_SUPPORTED\n", hotpatch_info);
    return ST_NOT_SUPPORTED;
}

static WINAPI BOOLEAN tt_LdrInitShimEngineDynamic(void *base_address)
{
    if (!base_address) return FALSE;
    bool valid = tt::with_module_by_addr(base_address, [base_address](tt_module *m) {
        return m && m->base == (uint8_t *)base_address && !(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0);
    });
    if (!valid) return FALSE;
    __atomic_store_n(&g_shim_engine_base, base_address, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI NTSTATUS tt_LdrSetAppCompatDllRedirectionCallback(ULONG flags, void *callback, void *callback_data)
{
    if (flags != 0) return ST_INVALID_PARAMETER;
    tt::ScopedLock l(g_ldr_cb_lock);
    g_appcompat_redir_cb = callback;
    g_appcompat_redir_ctx = callback_data;
    return ST_SUCCESS;
}

static WINAPI void tt_LdrSetDllManifestProber(void *prober, void *create_actctx_lang, void *release_actctx)
{
    tt::ScopedLock l(g_ldr_cb_lock);
    g_manifest_prober = prober;
    g_manifest_create_lang = create_actctx_lang;
    g_manifest_release_actctx = release_actctx;
}

static WINAPI BOOLEAN tt_RtlIsThreadWithinLoaderCallout(void)
{
    return tt_loader_lock_held() ? TRUE : FALSE;
}

static WINAPI NTSTATUS tt_RtlComputePrivatizedDllName_U(const UNICODE_STRING *dll_name, UNICODE_STRING *real_name, UNICODE_STRING *local_name)
{
    NTSTATUS pst = 0;
    if (!dll_name || !real_name || !local_name) return ST_INVALID_PARAMETER;
    std::u16string in_name;
    if (!tt_probe_unicode_string(dll_name, in_name, &pst)) return pst;
    if (!tt_probe_write_range(real_name, sizeof(*real_name), &pst)) return pst;
    if (!tt_probe_write_range(local_name, sizeof(*local_name), &pst)) return pst;

    /* Extract base DLL name */
    size_t slash = in_name.find_last_of(u"\\/");
    std::u16string base_dll = (slash == std::u16string::npos) ? in_name : in_name.substr(slash + 1);
    if (base_dll.empty()) return ST_INVALID_PARAMETER;

    std::u16string exe_path, exe_dir;
    {
        tt::ScopedLock l(tt_loader_lock);
        if (tt_main_module && tt_main_module->win_path) {
            exe_path.assign((const char16_t *)tt_main_module->win_path);
            exe_dir = dir_of_wpath(tt_main_module->win_path);
        }
    }
    std::u16string real_str = exe_dir.empty() ? base_dll : (exe_dir.back() == u'\\' ? exe_dir + base_dll : exe_dir + u"\\" + base_dll);
    std::u16string local_str = exe_path.empty() ? (u".Local\\" + base_dll) : (exe_path + u".Local\\" + base_dll);

    bool allocated_real = (real_name->Buffer == nullptr);
    NTSTATUS st = write_or_alloc_ustr(real_str, real_name);
    if (st) return st;
    st = write_or_alloc_ustr(local_str, local_name);
    if (st) {
        if (allocated_real && real_name->Buffer) {
            KeepLastError keep;
            API(gph, "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
            API(hfree, "ntdll", RtlFreeHeap, BOOLEAN (WINAPI *RtlFreeHeap_t)(HANDLE, ULONG, void *));
            if (gph && hfree) hfree(gph(), 0, real_name->Buffer);
            real_name->Buffer = nullptr;
            real_name->Length = 0;
            real_name->MaximumLength = 0;
        }
        return st;
    }
    return ST_SUCCESS;
}

extern "C" bool tt_sxs_find_dll(tt_module *importer, const char *name, char *out, size_t outsz, bool *missing);

static WINAPI NTSTATUS tt_RtlDosApplyFileIsolationRedirection_Ustr(
    ULONG flags, const UNICODE_STRING *original_name, const UNICODE_STRING *extension,
    UNICODE_STRING *static_str, UNICODE_STRING *dynamic_str, UNICODE_STRING **new_name,
    ULONG *new_flags, SIZE_T *file_name_size, SIZE_T *required_length)
{
    NTSTATUS pst = 0;
    if (flags & ~0x7u) return ST_INVALID_PARAMETER;
    if (!original_name) return ST_INVALID_PARAMETER;
    std::u16string orig;
    if (!tt_probe_unicode_string(original_name, orig, &pst)) return pst;
    std::u16string ext;
    if (extension) {
        if (!tt_probe_unicode_string(extension, ext, &pst)) return pst;
    }
    if (static_str && !tt_probe_write_range(static_str, sizeof(*static_str), &pst)) return pst;
    if (dynamic_str && !tt_probe_write_range(dynamic_str, sizeof(*dynamic_str), &pst)) return pst;
    if (new_name && !tt_probe_write_range(new_name, sizeof(*new_name), &pst)) return pst;
    if (new_flags && !tt_probe_write_range(new_flags, sizeof(ULONG), &pst)) return pst;
    if (file_name_size && !tt_probe_write_range(file_name_size, sizeof(SIZE_T), &pst)) return pst;
    if (required_length && !tt_probe_write_range(required_length, sizeof(SIZE_T), &pst)) return pst;
    if (orig.empty()) return ST_INVALID_PARAMETER;

    /* Append extension if original_name has no dot after the last path separator */
    std::u16string query = orig;
    if (!ext.empty()) {
        size_t slash = query.find_last_of(u"\\/");
        size_t dot = query.find_last_of(u'.');
        if (dot == std::u16string::npos || (slash != std::u16string::npos && dot < slash))
            query += ext;
    }

    /* Check .Local directory redirection first (if <exe>.Local\<basename> exists on disk) */
    std::u16string redirected;
    {
        size_t slash = query.find_last_of(u"\\/");
        std::u16string base_dll = (slash == std::u16string::npos) ? query : query.substr(slash + 1);
        std::u16string exe_path;
        {
            tt::ScopedLock l(tt_loader_lock);
            if (tt_main_module && tt_main_module->win_path) exe_path.assign((const char16_t *)tt_main_module->win_path);
        }
        if (!exe_path.empty() && !base_dll.empty()) {
            std::u16string cand = exe_path + u".Local\\" + base_dll;
            char *u = tt_w2u((const WCHAR *)cand.c_str(), -1);
            if (u) {
                char *unix_p = tt_win_to_unix(u);
                if (unix_p) {
                    struct stat st = {};
                    if (stat(unix_p, &st) == 0 && S_ISREG(st.st_mode)) redirected = cand;
                    free(unix_p);
                }
                free(u);
            }
        }
    }

    if (redirected.empty() && query.size() <= 0x7FFFu) {
        /* Probe active SxS activation context DLL redirection section (matches src/actctx.cpp KEYED_DATA) */
        struct KEYED_DATA_ASM_META_ {
            void *lpInformation;
            void *lpSectionBase;
            ULONG ulSectionLength;
            void *lpSectionGlobalDataBase;
            ULONG ulSectionGlobalDataLength;
        };
        struct ACTCTX_SECTION_KEYED_DATA_ {
            ULONG cbSize, ulDataFormatVersion;
            void *lpData; ULONG ulLength;
            void *lpSectionGlobalData; ULONG ulSectionGlobalDataLength;
            void *lpSectionBase; ULONG ulSectionTotalLength;
            HANDLE hActCtx; ULONG ulAssemblyRosterIndex;
            ULONG ulFlags;
            KEYED_DATA_ASM_META_ AssemblyMetadata;
        };
        static_assert(sizeof(KEYED_DATA_ASM_META_) == (TT_64 ? 40 : 20), "ACTCTX_SECTION_KEYED_DATA_ASSEMBLY_METADATA ABI");
        static_assert(sizeof(ACTCTX_SECTION_KEYED_DATA_) == (TT_64 ? 112 : 64), "ACTCTX_SECTION_KEYED_DATA ABI");
        {
            char *q8 = tt_w2u((const WCHAR *)query.c_str(), -1);
            char unix_out[4096];
            if (q8 && tt_sxs_find_dll(nullptr, q8, unix_out, sizeof unix_out, nullptr)) {
                std::string wp = tt_host_to_dos_path(unix_out);
                if (!wp.empty()) {
                    if (WCHAR *ww = tt_u2w(wp.c_str(), -1)) {
                        redirected.assign((const char16_t *)ww);
                        free(ww);
                    }
                }
            }
            free(q8);
            if (redirected.empty()) {
                UNICODE_STRING qs = {};
                qs.Length = qs.MaximumLength = (USHORT)(query.size() * 2);
                qs.Buffer = (WCHAR *)query.c_str();
                ACTCTX_SECTION_KEYED_DATA_ kd = {};
                kd.cbSize = sizeof(kd);
                if (tt_rtl_find_actctx_section_string_internal(0, nullptr, 2 /* ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION */, &qs, &kd) == ST_SUCCESS) {
                    redirected = query;
                }
            }
        }
    }

    if (redirected.empty()) return ST_SXS_KEY_NOT_FOUND;

    SIZE_T need_bytes = (redirected.size() + 1) * sizeof(WCHAR);
    if (required_length) *required_length = need_bytes;
    if (file_name_size) *file_name_size = redirected.size() * sizeof(WCHAR);

    UNICODE_STRING *chosen = nullptr;
    if (static_str && static_str->Buffer && static_str->MaximumLength >= need_bytes) {
        if (!tt_probe_write_range(static_str->Buffer, need_bytes, &pst)) return pst;
        memcpy(static_str->Buffer, redirected.data(), redirected.size() * 2);
        static_str->Buffer[redirected.size()] = 0;
        static_str->Length = (USHORT)(redirected.size() * 2);
        chosen = static_str;
    } else if (dynamic_str) {
        dynamic_str->Buffer = nullptr;
        dynamic_str->Length = 0;
        dynamic_str->MaximumLength = 0;
        NTSTATUS st = write_or_alloc_ustr(redirected, dynamic_str);
        if (st) return st;
        chosen = dynamic_str;
    } else {
        return ST_BUFFER_TOO_SMALL;
    }

    if (new_name) *new_name = chosen;
    if (new_flags) *new_flags = (chosen == dynamic_str) ? 1u /* RTL_DOS_APPLY_FILE_REDIRECTION_USTR_OUTFLAG_DYNAMIC_STRING_USED */ : 0u;
    return ST_SUCCESS;
}

/* ================================================================== Win11 / Server 2025 Ldr* / Ldrp* (37 exports) */

namespace {

struct LoadAsDataEntry {
    void *module = nullptr;
    std::u16string path;
    SIZE_T size = 0;
    HANDLE handle = nullptr;
    ULONG flags = 0;
};
pthread_mutex_t g_ladt_mu = PTHREAD_MUTEX_INITIALIZER;
std::vector<LoadAsDataEntry> g_ladt;

struct LDR_FAILURE_DATA_ {
    NTSTATUS Status;
    WCHAR DllName[32];
    WCHAR AdditionalInfo[32];
};
LDR_FAILURE_DATA_ g_ldr_failure_data = {};
ULONG g_implicit_path_options = 0;
ULONG g_mui_cache_type = 0;
std::u16string g_pkg_search_path;
pthread_mutex_t g_ldr_opt_mu = PTHREAD_MUTEX_INITIALIZER;

constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND_ = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_PROCEDURE_NOT_FOUND_   = (NTSTATUS)0xC000007A;

bool pe_get_image_info(HMODULE h, SIZE_T *img_size, void **res_dir, ULONG *res_size)
{
    if (img_size) *img_size = 0;
    if (res_dir) *res_dir = nullptr;
    if (res_size) *res_size = 0;
    uintptr_t raw = (uintptr_t)h & ~(uintptr_t)3u;
    if (!raw) return false;
    const uint8_t *base = (const uint8_t *)raw;
    const uint8_t *nt = tt_pe_probe_nt(base);
    if (!nt) return false;
    ULONG sz_img = 0;
    if (!tt_peek_u32(nt + 24u + 56u, &sz_img)) return false;
    if (img_size) *img_size = sz_img;
    uint32_t rva = 0, sz = 0;
    if (tt_pe_probe_dir(nt, 2u, &rva, &sz) && rva && sz && rva < sz_img) {
        if (res_dir) *res_dir = (void *)(base + rva);
        if (res_size) *res_size = sz;
    }
    return true;
}

} // namespace

static WINAPI NTSTATUS tt_LdrAddLoadAsDataTable(void *module, const WCHAR *file_path, SIZE_T size, HANDLE handle)
{
    ULONG flags = 0;
    NTSTATUS pst = 0;
    if (!module || !file_path) return ST_INVALID_PARAMETER;
    std::u16string path;
    for (size_t i = 0; i < 32768; i++) {
        WCHAR c = 0;
        if (!tt_probe_read_val(file_path + i, &c, &pst)) return pst;
        if (!c) break;
        path.push_back(c);
    }
    pthread_mutex_lock(&g_ladt_mu);
    for (auto &e : g_ladt) {
        if (e.module == module) {
            e.path = std::move(path);
            e.size = size;
            e.handle = handle;
            e.flags = flags;
            pthread_mutex_unlock(&g_ladt_mu);
            return ST_SUCCESS;
        }
    }
    g_ladt.push_back({ module, std::move(path), size, handle, flags });
    pthread_mutex_unlock(&g_ladt_mu);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrRemoveLoadAsDataTable(void *init_module, void **base_module,
                                                   SIZE_T *size, ULONG flags)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (base_module && !tt_probe_write_range(base_module, sizeof *base_module, &pst)) return pst;
    if (size && !tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    if (!init_module) return ST_INVALID_PARAMETER;
    void *bm = nullptr;
    SIZE_T sz = 0;
    bool found = false;
    pthread_mutex_lock(&g_ladt_mu);
    for (auto it = g_ladt.begin(); it != g_ladt.end(); ++it) {
        if (it->module == init_module) {
            bm = it->module;
            sz = it->size;
            g_ladt.erase(it);
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_ladt_mu);
    if (!found) return ST_DLL_NOT_FOUND;
    if (base_module) *base_module = bm;
    if (size) *size = sz;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrGetFileNameFromLoadAsDataTable(void *module, WCHAR **file_name)
{
    NTSTATUS pst = 0;
    if (!module || !file_name) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(file_name, sizeof *file_name, &pst)) return pst;
    *file_name = nullptr;
    std::u16string found;
    pthread_mutex_lock(&g_ladt_mu);
    for (const auto &e : g_ladt) {
        if (e.module == module) { found = e.path; break; }
    }
    pthread_mutex_unlock(&g_ladt_mu);
    if (found.empty()) return ST_DLL_NOT_FOUND;
    API(halloc, "kernel32", HeapAlloc, WINAPI void *(*HeapAlloc_t)(HANDLE, DWORD, SIZE_T));
    API(gph, "kernel32", GetProcessHeap, WINAPI HANDLE (*GetProcessHeap_t)(void));
    if (!halloc || !gph) return ST_NO_MEMORY;
    size_t bytes = (found.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)halloc(gph(), 0, bytes);
    if (!buf) return ST_NO_MEMORY;
    memcpy(buf, found.data(), found.size() * sizeof(WCHAR));
    buf[found.size()] = 0;
    *file_name = buf;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrAppxHandleIntegrityFailure(NTSTATUS status) { return status; }

static WINAPI NTSTATUS tt_LdrCreateEnclave(HANDLE proc, void **base, ULONG reserved, SIZE_T size,
                                           SIZE_T commit, ULONG enclave_type, const void *info,
                                           ULONG info_len, ULONG *enclave_err)
{
    (void)reserved;
    API(fn, "ntdll", NtCreateEnclave, WINAPI NTSTATUS (*NtCreateEnclave_t)(HANDLE, void **, ULONG_PTR, SIZE_T, SIZE_T, ULONG, void *, ULONG, ULONG *));
    return fn ? fn(proc, base, 0, size, commit, enclave_type, (void *)info, info_len, enclave_err) : ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_LdrLoadEnclaveModule(void *base_addr, const WCHAR *path, const UNICODE_STRING *name)
{
    (void)path; (void)name;
    if (!base_addr) return ST_INVALID_PARAMETER;
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_LdrInitializeEnclave(HANDLE proc, void *base, const void *info,
                                               ULONG info_len, ULONG *enclave_err)
{
    API(fn, "ntdll", NtInitializeEnclave, WINAPI NTSTATUS (*NtInitializeEnclave_t)(HANDLE, void *, void *, ULONG, ULONG *));
    return fn ? fn(proc, base, (void *)info, info_len, enclave_err) : ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_LdrCallEnclave(void *routine, ULONG flags, void **param_ret)
{
    void *param = (param_ret && tt_mem_readable(param_ret, sizeof *param_ret)) ? *param_ret : nullptr;
    API(fn, "ntdll", NtCallEnclave, WINAPI NTSTATUS (*NtCallEnclave_t)(void *, void *, BOOLEAN, void **));
    return fn ? fn(routine, param, (BOOLEAN)(flags != 0), param_ret) : ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_LdrDeleteEnclave(void *base)
{
    API(fn, "ntdll", NtTerminateEnclave, WINAPI NTSTATUS (*NtTerminateEnclave_t)(void *, ULONG));
    return fn ? fn(base, 0) : ST_NOT_SUPPORTED;
}

static WINAPI BOOLEAN tt_LdrControlFlowGuardEnforced(void) { return FALSE; }

static WINAPI void tt_LdrFastFailInLoaderCallout(void)
{
    tt_own_exit_claim(0xC0000409u);
    tt_console_exit();   /* the terminal's mode */
    _exit((int)0xC0000409);
}

static WINAPI NTSTATUS tt_LdrGetDllHandleByMapping(void *base_addr, HMODULE *dll_handle)
{
    NTSTATUS pst = 0;
    if (!dll_handle) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dll_handle, sizeof *dll_handle, &pst)) return pst;
    *dll_handle = nullptr;
    if (!base_addr) return ST_DLL_NOT_FOUND;
    LDR_DATA_TABLE_ENTRY *ent = nullptr;
    NTSTATUS st = tt_LdrFindEntryForAddress(base_addr, &ent);
    if (st) return st;
    if (ent && ent->DllBase && ent->DllBase == base_addr) {
        *dll_handle = (HMODULE)ent->DllBase;
        return ST_SUCCESS;
    }
    return ST_DLL_NOT_FOUND;
}

static WINAPI NTSTATUS tt_LdrGetDllHandleByName(const UNICODE_STRING *base_name,
                                                const UNICODE_STRING *full_name, HMODULE *dll_handle)
{
    NTSTATUS pst = 0;
    if (!dll_handle) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(dll_handle, sizeof *dll_handle, &pst)) return pst;
    *dll_handle = nullptr;
    const UNICODE_STRING *q = base_name;
    if (full_name) {
        UNICODE_STRING fu{};
        if (!tt_probe_read_val(full_name, &fu, &pst)) return pst;
        if (fu.Length) q = full_name;
    }
    if (!q) return ST_INVALID_PARAMETER;
    API(fn, "ntdll", LdrGetDllHandleEx, WINAPI NTSTATUS (*LdrGetDllHandleEx_t)(ULONG, const WCHAR *, ULONG *, const UNICODE_STRING *, HMODULE *));
    return fn ? fn(1 /* LDR_GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT */, nullptr, nullptr, q, dll_handle) : ST_DLL_NOT_FOUND;
}

static WINAPI void *tt_LdrGetFailureData(void) { return &g_ldr_failure_data; }

static WINAPI NTSTATUS tt_LdrGetKnownDllSectionHandle(const WCHAR *dll_name, BOOLEAN known32, HANDLE *section)
{
    (void)known32;
    NTSTATUS pst = 0;
    if (!section) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(section, sizeof *section, &pst)) return pst;
    *section = nullptr;
    if (!dll_name) return ST_INVALID_PARAMETER;
    return ST_OBJECT_NAME_NOT_FOUND_;
}

static WINAPI NTSTATUS tt_LdrHotPatchNotify(ULONG flags, void *info)
{
    (void)flags; (void)info;
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_LdrIsModuleSxsRedirected(HMODULE dll_handle)
{
    LDR_DATA_TABLE_ENTRY *ent = nullptr;
    if (!dll_handle || tt_LdrFindEntryForAddress(dll_handle, &ent) != ST_SUCCESS || !ent || ent->DllBase != (void *)dll_handle)
        return FALSE;
    return (__atomic_load_n(&ent->Flags, __ATOMIC_ACQUIRE) & 0x10000000u /* LDRP_REDIRECTED */) ? TRUE : FALSE;
}

static WINAPI NTSTATUS tt_LdrOpenImageFileOptionsKey(const UNICODE_STRING *sub_key, BOOLEAN wow64, HANDLE *out_key)
{
    (void)wow64;
    NTSTATUS pst = 0;
    if (!sub_key || !out_key) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(out_key, sizeof *out_key, &pst)) return pst;
    *out_key = nullptr;
    std::u16string sub;
    if (!tt_probe_unicode_string(sub_key, sub, &pst)) return pst;
    size_t sl = sub.find_last_of(u"\\/");
    std::u16string leaf = (sl != std::u16string::npos) ? sub.substr(sl + 1) : sub;
    if (leaf.empty()) return ST_INVALID_PARAMETER;
    std::u16string full = u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + leaf;
    UNICODE_STRING us = {};
    us.Length = (USHORT)(full.size() * 2);
    us.MaximumLength = (USHORT)((full.size() + 1) * 2);
    us.Buffer = (WCHAR *)full.c_str();
    struct { ULONG Length; HANDLE Root; UNICODE_STRING *Name; ULONG Attr; void *Sd; void *Sqos; } oa = {
        (ULONG)sizeof(oa), nullptr, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, nullptr, nullptr
    };
    return tt_nt_open_key_ex_internal(out_key, 0x00020019 /* KEY_READ */, &oa, 0, false);
}

static WINAPI NTSTATUS tt_LdrProcessInitializationComplete(void) { return ST_SUCCESS; }

static WINAPI void *tt_LdrProcessRelocationBlockEx(ULONG machine, void *va, ULONG size_of_block,
                                                   USHORT *next_offset, LONG_PTR diff)
{
    (void)machine;
    return tt_LdrProcessRelocationBlock(va, size_of_block, next_offset, diff);
}

static WINAPI NTSTATUS tt_LdrQueryImageFileExecutionOptionsEx(const UNICODE_STRING *sub_key, const WCHAR *val_name,
                                                              ULONG type, void *buf, ULONG buf_size,
                                                              ULONG *ret_len, BOOLEAN wow64)
{
    (void)wow64;
    return tt_LdrQueryImageFileExecutionOptions(sub_key, val_name, type, buf, buf_size, ret_len);
}

static WINAPI NTSTATUS tt_LdrQueryImageFileKeyOption(HANDLE key, const WCHAR *val_name, ULONG type,
                                                     void *buf, ULONG buf_size, ULONG *ret_len)
{
    NTSTATUS pst = 0;
    if (!key || !val_name) return ST_INVALID_PARAMETER;
    if (ret_len && !tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return pst;
    if (buf_size && !tt_probe_write_range(buf, buf_size, &pst)) return pst;
    std::u16string vn;
    for (size_t i = 0; i < 1024; i++) {
        WCHAR c = 0;
        if (!tt_probe_read_val(val_name + i, &c, &pst)) return pst;
        if (!c) break;
        vn.push_back(c);
    }
    UNICODE_STRING vus = {};
    vus.Length = (USHORT)(vn.size() * 2);
    vus.MaximumLength = (USHORT)((vn.size() + 1) * 2);
    vus.Buffer = (WCHAR *)vn.c_str();
    size_t alloc_sz = 12u + (size_t)std::min<ULONG>(buf_size, 1u << 20) + 64u;
    std::vector<uint8_t> kvi(alloc_sz);
    ULONG need = 0;
    NTSTATUS st = tt_nt_query_value_key_internal(key, &vus, 2 /* KeyValuePartialInformation */,
                                                 kvi.data(), (ULONG)kvi.size(), &need);
    if (st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL) {
        if (ret_len && need >= 12u) *ret_len = need - 12u;
        return st;
    }
    if (st) return st;
    ULONG vtype = 0, dlen = 0;
    memcpy(&vtype, kvi.data() + 4, 4);
    memcpy(&dlen, kvi.data() + 8, 4);
    if (type != 0 && vtype != type) return ST_OBJECT_TYPE_MISMATCH;
    if (ret_len) *ret_len = dlen;
    if (!buf || buf_size < dlen) return ST_BUFFER_OVERFLOW;
    if (dlen && 12u + dlen <= kvi.size()) memcpy(buf, kvi.data() + 12, dlen);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrQueryModuleServiceTags(HMODULE dll_handle, ULONG *tags, ULONG *buf_size)
{
    NTSTATUS pst = 0;
    if (!dll_handle || !buf_size) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(buf_size, sizeof *buf_size, &pst)) return pst;
    if (tags && *buf_size && !tt_probe_write_range(tags, *buf_size, &pst)) return pst;
    *buf_size = 0;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrQueryOptionalDelayLoadedAPI(HMODULE parent, const char *dll_name,
                                                         const char *proc_name, ULONG flags)
{
    (void)parent; (void)flags;
    if (!dll_name || !proc_name) return ST_INVALID_PARAMETER;
    API(gmh, "kernel32", GetModuleHandleA, WINAPI HMODULE (*GetModuleHandleA_t)(const char *));
    API(gpa, "kernel32", GetProcAddress, WINAPI void *(*GetProcAddress_t)(HMODULE, const char *));
    if (gmh && gpa) {
        if (HMODULE m = gmh(dll_name)) {
            if (gpa(m, proc_name)) return ST_SUCCESS;
        }
    }
    return ST_PROCEDURE_NOT_FOUND_;
}

static WINAPI NTSTATUS tt_LdrResolveDelayLoadsFromDll(HMODULE parent_base, const char *target_dll, ULONG flags)
{
    if (!parent_base || flags) return ST_INVALID_PARAMETER;
    if (target_dll) {
        size_t slen = 0;
        if (!tt_safe_cstrnlen(target_dll, 4096, &slen)) return ST_ACCESS_VIOLATION;
    }
    SIZE_T sz = 0;
    if (!pe_get_image_info(parent_base, &sz, nullptr, nullptr)) return ST_INVALID_IMAGE_FORMAT;
    const uint8_t *base = (const uint8_t *)parent_base;
    uint32_t lfanew = 0;
    if (!tt_peek_u32(base + 0x3C, &lfanew) || lfanew >= sz || sz - lfanew <= 24u) return ST_INVALID_IMAGE_FORMAT;
    uint16_t magic = 0;
    if (!tt_peek_u16(base + lfanew + 24u, &magic) || magic != (TT_64 ? 0x20Bu : 0x10Bu)) return ST_INVALID_IMAGE_FORMAT;
    size_t dd_off = (size_t)lfanew + 24u + (TT_64 ? 112u : 96u) + 13u * 8u; /* IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT */
    if (dd_off > sz || sz - dd_off < 8u) return ST_SUCCESS;
    uint32_t dir_rva = 0, dir_sz = 0;
    if (!tt_peek_u32(base + dd_off, &dir_rva) || !tt_peek_u32(base + dd_off + 4u, &dir_sz)) return ST_SUCCESS;
    if (!dir_rva || dir_sz < 32u || dir_rva >= sz || sz - dir_rva < 32u) return ST_SUCCESS;
    struct delay_desc_ { DWORD attrs, dll_name, module_handle, iat, int_, bound_iat, unload_iat, timestamp; };
    API(resolve_api, "kernel32", ResolveDelayLoadedAPI,
        void *(WINAPI *ResolveDelayLoadedAPI_t)(void *, const void *, void *, void *, void **, ULONG));
    if (!resolve_api) return ST_SUCCESS;
    for (size_t off = dir_rva; off + sizeof(delay_desc_) <= sz && off - dir_rva < dir_sz; off += sizeof(delay_desc_)) {
        delay_desc_ d = {};
        NTSTATUS pst = 0;
        if (!tt_probe_read_val((const delay_desc_ *)(base + off), &d, &pst)) break;
        if (!d.dll_name || !d.iat || !d.int_) break;
        if (d.dll_name >= sz || d.iat >= sz || d.int_ >= sz) continue;
        const char *dname = (const char *)(base + d.dll_name);
        size_t dlen = 0;
        if (!tt_safe_cstrnlen(dname, 4096, &dlen)) continue;
        if (target_dll && strcasecmp(dname, target_dll) != 0) continue;
        for (size_t k = 0; ; k++) {
            size_t int_pos = (size_t)d.int_ + k * sizeof(ULONG_PTR);
            size_t iat_pos = (size_t)d.iat + k * sizeof(void *);
            if (int_pos + sizeof(ULONG_PTR) > sz || iat_pos + sizeof(void *) > sz) break;
            ULONG_PTR val = 0;
            if (!tt_probe_read_val((const ULONG_PTR *)(base + int_pos), &val, &pst) || !val) break;
            resolve_api((void *)parent_base, base + off, nullptr, nullptr, (void **)(base + iat_pos), 0);
        }
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrResFindResource(HMODULE dll, ULONG_PTR type, ULONG_PTR name, ULONG_PTR lang,
                                             void **res_buf, SIZE_T *res_len, void *culture, ULONG *culture_len,
                                             ULONG flags)
{
    (void)culture;
    NTSTATUS pst = 0;
    if (res_buf && !tt_probe_write_range(res_buf, sizeof *res_buf, &pst)) return pst;
    if (res_len && !tt_probe_write_range(res_len, sizeof *res_len, &pst)) return pst;
    if (culture_len && !tt_probe_write_range(culture_len, sizeof *culture_len, &pst)) return pst;
    if (res_buf) *res_buf = nullptr;
    if (res_len) *res_len = 0;
    if (culture_len) *culture_len = 0;
    if (!dll) return ST_INVALID_PARAMETER;
    ULONG_PTR path[3] = { type, name, lang };
    void *entry = nullptr;
    NTSTATUS st = tt_LdrFindResourceEx_U(flags, dll, path, 3, &entry);
    if (st) return st;
    API(acc, "ntdll", LdrAccessResource, WINAPI NTSTATUS (*LdrAccessResource_t)(HMODULE, const void *, void **, ULONG *));
    if (!acc) return ST_NOT_SUPPORTED;
    void *ptr = nullptr;
    ULONG len = 0;
    st = acc(dll, entry, &ptr, &len);
    if (st) return st;
    if (res_buf) *res_buf = ptr;
    if (res_len) *res_len = len;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrResFindResourceDirectory(HMODULE dll, ULONG_PTR type, ULONG_PTR name,
                                                      void **res_dir, SIZE_T *res_dir_len, void *culture,
                                                      ULONG flags)
{
    (void)culture; (void)flags;
    NTSTATUS pst = 0;
    if (res_dir && !tt_probe_write_range(res_dir, sizeof *res_dir, &pst)) return pst;
    if (res_dir_len && !tt_probe_write_range(res_dir_len, sizeof *res_dir_len, &pst)) return pst;
    if (res_dir) *res_dir = nullptr;
    if (res_dir_len) *res_dir_len = 0;
    if (!dll) return ST_INVALID_PARAMETER;
    ULONG_PTR path[2] = { type, name };
    ULONG level = name ? 2u : (type ? 1u : 0u);
    API(find_dir, "ntdll", LdrFindResourceDirectory_U, WINAPI NTSTATUS (*LdrFindResourceDirectory_U_t)(HMODULE, const ULONG_PTR *, ULONG, void **));
    if (!find_dir) return ST_NOT_SUPPORTED;
    void *dir = nullptr;
    NTSTATUS st = find_dir(dll, path, level, &dir);
    if (st) return st;
    if (res_dir) *res_dir = dir;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrResSearchResource(HMODULE dll, const ULONG_PTR *path, ULONG level, ULONG flags,
                                               void **res_buf, SIZE_T *res_len, void *culture, ULONG *culture_len)
{
    (void)culture;
    NTSTATUS pst = 0;
    if (res_buf && !tt_probe_write_range(res_buf, sizeof *res_buf, &pst)) return pst;
    if (res_len && !tt_probe_write_range(res_len, sizeof *res_len, &pst)) return pst;
    if (culture_len && !tt_probe_write_range(culture_len, sizeof *culture_len, &pst)) return pst;
    if (res_buf) *res_buf = nullptr;
    if (res_len) *res_len = 0;
    if (culture_len) *culture_len = 0;
    if (!dll || !path || level == 0 || level > 3) return ST_INVALID_PARAMETER;
    void *entry = nullptr;
    NTSTATUS st = tt_LdrFindResourceEx_U(flags, dll, path, level, &entry);
    if (st) return st;
    API(acc, "ntdll", LdrAccessResource, WINAPI NTSTATUS (*LdrAccessResource_t)(HMODULE, const void *, void **, ULONG *));
    if (!acc) return ST_NOT_SUPPORTED;
    void *ptr = nullptr;
    ULONG len = 0;
    st = acc(dll, entry, &ptr, &len);
    if (st) return st;
    if (res_buf) *res_buf = ptr;
    if (res_len) *res_len = len;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrResGetRCConfig(HMODULE dll, SIZE_T length, void *config, ULONG flags, ULONG alt_flag)
{
    (void)length; (void)flags; (void)alt_flag;
    NTSTATUS pst = 0;
    if (!dll || !config) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(config, sizeof(void *), &pst)) return pst;
    return ST_RESOURCE_TYPE_NOT_FOUND;
}

static WINAPI NTSTATUS tt_LdrResRelease(HMODULE dll, ULONG culture_id, ULONG flags)
{
    (void)culture_id; (void)flags;
    return dll ? ST_SUCCESS : ST_INVALID_PARAMETER;
}

static WINAPI BOOLEAN tt_LdrRscIsTypeExist(HMODULE dll, ULONG_PTR type, ULONG flags, ULONG *reserved)
{
    (void)flags; (void)reserved;
    if (!dll) return FALSE;
    API(find_dir, "ntdll", LdrFindResourceDirectory_U, WINAPI NTSTATUS (*LdrFindResourceDirectory_U_t)(HMODULE, const ULONG_PTR *, ULONG, void **));
    if (!find_dir) return FALSE;
    ULONG_PTR path[1] = { type };
    void *dir = nullptr;
    return find_dir(dll, path, 1, &dir) == ST_SUCCESS ? TRUE : FALSE;
}

static WINAPI NTSTATUS tt_LdrpResGetMappingSize(HMODULE dll, SIZE_T *size, ULONG flags, BOOLEAN is_datafile)
{
    (void)flags; (void)is_datafile;
    NTSTATUS pst = 0;
    if (!dll || !size) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    SIZE_T sz = 0;
    if (!pe_get_image_info(dll, &sz, nullptr, nullptr)) return ST_INVALID_IMAGE_FORMAT;
    *size = sz;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrpResGetResourceDirectory(HMODULE dll, SIZE_T size, ULONG flags,
                                                      void **res_dir, void **out_header)
{
    (void)size; (void)flags;
    NTSTATUS pst = 0;
    if (!dll || !res_dir) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(res_dir, sizeof *res_dir, &pst)) return pst;
    if (out_header && !tt_probe_write_range(out_header, sizeof *out_header, &pst)) return pst;
    *res_dir = nullptr;
    if (out_header) *out_header = nullptr;
    void *dir = nullptr;
    ULONG dir_sz = 0;
    if (!pe_get_image_info(dll, nullptr, &dir, &dir_sz)) return ST_INVALID_IMAGE_FORMAT;
    if (!dir) return ST_RESOURCE_DATA_NOT_FOUND;
    *res_dir = dir;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrSetImplicitPathOptions(ULONG options, ULONG *prev_options)
{
    NTSTATUS pst = 0;
    if (prev_options && !tt_probe_write_range(prev_options, sizeof *prev_options, &pst)) return pst;
    pthread_mutex_lock(&g_ldr_opt_mu);
    ULONG prev = g_implicit_path_options;
    g_implicit_path_options = options;
    pthread_mutex_unlock(&g_ldr_opt_mu);
    if (prev_options) *prev_options = prev;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrSetMUICacheType(ULONG type)
{
    pthread_mutex_lock(&g_ldr_opt_mu);
    g_mui_cache_type = type;
    pthread_mutex_unlock(&g_ldr_opt_mu);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrStandardizeSystemPath(UNICODE_STRING *path)
{
    NTSTATUS pst = 0;
    if (!path) return ST_INVALID_PARAMETER;
    UNICODE_STRING u{};
    if (!tt_probe_read_val(path, &u, &pst)) return pst;
    if (u.Length && u.Buffer) {
        if (!tt_probe_write_range(u.Buffer, u.Length, &pst)) return pst;
        size_t n = u.Length / 2;
        for (size_t i = 0; i < n; i++) {
            if (u.Buffer[i] == u'/') u.Buffer[i] = u'\\';
        }
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrUpdatePackageSearchPath(const WCHAR *path)
{
    NTSTATUS pst = 0;
    std::u16string s;
    if (path) {
        for (size_t i = 0; i < 32768; i++) {
            WCHAR c = 0;
            if (!tt_probe_read_val(path + i, &c, &pst)) return pst;
            if (!c) break;
            s.push_back(c);
        }
    }
    pthread_mutex_lock(&g_ldr_opt_mu);
    g_pkg_search_path = std::move(s);
    pthread_mutex_unlock(&g_ldr_opt_mu);
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", ntdll_ldr,
    TT_X(LdrAddRefDll), TT_X(LdrFindEntryForAddress), TT_X(LdrEnumerateLoadedModules), TT_X(LdrQueryProcessModuleInformation),
    TT_X(LdrAddDllDirectory), TT_X(LdrRemoveDllDirectory), TT_X(LdrSetDefaultDllDirectories), TT_X(LdrSetDllDirectory), TT_X(LdrGetDllDirectory),
    TT_X(LdrGetDllPath), TT_X(RtlReleasePath), TT_X(RtlSetSearchPathMode), TT_X(RtlGetExePath), TT_X(RtlGetSearchPath),
    TT_X(LdrProcessRelocationBlock), TT_X(LdrQueryImageFileExecutionOptions),
    TT_X(LdrVerifyImageMatchesChecksum), TT_X(LdrVerifyImageMatchesChecksumEx),
    TT_X(LdrFindResourceEx_U), TT_X(LdrEnumResources),
    TT_X(LdrAccessOutOfProcessResource), TT_X(LdrCreateOutOfProcessImage), TT_X(LdrDestroyOutOfProcessImage), TT_X(LdrFindCreateProcessManifest),
    TT_X(LdrFlushAlternateResourceModules), TT_X(LdrLoadAlternateResourceModule), TT_X(LdrLoadAlternateResourceModuleEx),
    TT_X(LdrUnloadAlternateResourceModule), TT_X(LdrUnloadAlternateResourceModuleEx),
    TT_X(LdrHotPatchRoutine), TT_X(LdrInitShimEngineDynamic), TT_X(LdrSetAppCompatDllRedirectionCallback), TT_X(LdrSetDllManifestProber),
    TT_X(RtlIsThreadWithinLoaderCallout), TT_X(RtlComputeImportTableHash),
    TT_X(RtlComputePrivatizedDllName_U), TT_X(RtlDosApplyFileIsolationRedirection_Ustr),
    TT_X(LdrAddLoadAsDataTable), TT_X(LdrAppxHandleIntegrityFailure), TT_X(LdrCallEnclave),
    TT_X(LdrControlFlowGuardEnforced), TT_X(LdrCreateEnclave), TT_X(LdrDeleteEnclave),
    TT_X(LdrFastFailInLoaderCallout), TT_X(LdrGetDllHandleByMapping), TT_X(LdrGetDllHandleByName),
    TT_X(LdrGetFailureData), TT_X(LdrGetFileNameFromLoadAsDataTable), TT_X(LdrGetKnownDllSectionHandle),
    TT_X(LdrHotPatchNotify), TT_X(LdrInitializeEnclave), TT_X(LdrIsModuleSxsRedirected),
    TT_X(LdrLoadEnclaveModule), TT_X(LdrOpenImageFileOptionsKey), TT_X(LdrProcessInitializationComplete),
    TT_X(LdrProcessRelocationBlockEx), TT_X(LdrQueryImageFileExecutionOptionsEx), TT_X(LdrQueryImageFileKeyOption),
    TT_X(LdrQueryModuleServiceTags), TT_X(LdrQueryOptionalDelayLoadedAPI), TT_X(LdrRemoveLoadAsDataTable),
    TT_X(LdrResFindResource), TT_X(LdrResFindResourceDirectory), TT_X(LdrResGetRCConfig),
    TT_X(LdrResRelease), TT_X(LdrResSearchResource), TT_X(LdrResolveDelayLoadsFromDll),
    TT_X(LdrRscIsTypeExist), TT_X(LdrSetImplicitPathOptions), TT_X(LdrSetMUICacheType),
    TT_X(LdrStandardizeSystemPath), TT_X(LdrUpdatePackageSearchPath),
    TT_X(LdrpResGetMappingSize), TT_X(LdrpResGetResourceDirectory))
