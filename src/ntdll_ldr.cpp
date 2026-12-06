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
#include "module_lookup.h"
#include <stdio.h>
#include <string>
#include <vector>

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_NO_MORE_ENTRIES = (NTSTATUS)0x8000001A, ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005,
    ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023,
    ST_DLL_NOT_FOUND = (NTSTATUS)0xC0000135;

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)
struct KeepLastError { DWORD e; KeepLastError() : e(tt_get_last_error()) {} ~KeepLastError() { tt_set_last_error(e); } };

/* a NUL-terminated copy of a counted string */
std::u16string ustr(const UNICODE_STRING *u) { return u && u->Buffer ? std::u16string((const char16_t *)u->Buffer, u->Length / 2) : std::u16string(); }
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
    if (!tt::with_module_by_addr(h, [h](tt_module *m) { return m && m->base == (uint8_t *)h; }))
        return ST_DLL_NOT_FOUND;
    API(gmh, "kernel32", GetModuleHandleExW, BOOL (WINAPI *GetModuleHandleExW_t)(DWORD, const void *, HMODULE *));
    KeepLastError keep;
    HMODULE out;
    return gmh(4 /* FROM_ADDRESS */ | (flags & 1 ? 1 /* PIN */ : 0), h, &out) ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
namespace tt_loader { void *module_base_by_addr(const void *addr); }   /* loader.cpp */
static WINAPI NTSTATUS tt_LdrFindEntryForAddress(const void *addr, LDR_DATA_TABLE_ENTRY **out)
{
    if (!out) return ST_ACCESS_VIOLATION;
    /* Resolve outside ModListRead: module_base_by_addr may take relay_lock for TITANIA_RELAY trampolines. */
    void *base = tt_loader::module_base_by_addr(addr);
    if (!base) return ST_NO_MORE_ENTRIES;
    LDR_DATA_TABLE_ENTRY *ldr = tt::with_module_by_addr(base, [](tt_module *m) {
        return m ? m->ldr : nullptr;
    });
    if (!ldr) return ST_NO_MORE_ENTRIES;
    *out = ldr;
    return ST_SUCCESS;
}
/* callback(entry, context, &stop) for each module in load order, the loader lock held (Windows) */
static WINAPI NTSTATUS tt_LdrEnumerateLoadedModules(void *reserved, void (WINAPI *cb)(LDR_DATA_TABLE_ENTRY *, void *, BOOLEAN *), void *ctx)
{
    if (reserved || !cb) return ST_INVALID_PARAMETER;
    tt::ScopedLock l(tt_loader_lock);
    PEB_LDR_DATA *ldr = *(PEB_LDR_DATA **)(tt_peb + PEB_Ldr);
    if (!ldr) return ST_SUCCESS;
    std::vector<LDR_DATA_TABLE_ENTRY *> all;
    for (LIST_ENTRY *e = ldr->InLoadOrderModuleList.Flink; e && e != &ldr->InLoadOrderModuleList; e = e->Flink) all.push_back((LDR_DATA_TABLE_ENTRY *)e);
    BOOLEAN stop = FALSE;
    for (LDR_DATA_TABLE_ENTRY *e : all) { tt::AppCall app; cb(e, ctx, &stop); if (stop) break; }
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
    const ULONG head = sizeof(void *), E = sizeof(RTL_PROCESS_MODULE_INFORMATION_);
    std::vector<RTL_PROCESS_MODULE_INFORMATION_> mods;
    {
        tt::ScopedLock l(tt_loader_lock);
        PEB_LDR_DATA *ldr = *(PEB_LDR_DATA **)(tt_peb + PEB_Ldr);
        USHORT i = 0;
        for (LIST_ENTRY *e = ldr ? ldr->InLoadOrderModuleList.Flink : NULL; e && e != &ldr->InLoadOrderModuleList; e = e->Flink, i++) {
            LDR_DATA_TABLE_ENTRY *d = (LDR_DATA_TABLE_ENTRY *)e;
            RTL_PROCESS_MODULE_INFORMATION_ m = {};
            m.MappedBaseAddress = m.ImageBaseAddress = d->DllBase; m.ImageSize = d->SizeOfImage;
            m.LoadOrderIndex = m.InitOrderIndex = i; m.LoadCount = d->LoadCount;
            tt::U8 p(d->FullDllName.Buffer);
            snprintf(m.FullPathName, sizeof m.FullPathName, "%s", p.c_str() ? p.c_str() : "");
            const char *bs = strrchr(m.FullPathName, '\\');
            m.NameOffset = (USHORT)(bs ? bs + 1 - m.FullPathName : 0);
            mods.push_back(m);
        }
    }
    ULONG need = head + E * (ULONG)mods.size();
    if (ret) *ret = need;
    if (size < need) return ST_INFO_LENGTH_MISMATCH;
    if (!info) return ST_ACCESS_VIOLATION;
    *(ULONG *)info = (ULONG)mods.size();
    if (!mods.empty()) memcpy((BYTE *)info + head, mods.data(), E * mods.size());
    return ST_SUCCESS;
}

/* ================================================================== DLL search */

static WINAPI NTSTATUS tt_LdrAddDllDirectory(const UNICODE_STRING *dir, void **cookie)
{
    if (!dir || !cookie) return ST_INVALID_PARAMETER;
    std::u16string d = ustr(dir);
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
    std::u16string d = ustr(dir);
    API(sd, "kernel32", SetDllDirectoryW, BOOL (WINAPI *SetDllDirectoryW_t)(const WCHAR *));
    KeepLastError keep;
    return sd(d.empty() ? NULL : (const WCHAR *)d.c_str()) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
/* too small: Length is the size needed (with the NUL), STATUS_BUFFER_TOO_SMALL */
static WINAPI NTSTATUS tt_LdrGetDllDirectory(UNICODE_STRING *dir)
{
    if (!dir) return ST_ACCESS_VIOLATION;
    API(gd, "kernel32", GetDllDirectoryW, DWORD (WINAPI *GetDllDirectoryW_t)(DWORD, WCHAR *));
    KeepLastError keep;
    WCHAR buf[1024];
    DWORD n = gd(1024, buf);
    if (n >= 1024) n = 0;
    dir->Length = (USHORT)((n + 1) * 2);
    if (dir->MaximumLength < dir->Length) {
        if (dir->MaximumLength && dir->Buffer) dir->Buffer[0] = 0;
        return ST_BUFFER_TOO_SMALL;
    }
    memcpy(dir->Buffer, buf, n * 2);
    dir->Buffer[n] = 0;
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
static std::u16string dir_of_wpath(const WCHAR *p)
{
    if (!p || !*p) return {};
    const WCHAR *last = nullptr;
    for (const WCHAR *q = p; *q; q++) if (*q == '\\' || *q == '/') last = q;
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
    std::u16string mod_dir = dir_of_wpath(module);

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
            std::vector<std::u16string> seen_user;
            if (dll_n) {
                std::u16string dd((const char16_t *)dlldir, dll_n);
                append_search_dir(result, dd);
                seen_user.push_back(dd);
            }
            for (const std::string &u : tt_dll_dirs_copy()) {
                char *wp = tt_unix_to_win(u.c_str());
                if (wp) {
                    WCHAR *w16 = tt_u2w(wp, -1);
                    if (w16) {
                        std::u16string cand((const char16_t *)w16);
                        bool dup = false;
                        for (const auto &s : seen_user) if (same_wdir(s, cand)) { dup = true; break; }
                        if (!dup) { append_search_dir(result, cand); seen_user.push_back(cand); }
                        free(w16);
                    }
                    free(wp);
                }
            }
        }
        if ((eff & kSysDir) && sys_n) append_search_dir(result, std::u16string((const char16_t *)sys, sys_n));
    } else {
        if ((flags & kAltered) && !mod_dir.empty()) append_search_dir(result, mod_dir);
        else append_search_dir(result, app_dir);
        if (sys_n) append_search_dir(result, std::u16string((const char16_t *)sys, sys_n));
        if (win_n) {
            std::u16string wdir((const char16_t *)win, win_n);
            append_search_dir(result, wdir + u"\\system");
            append_search_dir(result, wdir);
        }
        if (dll_n) append_search_dir(result, std::u16string((const char16_t *)dlldir, dll_n));
        else append_search_dir(result, u".");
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
    BYTE *p = (BYTE *)page;
    while (count--) {
        USHORT off = *relocs & 0xFFF;
        switch (*relocs >> 12) {
        case 0: break;                                                                     /* ABSOLUTE */
        case 1: *(SHORT *)(p + off) += (SHORT)(((ULONG_PTR)delta >> 16) & 0xFFFF); break;  /* HIGH */
        case 2: *(SHORT *)(p + off) += (SHORT)(delta & 0xFFFF); break;                     /* LOW */
        case 3: *(ULONG *)(p + off) += (ULONG)delta; break;                                /* HIGHLOW */
        case 4: {                                                                          /* HIGHADJ: the next entry is the low half */
            if (!count) return NULL;
            ULONG v = ((ULONG)*(USHORT *)(p + off) << 16) + (ULONG)(LONG)(SHORT)relocs[1] + (ULONG)delta + 0x8000;
            *(USHORT *)(p + off) = (USHORT)(v >> 16);
            relocs++; count--;
            break;
        }
        case 10: *(ULONGLONG *)(p + off) += (ULONGLONG)delta; break;                       /* DIR64 */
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
    struct OA { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SD, *SQOS; };
    API(open, "ntdll", NtOpenKey, NTSTATUS (WINAPI *NtOpenKey_t)(HANDLE *, DWORD, const OA *));
    API(query, "ntdll", NtQueryValueKey, NTSTATUS (WINAPI *NtQueryValueKey_t)(HANDLE, const UNICODE_STRING *, int, void *, ULONG, ULONG *));
    API(close, "ntdll", NtClose, NTSTATUS (WINAPI *NtClose_t)(HANDLE));
    std::u16string k = ustr(key);
    size_t bs = k.find_last_of(u'\\');
    std::u16string path = u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" +
                          (bs == std::u16string::npos ? k : k.substr(bs + 1));
    UNICODE_STRING ps = {}; ps.Length = ps.MaximumLength = (USHORT)(path.size() * 2); ps.Buffer = (WCHAR *)path.c_str();
    OA oa = { sizeof oa, NULL, &ps, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hk = NULL;
    if (NTSTATUS st = open(&hk, 1 /* KEY_QUERY_VALUE */, &oa)) return st;
    size_t vn = 0; while (value[vn]) vn++;
    UNICODE_STRING vs = {}; vs.Length = vs.MaximumLength = (USHORT)(vn * 2); vs.Buffer = (WCHAR *)value;
    /* KEY_VALUE_PARTIAL_INFORMATION { TitleIndex, Type, DataLength, Data[] } */
    std::vector<BYTE> buf(12 + (type == 4 ? 128 : in_size) + 2);
    ULONG got = 0;
    NTSTATUS st;
    if (type == 4 /* REG_DWORD */) {
        if (out_size) *out_size = sizeof(ULONG);
        if (in_size < sizeof(ULONG)) st = ST_BUFFER_OVERFLOW;
        else if (!(st = query(hk, &vs, 2 /* KeyValuePartialInformation */, buf.data(), (ULONG)buf.size() - 2, &got))) {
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
            if (data) memcpy(data, &v, sizeof v); else st = ST_ACCESS_VIOLATION;
        }
    } else {
        st = query(hk, &vs, 2, buf.data(), (ULONG)buf.size() - 2, &got);
        if (!st || st == ST_BUFFER_OVERFLOW) {
            ULONG len = *(ULONG *)(buf.data() + 8);
            if (out_size) *out_size = len;
            if (!st && data) memcpy(data, buf.data() + 12, len);
        }
    }
    close(hk);
    return st;
}

TT_EXPORTS("ntdll", ntdll_ldr,
    TT_X(LdrAddRefDll), TT_X(LdrFindEntryForAddress), TT_X(LdrEnumerateLoadedModules), TT_X(LdrQueryProcessModuleInformation),
    TT_X(LdrAddDllDirectory), TT_X(LdrRemoveDllDirectory), TT_X(LdrSetDefaultDllDirectories), TT_X(LdrSetDllDirectory), TT_X(LdrGetDllDirectory),
    TT_X(LdrGetDllPath), TT_X(RtlReleasePath), TT_X(RtlSetSearchPathMode), TT_X(RtlGetExePath), TT_X(RtlGetSearchPath),
    TT_X(LdrProcessRelocationBlock), TT_X(LdrQueryImageFileExecutionOptions))
