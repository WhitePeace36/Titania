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
#include "util/keep_last_error.h"
#include "util/acp_cut.h"
#include "util/code_ptr.h"
#include "util/exit_code.h"
#include "util/str_conv.h"
#include "util/unwind_undo.h"
#include "nt_hook_call.h"
#include "console_session.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/peek_len.h"
#include "util/host_name.h"
#include "util/pe_view.h"
#include "util/pe_res.h"
#include "util/try_alloc.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/loader_lock.h"
#include "nt_internal.h"
#include "module_lookup.h"
#include "nls.h"
#include <algorithm>
#include <memory>
#include <stdio.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <wctype.h>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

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
using tt::KeepLastError;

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
    if (!h) return ST_DLL_NOT_FOUND;
    tt::LoaderScopedLock l;
    tt_module *m = tt::find_module_by_addr_locked(h);
    if (!m || m->base != (uint8_t *)h ||
        __atomic_load_n(&m->unloading, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0)
        return ST_DLL_NOT_FOUND;
    if (flags & 1u /* LDR_ADDREF_DLL_PIN */) __atomic_store_n(&m->pinned, true, __ATOMIC_RELAXED);
    else __atomic_fetch_add(&m->refcount, 1, __ATOMIC_SEQ_CST);
    if (m->ldr) {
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
            if ((again = count()) == n) break;
        }
    }
    return ST_SUCCESS;
}
namespace tt_loader {
void *module_base_by_addr(const void *addr);
void release_snapshot(const std::vector<tt_module *> &snap, unsigned rel0);
void release_snapshot_one(tt_module *m, void *base, bool collect);
NTSTATUS ldr_find_resource_dir(HMODULE h, const ULONG_PTR *path, ULONG level, void **out);
NTSTATUS ldr_access_resource(HMODULE h, const void *entry, void **ptr, ULONG *size);
extern unsigned module_releases;
extern int refs_unsettled;
}   /* loader.cpp, loader_api.cpp */
static NTSTATUS ldr_find_entry_for_address_internal(const void *addr, LDR_DATA_TABLE_ENTRY **out)
{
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
static WINAPI NTSTATUS tt_LdrFindEntryForAddress(const void *addr, LDR_DATA_TABLE_ENTRY **out)
{
    NTSTATUS pst = 0;
    if (!out || !tt_probe_write_range(out, sizeof *out, &pst))
        return out ? pst : ST_ACCESS_VIOLATION;
    return ldr_find_entry_for_address_internal(addr, out);
}
struct ldr_enum_walk {
    struct pinned_mod { tt_module *m; void *base; };
    std::vector<LDR_DATA_TABLE_ENTRY *> all;
    std::vector<pinned_mod> pinned;
    unsigned rel0;
    bool collect_checked = false;
    bool collect = false;
    ldr_enum_walk *retire_next = nullptr;
};
static ldr_enum_walk *g_ldr_enum_retired = nullptr;
static void ldr_enum_push_list(ldr_enum_walk *list)
{
    if (!list) return;
    ldr_enum_walk *tail = list;
    while (tail->retire_next) tail = tail->retire_next;
    ldr_enum_walk *head = __atomic_load_n(&g_ldr_enum_retired, __ATOMIC_RELAXED);
    do { tail->retire_next = head; }
    while (!__atomic_compare_exchange_n(&g_ldr_enum_retired, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void ldr_enum_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_ldr_enum_drain_hook, ldr_enum_drain_retired)
static void ldr_enum_retire_at_end(void *p)
{
    auto *w = static_cast<ldr_enum_walk *>(p);
    if (!w) return;
    ldr_enum_push_list(w);
    tt_retire_drain_mark(&g_ldr_enum_drain_hook);
}
/* Drain w->pinned one element at a time under tt_loader_lock while keeping end_u (at_end=true)
 * armed until all pinned refs are dropped and refs_unsettled is decremented atomically under NoStop. */
static void ldr_enum_release_walk_locked(ldr_enum_walk *w, tt::UnwindUndo &end_u)
{
    if (!w->collect_checked) {
        w->collect_checked = true;
        w->collect = (tt_loader::module_releases != w->rel0);
    }
    while (!w->pinned.empty()) {
        ldr_enum_walk::pinned_mod pm;
        {
            tt::NoStop ns;
            pm = w->pinned.back();
            w->pinned.pop_back();
        }
        tt_loader::release_snapshot_one(pm.m, pm.base, w->collect);
    }
    {
        tt::NoStop ns;
        end_u.end();
        __atomic_sub_fetch(&tt_loader::refs_unsettled, 1, __ATOMIC_SEQ_CST);
    }
    delete w;
}
static void ldr_enum_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_ldr_enum_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        if (__atomic_load_n(&g_ldr_enum_retired, __ATOMIC_RELAXED))
            tt_retire_drain_mark(&g_ldr_enum_drain_hook);
        return;
    }
    tt::UnwindUndo repush((void *)nullptr, ldr_enum_retire_at_end, /*at_end=*/true);
    ldr_enum_walk *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_ldr_enum_retired, (ldr_enum_walk *)nullptr, __ATOMIC_SEQ_CST);
        repush.held(list);
    }
    while (list) {
        tt::UnwindUndo cur_end((void *)nullptr, ldr_enum_retire_at_end, /*at_end=*/true);
        ldr_enum_walk *w = list;
        ldr_enum_walk *nxt = w->retire_next;
        {
            tt::NoStop ns;
            repush.held(nxt);
            w->retire_next = nullptr;
            cur_end.held(w);
        }
        list = nxt;
        {
            tt::LoaderUnwindLock l;
            ldr_enum_release_walk_locked(w, cur_end);
        }
    }
    repush.end();
}
/* callback(entry, context, &stop) for each module in load order, the loader lock held (Windows) */
static WINAPI NTSTATUS tt_LdrEnumerateLoadedModules(void *reserved, void (WINAPI *cb)(LDR_DATA_TABLE_ENTRY *, void *, BOOLEAN *), void *ctx)
{
    if (reserved || !cb) return ST_INVALID_PARAMETER;
    if (!tt_code_callable((const void *)cb)) return ST_ACCESS_VIOLATION;
    ldr_enum_drain_retired();
    tt::UnwindUndo w_seh((void *)nullptr, [](void *p) { if (p) ldr_enum_drain_retired(); }, /*at_end=*/false);
    tt::UnwindUndo w_end((void *)nullptr, ldr_enum_retire_at_end, /*at_end=*/true);
    tt::LoaderUnwindLock l;   /* (bug: an exception that left cb kept the lock, every other thread's next loader call hung) */
    uint8_t *peb = tt_current_peb();
    void *ldr_raw = nullptr;
    if (!peb || !tt_peek_ptr(peb + PEB_Ldr, &ldr_raw) || !ldr_raw) return ST_SUCCESS;
    PEB_LDR_DATA *ldr = (PEB_LDR_DATA *)ldr_raw;
    /* Pin dynamic modules before invoking cb so re-entrant FreeLibrary inside cb cannot free LDR_DATA_TABLE_ENTRY mid-walk. */
    ldr_enum_walk *w = new (std::nothrow) ldr_enum_walk{ {}, {}, tt_loader::module_releases, false, false, nullptr };
    if (!w) return ST_NO_MEMORY;
    {
        tt::NoStop ns;
        __atomic_add_fetch(&tt_loader::refs_unsettled, 1, __ATOMIC_SEQ_CST);   /* release_walk: over */
        w_end.held(w);
        w_seh.held((void *)1);
    }
    void *list_head = &ldr->InLoadOrderModuleList;
    void *cur = nullptr;
    bool oom = false;
    if (tt_peek_ptr(&ldr->InLoadOrderModuleList.Flink, &cur)) {
        void *slow = cur;
        bool adv_slow = false;
        while (cur && cur != list_head) {
            LDR_DATA_TABLE_ENTRY *d = (LDR_DATA_TABLE_ENTRY *)cur;
            void *next = nullptr, *dll_base = nullptr;
            if (!tt_peek_ptr(&((LIST_ENTRY *)cur)->Flink, &next) || !tt_peek_ptr(&d->DllBase, &dll_base)) break;
            tt_module *m = dll_base ? tt::find_module_by_addr_locked(dll_base) : nullptr;
            bool pin = m && m->ldr == d && !m->builtin && !m->pinned && !m->unloading && m != tt_main_module && m->refcount > 0;
            if ((pin && !tt::try_vec_grow(w->pinned, w->pinned.size() + 1)) ||
                !tt::try_vec_grow(w->all, w->all.size() + 1)) {
                oom = true;
                break;
            }
            if (pin) {
                tt::NoStop ns;
                __atomic_add_fetch(&m->refcount, 1, __ATOMIC_SEQ_CST);
                w->pinned.push_back({ m, m->base });
            }
            w->all.push_back(d);
            cur = next;
            if (adv_slow) {
                void *snext = nullptr;
                if (!tt_peek_ptr(&((LIST_ENTRY *)slow)->Flink, &snext)) break;
                slow = snext;
            }
            adv_slow = !adv_slow;
            if (cur && cur == slow) break;
        }
    }
    if (oom) {
        ldr_enum_release_walk_locked(w, w_end);
        w_seh.end();
        return ST_NO_MEMORY;
    }
    BOOLEAN stop = FALSE;
    NTSTATUS ret = ST_SUCCESS;
    for (LDR_DATA_TABLE_ENTRY *d : w->all) {
        if (!tt_code_callable((const void *)cb)) { ret = ST_ACCESS_VIOLATION; break; }
        { tt::AppCall app; cb(d, ctx, &stop); }
        if (stop) break;
    }
    ldr_enum_release_walk_locked(w, w_end);
    w_seh.end();
    return ret;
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
    bool oom = false;
    {
        tt::LoaderScopedLock l;
        uint8_t *peb = tt_current_peb();
        void *ldr_raw = nullptr;
        if (peb && tt_peek_ptr(peb + PEB_Ldr, &ldr_raw) && ldr_raw) {
            PEB_LDR_DATA *ldr = (PEB_LDR_DATA *)ldr_raw;
            void *list_head = &ldr->InLoadOrderModuleList;
            void *cur = nullptr;
            if (tt_peek_ptr(&ldr->InLoadOrderModuleList.Flink, &cur)) {
                void *slow = cur;
                bool adv_slow = false;
                USHORT i = 0;
                while (cur && cur != list_head) {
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
                    m.LoadOrderIndex = m.InitOrderIndex = i++;
                    m.LoadCount = load_cnt;
                    if (tt_peek_ptr(&d->FullDllName.Buffer, &name_buf) && name_buf) {
                        size_t wlen = 0;
                        if (tt_safe_wcsnlen((const WCHAR *)name_buf, 32768, &wlen) && wlen && wlen < 32768) {
                            WCHAR wbuf[sizeof m.FullPathName];
                            size_t cn = wlen < sizeof m.FullPathName ? wlen : sizeof m.FullPathName;
                            if (tt_peek_copy(wbuf, name_buf, cn * sizeof(WCHAR)))
                                tt_utf16_to_acp_cut(wbuf, cn, m.FullPathName, sizeof m.FullPathName);
                        }
                    }
                    /* by characters: the second byte of one can be a '\\' (932, 936) */
                    for (const char *c = m.FullPathName; *c; c = tt_cp_next_char(tt_acp, c))
                        if (*c == '\\') m.NameOffset = (USHORT)(c + 1 - m.FullPathName);
                    if (!tt::try_vec_grow(mods, mods.size() + 1)) { oom = true; break; }
                    mods.push_back(m);
                    cur = next;
                    if (adv_slow) {
                        void *snext = nullptr;
                        if (!tt_peek_ptr(&((LIST_ENTRY *)slow)->Flink, &snext)) break;
                        slow = snext;
                    }
                    adv_slow = !adv_slow;
                    if (cur && cur == slow) break;
                }
            }
        }
    }
    if (oom || mods.size() > ((size_t)UINT32_MAX - head) / E) return ST_NO_MEMORY;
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
        if (u.Length) {
            if (!u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &pst))
                return u.Buffer ? pst : ST_ACCESS_VIOLATION;
            size_t chars = u.Length / 2;
            if (!tt::try_str_reset_resize(d, chars)) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
            if (chars && !tt_peek_copy(d.data(), u.Buffer, chars * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
        }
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
    std::vector<WCHAR> buf;
    DWORD cap = gd(0, NULL);
    DWORD n = 0;
    for (;;) {
        if (!cap) { n = 0; break; }
        if (!tt::try_vec_grow(buf, cap)) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
        buf.resize(cap);
        n = gd(cap, buf.data());
        if (n < cap) break;
        cap = n;
    }
    if (n >= 0x7FFFu) return (NTSTATUS)0xC0000106u /* STATUS_NAME_TOO_LONG */;
    USHORT need = (USHORT)((n + 1) * 2);
    if (d.MaximumLength < need) {
        if (!tt_poke_copy(&dir->Length, &need, sizeof need)) return ST_ACCESS_VIOLATION;
        if (d.MaximumLength >= sizeof(WCHAR) && d.Buffer) {
            if (!tt_probe_write_range(d.Buffer, sizeof(WCHAR), &pst)) return pst;
            WCHAR nul = 0;
            if (!tt_poke_copy(d.Buffer, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
        }
        return ST_BUFFER_TOO_SMALL;
    }
    if (!d.Buffer || !tt_probe_write_range(d.Buffer, need, &pst))
        return d.Buffer ? pst : ST_ACCESS_VIOLATION;
    if (n) {
        buf[n] = 0;
        if (!tt_poke_copy(d.Buffer, buf.data(), need)) return ST_ACCESS_VIOLATION;
    } else {
        WCHAR nul = 0;
        if (!tt_poke_copy(d.Buffer, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
    }
    USHORT out_len = (USHORT)(n * 2);
    if (!tt_poke_copy(&dir->Length, &out_len, sizeof out_len)) return ST_ACCESS_VIOLATION;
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

template <class Call>
static std::u16string query_dir(Call call)
{
    WCHAR tmp[260] = {};
    DWORD n = call(tmp, 260);
    if (!n) return {};
    if (n < 260) return std::u16string((const char16_t *)tmp, n);
    for (DWORD cap = n + 1;;) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes)) return {};
        std::unique_ptr<WCHAR[]> dyn(new (std::nothrow) WCHAR[cap]);
        if (!dyn) return {};
        DWORD n2 = call(dyn.get(), cap);
        if (!n2) return {};
        if (n2 < cap) {
            std::u16string out;
            if (!tt::try_str_reserve(out, n2)) return {};
            out.assign((const char16_t *)dyn.get(), n2);
            return out;
        }
        if (n2 >= UINT32_MAX) return {};
        cap = n2 + 1;
    }
}

static bool append_env_path(std::u16string &result, DWORD (WINAPI *genv)(const WCHAR *, WCHAR *, DWORD))
{
    if (!genv) return true;
    static const WCHAR kPathVar[] = { 'P', 'A', 'T', 'H', 0 };
    DWORD pn = genv(kPathVar, nullptr, 0);
    if (pn <= 1) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)pn, sizeof(WCHAR), &bytes) || !tt::try_alloc_probe(bytes))
        return false;
    std::vector<WCHAR> env_path(pn);
    DWORD got = genv(kPathVar, env_path.data(), pn);
    if (got > 0 && got < pn) {
        size_t len = got;
        while (len > 3 && (env_path[len - 1] == '\\' || env_path[len - 1] == '/')) len--;
        size_t need = 0;
        if (__builtin_add_overflow(result.size(), len + 1u, &need) || !tt::try_str_reserve(result, need))
            return false;
        if (!result.empty()) result.push_back(u';');
        result.append((const char16_t *)env_path.data(), len);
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

    std::u16string mod_str, mod_dir;
    if (module) {
        size_t mlen = 0;
        tt_peek_fault_vm = 0;
        if (!tt_peek_len(module, &mlen))
            return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : ST_ACCESS_VIOLATION;
        tt::guest_array<WCHAR, 128> mbuf(mlen + 1);
        if (!mbuf.p) return ST_NO_MEMORY;
        tt_peek_fault_vm = 0;
        if (!mbuf.read(module, mlen))
            return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : ST_ACCESS_VIOLATION;
        mbuf.p[mlen] = 0;
        mod_str = (const char16_t *)mbuf.p;
        mod_dir = dir_of_wpath(mbuf.p, !(flags & kAltered));
    }
    bool mod_abs = absolute_path(mod_str);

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
    API(hfree, "ntdll", RtlFreeHeap, BOOLEAN (WINAPI *RtlFreeHeap_t)(HANDLE, ULONG, void *));

    std::u16string sys = gsys ? query_dir([&](WCHAR *p, DWORD c) -> DWORD { return gsys(p, c); }) : std::u16string();
    std::u16string win = gwin ? query_dir([&](WCHAR *p, DWORD c) -> DWORD { return gwin(p, c); }) : std::u16string();
    std::u16string dlldir = gdll ? query_dir([&](WCHAR *p, DWORD c) -> DWORD { return gdll(c, p); }) : std::u16string();

    std::u16string app_dir;
    {
        tt::LoaderScopedLock l;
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
            if (!dlldir.empty()) {
                bool dup = false;
                for (const auto &s : seen_user) if (same_wdir(s, dlldir)) { dup = true; break; }
                if (!dup) append_search_dir(result, dlldir);
            }
        }
        if ((eff & kSysDir) && !sys.empty()) append_search_dir(result, sys);
    } else {
        if ((flags & kAltered) && !mod_dir.empty()) append_search_dir(result, mod_dir);
        else append_search_dir(result, app_dir);
        if (!dlldir.empty()) append_search_dir(result, dlldir);
        if (!sys.empty()) append_search_dir(result, sys);
        if (!win.empty()) {
            append_search_dir(result, win + u"\\system");
            append_search_dir(result, win);
        }
        if (dlldir.empty()) append_search_dir(result, u".");
        if (!append_env_path(result, genv)) return ST_NO_MEMORY;
    }

    SIZE_T bytes = (result.size() + 1) * sizeof(WCHAR);
    HANDLE heap = gph ? gph() : nullptr;
    WCHAR *buf = (halloc && heap) ? (WCHAR *)halloc(heap, 0, bytes) : nullptr;
    if (!buf) return ST_NO_MEMORY;
    if (!result.empty()) memcpy(buf, result.data(), result.size() * sizeof(WCHAR));
    buf[result.size()] = 0;
    WCHAR *nil = nullptr;
    if ((unknown && !tt_poke_copy(unknown, &nil, sizeof nil)) || !tt_poke_copy(path, &buf, sizeof buf)) {
        if (hfree) hfree(heap, 0, buf);
        return ST_ACCESS_VIOLATION;
    }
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
    API(hfree, "ntdll", RtlFreeHeap, BOOLEAN (WINAPI *RtlFreeHeap_t)(HANDLE, ULONG, void *));

    std::u16string sys = gsys ? query_dir([&](WCHAR *p, DWORD c) -> DWORD { return gsys(p, c); }) : std::u16string();
    std::u16string win = gwin ? query_dir([&](WCHAR *p, DWORD c) -> DWORD { return gwin(p, c); }) : std::u16string();
    std::u16string app_dir;
    {
        tt::LoaderScopedLock l;
        if (tt_main_module && tt_main_module->win_path) app_dir = dir_of_wpath(tt_main_module->win_path);
    }
    bool include_cwd = true;
    bool safe_mode = !exe_mode && (__atomic_load_n(&g_path_safe_mode, __ATOMIC_ACQUIRE) != 0);
    if (exe_mode && exe_name) {
        std::u16string exe_snap;
        bool oom = false;
        if (!tt_peek_guest_wstr(exe_name, exe_snap, false, &oom))
            return oom ? ST_NO_MEMORY : (NTSTATUS)0xC0000005;
        bool has_slash = (exe_snap.find(u'\\') != std::u16string::npos);
        if (!has_slash && genv) {
            static const char16_t kNoCwd[] = u"NoDefaultCurrentDirectoryInExePath";
            if (genv((const WCHAR *)kNoCwd, nullptr, 0) > 0 || tt_get_last_error() != ERROR_ENVVAR_NOT_FOUND)
                include_cwd = false;
        }
    }

    std::u16string result;
    append_search_dir(result, app_dir);
    if (include_cwd && !safe_mode) append_search_dir(result, u".");
    if (!sys.empty()) append_search_dir(result, sys);
    if (!win.empty()) {
        append_search_dir(result, win + u"\\system");
        append_search_dir(result, win);
    }
    if (include_cwd && safe_mode) append_search_dir(result, u".");
    if (!append_env_path(result, genv)) return ST_NO_MEMORY;
    SIZE_T bytes = (result.size() + 1) * sizeof(WCHAR);
    HANDLE heap = gph ? gph() : nullptr;
    WCHAR *buf = (halloc && heap) ? (WCHAR *)halloc(heap, 0, bytes) : nullptr;
    if (!buf) return ST_NO_MEMORY;
    if (!result.empty()) memcpy(buf, result.data(), result.size() * sizeof(WCHAR));
    buf[result.size()] = 0;
    if (!tt_poke_copy(out_path, &buf, sizeof buf)) {
        if (hfree) hfree(heap, 0, buf);
        return ST_ACCESS_VIOLATION;
    }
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

static NTSTATUS query_value_partial(HANDLE hk, const UNICODE_STRING *vs, std::vector<BYTE> &out,
                                    ULONG *vtype, ULONG *dlen, ULONG max_data)
{
    BYTE sbuf[256];
    ULONG got = 0;
    NTSTATUS st = tt_nt_query_value_key_internal(hk, vs, 2 /* KeyValuePartialInformation */, sbuf, sizeof sbuf, &got);
    const BYTE *src = sbuf;
    size_t src_sz = sizeof sbuf;
    for (int tries = 0; (st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL) && got >= 12u && tries < 8; tries++) {
        ULONG need_data = got - 12u;
        if (need_data > max_data) {
            if (vtype && src_sz >= 12u) memcpy(vtype, src + 4, 4);
            if (dlen) *dlen = need_data;
            return ST_BUFFER_OVERFLOW;
        }
        if (!tt::try_vec_grow(out, got)) return ST_NO_MEMORY;
        out.resize(got);
        st = tt_nt_query_value_key_internal(hk, vs, 2, out.data(), (ULONG)out.size(), &got);
        src = out.data();
        src_sz = out.size();
    }
    if (st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL) {
        if (vtype && src_sz >= 12u) memcpy(vtype, src + 4, 4);
        if (dlen && got >= 12u) *dlen = got - 12u;
        return st;
    }
    if (st) return st;
    ULONG vt = 0, dl = 0;
    memcpy(&vt, src + 4, 4);
    memcpy(&dl, src + 8, 4);
    if (vtype) *vtype = vt;
    if (dlen) *dlen = dl;
    if (dl > max_data) return ST_BUFFER_OVERFLOW;
    if (src == sbuf) {
        if (!tt::try_vec_grow(out, 12u + dl)) return ST_NO_MEMORY;
        out.assign(sbuf, sbuf + 12u + dl);
    }
    return ST_SUCCESS;
}

/* key: the image path (its base name names the key); type REG_DWORD reads a number (a string value
 * as hex, as Windows), else the raw data */
static WINAPI NTSTATUS tt_LdrQueryImageFileExecutionOptions(const UNICODE_STRING *key, const WCHAR *value, ULONG type, void *data, ULONG in_size, ULONG *out_size)
{
    if (!key || !value) return ST_INVALID_PARAMETER;
    if ((uintptr_t)value > tt_probe_user_max()) return ST_ACCESS_VIOLATION;
    NTSTATUS pst = 0;
    std::u16string k;
    if (!tt_probe_unicode_string(key, k, &pst)) return pst;
    if (out_size && !tt_probe_write_range(out_size, sizeof(*out_size), &pst)) return pst;
    if (in_size && !tt_probe_write_range(data, in_size, &pst)) return pst;
    std::u16string vname;
    bool terminated = false;
    for (size_t i = 0; i < 32768u; i++) {
        WCHAR c = 0;
        if (!tt_probe_read_val(value + i, &c, &pst)) return pst;
        if (!c) { terminated = true; break; }
        if (!tt::try_str_reserve(vname, vname.size() + 1u)) return ST_NO_MEMORY;
        vname.push_back(c);
    }
    if (!terminated) return ST_ACCESS_VIOLATION;
    struct OA { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SD, *SQOS; };
    API(close, "ntdll", NtClose, NTSTATUS (WINAPI *NtClose_t)(HANDLE));
    size_t bs = k.find_last_of(u'\\');
    std::u16string path = u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" +
                          (bs == std::u16string::npos ? k : k.substr(bs + 1));
    if (path.size() >= 0x7FFFu) return (NTSTATUS)0xC0000106u;   /* STATUS_NAME_TOO_LONG */
    UNICODE_STRING ps = {}; ps.Length = ps.MaximumLength = (USHORT)(path.size() * 2); ps.Buffer = (WCHAR *)path.c_str();
    OA oa = { sizeof oa, NULL, &ps, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hk = NULL;
    if (NTSTATUS st = tt_nt_open_key_ex_internal(&hk, 1 /* KEY_QUERY_VALUE */, &oa, 0, false)) return st;
    UNICODE_STRING vs = {};
    vs.Length = vs.MaximumLength = (USHORT)(vname.size() * 2);
    vs.Buffer = (WCHAR *)vname.c_str();
    auto poke_fault = []() -> NTSTATUS {
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
    };
    /* KEY_VALUE_PARTIAL_INFORMATION { TitleIndex, Type, DataLength, Data[] } */
    std::vector<BYTE> buf;
    ULONG vt = 0, len = 0;
    NTSTATUS st;
    if (type == 4 /* REG_DWORD */) {
        ULONG dw_len = sizeof(ULONG);
        if (in_size < sizeof(ULONG)) {
            st = ST_BUFFER_OVERFLOW;
            if (out_size) {
                if (!tt_probe_write_range(out_size, sizeof *out_size, &pst)) st = pst;
                else if (!tt_poke_copy(out_size, &dw_len, sizeof dw_len)) st = poke_fault();
            }
        } else if (!(st = query_value_partial(hk, &vs, buf, &vt, &len, UINT32_MAX))) {
            ULONG v = 0;
            if (vt == 4 && len >= 4 && 12u + 4u <= buf.size()) memcpy(&v, buf.data() + 12, 4);
            else if (buf.size() > 12u) {   /* a string: hex digits */
                const char16_t *s = (const char16_t *)(buf.data() + 12);
                ULONG chars = std::min<ULONG>(len / 2, (ULONG)((buf.size() - 12u) / 2));
                for (ULONG i = 0; i < chars && s[i]; i++) {
                    char16_t c = s[i]; int d = c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1;
                    if (d < 0) break;
                    v = v * 16 + (ULONG)d;
                }
            }
            if (!data) st = ST_ACCESS_VIOLATION;
            else if (!tt_probe_write_range(data, sizeof v, &pst)) st = pst;
            else if (out_size && !tt_probe_write_range(out_size, sizeof *out_size, &pst)) st = pst;
            else if (!tt_poke_copy(data, &v, sizeof v)) st = poke_fault();
            else if (out_size && !tt_poke_copy(out_size, &dw_len, sizeof dw_len)) st = poke_fault();
        }
    } else {
        st = query_value_partial(hk, &vs, buf, &vt, &len, in_size);
        if (st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL) {
            if (out_size) {
                if (!tt_probe_write_range(out_size, sizeof *out_size, &pst)) st = pst;
                else if (!tt_poke_copy(out_size, &len, sizeof len)) st = poke_fault();
            }
        } else if (!st) {
            const bool copy_data = len && 12u + len <= buf.size();
            if (len && !data) st = ST_ACCESS_VIOLATION;
            else if (copy_data && !tt_probe_write_range(data, len, &pst)) st = pst;
            else if (out_size && !tt_probe_write_range(out_size, sizeof *out_size, &pst)) st = pst;
            else if (copy_data && !tt_poke_copy(data, buf.data() + 12, len)) st = poke_fault();
            else if (out_size && !tt_poke_copy(out_size, &len, sizeof len)) st = poke_fault();
        }
    }
    close(hk);
    return st;
}

/* ================================================================== PE checksum & import hash */

extern WINAPI bool tt_loader_in_callout(void); /* src/loader.cpp */

namespace {

struct RegularPeFd {
    tt::Ref obj;
    int fd = -1;
    uint64_t size = 0;
};

struct FdPeHdr {
    uint16_t characteristics = 0;
    uint32_t checksum = 0;
    uint32_t size_of_headers = 0;
    uint32_t imp_rva = 0;
    uint32_t imp_sz = 0;
    bool is_pe64 = false;
    uint64_t file_size = 0;
    struct Sec { uint32_t vsize, va, raw_sz, raw_ptr; };
    std::vector<Sec> secs;
};

/* SIB-FCAP-3: Validate regular PE file handle without slurping the file into RAM (zero SIGBUS,
 * preserves fd seek offset, supports full 4 GiB PE files on both x64 and i386). */
NTSTATUS open_regular_pe_fd(HANDLE file, RegularPeFd *out)
{
    tt::Ref obj;
    DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(file, TT_OBJ_FILE, obj, &rights)) return st;
    if (!tt_rights_all(rights, 0x1u /* FILE_READ_DATA */)) return ST_ACCESS_DENIED;
    if (obj->u.file.fd < 0 || obj->u.file.pipe || obj->u.file.sock || obj->u.file.hid || obj->u.file.comm)
        return ST_INVALID_HANDLE;
    struct stat st = {};
    if (fstat(obj->u.file.fd, &st) != 0 || !S_ISREG(st.st_mode)) return ST_INVALID_IMAGE_FORMAT;
    if (st.st_size < 0x40) return ST_INVALID_IMAGE_FORMAT;
    out->fd = obj->u.file.fd;
    out->size = (uint64_t)st.st_size;
    out->obj = std::move(obj);
    return ST_SUCCESS;
}

NTSTATUS parse_pe_fd(int fd, uint64_t file_sz, FdPeHdr *out)
{
    uint8_t dos[0x40];
    if (file_sz < sizeof dos || !tt_pread_all(fd, dos, sizeof dos, 0)) return ST_INVALID_IMAGE_FORMAT;
    if (tt_pe_rd16(dos) != 0x5A4Du) return ST_INVALID_IMAGE_FORMAT;
    uint32_t e = tt_pe_rd32(dos + 0x3Cu);
    uint64_t opt_off = (uint64_t)e + 24u;
    if (!e || opt_off > file_sz || file_sz - opt_off < 2u) return ST_INVALID_IMAGE_FORMAT;
    uint8_t coff[26];
    if (!tt_pread_all(fd, coff, sizeof coff, e) || tt_pe_rd32(coff) != 0x00004550u) return ST_INVALID_IMAGE_FORMAT;
    uint16_t nsec = tt_pe_rd16(coff + 6u);
    uint16_t opt_sz = tt_pe_rd16(coff + 20u);
    uint16_t chars = tt_pe_rd16(coff + 22u);
    uint16_t magic = tt_pe_rd16(coff + 24u);
    bool pe64 = (magic == 0x020Bu);
    if (!pe64 && magic != 0x010Bu) return ST_INVALID_IMAGE_FORMAT;
    size_t min_opt = pe64 ? 112u : 96u;
    if (opt_sz < min_opt || (uint64_t)opt_sz > file_sz - opt_off) return ST_INVALID_IMAGE_FORMAT;
    uint64_t sec_off = opt_off + (uint64_t)opt_sz;
    uint64_t sec_bytes = (uint64_t)nsec * 40u;
    if (sec_off > file_sz || sec_bytes > file_sz - sec_off) return ST_INVALID_IMAGE_FORMAT;
    size_t tail_sz = (size_t)opt_sz + (size_t)sec_bytes;
    uint8_t *tail = (uint8_t *)malloc(tail_sz);
    if (!tail) return ST_NO_MEMORY;
    if (!tt_pread_all(fd, tail, tail_sz, opt_off)) { free(tail); return ST_INVALID_IMAGE_FORMAT; }

    out->characteristics = chars;
    out->is_pe64 = pe64;
    out->size_of_headers = tt_pe_rd32(tail + 60u);
    out->checksum = tt_pe_rd32(tail + 64u);
    out->file_size = file_sz;
    out->imp_rva = 0;
    out->imp_sz = 0;
    uint32_t ndirs = tt_pe_rd32(tail + (pe64 ? 108u : 92u));
    uint32_t max_opt_dirs = (uint32_t)(((size_t)opt_sz - min_opt) / 8u);
    if (ndirs > 16u) ndirs = 16u;
    if (ndirs > max_opt_dirs) ndirs = max_opt_dirs;
    if (ndirs > 1u) {
        const uint8_t *imp_dd = tail + min_opt + 8u;
        out->imp_rva = tt_pe_rd32(imp_dd);
        out->imp_sz = tt_pe_rd32(imp_dd + 4u);
    }
    out->secs.resize(nsec);
    const uint8_t *sp = tail + opt_sz;
    for (uint16_t i = 0; i < nsec; i++, sp += 40u) {
        out->secs[i] = { tt_pe_rd32(sp + 8u), tt_pe_rd32(sp + 12u), tt_pe_rd32(sp + 16u), tt_pe_rd32(sp + 20u) };
    }
    free(tail);
    return ST_SUCCESS;
}

uint64_t pe_fd_rva_to_off(const FdPeHdr &pe, uint32_t rva, uint32_t need)
{
    if (rva < pe.size_of_headers) {
        if ((uint64_t)rva <= pe.file_size && (uint64_t)need <= pe.file_size - rva && (need > 0u || (uint64_t)rva < pe.file_size))
            return (uint64_t)rva;
        return (uint64_t)-1;
    }
    for (const auto &s : pe.secs) {
        uint32_t span = s.vsize > s.raw_sz ? s.vsize : s.raw_sz;
        if (rva >= s.va && (rva - s.va) < span) {
            uint32_t delta = rva - s.va;
            if (delta >= s.raw_sz || need > s.raw_sz - delta) return (uint64_t)-1;
            uint64_t foff = (uint64_t)s.raw_ptr + (uint64_t)delta;
            if (foff > pe.file_size || (uint64_t)need > pe.file_size - foff || (need == 0u && foff >= pe.file_size))
                return (uint64_t)-1;
            return foff;
        }
    }
    return (uint64_t)-1;
}

NTSTATUS stream_pe_checksum_fd(int fd, uint64_t file_sz, uint32_t stored_checksum, uint32_t *out_checksum)
{
    constexpr size_t kChunk = 65536u;
    uint8_t *buf = (uint8_t *)malloc(kChunk);
    if (!buf) return ST_NO_MEMORY;
    uint32_t sum = 0;
    uint64_t off = 0;
    while (off < file_sz) {
        size_t want = (size_t)std::min<uint64_t>(kChunk, file_sz - off);
        ssize_t got = tt_pread_some(fd, buf, want, off);
        if (got < 0) { free(buf); return ST_INVALID_IMAGE_FORMAT; }
        if (got == 0) break;
        sum = tt_pe_checksum_update(sum, off, buf, (size_t)got);
        off += (uint64_t)got;
    }
    free(buf);
    if (off < 0x40u) return ST_INVALID_IMAGE_FORMAT;
    *out_checksum = tt_pe_checksum_finalize(sum, off, stored_checksum);
    return ST_SUCCESS;
}

bool parse_pe_buffer(const uint8_t *b, size_t len, tt_pe_view *pe, bool probe_guest = false)
{
    if (probe_guest) {
        NTSTATUS pst = 0;
        if (!b || len < 0x40u || !tt_probe_read_range(b, 0x40u, &pst)) return false;
        uint8_t dos[0x40];
        if (!tt_peek_copy(dos, b, sizeof dos)) return false;
        uint32_t e = tt_pe_rd32(dos + 0x3Cu);
        size_t opt_off = 0, sec_off = 0, sec_bytes = 0, hdr_end = 0;
        if (!e || __builtin_add_overflow((size_t)e, (size_t)24u, &opt_off) || opt_off > len || len - opt_off < 2u ||
            !tt_probe_read_range(b + e, 24u + 2u, &pst)) return false;
        uint8_t coff[26];
        if (!tt_peek_copy(coff, b + e, sizeof coff)) return false;
        uint16_t nsec = tt_pe_rd16(coff + 6u), opt_sz = tt_pe_rd16(coff + 20u);
        if (__builtin_add_overflow(opt_off, (size_t)opt_sz, &sec_off) ||
            __builtin_mul_overflow((size_t)nsec, (size_t)40u, &sec_bytes) ||
            __builtin_add_overflow(sec_off, sec_bytes, &hdr_end) ||
            hdr_end > len ||
            !tt_probe_read_range(b, hdr_end, &pst))
            return false;
        tt::TryBuf snap;
        if (!snap.resize(hdr_end) || !tt_peek_copy(snap.bytes(), b, hdr_end)) return false;
        if (!tt_pe_parse(snap.bytes(), snap.size(), pe)) return false;
        pe->base = nullptr;
        return true;
    }
    return tt_pe_parse(b, len, pe);
}

NTSTATUS read_fd_cstr(int fd, const FdPeHdr &pe, uint32_t rva, tt::TryBuf *out)
{
    out->drop_front(out->size());
    uint64_t off = pe_fd_rva_to_off(pe, rva, 1u);
    if (off == (uint64_t)-1) return ST_INVALID_IMAGE_FORMAT;
    char chunk[256];
    uint64_t cur = off;
    while (cur < pe.file_size) {
        size_t want = (size_t)std::min<uint64_t>(sizeof chunk, pe.file_size - cur);
        ssize_t got = tt_pread_some(fd, chunk, want, cur);
        if (got <= 0) return ST_INVALID_IMAGE_FORMAT;
        const void *nul = memchr(chunk, 0, (size_t)got);
        if (nul) {
            size_t n = (size_t)((const char *)nul - chunk);
            if (!out->append(chunk, n) || !out->append("", 1u)) return ST_NO_MEMORY;
            return ST_SUCCESS;
        }
        if (!out->append(chunk, (size_t)got)) return ST_NO_MEMORY;
        cur += (uint64_t)got;
    }
    return ST_INVALID_IMAGE_FORMAT;
}

NTSTATUS walk_pe_imports_fd(int fd, const FdPeHdr &pe, void (WINAPI *cb)(void *, const char *), void *cb_param,
                            std::vector<std::pair<std::string, std::string>> *pairs_out)
{
    if (!pe.imp_rva || !pe.imp_sz) return ST_SUCCESS;
    uint64_t imp_off = pe_fd_rva_to_off(pe, pe.imp_rva, 0u);
    if (imp_off == (uint64_t)-1) return ST_SUCCESS;
    uint8_t dbuf[1020]; /* 51 * 20-byte IMAGE_IMPORT_DESCRIPTOR batch */
    uint64_t d_cur = imp_off;
    bool imp_done = false;
    while (!imp_done && d_cur <= pe.file_size && pe.file_size - d_cur >= 20u) {
        size_t want = (size_t)std::min<uint64_t>(sizeof dbuf, pe.file_size - d_cur);
        want -= want % 20u;
        if (!want) break;
        ssize_t dgot = tt_pread_some(fd, dbuf, want, d_cur);
        if (dgot < 20) break;
        size_t ndesc = (size_t)dgot / 20u;
        for (size_t di = 0; di < ndesc; di++) {
            const uint8_t *desc = dbuf + di * 20u;
            uint32_t oft = tt_pe_rd32(desc + 0u), name_rva = tt_pe_rd32(desc + 12u), ft = tt_pe_rd32(desc + 16u);
            if (!oft && !name_rva && !ft) { imp_done = true; break; }
            if (!name_rva) continue;
            if (cb) {
                char *gname = nullptr;
                {
                    tt::TryBuf dll_buf;
                    NTSTATUS cst = read_fd_cstr(fd, pe, name_rva, &dll_buf);
                    if (cst == ST_NO_MEMORY) return ST_NO_MEMORY;
                    if (cst != ST_SUCCESS) continue;
                    if (!tt_code_callable((const void *)cb)) return ST_ACCESS_VIOLATION;
                    size_t nsz = dll_buf.size();
                    gname = (char *)tt_heap_alloc(nsz, false);
                    if (!gname) return ST_NO_MEMORY;
                    memcpy(gname, dll_buf.data(), nsz);
                }
                {
                    tt::UnwindUndo gname_undo(gname, [](void *p) { tt_heap_free(p); });
                    tt::AppCall app;
                    cb(cb_param, gname);
                }
                tt_heap_free(gname);
            }
            if (pairs_out) {
                tt::TryBuf dll_buf;
                NTSTATUS cst = read_fd_cstr(fd, pe, name_rva, &dll_buf);
                if (cst == ST_NO_MEMORY) return ST_NO_MEMORY;
                if (cst != ST_SUCCESS) continue;
                uint32_t thunk_rva = oft ? oft : ft;
                uint64_t t_off = thunk_rva ? pe_fd_rva_to_off(pe, thunk_rva, 0u) : (uint64_t)-1;
                if (t_off != (uint64_t)-1) {
                    size_t stride = pe.is_pe64 ? 8u : 4u;
                    size_t dlen = dll_buf.size() ? dll_buf.size() - 1u : 0u;
                    std::string dll_low;
                    if (dlen > dll_low.max_size()) return ST_NO_MEMORY;
                    if (dlen > dll_low.capacity()) {
                        size_t dprobe = 0;
                        if (__builtin_add_overflow(dlen, (size_t)65u, &dprobe) || !tt::try_alloc_probe(dprobe))
                            return ST_NO_MEMORY;
                    }
                    if (dlen) dll_low.assign(dll_buf.data(), dlen);
                    dll_buf = tt::TryBuf{};
                    for (char &c : dll_low) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                    auto push_pair = [&](std::string &&fn_s) -> bool {
                        size_t need = 0;
                        if (pairs_out->size() == pairs_out->capacity()) {
                            size_t ncap = pairs_out->capacity() ? pairs_out->capacity() : 1u;
                            if (__builtin_mul_overflow(ncap, (size_t)2u, &ncap) ||
                                ncap > pairs_out->max_size() ||
                                __builtin_mul_overflow(ncap, sizeof((*pairs_out)[0]), &need))
                                return false;
                        }
                        if (dll_low.size() > 15u) {
                            size_t dcopy = 0;
                            if (__builtin_add_overflow(dll_low.size(), (size_t)65u, &dcopy) ||
                                __builtin_add_overflow(need, dcopy, &need))
                                return false;
                        }
                        if (need && !tt::try_alloc_probe(need)) return false;
                        pairs_out->emplace_back(dll_low, std::move(fn_s));
                        return true;
                    };
                    uint8_t tbuf[1024];
                    uint64_t cur = t_off;
                    bool done = false;
                    while (!done && cur <= pe.file_size && pe.file_size - cur >= stride) {
                        size_t avail = (size_t)std::min<uint64_t>(sizeof tbuf, pe.file_size - cur);
                        avail -= avail % stride;
                        if (!avail) break;
                        ssize_t got = tt_pread_some(fd, tbuf, avail, cur);
                        if (got < (ssize_t)stride) break;
                        size_t nent = (size_t)got / stride;
                        for (size_t ei = 0; ei < nent; ei++) {
                            uint64_t val = 0;
                            if (pe.is_pe64) {
                                val = tt_pe_rd64(tbuf + ei * 8u);
                                if (!val) { done = true; break; }
                                if (val & (1ull << 63)) {
                                    char obuf[32];
                                    snprintf(obuf, sizeof obuf, "#%llu", (unsigned long long)(val & 0xFFFFu));
                                    if (!push_pair(std::string(obuf))) return ST_NO_MEMORY;
                                    continue;
                                }
                            } else {
                                uint32_t v32 = tt_pe_rd32(tbuf + ei * 4u);
                                if (!v32) { done = true; break; }
                                if (v32 & 0x80000000u) {
                                    char obuf[32];
                                    snprintf(obuf, sizeof obuf, "#%u", (unsigned)(v32 & 0xFFFFu));
                                    if (!push_pair(std::string(obuf))) return ST_NO_MEMORY;
                                    continue;
                                }
                                val = v32;
                            }
                            if (val > 0xFFFFFFFFull - 2u) continue;
                            tt::TryBuf fn_buf;
                            NTSTATUS fst = read_fd_cstr(fd, pe, (uint32_t)(val + 2u), &fn_buf);
                            if (fst == ST_NO_MEMORY) return ST_NO_MEMORY;
                            if (fst == ST_SUCCESS) {
                                size_t flen = fn_buf.size() ? fn_buf.size() - 1u : 0u;
                                std::string fn;
                                if (flen > fn.max_size()) return ST_NO_MEMORY;
                                if (flen > fn.capacity()) {
                                    size_t fprobe = 0;
                                    if (__builtin_add_overflow(flen, (size_t)65u, &fprobe) || !tt::try_alloc_probe(fprobe))
                                        return ST_NO_MEMORY;
                                }
                                if (flen) fn.assign(fn_buf.data(), flen);
                                fn_buf = tt::TryBuf{};
                                for (char &c : fn) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                                if (!push_pair(std::move(fn))) return ST_NO_MEMORY;
                            }
                        }
                        cur += (uint64_t)(nent * stride);
                    }
                }
            }
        }
        d_cur += (uint64_t)(ndesc * 20u);
    }
    return ST_SUCCESS;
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

struct VerifyFdState {
    RegularPeFd rpe;
    FdPeHdr pe;
};

NTSTATUS verify_image_checksum_impl(HANDLE file, void (WINAPI *cb)(void *, const char *), void *cb_param, USHORT *chars_out)
{
    NTSTATUS pst = 0;
    if (chars_out && !tt_probe_write_range(chars_out, sizeof(USHORT), &pst)) return pst;
    if (cb && !tt_code_callable((const void *)cb)) return ST_ACCESS_VIOLATION;
    auto *st_box = new (std::nothrow) VerifyFdState();
    if (!st_box) return ST_NO_MEMORY;
    if (NTSTATUS st = open_regular_pe_fd(file, &st_box->rpe)) { delete st_box; return st; }
    if (NTSTATUS st = parse_pe_fd(st_box->rpe.fd, st_box->rpe.size, &st_box->pe)) { delete st_box; return st; }
    if (chars_out && !tt_poke_copy(chars_out, &st_box->pe.characteristics, sizeof(USHORT))) {
        delete st_box;
        return ST_ACCESS_VIOLATION;
    }
    uint32_t computed = 0;
    if (NTSTATUS st = stream_pe_checksum_fd(st_box->rpe.fd, st_box->rpe.size, st_box->pe.checksum, &computed)) {
        delete st_box;
        return st;
    }
    if (st_box->pe.checksum != computed) { delete st_box; return ST_IMAGE_CHECKSUM_MISMATCH; }
    NTSTATUS ret = ST_SUCCESS;
    if (cb) {
        tt::UnwindUndo box_undo(st_box, [](void *p) { delete static_cast<VerifyFdState *>(p); });
        ret = walk_pe_imports_fd(st_box->rpe.fd, st_box->pe, cb, cb_param, nullptr);
    }
    delete st_box;
    return ret;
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
    LDR_VERIFY_IMAGE_INFO_ local_info = {};
    if (!tt_peek_copy(&local_info, info, sizeof local_info)) return ST_ACCESS_VIOLATION;
    return verify_image_checksum_impl(file, local_info.CallbackInfo.ImportCallbackRoutine,
                                      local_info.CallbackInfo.ImportCallbackParameter, &info->ImageCharacteristics);
}

static WINAPI NTSTATUS tt_RtlComputeImportTableHash(HANDLE file, char *hash16, ULONG revision)
{
    NTSTATUS pst = 0;
    if (revision != 1) return ST_INVALID_PARAMETER;
    if (!hash16) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(hash16, 16, &pst)) return pst;
    RegularPeFd rpe;
    if (NTSTATUS st = open_regular_pe_fd(file, &rpe)) return st;
    FdPeHdr pe;
    if (NTSTATUS st = parse_pe_fd(rpe.fd, rpe.size, &pe)) return st;

    std::vector<std::pair<std::string, std::string>> pairs;
    if (NTSTATUS st = walk_pe_imports_fd(rpe.fd, pe, nullptr, nullptr, &pairs)) return st;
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
    return tt_poke_copy(hash16, ctx + 88, 16) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

/* ================================================================== resources & out-of-process images */

namespace {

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

bool try_push_res(std::vector<LDR_ENUM_RESOURCE_ENTRY_> &out, const LDR_ENUM_RESOURCE_ENTRY_ &rec)
{
    if (out.size() == out.capacity()) {
        size_t cap = out.capacity();
        size_t min_cap = out.size() + 1u;
        if (min_cap > out.max_size() || min_cap > UINT32_MAX) return false;
        size_t grow = cap ? (cap <= out.max_size() / 2u ? cap * 2u : min_cap) : 64u;
        if (grow < min_cap) grow = min_cap;
        if (grow > UINT32_MAX) grow = UINT32_MAX;
        auto try_res = [&](size_t want) -> bool {
            size_t bytes = 0;
            if (!tt::checked_mul(want, sizeof(LDR_ENUM_RESOURCE_ENTRY_), &bytes) || !tt::try_alloc_probe(bytes))
                return false;
            out.reserve(want);
            return true;
        };
        if (!try_res(grow) && (grow == min_cap || !try_res(min_cap))) return false;
    }
    out.push_back(rec);
    return true;
}

void res_enum_walk(const tt_pe_res_ctx &rv, uint32_t dir_off, ULONG depth, const tt_pe_res_id *filter, ULONG filter_len,
                   ULONG_PTR cur_path[3], std::vector<LDR_ENUM_RESOURCE_ENTRY_> &out, bool *faulted, bool *oom)
{
    uint32_t n = 0;
    const tt_pe_res_dir *d = tt_pe_res_dir_at(rv, dir_off, &n);
    if (!d) return;
    const tt_pe_res_entry *ents = (const tt_pe_res_entry *)(d + 1);
    for (uint32_t i = 0; i < n; i++) {
        const tt_pe_res_entry &e = ents[i];
        if (depth < filter_len) {
            if (!tt_pe_res_entry_matches(rv, e, filter[depth], faulted)) {
                if (*faulted) return;
                continue;
            }
        }
        ULONG_PTR id_val = 0;
        if (e.Name & 0x80000000u) {
            const WORD *s = tt_pe_res_name_at(rv, e.Name);
            if (!s) continue;
            id_val = (ULONG_PTR)s;
        } else {
            id_val = (ULONG_PTR)(e.Name & 0xFFFFu);
        }
        cur_path[depth] = id_val;
        if (depth < 2) {
            if (!(e.OffsetToData & 0x80000000u)) continue;
            res_enum_walk(rv, e.OffsetToData & 0x7FFFFFFFu, depth + 1, filter, filter_len, cur_path, out, faulted, oom);
            if (*faulted || *oom) return;
        } else {
            if (e.OffsetToData & 0x80000000u) continue;
            if (e.OffsetToData > rv.lim || rv.lim - e.OffsetToData < sizeof(tt_pe_res_data)) continue;
            if (!tt_pe_res_readable(rv.root + e.OffsetToData, sizeof(tt_pe_res_data))) continue;
            tt_pe_res_data de = {};
            memcpy(&de, rv.root + e.OffsetToData, sizeof de);
            size_t data_off = 0;
            if (!tt_pe_res_data_off(rv, de.OffsetToData, de.Size, &data_off)) continue;
            LDR_ENUM_RESOURCE_ENTRY_ rec = {};
            rec.Path[0].NameOrId = cur_path[0];
            rec.Path[1].NameOrId = cur_path[1];
            rec.Path[2].NameOrId = cur_path[2];
            rec.Data = (void *)(rv.base + data_off);
            rec.Size = de.Size;
            rec.Reserved = 0;
            if (!try_push_res(out, rec)) { *oom = true; return; }
        }
    }
}

} // namespace

static NTSTATUS ldr_find_resource_ex_internal(ULONG flags, HMODULE h, const ULONG_PTR *local_path, ULONG level, void **entry)
{
    if (!h) return ST_RESOURCE_DATA_NOT_FOUND;
    bool want_dir = (flags & 0x00000002u) != 0;
    bool exact_lang = (flags & 0x00000004u) != 0;
    if (level > 3 || (want_dir && level == 3)) return ST_INVALID_PARAMETER;
    tt_pe_res_ctx rv;
    if (!tt_res_root(h, &rv)) return ST_RESOURCE_DATA_NOT_FOUND;
    void *found = nullptr;
    NTSTATUS st = tt_pe_res_locate(&rv, (LPCWSTR)local_path[0], (LPCWSTR)local_path[1],
                                   (WORD)(local_path[2] & 0xFFFFu), level, want_dir, exact_lang, &found);
    if (!st && !tt_poke_copy(entry, &found, sizeof found)) return ST_ACCESS_VIOLATION;
    return st;
}

static WINAPI NTSTATUS tt_LdrFindResourceEx_U(ULONG flags, HMODULE h, const ULONG_PTR *path, ULONG level, void **entry)
{
    NTSTATUS pst = 0;
    if (!entry) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(entry, sizeof(void *), &pst)) return pst;
    if (!h) return ST_RESOURCE_DATA_NOT_FOUND;
    bool want_dir = (flags & 0x00000002u) != 0;
    if (level > 3 || (want_dir && level == 3)) return ST_INVALID_PARAMETER;
    ULONG_PTR local_path[3] = {};
    if (level > 0) {
        if (!path || !tt_probe_read_range(path, (size_t)level * sizeof(ULONG_PTR), &pst))
            return path ? pst : ST_ACCESS_VIOLATION;
        if (!tt_peek_copy(local_path, path, (size_t)level * sizeof(ULONG_PTR)))
            return ST_ACCESS_VIOLATION;
    }
    return ldr_find_resource_ex_internal(flags, h, local_path, level, entry);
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
        if (!tt_peek_copy(local_path, path, (size_t)level * sizeof(ULONG_PTR)))
            return ST_ACCESS_VIOLATION;
    }
    if (!h) return ST_RESOURCE_DATA_NOT_FOUND;
    tt_pe_res_ctx rv;
    if (!tt_res_root(h, &rv)) return ST_RESOURCE_DATA_NOT_FOUND;

    tt_pe_res_id filter[3] = {};
    bool faulted = false;
    bool filter_ok = true;
    for (ULONG i = 0; i < level; i++) {
        if (!tt_pe_res_parse_id((LPCWSTR)local_path[i], &filter[i], &faulted)) {
            if (faulted) return ST_ACCESS_VIOLATION;
            filter_ok = false;
            break;
        }
    }

    std::vector<LDR_ENUM_RESOURCE_ENTRY_> collected;
    bool oom = false;
    if (filter_ok) {
        ULONG_PTR cur_path[3] = {};
        res_enum_walk(rv, 0, 0, filter, level, cur_path, collected, &faulted, &oom);
        if (faulted) return ST_ACCESS_VIOLATION;
        if (oom) return ST_NO_MEMORY;
    }

    ULONG total = (ULONG)collected.size();
    if (!tt_poke_copy(count, &total, sizeof total)) return ST_ACCESS_VIOLATION;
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
        if (!tt_poke_copy(entries, collected.data(), bytes)) return ST_ACCESS_VIOLATION;
    }
    return in_cap < total ? ST_INFO_LENGTH_MISMATCH : ST_SUCCESS;
}

static bool is_self_process_handle(HANDLE h, NTSTATUS *err_out)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    tt::Ref r;
    DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &rights)) { *err_out = st; return false; }
    if (!tt_rights_all(rights, 0x0010u /* PROCESS_VM_READ */)) { *err_out = ST_ACCESS_DENIED; return false; }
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
    uint8_t *base = nullptr;
    size_t img_size = 0;
    if (!tt_res_resolve_module(hmod, &base, &img_size, nullptr)) return ST_INVALID_IMAGE_FORMAT;
    tt_pe_view pe{};
    if (!parse_pe_buffer(base, img_size, &pe, true)) return ST_INVALID_IMAGE_FORMAT;
    size_t hdr_sz = pe.size_of_headers ? (size_t)pe.size_of_headers : (pe.sections_off + (size_t)pe.num_sections * 40);
    if (hdr_sz > img_size) hdr_sz = img_size;
    if (!hdr_sz || !tt_probe_read_range(base, hdr_sz, &pst)) return ST_INVALID_IMAGE_FORMAT;
    uint8_t *copy = (uint8_t *)tt_heap_alloc(hdr_sz, false);
    if (!copy) return ST_NO_MEMORY;
    if (!tt_peek_copy(copy, base, hdr_sz)) { tt_heap_free(copy); return ST_INVALID_IMAGE_FORMAT; }
    bool oop_inserted = false;
    {
        tt::SysvScopedLock l(g_oop_img_lock);
        if (tt::try_hash_insert_probe(g_oop_img_bufs)) {
            g_oop_img_bufs.insert(copy);
            oop_inserted = true;
        }
    }
    if (!oop_inserted) { tt_heap_free(copy); return ST_NO_MEMORY; }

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
    void *buf = nullptr;
    if (!tt_peek_copy(&buf, &image->HeadersBuffer.Buffer, sizeof buf)) return;
    if (buf && buf != image->HeadersBuffer.StaticBuffer) {
        bool owned = false;
        { tt::SysvScopedLock l(g_oop_img_lock); owned = (g_oop_img_bufs.erase(buf) != 0); }
        if (owned) tt_heap_free(buf);
    }
    (void)tt_poke_zero(image, sizeof(*image));
}

static WINAPI NTSTATUS tt_LdrFindCreateProcessManifest(ULONG flags, LDR_OUT_OF_PROCESS_IMAGE_ *image,
                                                       const ULONG_PTR *path, ULONG level, tt_pe_res_data *out_entry)
{
    NTSTATUS pst = 0;
    if (flags & ~0x3u) return ST_INVALID_PARAMETER;
    if (!image || !out_entry) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(image, sizeof(*image), &pst)) return pst;
    if (!tt_probe_write_range(out_entry, sizeof(*out_entry), &pst)) return pst;
    LDR_OUT_OF_PROCESS_IMAGE_ img_snap = {};
    if (!tt_peek_copy(&img_snap, image, sizeof img_snap)) return ST_ACCESS_VIOLATION;
    if (!img_snap.DllHandle) return ST_INVALID_PARAMETER;
#if !TT_64
    if ((img_snap.DllHandle >> 32) != 0) return ST_INVALID_PARAMETER;
#endif

    ULONG_PTR local_path[3] = { 24 /* RT_MANIFEST */, 1 /* CREATEPROCESS_MANIFEST_RESOURCE_ID */, 0 };
    ULONG eff_level = level;
    if (level > 3) return ST_INVALID_PARAMETER;
    if (level > 0) {
        if (!path || !tt_probe_read_range(path, (size_t)level * sizeof(ULONG_PTR), &pst))
            return path ? pst : ST_INVALID_PARAMETER;
        if (!tt_peek_copy(local_path, path, (size_t)level * sizeof(ULONG_PTR)))
            return ST_ACCESS_VIOLATION;
    }
    if (eff_level < 3) eff_level = 3;

    tt_pe_res_ctx rv;
    if (!tt_res_root((HMODULE)(uintptr_t)img_snap.DllHandle, &rv)) return ST_RESOURCE_DATA_NOT_FOUND;
    void *found = nullptr;
    NTSTATUS st = tt_pe_res_locate(&rv, (LPCWSTR)local_path[0], (LPCWSTR)local_path[1],
                                   (WORD)(local_path[2] & 0xFFFFu), eff_level, false, false, &found);
    if (st) return st;
    tt_pe_res_data ent = {};
    if (!tt_peek_copy(&ent, found, sizeof ent)) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(out_entry, &ent, sizeof ent)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

extern "C" WINAPI bool tt_res_resolve_module_ms(HMODULE h, uint8_t **base_out, size_t *size_out, bool *raw_file_out);   /* loader_api.cpp */

static WINAPI TT_NOSP NTSTATUS tt_LdrAccessOutOfProcessResource(ULONG flags, LDR_OUT_OF_PROCESS_IMAGE_ *image,
                                                                const tt_pe_res_data *entry, uint64_t *out_addr, ULONG *out_size)
{
    NTSTATUS pst = 0;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if (!image || !entry) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(image, sizeof(*image), &pst)) return pst;
    if (!tt_probe_read_range(entry, sizeof(*entry), &pst)) return pst;
    if (out_addr && !tt_probe_write_range(out_addr, sizeof(uint64_t), &pst)) return pst;
    if (out_size && !tt_probe_write_range(out_size, sizeof(ULONG), &pst)) return pst;
    LDR_OUT_OF_PROCESS_IMAGE_ img_snap = {};
    if (!tt_peek_copy(&img_snap, image, sizeof img_snap)) return ST_ACCESS_VIOLATION;
    if (!img_snap.DllHandle) return ST_INVALID_PARAMETER;
#if !TT_64
    if ((img_snap.DllHandle >> 32) != 0) return ST_INVALID_PARAMETER;
#endif

    tt_pe_res_data ent = {};
    if (!tt_peek_copy(&ent, entry, sizeof ent)) return ST_ACCESS_VIOLATION;
    uint8_t *base = nullptr;
    size_t img_size = 0;
    bool raw_file = false;
    if (!tt_res_resolve_module_ms((HMODULE)(uintptr_t)img_snap.DllHandle, &base, &img_size, &raw_file))
        return ST_RESOURCE_DATA_NOT_FOUND;
    tt_pe_res_ctx ctx{ base, base, img_size, img_size, raw_file };
    size_t data_off = 0;
    if (!tt_pe_res_data_off(ctx, ent.OffsetToData, ent.Size, &data_off))
        return ST_RESOURCE_DATA_NOT_FOUND;
    uint64_t addr_val = (uint64_t)(uintptr_t)(base + data_off);
    if (out_addr && !tt_poke_copy(out_addr, &addr_val, sizeof addr_val)) return ST_ACCESS_VIOLATION;
    if (out_size && !tt_poke_copy(out_size, &ent.Size, sizeof ent.Size)) return ST_ACCESS_VIOLATION;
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
    /* Alt-res handles are tagged datafile handles (h & 3 != 0); tt_FreeLibrary routes them to free_datafile (cycle-safe). */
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
        uint8_t *b = nullptr;
        size_t sz = 0;
        bool raw = false;
        tt_res_resolve_module(alt, &b, &sz, &raw);
        if (out_img_base) *out_img_base = b;
        if (out_img_size) *out_img_size = sz;
        if (out_raw) *out_raw = raw;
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
    std::unordered_map<USHORT, AltResEntry> loaded;
    {
        tt::SysvScopedLock l(g_alt_res_lock);
        auto it = g_alt_res_map.find(h);
        if (it != g_alt_res_map.end()) {
            loaded.swap(it->second.loaded);
            g_alt_res_map.erase(it);
        }
    }
    for (const auto &kv : loaded) free_alt_mod(kv.second.alt_mod);
}

/* NLS2-2 (Win11 26100 RUN23 GI 4): resolve MUI satellite for resource lookup on a module with a MUI config.
 * Returns true with *out_alt on hit; false with *out_err = 15100 (first miss) or 15105 (cached miss). */
extern "C" WINAPI bool tt_alt_res_resolve(HMODULE h, WORD lang_id, HMODULE *out_alt, DWORD *out_err)
{
    if (out_alt) *out_alt = nullptr;
    if (out_err) *out_err = 0;
    if (!h) return false;
    USHORT key = (lang_id & 0x3FFu) ? lang_id : 0u;
    USHORT miss_key = (lang_id & 0x3FFu) ? (USHORT)(lang_id & 0x3FFu) : 0u;
    {
        tt::SysvScopedLock l(g_alt_res_lock);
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
            tt::SysvScopedLock l(g_alt_res_lock);
            if (is_live_alt_res_owner(h)) {
                auto it = g_alt_res_map.find(h);
                if (it == g_alt_res_map.end() && tt::try_hash_insert_probe(g_alt_res_map))
                    it = g_alt_res_map.emplace(h, AltResModState{}).first;
                if (it != g_alt_res_map.end()) {
                    if (it->second.missed.count(miss_key))
                        already_missed = true;
                    else if (tt::try_hash_insert_probe(it->second.missed))
                        it->second.missed.insert(miss_key);
                }
            }
        }
        if (out_err) *out_err = already_missed ? 15105u : 15100u /* ERROR_MUI_FILE_NOT_FOUND */;
        return false;
    }
    HMODULE dup = nullptr;
    HMODULE res_mod = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_alt_res_lock);
        if (!is_live_alt_res_owner(h)) {
            dup = alt;
        } else {
            auto it = g_alt_res_map.find(h);
            if (it == g_alt_res_map.end()) {
                if (tt::try_hash_insert_probe(g_alt_res_map))
                    it = g_alt_res_map.emplace(h, AltResModState{}).first;
                else
                    oom = true;
            }
            if (it == g_alt_res_map.end()) {
                dup = alt;
            } else {
                auto lit = it->second.loaded.find(key);
                if (lit != it->second.loaded.end()) {
                    dup = alt;
                    res_mod = lit->second.alt_mod;
                } else if (!tt::try_hash_insert_probe(it->second.loaded)) {
                    dup = alt;
                    oom = true;
                } else {
                    it->second.loaded.emplace(key, AltResEntry{ alt, b, sz, raw, key, 0 });
                    res_mod = alt;
                }
            }
        }
    }
    if (dup) free_alt_mod(dup);
    if (!res_mod) {
        if (out_err) *out_err = oom ? ERROR_NOT_ENOUGH_MEMORY : 15100u /* ERROR_MUI_FILE_NOT_FOUND */;
        return false;
    }
    if (out_alt) *out_alt = res_mod;
    return true;
}

/* NLS2-2: check if a resource data entry pointer `res` belongs to one of `h`'s loaded MUI satellites. */
extern "C" WINAPI bool tt_alt_res_find_entry(HMODULE h, const void *res, uint8_t **out_base, size_t *out_size, bool *out_raw)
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
            tt::SysvScopedLock l(g_alt_res_lock);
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
    bool oom = false;
    {
        tt::SysvScopedLock l(g_alt_res_lock);
        if (!is_live_alt_res_owner(h)) {
            duplicate_to_free = alt;
        } else {
            auto it = g_alt_res_map.find(h);
            if (it == g_alt_res_map.end()) {
                if (tt::try_hash_insert_probe(g_alt_res_map))
                    it = g_alt_res_map.emplace(h, AltResModState{}).first;
                else
                    oom = true;
            }
            if (it == g_alt_res_map.end()) {
                duplicate_to_free = alt;
            } else {
                auto lit = it->second.loaded.find(key);
                if (lit != it->second.loaded.end()) {
                    duplicate_to_free = alt;
                    res_base = (void *)lit->second.alt_mod;
                    res_size = lit->second.size;
                } else if (!tt::try_hash_insert_probe(it->second.loaded)) {
                    duplicate_to_free = alt;
                    oom = true;
                } else {
                    it->second.loaded.emplace(key, AltResEntry{ alt, b, sz, raw, key, flags });
                    res_base = (void *)alt;
                    res_size = sz;
                }
            }
        }
    }
    if (duplicate_to_free) free_alt_mod(duplicate_to_free);
    if (!res_base) return oom ? ST_NO_MEMORY : ST_MUI_FILE_NOT_FOUND;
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
    std::unordered_map<USHORT, AltResEntry> loaded;
    {
        tt::SysvScopedLock l(g_alt_res_lock);
        auto it = g_alt_res_map.find(h);
        if (it == g_alt_res_map.end() || it->second.loaded.empty()) return FALSE;
        loaded.swap(it->second.loaded);
        g_alt_res_map.erase(it);
    }
    for (const auto &kv : loaded) free_alt_mod(kv.second.alt_mod);
    return TRUE;
}

static WINAPI BOOLEAN tt_LdrUnloadAlternateResourceModule(HMODULE h)
{
    return tt_LdrUnloadAlternateResourceModuleEx(h, 0);
}

static WINAPI BOOLEAN tt_LdrFlushAlternateResourceModules(void)
{
    std::unordered_map<HMODULE, AltResModState> flushed;
    {
        tt::SysvScopedLock l(g_alt_res_lock);
        flushed.swap(g_alt_res_map);
    }
    for (const auto &kv : flushed)
        for (const auto &skv : kv.second.loaded) free_alt_mod(skv.second.alt_mod);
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

void free_guest_ustr_buf(WCHAR *buf)
{
    if (!buf) return;
    KeepLastError keep;
    API(gph, "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
    API(hfree, "ntdll", RtlFreeHeap, BOOLEAN (WINAPI *RtlFreeHeap_t)(HANDLE, ULONG, void *));
    if (gph && hfree) hfree(gph(), 0, buf);
}

NTSTATUS prepare_ustr(const std::u16string &src, UNICODE_STRING &hdr, WCHAR *&alloc_out)
{
    alloc_out = nullptr;
    if (src.size() > 0x7FFEu) return ST_BUFFER_OVERFLOW;
    USHORT need_bytes = (USHORT)(src.size() * 2);
    USHORT need_total = (USHORT)((src.size() + 1) * 2);
    if (hdr.Buffer) {
        NTSTATUS pst = 0;
        if (hdr.MaximumLength < need_total) {
            hdr.Length = need_bytes;
            return ST_BUFFER_TOO_SMALL;
        }
        if (!tt_probe_write_range(hdr.Buffer, need_total, &pst)) return pst;
        if (!tt_poke_copy(hdr.Buffer, src.c_str(), need_total))
            return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
        hdr.Length = need_bytes;
        return ST_SUCCESS;
    }
    KeepLastError keep;
    API(gph, "kernel32", GetProcessHeap, HANDLE (WINAPI *GetProcessHeap_t)(void));
    API(halloc, "ntdll", RtlAllocateHeap, void *(WINAPI *RtlAllocateHeap_t)(HANDLE, ULONG, SIZE_T));
    if (!gph || !halloc) return ST_NO_MEMORY;
    WCHAR *buf = (WCHAR *)halloc(gph(), 0, need_total);
    if (!buf) return ST_NO_MEMORY;
    memcpy(buf, src.c_str(), need_total);
    alloc_out = buf;
    hdr.Buffer = buf;
    hdr.Length = need_bytes;
    hdr.MaximumLength = need_total;
    return ST_SUCCESS;
}

NTSTATUS publish_ustr(UNICODE_STRING *dst, const UNICODE_STRING &hdr)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(dst, sizeof *dst, &pst)) return pst;
    if (!tt_poke_copy(dst, &hdr, sizeof hdr))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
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

/* Win11 26100 ntdll!LdrInitShimEngineDynamic (@8 = 2 args). */
static WINAPI BOOLEAN tt_LdrInitShimEngineDynamic(void *base_address, ULONG flags)
{
    (void)flags;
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

static WINAPI TT_NOSP BOOLEAN tt_RtlIsThreadWithinLoaderCallout(void)
{
    return tt_loader_in_callout() ? (BOOLEAN)1 : (BOOLEAN)0;
}

static WINAPI NTSTATUS tt_RtlComputePrivatizedDllName_U(const UNICODE_STRING *dll_name, UNICODE_STRING *real_name, UNICODE_STRING *local_name)
{
    NTSTATUS pst = 0;
    if (!dll_name || !real_name || !local_name) return ST_INVALID_PARAMETER;
    std::u16string in_name;
    if (!tt_probe_unicode_string(dll_name, in_name, &pst)) return pst;
    if (!tt_probe_write_range(real_name, sizeof(*real_name), &pst)) return pst;
    if (!tt_probe_write_range(local_name, sizeof(*local_name), &pst)) return pst;
    UNICODE_STRING orig_real = {}, orig_local = {};
    if (!tt_peek_copy(&orig_real, real_name, sizeof orig_real))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
    if (!tt_peek_copy(&orig_local, local_name, sizeof orig_local))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;

    /* Extract base DLL name */
    size_t slash = in_name.find_last_of(u"\\/");
    std::u16string base_dll = (slash == std::u16string::npos) ? in_name : in_name.substr(slash + 1);
    if (base_dll.empty()) return ST_INVALID_PARAMETER;

    std::u16string exe_path, exe_dir;
    {
        tt::LoaderScopedLock l;
        if (tt_main_module && tt_main_module->win_path) {
            exe_path.assign((const char16_t *)tt_main_module->win_path);
            exe_dir = dir_of_wpath(tt_main_module->win_path);
        }
    }
    std::u16string real_str = exe_dir.empty() ? base_dll : (exe_dir.back() == u'\\' ? exe_dir + base_dll : exe_dir + u"\\" + base_dll);
    std::u16string local_str = exe_path.empty() ? (u".Local\\" + base_dll) : (exe_path + u".Local\\" + base_dll);

    UNICODE_STRING real_hdr = orig_real, local_hdr = orig_local;
    WCHAR *alloc_real = nullptr, *alloc_local = nullptr;
    NTSTATUS st = prepare_ustr(real_str, real_hdr, alloc_real);
    if (st) {
        if (st == ST_BUFFER_TOO_SMALL) {
            if (NTSTATUS wst = publish_ustr(real_name, real_hdr)) return wst;
        }
        return st;
    }
    st = prepare_ustr(local_str, local_hdr, alloc_local);
    if (st) {
        free_guest_ustr_buf(alloc_real);
        if (st == ST_BUFFER_TOO_SMALL) {
            if (NTSTATUS wst = publish_ustr(local_name, local_hdr)) return wst;
        }
        return st;
    }
    if (!tt_probe_write_range(real_name, sizeof *real_name, &pst) ||
        !tt_probe_write_range(local_name, sizeof *local_name, &pst)) {
        free_guest_ustr_buf(alloc_real);
        free_guest_ustr_buf(alloc_local);
        return pst;
    }
    if (!tt_poke_copy(real_name, &real_hdr, sizeof real_hdr)) {
        NTSTATUS fst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
        free_guest_ustr_buf(alloc_real);
        free_guest_ustr_buf(alloc_local);
        return fst;
    }
    if (!tt_poke_copy(local_name, &local_hdr, sizeof local_hdr)) {
        NTSTATUS fst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
        (void)tt_poke_copy(real_name, &orig_real, sizeof orig_real);
        free_guest_ustr_buf(alloc_real);
        free_guest_ustr_buf(alloc_local);
        return fst;
    }
    if (real_name == local_name) free_guest_ustr_buf(alloc_real);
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
    UNICODE_STRING orig_static = {};
    if (static_str && !tt_peek_copy(&orig_static, static_str, sizeof orig_static))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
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
            tt::LoaderScopedLock l;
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
            constexpr size_t kUnixOut = 4096;
            std::unique_ptr<char[]> unix_out(new (std::nothrow) char[kUnixOut]);
            if (q8 && unix_out && tt_sxs_find_dll(nullptr, q8, unix_out.get(), kUnixOut, nullptr)) {
                std::string wp = tt_host_to_dos_path(unix_out.get());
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
    if (redirected.size() > 0x7FFEu) return ST_BUFFER_OVERFLOW;

    const SIZE_T str_bytes = redirected.size() * sizeof(WCHAR);
    const SIZE_T need_bytes = (redirected.size() + 1u) * sizeof(WCHAR);
    auto poke_fault = []() -> NTSTATUS {
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
    };

    const bool use_static = static_str && orig_static.Buffer && orig_static.MaximumLength >= need_bytes;
    if (!use_static && !dynamic_str) {
        if (required_length && !tt_probe_write_range(required_length, sizeof(*required_length), &pst)) return pst;
        if (file_name_size && !tt_probe_write_range(file_name_size, sizeof(*file_name_size), &pst)) return pst;
        SIZE_T orig_req = 0;
        if (required_length) (void)tt_peek_copy(&orig_req, required_length, sizeof orig_req);
        if (required_length && !tt_poke_copy(required_length, &need_bytes, sizeof need_bytes)) return poke_fault();
        if (file_name_size && !tt_poke_copy(file_name_size, &str_bytes, sizeof str_bytes)) {
            NTSTATUS fst = poke_fault();
            if (required_length) (void)tt_poke_copy(required_length, &orig_req, sizeof orig_req);
            return fst;
        }
        return ST_BUFFER_TOO_SMALL;
    }

    UNICODE_STRING *chosen = use_static ? static_str : dynamic_str;
    UNICODE_STRING chosen_hdr = {}, orig_chosen = {};
    WCHAR *alloc_dyn = nullptr;

    if (use_static) {
        if (!tt_probe_write_range(orig_static.Buffer, need_bytes, &pst) ||
            !tt_probe_write_range(static_str, sizeof(*static_str), &pst) ||
            (new_name && !tt_probe_write_range(new_name, sizeof(*new_name), &pst)) ||
            (new_flags && !tt_probe_write_range(new_flags, sizeof(ULONG), &pst)) ||
            (file_name_size && !tt_probe_write_range(file_name_size, sizeof(SIZE_T), &pst)) ||
            (required_length && !tt_probe_write_range(required_length, sizeof(SIZE_T), &pst)))
            return pst;
        orig_chosen = orig_static;
        chosen_hdr = orig_static;
        chosen_hdr.Length = (USHORT)str_bytes;
    } else {
        if (!tt_probe_write_range(dynamic_str, sizeof(*dynamic_str), &pst) ||
            (new_name && !tt_probe_write_range(new_name, sizeof(*new_name), &pst)) ||
            (new_flags && !tt_probe_write_range(new_flags, sizeof(ULONG), &pst)) ||
            (file_name_size && !tt_probe_write_range(file_name_size, sizeof(SIZE_T), &pst)) ||
            (required_length && !tt_probe_write_range(required_length, sizeof(SIZE_T), &pst)))
            return pst;
        NTSTATUS st = prepare_ustr(redirected, chosen_hdr, alloc_dyn);
        if (st) return st;
        if (!tt_probe_write_range(dynamic_str, sizeof(*dynamic_str), &pst) ||
            (new_name && !tt_probe_write_range(new_name, sizeof(*new_name), &pst)) ||
            (new_flags && !tt_probe_write_range(new_flags, sizeof(ULONG), &pst)) ||
            (file_name_size && !tt_probe_write_range(file_name_size, sizeof(SIZE_T), &pst)) ||
            (required_length && !tt_probe_write_range(required_length, sizeof(SIZE_T), &pst))) {
            free_guest_ustr_buf(alloc_dyn);
            return pst;
        }
        (void)tt_peek_copy(&orig_chosen, dynamic_str, sizeof orig_chosen);
    }

    SIZE_T orig_req = 0, orig_fns = 0;
    UNICODE_STRING *orig_nn = nullptr;
    if (required_length) (void)tt_peek_copy(&orig_req, required_length, sizeof orig_req);
    if (file_name_size) (void)tt_peek_copy(&orig_fns, file_name_size, sizeof orig_fns);
    if (new_name) (void)tt_peek_copy(&orig_nn, new_name, sizeof orig_nn);

    if (use_static && !tt_poke_copy(orig_static.Buffer, redirected.c_str(), need_bytes))
        return poke_fault();

    ULONG out_flags = use_static ? 0u : 1u /* RTL_DOS_APPLY_FILE_REDIRECTION_USTR_OUTFLAG_DYNAMIC_STRING_USED */;
    bool wrote_chosen = false, wrote_req = false, wrote_fns = false, wrote_nn = false;
    if (!tt_poke_copy(chosen, &chosen_hdr, sizeof chosen_hdr)) goto fail_poke;
    wrote_chosen = true;
    if (required_length) {
        if (!tt_poke_copy(required_length, &need_bytes, sizeof need_bytes)) goto fail_poke;
        wrote_req = true;
    }
    if (file_name_size) {
        if (!tt_poke_copy(file_name_size, &str_bytes, sizeof str_bytes)) goto fail_poke;
        wrote_fns = true;
    }
    if (new_name) {
        if (!tt_poke_copy(new_name, &chosen, sizeof chosen)) goto fail_poke;
        wrote_nn = true;
    }
    if (new_flags && !tt_poke_copy(new_flags, &out_flags, sizeof out_flags)) goto fail_poke;
    return ST_SUCCESS;

fail_poke: {
        NTSTATUS fst = poke_fault();
        if (wrote_nn) (void)tt_poke_copy(new_name, &orig_nn, sizeof orig_nn);
        if (wrote_fns) (void)tt_poke_copy(file_name_size, &orig_fns, sizeof orig_fns);
        if (wrote_req) (void)tt_poke_copy(required_length, &orig_req, sizeof orig_req);
        if (wrote_chosen) (void)tt_poke_copy(chosen, &orig_chosen, sizeof orig_chosen);
        free_guest_ustr_buf(alloc_dyn);
        return fst;
    }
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
std::atomic<LDR_FAILURE_DATA_ *> g_ldr_failure_data{nullptr};
ULONG g_implicit_path_options = 0;
ULONG g_mui_cache_type = 0;
std::u16string g_pkg_search_path;
pthread_mutex_t g_ldr_opt_mu = PTHREAD_MUTEX_INITIALIZER;

constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND_ = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_PROCEDURE_NOT_FOUND_   = (NTSTATUS)0xC000007A;

WINAPI bool pe_get_image_info(HMODULE h, SIZE_T *img_size, void **res_dir, ULONG *res_size)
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

/* Win11 26100 ntdll!LdrAddLoadAsDataTable (@20 = 5 args). */
static WINAPI NTSTATUS tt_LdrAddLoadAsDataTable(void *module, const WCHAR *file_path, SIZE_T size, HANDLE handle, ULONG flags)
{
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
    if (!tt::try_vec_grow(g_ladt, g_ladt.size() + 1)) {
        pthread_mutex_unlock(&g_ladt_mu);
        return ST_NO_MEMORY;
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
    KeepLastError keep;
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
    bool found = tt::with_module_by_addr(base_addr, [base_addr](tt_module *m) {
        if (!m || (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) || !m->ldr)
            return false;
        void *dll_base = nullptr;
        return tt_peek_ptr(&m->ldr->DllBase, &dll_base) && dll_base == base_addr;
    });
    if (found) {
        *dll_handle = (HMODULE)base_addr;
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
    static void *s_ldhe = nullptr;
    if (void *hfn = tt_ntdll_hooked(&s_ldhe, "LdrGetDllHandleEx"))
        return tt_ntdll_call5(hfn, 1u /* LDR_GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT */, 0, 0, (uintptr_t)q, (uintptr_t)dll_handle);
    API(fn, "ntdll", LdrGetDllHandleEx, WINAPI NTSTATUS (*LdrGetDllHandleEx_t)(ULONG, const WCHAR *, ULONG *, const UNICODE_STRING *, HMODULE *));
    return fn ? fn(1 /* LDR_GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT */, nullptr, nullptr, q, dll_handle) : ST_DLL_NOT_FOUND;
}

static WINAPI void *tt_LdrGetFailureData(void)
{
    LDR_FAILURE_DATA_ *p = g_ldr_failure_data.load(std::memory_order_acquire);
    if (p) return p;
    auto *fresh = static_cast<LDR_FAILURE_DATA_ *>(tt_heap_alloc(sizeof(LDR_FAILURE_DATA_), true));
    if (!fresh) return nullptr;
    LDR_FAILURE_DATA_ *expected = nullptr;
    if (!g_ldr_failure_data.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel, std::memory_order_acquire)) {
        tt_heap_free(fresh);
        return expected;
    }
    return fresh;
}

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

/* Win11 26100 ntdll!LdrHotPatchNotify (@4 = 1 arg). */
static WINAPI NTSTATUS tt_LdrHotPatchNotify(void *info)
{
    (void)info;
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_LdrIsModuleSxsRedirected(HMODULE dll_handle)
{
    if (!dll_handle) return FALSE;
    return tt::with_module_by_addr(dll_handle, [dll_handle](tt_module *m) -> BOOLEAN {
        if (!m || (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) || !m->ldr)
            return FALSE;
        void *dll_base = nullptr;
        uint32_t flags = 0;
        if (!tt_peek_ptr(&m->ldr->DllBase, &dll_base) || dll_base != (void *)dll_handle)
            return FALSE;
        if (!tt_peek_u32(&m->ldr->Flags, &flags))
            return FALSE;
        return (flags & 0x10000000u /* LDRP_REDIRECTED */) ? TRUE : FALSE;
    });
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
    if (full.size() >= 0x7FFFu) return (NTSTATUS)0xC0000106u;   /* STATUS_NAME_TOO_LONG */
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
    bool terminated = false;
    for (size_t i = 0; i < 16384u; i++) {
        WCHAR c = 0;
        if (!tt_probe_read_val(val_name + i, &c, &pst)) return pst;
        if (!c) { terminated = true; break; }
        if (!tt::try_str_reserve(vn, vn.size() + 1u)) return ST_NO_MEMORY;
        vn.push_back(c);
    }
    if (!terminated) return (NTSTATUS)0xC0000106u; /* STATUS_NAME_TOO_LONG */
    UNICODE_STRING vus = {};
    vus.Length = (USHORT)(vn.size() * 2);
    vus.MaximumLength = (USHORT)((vn.size() + 1) * 2);
    vus.Buffer = (WCHAR *)vn.c_str();
    std::vector<BYTE> kvi;
    ULONG vtype = 0, dlen = 0;
    NTSTATUS st = query_value_partial(key, &vus, kvi, &vtype, &dlen, buf_size);
    auto poke_fault = []() -> NTSTATUS {
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACCESS_VIOLATION;
    };
    if ((st == ST_SUCCESS || st == ST_BUFFER_OVERFLOW) && type != 0 && vtype != type)
        return ST_OBJECT_TYPE_MISMATCH;
    if (st == ST_BUFFER_OVERFLOW || st == ST_BUFFER_TOO_SMALL) {
        if (ret_len) {
            if (!tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return pst;
            if (!tt_poke_copy(ret_len, &dlen, sizeof dlen)) return poke_fault();
        }
        return st;
    }
    if (st) return st;
    if (!buf || buf_size < dlen) {
        if (ret_len) {
            if (!tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return pst;
            if (!tt_poke_copy(ret_len, &dlen, sizeof dlen)) return poke_fault();
        }
        return ST_BUFFER_OVERFLOW;
    }
    const bool copy_data = dlen && 12u + dlen <= kvi.size();
    if (copy_data && !tt_probe_write_range(buf, dlen, &pst)) return pst;
    if (ret_len && !tt_probe_write_range(ret_len, sizeof *ret_len, &pst)) return pst;
    if (copy_data && !tt_poke_copy(buf, kvi.data() + 12, dlen)) return poke_fault();
    if (ret_len && !tt_poke_copy(ret_len, &dlen, sizeof dlen)) return poke_fault();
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
    KeepLastError keep;
    (void)parent; (void)flags;
    if (!dll_name || !proc_name) return ST_INVALID_PARAMETER;
    std::string dll_s, proc_s;
    bool oom = false;
    if (!tt_peek_guest_astr(dll_name, dll_s, false, &oom))
        return oom ? ST_NO_MEMORY : ST_ACCESS_VIOLATION;
    const bool by_ord = (uintptr_t)proc_name < 0x10000u;
    if (!by_ord && !tt_peek_guest_astr(proc_name, proc_s, false, &oom))
        return oom ? ST_NO_MEMORY : ST_ACCESS_VIOLATION;
    std::u16string wdll;
    if (!tt_acp_to_u16(dll_s, wdll)) return ST_NO_MEMORY;
    if (wdll.size() >= 0x7FFFu || (!by_ord && proc_s.size() >= 0xFFFFu)) return ST_PROCEDURE_NOT_FOUND_;
    struct DelayAnsiStr { USHORT Length; USHORT MaximumLength; char *Buffer; };
    struct DelayScratch {
        UNICODE_STRING dll_us;
        DelayAnsiStr proc_as;
        HMODULE mod;
        void *proc;
    };
    size_t wbytes = (wdll.size() + 1) * sizeof(WCHAR);
    size_t pbytes = by_ord ? 1 : (proc_s.size() + 1);
    auto *sc = (DelayScratch *)tt_heap_alloc(sizeof(DelayScratch) + wbytes + pbytes, true);
    if (!sc) return ST_NO_MEMORY;
    WCHAR *wbuf = (WCHAR *)(sc + 1);
    memcpy(wbuf, wdll.c_str(), wbytes);
    sc->dll_us.Length = (USHORT)(wdll.size() * sizeof(WCHAR));
    sc->dll_us.MaximumLength = (USHORT)wbytes;
    sc->dll_us.Buffer = wbuf;
    if (!by_ord) {
        char *abuf = (char *)wbuf + wbytes;
        memcpy(abuf, proc_s.c_str(), proc_s.size() + 1);
        sc->proc_as.Length = (USHORT)proc_s.size();
        sc->proc_as.MaximumLength = (USHORT)(proc_s.size() + 1);
        sc->proc_as.Buffer = abuf;
    }
    API(ldhe, "ntdll", LdrGetDllHandleEx, WINAPI NTSTATUS (*LdrGetDllHandleEx_t)(ULONG, const WCHAR *, ULONG *, const UNICODE_STRING *, HMODULE *));
    API(lgpa, "ntdll", LdrGetProcedureAddressForCaller, WINAPI NTSTATUS (*LdrGetProcedureAddressForCaller_t)(HMODULE, const DelayAnsiStr *, ULONG, void **, ULONG, void *));
    NTSTATUS res = ST_PROCEDURE_NOT_FOUND_;
    if (ldhe && lgpa && ldhe(1u /* LDR_GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT */, nullptr, nullptr, &sc->dll_us, &sc->mod) >= 0 && sc->mod) {
        ULONG ord = by_ord ? (ULONG)((uintptr_t)proc_name & 0xFFFFu) : 0u;
        NTSTATUS pst = lgpa(sc->mod, by_ord ? nullptr : &sc->proc_as,
                            ord, &sc->proc, 0u, __builtin_return_address(0));
        if (pst >= 0 && sc->proc) res = ST_SUCCESS;
    }
    tt_heap_free(sc);
    return res;
}

static WINAPI NTSTATUS tt_LdrResolveDelayLoadsFromDll(HMODULE parent_base, const char *target_dll, ULONG flags)
{
    KeepLastError keep;
    if (!parent_base || flags) return ST_INVALID_PARAMETER;
    std::string target_s;
    if (target_dll) {
        if (!tt_peek_guest_astr(target_dll, target_s)) return ST_ACCESS_VIOLATION;
    }
    SIZE_T sz = 0;
    if (!pe_get_image_info(parent_base, &sz, nullptr, nullptr)) return ST_INVALID_IMAGE_FORMAT;
    const uint8_t *base = (const uint8_t *)parent_base;
    uint32_t lfanew = 0;
    if (!tt_peek_u32(base + 0x3C, &lfanew) || lfanew >= sz || sz - lfanew <= 26u) return ST_INVALID_IMAGE_FORMAT;
    uint16_t opt_sz = 0, magic = 0;
    if (!tt_peek_u16(base + lfanew + 20u, &opt_sz) || !tt_peek_u16(base + lfanew + 24u, &magic) ||
        magic != (TT_64 ? 0x20Bu : 0x10Bu)) return ST_INVALID_IMAGE_FORMAT;
    constexpr size_t dd_hdr = TT_64 ? 112u : 96u;
    if (opt_sz < dd_hdr + 14u * 8u) return ST_SUCCESS;
    size_t nrva_off = (size_t)lfanew + 24u + (dd_hdr - 4u);
    size_t dd_off = (size_t)lfanew + 24u + dd_hdr + 13u * 8u; /* IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT */
    if (dd_off > sz || sz - dd_off < 8u) return ST_SUCCESS;
    uint32_t nrva = 0, dir_rva = 0, dir_sz = 0;
    if (!tt_peek_u32(base + nrva_off, &nrva) || nrva <= 13u) return ST_SUCCESS;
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
        std::string dn_s;
        if (!tt_read_guest_astr(dname, dn_s, sz - d.dll_name)) continue;
        if (target_dll && (dn_s.size() != target_s.size() || strncasecmp(dn_s.c_str(), target_s.c_str(), dn_s.size()) != 0)) continue;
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
    NTSTATUS st = ldr_find_resource_ex_internal(flags, dll, path, 3, &entry);
    if (st) return st;
    void *ptr = nullptr;
    ULONG len = 0;
    st = tt_loader::ldr_access_resource(dll, entry, &ptr, &len);
    if (st) return st;
    if (res_buf) *res_buf = ptr;
    if (res_len) *res_len = len;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_LdrResFindResourceDirectory(HMODULE dll, ULONG_PTR type, ULONG_PTR name,
                                                      void **res_dir, WCHAR *culture, ULONG *culture_len,
                                                      ULONG flags)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (res_dir && !tt_probe_write_range(res_dir, sizeof *res_dir, &pst)) return pst;
    ULONG cap = 0;
    if (culture_len) {
        if (!tt_probe_write_range(culture_len, sizeof *culture_len, &pst)) return pst;
        if (!tt_peek_copy(&cap, culture_len, sizeof cap)) return ST_ACCESS_VIOLATION;
        if (culture && cap > 0 && !tt_probe_write_range(culture, sizeof *culture, &pst)) return pst;
    }
    if (res_dir) {
        void *nil = nullptr;
        if (!tt_poke_copy(res_dir, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    }
    if (culture_len) {
        ULONG zero = 0;
        if (!tt_poke_copy(culture_len, &zero, sizeof zero)) return ST_ACCESS_VIOLATION;
    }
    if (culture && cap > 0) {
        WCHAR nul = 0;
        if (!tt_poke_copy(culture, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
    }
    if (!dll) return ST_INVALID_PARAMETER;
    ULONG_PTR path[2] = { type, name };
    ULONG level = name ? 2u : (type ? 1u : 0u);
    void *dir = nullptr;
    NTSTATUS st = tt_loader::ldr_find_resource_dir(dll, path, level, &dir);
    if (st) return st;
    if (res_dir && !tt_poke_copy(res_dir, &dir, sizeof dir)) return ST_ACCESS_VIOLATION;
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
    if (res_buf) { void *nil = nullptr; if (!tt_poke_copy(res_buf, &nil, sizeof nil)) return ST_ACCESS_VIOLATION; }
    if (res_len) { SIZE_T zero = 0; if (!tt_poke_copy(res_len, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }
    if (culture_len) { ULONG zero = 0; if (!tt_poke_copy(culture_len, &zero, sizeof zero)) return ST_ACCESS_VIOLATION; }
    if (!dll || !path || level == 0 || level > 3) return ST_INVALID_PARAMETER;
    ULONG_PTR local_path[3] = {};
    if (!tt_probe_read_range(path, (size_t)level * sizeof(ULONG_PTR), &pst)) return pst;
    if (!tt_peek_copy(local_path, path, (size_t)level * sizeof(ULONG_PTR))) return ST_ACCESS_VIOLATION;
    void *entry = nullptr;
    NTSTATUS st = ldr_find_resource_ex_internal(flags, dll, local_path, level, &entry);
    if (st) return st;
    void *ptr = nullptr;
    ULONG len = 0;
    st = tt_loader::ldr_access_resource(dll, entry, &ptr, &len);
    if (st) return st;
    if (res_buf && !tt_poke_copy(res_buf, &ptr, sizeof ptr)) return ST_ACCESS_VIOLATION;
    if (res_len) { SIZE_T sz = len; if (!tt_poke_copy(res_len, &sz, sizeof sz)) return ST_ACCESS_VIOLATION; }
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
    ULONG_PTR path[1] = { type };
    void *dir = nullptr;
    return tt_loader::ldr_find_resource_dir(dll, path, 1, &dir) == ST_SUCCESS ? TRUE : FALSE;
}

static WINAPI TT_NOSP NTSTATUS tt_LdrpResGetMappingSize(HMODULE dll, SIZE_T *size, ULONG flags, BOOLEAN is_datafile)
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

static WINAPI TT_NOSP NTSTATUS tt_LdrpResGetResourceDirectory(HMODULE dll, SIZE_T size, ULONG flags,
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

static WINAPI TT_NOSP NTSTATUS tt_LdrStandardizeSystemPath(UNICODE_STRING *path)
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
