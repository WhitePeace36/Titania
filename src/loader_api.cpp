/* loader_api.cpp: the kernel32/ntdll module APIs: LoadLibrary, GetModuleHandle, GetProcAddress, resources, Ldr* (split from loader.cpp) */
#include "loader_internal.h"
#include "util/nested_suspend.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/ascii.h"
#include "nt_hook_call.h"

extern bool tt_kernelbase_patched;   /* loader.cpp */
extern void tt_richedit_detach(const char *name);   /* richedit.cpp */
WINAPI void *tt_kb_hooked_slow(void **slot, const char *name);
static inline void *tt_kb_hooked(void **slot, const char *name)
{
    if (__builtin_expect(!__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE), 1)) return nullptr;
    return tt_kb_hooked_slow(slot, name);
}
static TT_COLD_FN HMODULE ldr_load_dll_via_hook(LPCWSTR name, HANDLE f, DWORD flags, bool *handled);
#include "nls.h"
#include "proclist.h"
#include "fingerprint.h"
#include "util/pe_view.h"
#include "util/pe_image.h"
#include "util/pe_res.h"
#include "util/traced.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/guest_array.h"
#include "util/guest_raise.h"
#include "util/code_ptr.h"
#include "util/unwind_lock.h"
#include "util/loader_lock.h"
#include "util/unwind_undo.h"
#include "util/fd_io.h"
#include "util/handle_rights.h"
#include "util/keep_errno.h"
#include "util/share_map.h"
#include "util/try_alloc.h"
#include <memory>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <utility>

/* ------------------------------------------------------------------ kernel32 module exports */

/* dir (malloc'd, taken over) and flags: load_dir and load_flags for this load (LoadLibraryEx); NULL and 0 for the
 * standard search, also when a DllMain loads another DLL after a load with flags */
/* rtl.cpp's LdrLoadDll: the NT status of this thread's last failed load where the error code does not tell it
 * (STATUS_DLL_INIT_FAILED: a DllMain returned FALSE or faulted; an image's NtCreateSection status), 0 otherwise */
static __thread DWORD load_init_status;
DWORD tt_loader_init_status(void) { return load_init_status; }
static void ldr_set_last_err(DWORD err)
{
    NTSTATUS st = 0;
    switch (err) {
    case ERROR_MOD_NOT_FOUND:               st = (NTSTATUS)0xC0000135; break; /* STATUS_DLL_NOT_FOUND */
    case ERROR_PROC_NOT_FOUND:              st = (NTSTATUS)0xC0000139; break; /* STATUS_ENTRYPOINT_NOT_FOUND */
    case 182 /* ERROR_INVALID_ORDINAL */:   st = (NTSTATUS)0xC0000138; break; /* STATUS_ORDINAL_NOT_FOUND */
    case 193 /* ERROR_BAD_EXE_FORMAT */:    st = (NTSTATUS)0xC000012F; break; /* STATUS_INVALID_IMAGE_NOT_MZ */
    case 1114 /* ERROR_DLL_INIT_FAILED */:  st = (NTSTATUS)0xC0000142; break; /* STATUS_DLL_INIT_FAILED */
    case 577 /* ERROR_INVALID_IMAGE_HASH */:st = (NTSTATUS)0xC0000428; break; /* STATUS_INVALID_IMAGE_HASH */
    case ERROR_INVALID_PARAMETER:           st = (NTSTATUS)0xC000000D; break; /* STATUS_INVALID_PARAMETER */
    case ERROR_FILE_NOT_FOUND:              st = (NTSTATUS)0xC0000034; break; /* STATUS_OBJECT_NAME_NOT_FOUND */
    case ERROR_PATH_NOT_FOUND:              st = (NTSTATUS)0xC000003A; break; /* STATUS_OBJECT_PATH_NOT_FOUND */
    case ERROR_ACCESS_DENIED:               st = (NTSTATUS)0xC0000022; break; /* STATUS_ACCESS_DENIED */
    case ERROR_NOT_ENOUGH_MEMORY:           st = (NTSTATUS)0xC0000017; break; /* STATUS_NO_MEMORY */
    default: break;
    }
    if (st) tt_set_last_nt_error(st);
    else tt_set_last_error(err);
}
static std::vector<tt_module *> hooked_builtin_attached;
static bool hooked_builtin_claim(tt_module *m)
{
    for (tt_module *x : hooked_builtin_attached) if (x == m) return false;
    if (!tt::try_vec_grow(hooked_builtin_attached, hooked_builtin_attached.size() + 1)) return false;
    hooked_builtin_attached.push_back(m);
    return true;
}
static bool hooked_builtin_drop(tt_module *m)
{
    for (auto it = hooked_builtin_attached.begin(); it != hooked_builtin_attached.end(); ++it)
        if (*it == m) { hooked_builtin_attached.erase(it); return true; }
    return false;
}
/* The program's DLL whose export was looked up has closed the page in export_fault. As recorded (run 24): the program's access violation
 * (or guard page). One in the header is caught when no vectored handler goes on: false, the DLL exports nothing. Tables: nobody
 * catches it here. true: a handler made the page readable, look again. No lock of ours is held. */
static __attribute__((noinline, cold)) bool closed_page(void)
{
    auto raise = [](void *) {
        tt_peek_fault_addr = export_fault.at;
        tt_peek_fault_vm = export_fault.vm;
        tt_raise_guest_fault(false);
    };
    DWORD code;
    if (export_fault.header) return tt_seh_guard(raise, nullptr, nullptr, nullptr, &code);
    raise(nullptr);
    return true;
}
static void builtin_release_deps(tt_module *m);
static void unload_unit(tt_module *const *unit, size_t nunit, bool detach = true);
/* FreeLibrary took the last reference of a module inside its own load (its DllMain, a notification): it goes when the load is
 * over, without DLL_PROCESS_DETACH (Windows 26100, RUN24 u.dll.free_in_*, RUN26 IK 4) */
static bool freed_in_load;   /* loader lock */
static void unload_freed_in_load(void)
{
    freed_in_load = false;
    for (tt_module *x = tt_modules; x; ) {
        if (x->builtin || x->refcount > 0 || x->unloading) { x = x->next; continue; }
        if (!x->initialized && !x->init_failed) { freed_in_load = true; x = x->next; continue; }   /* (the load around this one) */
        unload_unit(&x, 1, false);
        x = tt_modules;
    }
}
extern const char *tt_loader_swap_explicit_path(const char *p);
struct ExplicitPathClear {
    const char *prev = nullptr;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) ExplicitPathClear()
        : undo([&]() -> void * { return (void *)(prev = tt_loader_swap_explicit_path(nullptr)); },
               [](void *p) { tt_loader_swap_explicit_path((const char *)p); }) {}
    __attribute__((always_inline)) ~ExplicitPathClear() { undo.back(); undo.end(); tt_loader_swap_explicit_path(prev); }
};
static TT_COLD_FN HMODULE u8_load_hooked_builtin(tt_module *m)
{
    ExplicitPathClear exp_clear;
    typedef BOOL (WINAPI *dllmain_t)(HMODULE, DWORD, void *);
    dllmain_t fn = nullptr;
    void *ep = nullptr;
    {
        tt::LoaderScopedLock l;
        if (tt_peek_ptr(&m->ldr->EntryPoint, &ep) && ep && ep != m->entry && tt_code_callable(ep) && hooked_builtin_claim(m))
            fn = (dllmain_t)ep;
    }
    if (fn) {
        BOOL ok;
        {
            tt::UnwindUndo callout_undo((void *)nullptr, loader_callout_dec_undo);
            bool callout_bumped = tl_loader_callout_depth.inc();
            if (callout_bumped) callout_undo.held((void *)1);
            { tt::AppCall app; ok = fn((HMODULE)m->base, 1 /* DLL_PROCESS_ATTACH */, nullptr); }
            callout_undo.back();
            callout_undo.end();
            if (callout_bumped) tl_loader_callout_depth.dec();
        }
        if (!ok) {
            {
                tt::UnwindUndo callout_undo((void *)nullptr, loader_callout_dec_undo);
                bool callout_bumped = tl_loader_callout_depth.inc();
                if (callout_bumped) callout_undo.held((void *)1);
                { tt::AppCall app; fn((HMODULE)m->base, 0 /* DLL_PROCESS_DETACH */, nullptr); }
                callout_undo.back();
                callout_undo.end();
                if (callout_bumped) tl_loader_callout_depth.dec();
            }
            {
                tt::LoaderUnwindLock lk;
                hooked_builtin_drop(m);
                if (m->refcount > 0 && module_unref(m) == 0) {
                    ldr_sync_refs(m);
                    if (!strcmp(m->name, "riched20.dll") || !strcmp(m->name, "riched32.dll") || !strcmp(m->name, "msftedit.dll"))
                        ::tt_richedit_detach(m->name);
                    notify_dll(m, 2 /* LDR_DLL_NOTIFICATION_REASON_UNLOADED */);
                    builtin_listed(m, false);
                    if (m->ldr) tt_poke(&m->ldr->EntryPoint, m->entry);
                    builtin_release_deps(m);
                } else {
                    ldr_sync_refs(m);
                }
            }
            load_init_status = 0xC0000142 /* STATUS_DLL_INIT_FAILED */;
            tt_set_last_nt_error((NTSTATUS)0xC0000142);
            return NULL;
        }
    }
    return m->base;
}
static __attribute__((noinline)) HMODULE u8_load_attach_locked(tt_module *m, LPCSTR name, const void *caller, tt::UnwindUndo &ldr_undo, tt::UnwindUndo &exp_undo, const char *&saved_exp, bool &restore_exp)
{
    const char *prev_exp = tt_loader_swap_explicit_path(nullptr);
    saved_exp = prev_exp;
    restore_exp = true;
    if (prev_exp) exp_undo.held((void *)prev_exp);
    tt_process_attach_module(m);
    exp_undo.end();
    if (prev_exp) tt_loader_swap_explicit_path(prev_exp);
    if (m->init_failed) {   /* DllMain returned FALSE or ended with an exception: unloaded again */
        /* also for an exception in DllMain: STATUS_DLL_INIT_FAILED, not the exception's code (Windows 26100 oracle
         * p10.ldr.img.dllmain_av: ERROR_DLL_INIT_FAILED, not ERROR_NOACCESS) */
        if (m->refcount > 0) tt_free_library((HMODULE)m->base);
        else unload_freed_in_load();   /* (it had freed itself) */
        {
            tt::NoStop ns;
            ldr_undo.end();
            tt::loader_unlock();
        }
        refs_left_check();
        load_init_status = 0xC0000142 /* STATUS_DLL_INIT_FAILED */;
        tt_diag_note_fail("dll", name, 0xC0000142u, caller);
        tt_set_last_nt_error((NTSTATUS)0xC0000142);
        return NULL;
    }
    HMODULE h = (HMODULE)m->base;
    if (__builtin_expect(freed_in_load, 0)) unload_freed_in_load();   /* (one that freed itself: its handle all the same, as recorded in run 24) */
    {
        tt::NoStop ns;
        ldr_undo.end();
        tt::loader_unlock();
    }
    refs_left_check();
    return h;
}
static __attribute__((noipa)) HMODULE u8_LoadLibrary(LPCSTR name, char *dir = nullptr, DWORD flags = 0, const void *caller = nullptr)
{
    load_init_status = 0;
    if (!name || !*name) { free(dir); tt_set_last_nt_error((NTSTATUS)0xC000000D); return NULL; }
    DWORD err = 0;
    NTSTATUS prev_img = 0;
    const char *prev_dir = nullptr;
    DWORD prev_flags = 0;
    const char *saved_exp = nullptr;
    bool restore_exp = false;
    bool locked = false;
    tt_module *m;
    /* Declared before all UnwindUndos so it reconciles TLS loader state strictly after ~handoff_u() /
     * ~ldr_guard() drain any nested __builtin_longjmp entries (prevents freed load_dir UAF). */
    struct LoadStateRestore {
        const char *&prev_dir;
        DWORD &prev_flags;
        NTSTATUS &prev_img;
        const char *&saved_exp;
        bool &restore_exp;
        bool active = false;
        ~LoadStateRestore()
        {
            if (active) {
                load_dir = prev_dir;
                load_flags = prev_flags;
                image_status = prev_img;
            }
            if (restore_exp) tt_loader_swap_explicit_path(saved_exp);
        }
    } ls_restore{ prev_dir, prev_flags, prev_img, saved_exp, restore_exp };
    tt::LoaderUnwindGuard ldr_guard;
    tt::UnwindUndo dir_u(dir, free);
    tt::UnwindUndo ldir_u([&]() -> void * { return const_cast<char *>(prev_dir = load_dir); },
                          [](void *p) { load_dir = (const char *)p; });
    tt::UnwindUndo lflags_u([&]() -> void * { return (void *)(uintptr_t)(prev_flags = load_flags); },
                            [](void *p) { load_flags = (DWORD)((uintptr_t)p & 0xFFFFFFFFu); });
    tt::UnwindUndo limg_u([&]() -> void * { return (void *)(uintptr_t)(uint32_t)(prev_img = image_status); },
                          [](void *p) { image_status = (NTSTATUS)((uintptr_t)p & 0xFFFFFFFFu); });
    ls_restore.active = true;
    tt::UnwindUndo exp_u((void *)nullptr, [](void *p) { if (p) tt_loader_swap_explicit_path((const char *)p); });
    tt::UnwindUndo handoff_u(nullptr, tt_loader_unlock_unwind, /*at_end=*/true);
    ldr_guard.enter_ru();
again:
    image_status = 0;
    load_dir = dir; load_flags = flags;
    m = tt_load_library_impl(name, &err, &locked, false, &handoff_u);
    load_dir = prev_dir; load_flags = prev_flags;
    NTSTATUS cur_img = image_status;
    image_status = prev_img;
    if (__builtin_expect(!m, 0) && err == ERROR_NOACCESS) {   /* (only from resolve_imports: an export table it needs is closed) */
        if (closed_page()) { locked = false; goto again; }
        err = 193;   /* ERROR_BAD_EXE_FORMAT */
    }
    limg_u.end();
    lflags_u.end();
    ldir_u.end();
    dir_u.end();
    free(dir);
    if (!m) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned ll_fail_n[64];
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&ll_fail_n[err % 64u], "LoadLibrary failures"))
                TT_TRACE("LoadLibrary(%s) failed: %u\n", name ? name : "(null)", err);
        }
        tt_diag_note_fail("dll", name, err, caller ? caller : __builtin_return_address(0));
        if (err == 193 && cur_img) { load_init_status = (DWORD)cur_img; tt_set_last_nt_error(cur_img); }
        else { load_init_status = 0; ldr_set_last_err(err); }
        return NULL;
    }
    /* For native DLLs, load_library_impl kept tt_loader_lock held across notify_dll(LOADED) -> DllMain so
     * no other thread can observe or FreeLibrary m before DllMain completes.
     * Clear explicit_search_path during DllMain so its own LoadLibrary calls don't inherit LdrLoadDll PathToFile. */
    if (m->builtin) {
        if (__builtin_expect(m->nfwd_deps && __atomic_load_n(&forwarder_unattached, __ATOMIC_ACQUIRE), 0)) {
            const char *prev_exp = tt_loader_swap_explicit_path(nullptr);
            saved_exp = prev_exp;
            restore_exp = true;
            if (prev_exp) exp_u.held((void *)prev_exp);
            tt_process_attach_module(m);
            exp_u.end();
            if (prev_exp) tt_loader_swap_explicit_path(prev_exp);
        }
        void *ep = nullptr;
        if (__builtin_expect(m->ldr && tt_peek_ptr(&m->ldr->EntryPoint, &ep) && ep != m->entry, 0))
            return u8_load_hooked_builtin(m);
        return m->base;
    }
    if (!locked) return m->base;   /* loaded and initialised before */
    return u8_load_attach_locked(m, name, caller ? caller : __builtin_return_address(0), handoff_u, exp_u, saved_exp, restore_exp);
}
static TT_COLD_FN HMODULE load_library_w_chained(LPCWSTR name, bool *handled)
{
    static void *s_llew = nullptr;
    if (void *fn = tt_kb_hooked(&s_llew, "LoadLibraryExW")) {
        *handled = true;
        return ((HMODULE (WINAPI *)(LPCWSTR, HANDLE, DWORD))fn)(name, nullptr, 0);
    }
    return ldr_load_dll_via_hook(name, nullptr, 0, handled);
}
static WINAPI HMODULE tt_LoadLibraryW(LPCWSTR name)
{
    if (__builtin_expect((uint8_t)__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE) |
                         (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0)) {
        bool handled = false;
        HMODULE h = load_library_w_chained(name, &handled);
        if (handled) return h;
    }
    char *s = name ? tt_w2u(name, -1) : NULL;
    if (name && !s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HMODULE h = u8_LoadLibrary(s, nullptr, 0, tt_ntb_caller(__builtin_return_address(0)));
    free(s);
    return h;
}
/* LOAD_LIBRARY_AS_DATAFILE(_EXCLUSIVE) / AS_IMAGE_RESOURCE: the image layout (headers and sections at
 * their RVAs) for resource access only: no relocations, imports, TLS or entry point. The handle is the
 * base with bit 0 (datafile) or bit 1 (image resource) set, as on Windows. */
#define ERROR_BAD_EXE_FORMAT 193
namespace { struct datafile { uint8_t *base; size_t size; size_t map_size; bool imgres; bool exclusive; datafile *next; tt_share *img_mark = nullptr; }; }
extern bool tt_share_datafile_add_fd(const void *key, int fd);
extern void tt_share_datafile_remove(const void *key);
extern tt_share *tt_share_image_hold(dev_t dev, ino_t ino);
extern void tt_share_image_drop(tt_share *s);
static datafile *datafiles;
static pthread_mutex_t datafile_lock = PTHREAD_MUTEX_INITIALIZER;
extern "C" { void tt_tls_unregister_module(tt_module *m); }
extern void tt_memory_register_flags(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base, uint8_t flags);
extern void tt_memory_register_file_view(void *base, size_t size, DWORD prot, tt_share *mark);
extern void tt_memory_unregister_unmap(void *base, size_t size);
extern void tt_image_view_meta_record_fd(int fd, void *base, size_t size);
extern void tt_image_view_meta_forget(const void *base);
#ifndef __x86_64__
extern __thread DWORD tt_wow64_fsredir_off;
/* 32-bit WoW64 process with FS redirection disabled loading C:\windows\system32\<builtin>.dll as a
 * datafile/image-resource when no 64-bit runtime has populated system32/ yet: synthesize a minimal
 * PE32+ (AMD64) header so RtlImageNtHeader sees IMAGE_FILE_MACHINE_AMD64 as on Win11 WoW64. */
static HMODULE load_wow64_system32_datafile(const char *path, DWORD flags)
{
    tt::KeepErrno keep_errno;
    if (!tt_wow64_fsredir_off || !tt_prefix || !*tt_prefix || !path) return NULL;
    size_t pl = strlen(tt_prefix);
    while (pl > 0 && tt_prefix[pl - 1] == '/') pl--;
    if (strncmp(path, tt_prefix, pl) != 0 || strncasecmp(path + pl, "/drive_c/windows/system32/", 26) != 0)
        return NULL;
    const char *fn = path + pl + 26;
    if (!*fn || strchr(fn, '/')) return NULL;
    size_t fl = strlen(fn);
    if (fl <= 4 || fl >= 128 || strcasecmp(fn + fl - 4, ".dll") != 0) return NULL;
    char stem[128];
    for (size_t i = 0; i < fl - 4; i++) stem[i] = (char)tt_ascii_tolower((unsigned char)fn[i]);
    stem[fl - 4] = '\0';
    if (!builtin_group(stem)) return NULL;

    constexpr size_t map_size = 0x2000u;
    uint8_t *img = (uint8_t *)tt_vm_mmap_user(map_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (img == MAP_FAILED) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    memset(img, 0, map_size);
    img[0] = 'M'; img[1] = 'Z';
    uint32_t pe = 0x80u; memcpy(img + 0x3C, &pe, 4);
    memcpy(img + pe, "PE\0\0", 4);
    uint16_t u16; uint32_t u32; uint64_t u64;
    u16 = 0x8664u; memcpy(img + pe + 4 + 0, &u16, 2);   /* IMAGE_FILE_MACHINE_AMD64 */
    u16 = 1u;      memcpy(img + pe + 4 + 2, &u16, 2);   /* NumberOfSections */
    u16 = 0x00F0u; memcpy(img + pe + 4 + 16, &u16, 2);  /* SizeOfOptionalHeader */
    u16 = 0x2022u; memcpy(img + pe + 4 + 18, &u16, 2);  /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
    uint8_t *opt = img + pe + 24;
    u16 = 0x020Bu; memcpy(opt + 0, &u16, 2);            /* PE32+ magic */
    u64 = 0x0000000180000000ULL; memcpy(opt + 24, &u64, 8);
    u32 = 0x1000u; memcpy(opt + 32, &u32, 4);           /* SectionAlignment */
    u32 = 0x0200u; memcpy(opt + 36, &u32, 4);           /* FileAlignment */
    u16 = 10u;     memcpy(opt + 40, &u16, 2);           /* MajorOperatingSystemVersion */
    u16 = 10u;     memcpy(opt + 48, &u16, 2);           /* MajorSubsystemVersion */
    u32 = 0x2000u; memcpy(opt + 56, &u32, 4);           /* SizeOfImage */
    u32 = 0x1000u; memcpy(opt + 60, &u32, 4);           /* SizeOfHeaders */
    u16 = 3u;      memcpy(opt + 68, &u16, 2);           /* Subsystem */
    u16 = 0x0160u; memcpy(opt + 70, &u16, 2);           /* DllCharacteristics */
    u64 = 0x40000ULL;  memcpy(opt + 72, &u64, 8);       /* SizeOfStackReserve */
    u64 = 0x1000ULL;   memcpy(opt + 80, &u64, 8);       /* SizeOfStackCommit */
    u64 = 0x100000ULL; memcpy(opt + 88, &u64, 8);       /* SizeOfHeapReserve */
    u64 = 0x1000ULL;   memcpy(opt + 96, &u64, 8);       /* SizeOfHeapCommit */
    u32 = 16u;     memcpy(opt + 108, &u32, 4);          /* NumberOfRvaAndSizes */
    uint8_t *sec = opt + 0xF0u;
    memcpy(sec, ".text", 5);
    u32 = 0x1000u; memcpy(sec + 8, &u32, 4);            /* VirtualSize */
    u32 = 0x1000u; memcpy(sec + 12, &u32, 4);           /* VirtualAddress */
    u32 = 0x1000u; memcpy(sec + 16, &u32, 4);           /* SizeOfRawData */
    u32 = 0x1000u; memcpy(sec + 20, &u32, 4);           /* PointerToRawData */
    u32 = 0x60000020u; memcpy(sec + 36, &u32, 4);       /* Characteristics */

    bool imgres = (flags & 0x20u) != 0;
    datafile *d = new (std::nothrow) datafile{ img, map_size, map_size, imgres, false, nullptr };
    if (!d) { tt_vm_unmap(img, map_size); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    mprotect(img, map_size, PROT_READ);
    tt_memory_register_flags(img, map_size, 0x02 /* PAGE_READONLY */,
                             imgres ? 0x1000000 /* MEM_IMAGE */ : 0x40000 /* MEM_MAPPED */,
                             img, imgres ? 8 : 32);
    pthread_mutex_lock(&datafile_lock); d->next = datafiles; datafiles = d; pthread_mutex_unlock(&datafile_lock);
    tt_set_last_error(0);
    return (HMODULE)((uintptr_t)img | (imgres ? 2u : 1u));
}
#endif
static bool module_has_resources(const tt_module *m)
{
    if (!m || !m->base || m->size < sizeof(IMAGE_DOS_HEADER)) return false;
    uint32_t pe = 0;
    if (!tt_peek_u32(m->base + offsetof(IMAGE_DOS_HEADER, e_lfanew), &pe)) return false;
    if ((uint64_t)pe + sizeof(IMAGE_NT_HEADERS_N) > m->size) return false;
    const IMAGE_OPTIONAL_HEADER_N *oh = &((const IMAGE_NT_HEADERS_N *)(const void *)(m->base + pe))->OptionalHeader;
    uint32_t nrva = 0, rsz = 0;
    if (!tt_peek_u32(&oh->NumberOfRvaAndSizes, &nrva) || nrva <= DIR_RESOURCE) return false;
    if (!tt_peek_u32(&oh->DataDirectory[DIR_RESOURCE].Size, &rsz)) return false;
    return rsz != 0;
}
extern bool tt_resolve_comp_in_dir(const char *dir_path, const char *comp, size_t cl, char out[NAME_MAX + 1]);
extern std::vector<std::string> tt_dll_dirs_copy(void);
extern bool tt_set_dll_dir_copy(std::string &out);
extern DWORD tt_default_dll_dirs(void);
static bool datafile_probe_dir(const char *dir, const char *fname, size_t flen, char *out, size_t outsz)
{
    if (!dir || !*dir) return false;
    char real[NAME_MAX + 1];
    const bool listed = tt_resolve_comp_in_dir(dir, fname, flen, real);
    int n = snprintf(out, outsz, "%s/%s", dir, listed ? real : fname);
    if (n < 0 || (size_t)n >= outsz) return false;
    if (listed) return true;
    struct stat st;
    return lstat(out, &st) == 0;
}
static bool search_datafile_unlocked(const char *name, DWORD flags, char *out, size_t outsz)
{
    char fbuf[512];
    std::string fheap;
    const char *fname = name;
    size_t flen = strlen(name);
    if (!strchr(name, '.')) {
        if (flen + 5 <= sizeof fbuf) {
            memcpy(fbuf, name, flen);
            memcpy(fbuf + flen, ".dll", 5);
            fname = fbuf;
            flen += 4;
        } else {
            if (!tt::try_str_reserve(fheap, flen + 4)) return false;
            fheap.assign(name, flen);
            fheap.append(".dll", 4);
            fname = fheap.c_str();
            flen = fheap.size();
        }
    }
    DWORD eff_lf = flags & 0x1f00u;
    if (!eff_lf) eff_lf = tt_default_dll_dirs() & 0x1e00u;
    if (eff_lf & 0x1000u) eff_lf |= 0xe00u;
    const bool app_dir = !eff_lf || (eff_lf & 0x200u);
    const bool user_dirs = (eff_lf & 0x400u) != 0;
    const bool set_dir = !eff_lf || user_dirs;
    const bool sys_dirs = !eff_lf || (eff_lf & 0x800u);
    if (app_dir && tt_main_module && tt_main_module->unix_path) {
        const char *up = tt_main_module->unix_path;
        const char *sl = strrchr(up, '/');
        if (sl && sl != up) {
            std::string adir;
            size_t alen = (size_t)(sl - up);
            if (tt::try_str_reserve(adir, alen)) {
                adir.assign(up, alen);
                if (datafile_probe_dir(adir.c_str(), fname, flen, out, outsz)) return true;
            }
        }
    }
    if (user_dirs) {
        for (const std::string &d : tt_dll_dirs_copy())
            if (datafile_probe_dir(d.c_str(), fname, flen, out, outsz)) return true;
    }
    std::string sdir;
    bool have_set_dir = set_dir && tt_set_dll_dir_copy(sdir);
    if (have_set_dir && !sdir.empty() && datafile_probe_dir(sdir.c_str(), fname, flen, out, outsz)) return true;
    if (sys_dirs && search_dll(fname, out, outsz, true, false)) return true;
    if (!eff_lf) {
        if (!have_set_dir && datafile_probe_dir(".", fname, flen, out, outsz)) return true;
        if (char *path_env = tt_env_get("PATH")) {
            char *save = nullptr;
            for (char *d = strtok_r(path_env, ";", &save); d; d = strtok_r(nullptr, ";", &save)) {
                if (!*d) continue;
                char *u = tt_win_to_unix(d);
                bool hit = u && datafile_probe_dir(u, fname, flen, out, outsz);
                free(u);
                if (hit) { free(path_env); return true; }
            }
            free(path_env);
        }
    }
    return false;
}
static HMODULE load_datafile(LPCSTR name, DWORD flags)
{
    tt::KeepErrno keep_errno;
    bool bare = !strchr(name, '\\') && !strchr(name, '/') && !(name[0] && name[1] == ':');
    if (bare) {
        tt::LoaderScopedLock l;   /* refcount changes are made under the loader lock */
        tt_module *loaded = find_live_module_by_name_locked(name);
        if (loaded && loaded->refcount > 0 && (!loaded->builtin || module_has_resources(loaded) /* a builtin without resources: the file's */)) { module_ref(loaded); ldr_sync_refs(loaded); return loaded->base; }   /* already mapped as an image */
    }
    char *path = NULL;
    if (bare) {
        std::unique_ptr<char[]> found(new (std::nothrow) char[4096]);
        if (!found) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        if (search_datafile_unlocked(name, flags, found.get(), 4096)) path = strdup(found.get());
    } else {
        /* a file without extension as it is named, else with ".dll"; a name that begins with a dot is one in the current folder only (RUN23 FW 5) */
        struct stat st;
        const char *bn = name;
        for (const char *q = name; *q; q++) if (*q == '\\' || *q == '/' || *q == ':') bn = q + 1;
        if (!strchr(bn, '.')) path = tt_win_to_unix(name);
        if (!path || stat(path, &st) || !S_ISREG(st.st_mode)) { free(path); path = dll_unix_path(name, name[0] == '.'); }
    }
    if (!path) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
    {
        bool sys = in_system_dir(path);
        char *rp = realpath(path, NULL);
        tt::LoaderScopedLock l;
        tt_module *loaded = rp ? module_by_file(rp) : NULL;
        if (!loaded && sys && (!rp || tt_builtin_stub_file(rp))) {
            char lname[64], have[64];
            base_name_lower(name, lname, sizeof lname, true);
            TT_FOR_EACH_MODULE(b) {
                if (!b->builtin || b->refcount <= 0 || (tt_module_ldr_flags(b) & LDRP_REDIRECTED)) continue;
                base_name_lower(b->name, have, sizeof have, true);
                if (!strcmp(have, lname) && module_has_resources(b)) { loaded = b; break; }
            }
        }
        free(rp);
        if (loaded) { module_ref(loaded); ldr_sync_refs(loaded); free(path); return loaded->base; }   /* this file, mapped as an image */
    }
    if (DWORD e = flags & 0x20 ? 0 : tt_file_own_dacl_denies(path, 9 /* FILE_READ_DATA | FILE_READ_EA */)) {   /* (recorded, sweep428 q1440.rights) */
        free(path);
        tt_set_last_error(e);
        return NULL;
    }
    int fd;
    do { fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
#ifndef __x86_64__
        HMODULE w64 = load_wow64_system32_datafile(path, flags);
        free(path);
        if (w64) return w64;
#else
        free(path);
#endif
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return NULL;
    }
    free(path);
    struct stat st;
    bool stat_ok = !fstat(fd, &st);
    if (!stat_ok || !S_ISREG(st.st_mode)) {
        close(fd);
        tt_set_last_error(stat_ok && S_ISDIR(st.st_mode) ? ERROR_ACCESS_DENIED : ERROR_BAD_EXE_FORMAT);
        return NULL;
    }
    tt_map_hold map_mark(tt_share_map(st.st_dev, st.st_ino));
    stat_ok = !fstat(fd, &st);   /* re-read size after tt_share_map waited for any in-flight cut */
    bool empty = stat_ok && !st.st_size;
    if (stat_ok && (uint64_t)st.st_size > (uint64_t)SIZE_MAX - 0xFFFu) {
        close(fd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    uint8_t *file = (!stat_ok || st.st_size < 0x40) ? (uint8_t *)MAP_FAILED : (uint8_t *)tt_vm_mmap_user((size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    /* an empty file cannot be mapped: ERROR_FILE_INVALID (Windows' NtCreateSection), not a bad format */
    if (file == MAP_FAILED) { close(fd); tt_set_last_error(empty && !(flags & 0x20) ? 1006 /* ERROR_FILE_INVALID */ : ERROR_BAD_EXE_FORMAT); return NULL; }
    HMODULE r = NULL;
    const size_t fsize = (size_t)st.st_size;
    DWORD pe; memcpy(&pe, file + 0x3C, 4);
    /* A datafile needs the DOS and NT signatures only (Windows maps the file as it is, read-only file-backed
     * MEM_MAPPED); an image resource is an image section (MEM_IMAGE, PAGE_READONLY): Windows' image checks
     * (pe_image_ok), and a machine of the optional header's width, of any architecture (Windows 26100 oracle
     * p10.ldr.img.*: ARM64 loads as a resource in a 64-bit process, x86-64 as PE32 does not). */
    bool imgres = (flags & 0x20) != 0;
    bool pe_ok = file[0] == 'M' && file[1] == 'Z' && (uint64_t)pe + 24 <= fsize && !memcmp(file + pe, "PE\0\0", 4);
    if (pe_ok && imgres) {
        WORD mach = 0, magic = 0;
        pe_ok = (uint64_t)pe + 24 + 64 <= fsize;
        if (pe_ok) { memcpy(&mach, file + pe + 4, 2); memcpy(&magic, file + pe + 24, 2); }
        bool mach_ok = magic == 0x10B ? mach == 0x14C || mach == 0x1C0 || mach == 0x1C2 || mach == 0x1C4
                                      : magic == 0x20B && (mach == 0x8664 || mach == 0xAA64 || mach == 0xA641);
        pe_ok = pe_ok && mach_ok && pe_image_ok(file, fsize);
    }
    if (pe_ok && !imgres) {
        size_t map_size = (fsize + 0xFFFu) & ~(size_t)0xFFFu;
        bool excl = (flags & 0x40 /* LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE */) != 0;
        datafile *d = new (std::nothrow) datafile{ file, fsize, map_size, false, excl, nullptr, nullptr };
        if (!d) {
            close(fd);
            munmap(file, fsize);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return NULL;
        }
        if (excl && !tt_share_datafile_add_fd(file, fd)) {
            delete d;
            close(fd);
            munmap(file, fsize);
            tt_set_last_error(32 /* ERROR_SHARING_VIOLATION */);
            return NULL;
        }
        tt_memory_register_file_view(file, map_size, 0x02 /* PAGE_READONLY */, std::exchange(map_mark.s, nullptr));
        pthread_mutex_lock(&datafile_lock); d->next = datafiles; datafiles = d; pthread_mutex_unlock(&datafile_lock);
        close(fd);
        tt_set_last_error(0);
        return (HMODULE)((uintptr_t)file | 1);
    }
    if (pe_ok) {
        IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(file + pe + 4);
        uint8_t *opt = (uint8_t *)(fh + 1);
        DWORD size_image = 0, size_headers = 0, align = 0;
        bool opt_in = (uint64_t)pe + 24 + 64 <= fsize;
        if (opt_in) { memcpy(&align, opt + 32, 4); memcpy(&size_image, opt + 56, 4); memcpy(&size_headers, opt + 60, 4); }
        IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(opt + fh->SizeOfOptionalHeader);
        /* the section table inside the file, the optional header (up to its data directories) inside the image,
         * where the resource lookups read it (review R1) */
        uint64_t sec_end = (uint64_t)pe + 24 + fh->SizeOfOptionalHeader + (uint64_t)fh->NumberOfSections * 40;
        bool hdr_ok = opt_in && sec_end <= fsize && sec_end <= size_headers && (uint64_t)pe + 24 + 240 <= size_headers &&
                      size_headers <= size_image;
        uint8_t *img = size_image && hdr_ok ? (uint8_t *)tt_vm_mmap_user(size_image, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : (uint8_t *)MAP_FAILED;
        if (img != MAP_FAILED) {
            for (int i = 0; i < fh->NumberOfSections; i++) {
                size_t off, n = tt_pe_section_bytes(align, sec[i].VirtualSize, sec[i].VirtualAddress, sec[i].SizeOfRawData, sec[i].PointerToRawData,
                                                    size_image, fsize, &off);
                if (n) memcpy(img + sec[i].VirtualAddress, file + off, n);
            }
            /* the headers last, as map_pe: a section at VA 0 cannot rewrite e_lfanew or SizeOfImage, which the
             * resource lookups read back (review 116 F1) */
            memcpy(img, file, std::min<size_t>(size_headers, fsize));   /* headers past the file's end: zeros, as map_pe */
            size_t map_size = ((size_t)size_image + 0xFFFu) & ~(size_t)0xFFFu;
            bool excl = (flags & 0x40 /* LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE */) != 0;
            datafile *d = new (std::nothrow) datafile{ img, size_image, map_size, true, excl, nullptr, nullptr };
            if (!d) {
                tt_vm_unmap(img, map_size);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            } else if (excl && !tt_share_datafile_add_fd(img, fd)) {
                delete d;
                tt_vm_unmap(img, map_size);
                tt_set_last_error(32 /* ERROR_SHARING_VIOLATION */);
            } else {
                d->img_mark = S_ISREG(st.st_mode) ? tt_share_image_hold(st.st_dev, st.st_ino) : nullptr;
                mprotect(img, map_size, PROT_READ);
                tt_memory_register_flags(img, map_size, 0x02 /* PAGE_READONLY */, 0x1000000 /* MEM_IMAGE */, img, 8);
                tt_image_view_meta_record_fd(fd, img, map_size);
                pthread_mutex_lock(&datafile_lock); d->next = datafiles; datafiles = d; pthread_mutex_unlock(&datafile_lock);
                r = (HMODULE)((uintptr_t)img | 2);
                tt_set_last_error(0);
            }
        } else tt_set_last_error(ERROR_BAD_EXE_FORMAT);
    } else tt_set_last_error(ERROR_BAD_EXE_FORMAT);
    close(fd);
    munmap(file, fsize);
    return r;
}
extern "C" void tt_alt_res_unload(HMODULE h);
/* whether h was a datafile handle (and is unmapped now) */
static bool free_datafile(HMODULE h)
{
    tt::KeepErrno keep_errno;
    uint8_t *base = (uint8_t *)((uintptr_t)h & ~(uintptr_t)3);
    datafile *d = nullptr;
    pthread_mutex_lock(&datafile_lock);
    for (datafile **p = &datafiles; *p; p = &(*p)->next)
        if ((*p)->base == base) { d = *p; *p = d->next; break; }
    pthread_mutex_unlock(&datafile_lock);
    if (!d) return false;
    if (d->exclusive) tt_share_datafile_remove(d->base);
    if (d->imgres) tt_image_view_meta_forget(d->base);
    tt_alt_res_unload(h);   /* before the address is free for another module */
    tt_memory_unregister_unmap(d->base, d->map_size);
    if (d->img_mark) tt_share_image_drop(d->img_mark);
    delete d;
    return true;
}
static HMODULE u8_LoadLibraryEx(LPCSTR name, HANDLE f, DWORD flags, const void *caller = nullptr) {
    load_init_status = 0;
    if (__builtin_expect(tt_debug, 0)) {
        static unsigned lle_n;
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (tt_trace_budget(&lle_n, "LoadLibraryEx"))
            TT_TRACE("LoadLibraryEx(%s, %#x)\n", name ? name : "(null)", flags);
    }
    /* Windows 26100 (oracle p10.ldr.loadex.*): no name, a file handle (reserved), a flag above 0x8000, or AS_DATAFILE
     * with AS_DATAFILE_EXCLUSIVE are ERROR_INVALID_PARAMETER; LOAD_PACKAGED_LIBRARY needs a package identity */
    if (!name || !*name || f || (flags & 0xFFFF0000u) || (flags & 0x42) == 0x42) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (flags & 4) { tt_set_last_error(15700 /* APPMODEL_ERROR_NO_PACKAGE */); return NULL; }
    if (flags & 0x62 /* AS_DATAFILE(_EXCLUSIVE), AS_IMAGE_RESOURCE */) {
        HMODULE h = load_datafile(name, flags);
        if (!h && __builtin_expect(tt_debug, 0))
            tt_diag_note_fail("dll", name, tt_get_last_error(), caller ? caller : __builtin_return_address(0));
        return h;
    }
    /* the search (see load_flags). As Windows (Wine's kernel32 module tests, which pass there): ALTERED with a
     * LOAD_LIBRARY_SEARCH_* flag, and DLL_LOAD_DIR with a relative name ("x.dll", "foo\x.dll", "C:x.dll"), are
     * ERROR_INVALID_PARAMETER; a name rooted on the current drive ("\dir\x.dll") is a full path for it, as are
     * "C:\..." and UNC names (review 135 R2). ALTERED with a relative path is the standard search; ALTERED with
     * LOAD_LIBRARY_SEARCH_* and a full path loads (Windows 26100 oracle p10.ldr.loadex.path.0x108). */
    bool qualified = ((isalpha((unsigned char)name[0]) && name[1] == ':' && (name[2] == '\\' || name[2] == '/')) ||
                              name[0] == '\\' || name[0] == '/');
    if (!qualified && (((flags & 8) && (flags & 0x1f00)) || (flags & 0x100))) {
        auto is_loaded = [&] { return tt::with_module_by_name(name, [](tt_module *m) { return m != nullptr; }); };
        if (strpbrk(name, "\\/:") || !is_loaded()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    }
    char *dir = nullptr;
    if (qualified && (flags & 0x108)) {
        tt::KeepErrno keep_errno;
        dir = tt_win_to_unix(name);
        char *sl = dir ? strrchr(dir, '/') : nullptr;
        if (sl && sl != dir) *sl = 0;
        else { free(dir); dir = nullptr; }
    }
    /* (with DONT_RESOLVE_DLL_REFERENCES and REQUIRE_SIGNED_TARGET: tt_load_library) */
    const DWORD current = !qualified && (flags & 8) && strchr(name, '\\') ? LOAD_CURRENT_FIRST : 0;   /* ("sub\x.dll", not "sub/x.dll": RUN23 FW 5) */
    return u8_LoadLibrary(name, dir, (flags & (dir ? 0x1f89 : 0x1f81)) | current, caller ? caller : __builtin_return_address(0));
}
HMODULE tt_load_library_ex_w_internal(LPCWSTR name, HANDLE f, DWORD flags, const void *caller)
{
    char *s = name ? tt_w2u(name, -1) : NULL;
    if (name && !s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HMODULE h = u8_LoadLibraryEx(s, f, flags, caller);
    free(s);
    return h;
}
static void heap_free_if_nonnull(void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); }
template <typename T>
struct UnwindGuestScratch {
    tt::GuestScratch<T> sc;
    tt::UnwindUndo undo;
    [[gnu::always_inline]] UnwindGuestScratch() noexcept
        : sc(), undo(sc.heap ? (void *)sc.get() : nullptr, heap_free_if_nonnull, false) {}
    [[gnu::always_inline]] ~UnwindGuestScratch() noexcept { undo.back(); }
    UnwindGuestScratch(const UnwindGuestScratch &) = delete;
    UnwindGuestScratch &operator=(const UnwindGuestScratch &) = delete;
    T *operator->() noexcept { return sc.get(); }
    T *get() noexcept { return sc.get(); }
    explicit operator bool() const noexcept { return (bool)sc; }
};
static WCHAR *a2w_guest(LPCSTR name, size_t alen, size_t *out_wlen = nullptr)
{
    WCHAR *tmp = tt_a2w(name, (int)alen, tt_acp);
    if (!tmp) return nullptr;
    size_t wlen = tt_wcslen(tmp);
    WCHAR *g = (WCHAR *)tt_heap_alloc((wlen + 1u) * sizeof(WCHAR), false);
    if (g) memcpy(g, tmp, (wlen + 1u) * sizeof(WCHAR));
    free(tmp);
    if (g && out_wlen) *out_wlen = wlen;
    return g;
}
static TT_COLD_FN HMODULE ldr_load_dll_via_hook(LPCWSTR name, HANDLE f, DWORD flags, bool *handled)
{
    *handled = false;
    if (f || (flags & 0xFFFF0066u) || !name) return NULL;
    static void *s_lld = nullptr;
    void *fn = tt_ntdll_hooked(&s_lld, "LdrLoadDll");
    if (!fn) return NULL;
    size_t wlen = 0;
    if (!tt_safe_cwcsnlen(name, 0x7FFEu, &wlen) || wlen == 0) return NULL;
    *handled = true;
    struct sc_t { UNICODE_STRING us; ULONG ch; HMODULE out; };
    UnwindGuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    sc->us.Length = (USHORT)(wlen * 2u);
    sc->us.MaximumLength = (USHORT)((wlen + 1u) * 2u);
    sc->us.Buffer = (WCHAR *)name;
    sc->ch = (flags & 1u) ? 2u : 0u;
    sc->out = nullptr;
    DWORD pf = flags & 0xFF98u;
    const WCHAR *path = pf ? (const WCHAR *)(uintptr_t)(pf | 1u) : nullptr;
    NTSTATUS st = tt_hooked_nt(fn, path, sc->ch ? &sc->ch : nullptr, &sc->us, &sc->out);
    if (st >= 0) return sc->out;
    tt_set_last_nt_error(st);
    return NULL;
}
static TT_COLD_FN HMODULE load_library_a_chained(LPCSTR name, HANDLE f, DWORD flags, bool is_ex, bool *handled)
{
    *handled = false;
    if (!is_ex) {
        static void *s_llea = nullptr;
        if (void *fn = tt_kb_hooked(&s_llea, "LoadLibraryExA")) {
            *handled = true;
            return ((HMODULE (WINAPI *)(LPCSTR, HANDLE, DWORD))fn)(name, nullptr, 0);
        }
    }
    static void *s_llew = nullptr, *s_lld = nullptr;
    void *kb_fn = tt_kb_hooked(&s_llew, "LoadLibraryExW");
    void *nt_fn = (!kb_fn && !f && !(flags & 0xFFFF0066u)) ? tt_ntdll_hooked(&s_lld, "LdrLoadDll") : nullptr;
    if (!kb_fn && !nt_fn) return NULL;
    if (!name) {
        if (kb_fn) {
            *handled = true;
            return ((HMODULE (WINAPI *)(LPCWSTR, HANDLE, DWORD))kb_fn)(nullptr, f, flags);
        }
        return NULL;
    }
    size_t alen = 0;
    if (!tt_safe_cstrnlen(name, 32768u, &alen)) {
        *handled = true;
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return NULL;
    }
    WCHAR *w = a2w_guest(name, alen);
    if (!w) {
        *handled = true;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    tt::UnwindUndo uw(w, heap_free_if_nonnull);
    HMODULE h = nullptr;
    if (kb_fn) {
        *handled = true;
        h = ((HMODULE (WINAPI *)(LPCWSTR, HANDLE, DWORD))kb_fn)(w, f, flags);
    } else {
        h = ldr_load_dll_via_hook(w, f, flags, handled);
    }
    uw.end();
    tt_heap_free(w);
    return h;
}
static WINAPI HMODULE tt_LoadLibraryExW(LPCWSTR name, HANDLE f, DWORD flags)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0)) {
        bool handled = false;
        HMODULE h = ldr_load_dll_via_hook(name, f, flags, &handled);
        if (handled) return h;
    }
    return tt_load_library_ex_w_internal(name, f, flags, tt_ntb_caller(__builtin_return_address(0)));
}
/* LdrRegisterDllNotification: callbacks for DLLs loaded (after mapping and imports, before
 * DllMain) and unloaded (after DLL_PROCESS_DETACH, before the unmap), called with the loader lock
 * held as on Windows. LDR_DLL_NOTIFICATION_DATA: { Flags, FullDllName, BaseDllName, DllBase, SizeOfImage }. */
struct dll_notif { void (WINAPI *fn)(ULONG, const void *, void *); void *ctx; dll_notif *next; };
static dll_notif *dll_notifs;   /* loader lock */
struct LDR_DLL_NOTIFICATION_DATA_ { ULONG Flags; const UNICODE_STRING *FullDllName, *BaseDllName; void *DllBase; ULONG SizeOfImage; };
static void free_if_nonnull(void *p) { free(p); }
void tt_loader::notify_dll(tt_module *m, ULONG reason)
{
    if (reason == 2 && m->ldr && !(tt_module_ldr_flags(m) & LDRP_LOAD_NOTIFICATIONS_SENT)) return;
    if (tt_dbg_on) tt_dbg_dll(m, reason == 1);   /* LOAD_DLL/UNLOAD_DLL_DEBUG_EVENT, under the loader lock as on Windows */
    if (dll_notifs && m->ldr) {
        LDR_DLL_NOTIFICATION_DATA_ d = { 0, &m->ldr->FullDllName, &m->ldr->BaseDllName, m->base, (ULONG)m->size };
        size_t count = 0;
        for (dll_notif *n = dll_notifs; n; n = n->next) count++;
        dll_notif small_buf[16];
        size_t bytes = 0;
        dll_notif *heap_buf = (count > 16 && tt::checked_mul(count, sizeof(dll_notif), &bytes))
                            ? (dll_notif *)tt_loader_notif_snap_alloc(bytes) : nullptr;
        dll_notif *snap = heap_buf ? heap_buf : small_buf;
        size_t cap = heap_buf ? count : (count <= 16 ? count : 16);
        size_t i = 0;
        for (dll_notif *n = dll_notifs; n && i < cap; n = n->next) snap[i++] = *n;
        bool callout_bumped = tl_loader_callout_depth.inc();
        uintptr_t saved_ru = tt_loader_active_ru_id;
        for (size_t j = 0; j < i; j++) {
            const dll_notif &n = snap[j];
            bool live = false;
            for (dll_notif *k = dll_notifs; k && !live; k = k->next) live = k->fn == n.fn && k->ctx == n.ctx;
            if (live && tt_code_callable((const void *)n.fn)) { tt::CallOut app; n.fn(reason, &d, n.ctx); }
            tt_loader_active_ru_id = saved_ru;
        }
        if (callout_bumped) tl_loader_callout_depth.dec();
        if (heap_buf) tt_loader_notif_snap_free(heap_buf);
    }
    /* Win11 26100: ntdll.dll never has LDRP_LOAD_NOTIFICATIONS_SENT (Flags & 0x000840EC == 0x0000C4). */
    if (reason == 1 && m->ldr && !(m->builtin && strcasecmp(m->name, "ntdll.dll") == 0))
        __atomic_fetch_or(&m->ldr->Flags, LDRP_LOAD_NOTIFICATIONS_SENT, __ATOMIC_RELEASE);
}
static WINAPI NTSTATUS tt_LdrRegisterDllNotification(ULONG flags, void (WINAPI *fn)(ULONG, const void *, void *), void *ctx, void **cookie)
{
    if (flags || !fn || !cookie || !tt_code_callable((const void *)fn))
        return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(cookie, sizeof(*cookie), &pst)) return pst;
    dll_notif *n = new (std::nothrow) dll_notif{ fn, ctx, NULL };
    if (!n) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    tt::LoaderScopedLock l;
    if (!tt_poke(cookie, (void *)n)) {
        delete n;
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : (NTSTATUS)0xC0000005u;
    }
    dll_notif **pp = &dll_notifs;
    while (*pp) pp = &(*pp)->next;
    *pp = n;   /* in registration order */
    return 0;
}
static WINAPI NTSTATUS tt_LdrUnregisterDllNotification(void *cookie)
{
    tt::LoaderScopedLock l;
    for (dll_notif **pp = &dll_notifs; *pp; pp = &(*pp)->next)
        if (*pp == cookie) { dll_notif *n = *pp; *pp = n->next; delete n; return 0; }
    return (NTSTATUS)0xC0000135;   /* STATUS_DLL_NOT_FOUND */
}

/* the last 64 unloaded modules, oldest overwritten first: debuggers and crash reporters read the ring through
 * RtlGetUnloadEventTrace(Ex) to name a crash in code that is gone. Sequence counts every unload. */
struct unload_event_ {
    void *BaseAddress; SIZE_T SizeOfImage; ULONG Sequence, TimeDateStamp, CheckSum; WCHAR ImageName[32];
    ULONG Version[2];   /* shortcut: left 0 (Windows: the file version), fill it when a consumer needs it */
};
static_assert(sizeof(unload_event_) == (TT_64 ? 0x68 : 0x5C), "RTL_UNLOAD_EVENT_TRACE");
static const ULONG UNLOAD_EVENTS = 64;
struct unload_trace_mem {
    ULONG element_size;
    ULONG element_count;
    unload_event_ *events_ptr;   /* points to events[0] (ntdll:exception dereferences *trace unconditionally) */
    unload_event_ events[UNLOAD_EVENTS];
};
static constexpr size_t UNLOAD_TRACE_MAP_SZ = (sizeof(unload_trace_mem) + 0xFFFu) & ~(size_t)0xFFFu;
static unload_trace_mem *g_unload_trace;
static unload_trace_mem *unload_trace_mem_get(void)
{
    unload_trace_mem *p = __atomic_load_n(&g_unload_trace, __ATOMIC_ACQUIRE);
    if (__builtin_expect(p != NULL, 1)) return p;
    tt::KeepErrno keep_errno;
    void *m = tt_vm_mmap_user(UNLOAD_TRACE_MAP_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!m || m == MAP_FAILED) return NULL;
    unload_trace_mem *cand = (unload_trace_mem *)m;
    cand->element_size = sizeof(unload_event_);
    cand->element_count = UNLOAD_EVENTS;
    cand->events_ptr = &cand->events[0];
    unload_trace_mem *exp = NULL;
    if (__atomic_compare_exchange_n(&g_unload_trace, &exp, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return cand;
    munmap(cand, UNLOAD_TRACE_MAP_SZ);
    return exp;
}
static ULONG unload_seq;
struct pe_unload_info {
    bool ok;
    DWORD size_of_image;
    DWORD time_date_stamp;
    DWORD check_sum;
    DWORD imp_va;
    DWORD imp_size;
};
static pe_unload_info read_pe_unload_info(const uint8_t *base, size_t view_size)
{
    pe_unload_info info = {};
    if (!base || view_size < sizeof(IMAGE_DOS_HEADER)) return info;
    uint16_t mz = 0;
    if (!tt_peek_u16(base, &mz) || mz != 0x5A4D) return info;
    uint32_t lfanew = 0;
    if (!tt_peek_u32(base + 0x3C, &lfanew)) return info;
    if ((uint64_t)lfanew + sizeof(IMAGE_NT_HEADERS_N) > view_size) return info;
    const uint8_t *nt = base + lfanew;
    uint32_t sig = 0, tds = 0, soi = 0, csum = 0, nrva = 0;
    uint16_t magic = 0;
    if (!tt_peek_u32(nt, &sig) || sig != 0x00004550u) return info;
    if (!tt_peek_u16(nt + offsetof(IMAGE_NT_HEADERS_N, OptionalHeader.Magic), &magic) || magic != PE_MAGIC) return info;
    if (!tt_peek_u32(nt + offsetof(IMAGE_NT_HEADERS_N, FileHeader.TimeDateStamp), &tds)) return info;
    if (!tt_peek_u32(nt + offsetof(IMAGE_NT_HEADERS_N, OptionalHeader.SizeOfImage), &soi)) return info;
    if (!tt_peek_u32(nt + offsetof(IMAGE_NT_HEADERS_N, OptionalHeader.CheckSum), &csum)) return info;
    if (!tt_peek_u32(nt + offsetof(IMAGE_NT_HEADERS_N, OptionalHeader.NumberOfRvaAndSizes), &nrva)) return info;
    uint32_t imp_va = 0, imp_sz = 0;
    if (nrva > DIR_IMPORT) {
        if (!tt_peek_u32(nt + offsetof(IMAGE_NT_HEADERS_N, OptionalHeader.DataDirectory[DIR_IMPORT].VirtualAddress), &imp_va)) return info;
        if (!tt_peek_u32(nt + offsetof(IMAGE_NT_HEADERS_N, OptionalHeader.DataDirectory[DIR_IMPORT].Size), &imp_sz)) return info;
    }
    info.ok = true;
    info.size_of_image = soi;
    info.time_date_stamp = tds;
    info.check_sum = csum;
    info.imp_va = imp_va;
    info.imp_size = imp_sz;
    return info;
}
static void record_unload(const tt_module *m, const pe_unload_info &pe)   /* loader lock held */
{
    unload_trace_mem *ut = unload_trace_mem_get();
    if (!ut) return;
    unload_event_ *e = &ut->events[unload_seq % UNLOAD_EVENTS];
    memset(e, 0, sizeof *e);
    e->BaseAddress = m->base;
    e->Sequence = unload_seq++;
    if (pe.ok) {
        e->SizeOfImage = pe.size_of_image;
        e->TimeDateStamp = pe.time_date_stamp;
        e->CheckSum = pe.check_sum;
    } else {
        e->SizeOfImage = m->size;
    }
    const WCHAR *name = m->win_path;
    for (const WCHAR *p = name; p && *p; p++) if (*p == '\\' || *p == '/') name = p + 1;
    for (int i = 0; name && name[i] && i < 31; i++) e->ImageName[i] = name[i];
    __atomic_store_n(&ut->events_ptr, &ut->events[0], __ATOMIC_RELEASE);
}
static WINAPI void *tt_RtlGetUnloadEventTrace(void)
{
    unload_trace_mem *ut = unload_trace_mem_get();
    return ut ? ut->events : NULL;
}
static WINAPI void tt_RtlGetUnloadEventTraceEx(ULONG **size, ULONG **count, void **trace)
{
    unload_trace_mem *ut = unload_trace_mem_get();
    if (!ut) return;
    if (size) *size = &ut->element_size;
    if (count) *count = &ut->element_count;
    if (trace) *trace = &ut->events_ptr;
}

extern bool tt_memory_view_info(const void *base, DWORD *type_out, size_t *size_out);   /* kernel32_vm.cpp */
/* DLL_PROCESS_DETACH (TLS callbacks, DllMain) of an attached module, or one whose DllMain failed the attach (Windows
 * still detaches it), whose image is still there */
static void detach_module(tt_module *m)
{
    TT_TRACE("unloading %s\n", m->name);
    DWORD vtype = 0;
    size_t vsize = 0;
    bool has_view = tt_memory_view_info(m->base, &vtype, &vsize);
    bool attached = m->initialized || (m->init_failed && (tt_module_ldr_flags(m) & LDRP_PROCESS_ATTACH_FAILED));
    if (attached && has_view && vsize >= m->size &&
        (vtype == 0x1000000 /* MEM_IMAGE */ || read_pe_unload_info(m->base, vsize).ok)) {
        loader_mirror_enter();
        call_tls_callbacks(m, DLL_PROCESS_DETACH);
        if (tt_module_entry(m)) call_dllmain(m, DLL_PROCESS_DETACH, NULL);
        loader_mirror_leave();
    }
}
/* m is unlinked and about to be freed: no live module may keep a pointer to it. Only a program that called FreeLibrary
 * once too often frees a DLL another still imports; its entries go, so a later unload or collect never touches it. */
void tt_loader::drop_refs_to(tt_module *m)
{
    for (tt_module *x = tt_modules; x; x = x->next) {
        int k = 0;
        for (int i = 0; i < x->nimport_deps; i++) if (x->import_deps[i] != m) x->import_deps[k++] = x->import_deps[i];
        x->nimport_deps = k;
        k = 0;
        for (int i = 0; i < x->nfwd_deps; i++) if (x->fwd_deps[i] != m) x->fwd_deps[k++] = x->fwd_deps[i];
        x->nfwd_deps = k;
    }
}

/* the struct of an unlinked module goes. TITANIA_LOADER_POISON=1 (tests/unload.c) overwrites it with a poison pattern
 * and keeps it, so a lookup that still touched a freed module would crash instead of reading what malloc left there */
void tt_loader::module_free(tt_module *m)
{
    static const bool poison = getenv("TITANIA_LOADER_POISON") != NULL;
    if (poison) memset((void *)m, 0xA5, sizeof *m);
    else free(m);
}

/* after the detach: the module leaves the lists, gives back its TLS slot and is unmapped, then releases what it held
 * outside its unit (the members are going too, possibly freed already) */
extern "C" void tt_sxs_module_unloaded(const void *base);
extern "C" void tt_winsqlite3_module_unloaded(const void *base, size_t size);
void tt_actctx_release(void *h);   /* src/actctx.cpp */
static void finish_unload(tt_module *m, tt_module *const *unit, size_t nunit)
{
    notify_dll(m, 2 /* LDR_DLL_NOTIFICATION_REASON_UNLOADED */);
    module_unlink(m);
    DWORD vtype = 0;
    size_t vsize = 0;
    bool has_view = tt_memory_view_info(m->base, &vtype, &vsize);
    pe_unload_info pe = has_view ? read_pe_unload_info(m->base, vsize) : pe_unload_info{};
    record_unload(m, pe);
    drop_refs_to(m);
    struct dep_ref { tt_module *m; void *base; };
    auto in_unit = [&](tt_module *d) {
        for (size_t i = 0; i < nunit; i++) if (unit[i] == d) return true;
        return false;
    };
    const size_t max_deps = (size_t)m->nimport_deps + (size_t)m->nfwd_deps;
    dep_ref small_deps[32];
    std::vector<dep_ref> dyn_deps;
    dep_ref *deps_buf = small_deps;
    size_t deps_cap = 32;
    if (max_deps > 32 && tt::try_vec_grow(dyn_deps, max_deps)) {
        dyn_deps.resize(max_deps);
        deps_buf = dyn_deps.data();
        deps_cap = max_deps;
    }
    size_t ndeps = 0;
    /* the program's own DLLs leave right after the one that held them, builtins behind them (the order in the unload ring:
     * tests/unload.c:263 holds on Windows, where user32 is not between the two) */
    for (int pass = 0; pass < 2; pass++) {
        auto collect = [&](tt_module *d) {
            if ((d->builtin ? 1 : 0) != pass || in_unit(d) || ndeps >= deps_cap) return;
            deps_buf[ndeps++] = { d, d->base };
        };
        for (int i = 0; i < m->nimport_deps; i++) collect(m->import_deps[i]);
        for (int i = 0; i < m->nfwd_deps; i++) collect(m->fwd_deps[i]);
    }
    modlist_synchronize();   /* no lookup can still see m */
    /* Synchronize TLS slot teardown under tls_lock BEFORE freeing m or unmapping its .tls section,
     * so concurrent tt_tls_alloc_for_thread cannot read freed m or unmapped image memory. */
    if (m->tls_index > 0) tt_tls_unregister_module(m);
    tt_module c = *m;   /* the struct goes now; the rest works on a copy */
    module_free(m);
    for (size_t i = 0; i < ndeps; i++) {
        if (tt::find_module_by_addr_locked(deps_buf[i].base) == deps_buf[i].m)
            release_and_collect(deps_buf[i].m);
    }
    free(c.import_deps);
    free(c.fwd_deps);
    /* Match Windows LdrUnloadDll -> NtUnmapViewOfSection(NtCurrentProcess(), DllBase): unmap whatever
     * MEM_IMAGE or remapped MEM_MAPPED view starts at c.base (using its actual size, dropping the image
     * share hold for MEM_IMAGE), and never double-unmap an already-unmapped image or touch unrelated
     * MEM_PRIVATE allocations. */
    extern bool tt_unmap_view_local(const void *p, bool exact_base);
    tt_sxs_module_unloaded(c.base);
    tt_alt_res_unload((HMODULE)c.base);
    tt_winsqlite3_module_unloaded(c.base, c.size);
    { tt::KeepErrno keep_errno; tt_unmap_view_local(c.base, true); }
    if (c.ldr) {
        tt_actctx_release(c.ldr->EntryPointActivationContext);   /* (NULL: it has none) */
        ddag_unlink_and_free(c.ldr->DdagNode);
    }
    tt_heap_free(c.ldr);
    free(c.unix_path);
    tt_heap_free(c.win_path);
}
/* the last references are gone: one module, or a cycle of DLLs that import each other (Windows condenses it into one
 * DDAG node). As for a node: every member's DLL_PROCESS_DETACH, dependents first, before any of them is unmapped;
 * each then sends LDR_DLL_NOTIFICATION_REASON_UNLOADED (after its DETACH, before the unmap). Loader lock held. */
static void unload_unit(tt_module *const *unit, size_t nunit, bool detach)
{
    for (size_t i = 0; i < nunit; i++) {
        tt_module *m = unit[i];
        __atomic_store_n(&m->unloading, true, __ATOMIC_RELEASE);
        if (m->ldr && m->ldr->DdagNode) __atomic_store_n(&m->ldr->DdagNode->State, LdrModulesUnloading, __ATOMIC_RELEASE);
    }
    if (detach) for (size_t i = 0; i < nunit; i++) detach_module(unit[i]);
    for (size_t i = 0; i < nunit; i++) finish_unload(unit[i], unit, nunit);
}
static void unload_module(tt_module *m)
{
    unload_unit(&m, 1);
}
/* m may be referenced only by DLLs it imports itself, directly or not: a.dll and b.dll importing each other keep
 * each other's count above 0 forever (bug: FreeLibrary leaked both). Trial deletion over the native modules m
 * reaches: a count above the references from inside that set keeps its module, and all that module reaches, loaded;
 * the rest is a garbage cycle and unloads as one unit. */
static bool collectable(const tt_module *m)   /* not while a load still initialises it (Windows: a node ready to run) */
{
    return !m->builtin && !m->pinned && m != tt_main_module && !module_dying(m) && !m->attaching;
}
static uint32_t collecting_state;   /* 0=idle, 1=collecting, 2=collecting with futex waiters (tt_module_hold) */
static bool collect_cycle(tt_module *m)   /* -> something was unloaded */
{
    if (!collectable(m)) return false;
    std::vector<tt_module *> set;
    std::vector<int> inner;
    if (!tt::try_vec_grow(set, 1) || !tt::try_vec_grow(inner, 1)) return false;
    set.push_back(m);
    inner.push_back(0);
    std::unordered_map<tt_module *, size_t> idx;
    bool use_idx = tt::try_hash_insert_probe(idx);
    if (use_idx) idx.emplace(m, 0u);
    std::vector<std::vector<int>> edges;   /* edges[i]: indexes in set of the references set[i] holds */
    for (size_t i = 0; i < set.size(); i++) {
        if (!tt::try_vec_grow(edges, edges.size() + 1)) return false;
        edges.emplace_back();
        tt_module *cur = set[i];
        bool oom = false;
        auto visit_dep = [&](tt_module *d) {
            if (oom || !collectable(d)) return;
            size_t j = set.size();
            if (use_idx) {
                auto it = idx.find(d);
                if (it != idx.end()) {
                    j = it->second;
                } else if (tt::try_hash_insert_probe(idx)) {
                    idx.emplace(d, set.size());
                } else {
                    use_idx = false;
                    idx.clear();
                }
            }
            if (!use_idx) j = (size_t)(std::find(set.begin(), set.end(), d) - set.begin());
            if (j == set.size()) {
                if (!tt::try_vec_grow(set, set.size() + 1) || !tt::try_vec_grow(inner, inner.size() + 1)) { oom = true; return; }
                set.push_back(d);
                inner.push_back(0);
            }
            inner[j]++;
            if (!tt::try_vec_grow(edges[i], edges[i].size() + 1)) { oom = true; return; }
            edges[i].push_back((int)j);
        };
        for (int k = 0; k < cur->nimport_deps; k++) visit_dep(cur->import_deps[k]);
        for (int k = 0; k < cur->nfwd_deps; k++) visit_dep(cur->fwd_deps[k]);
        if (oom) return false;
    }
    if (!inner[0]) return false;   /* nothing m reaches holds m: no cycle through it */
    if (m->refcount != inner[0]) return false;   /* held from outside as well */
    /* Pre-allocate work buffers off tt_nosuspend so OOM never aborts inside the collecting_state window. */
    std::vector<char> live;
    std::vector<int> work;
    std::vector<tt_module *> unit;
    if (!tt::try_vec_grow(live, set.size()) || !tt::try_vec_grow(work, set.size()) || !tt::try_vec_grow(unit, set.size()))
        return false;
    live.assign(set.size(), 0);
    /* a DLL the cycle alone holds goes with it, and that one's count can change without the lock: not from here on */
    uintptr_t ru_id = tt_loader_refs_unsettled_inc();
    tt_nosuspend_enter();   /* tt_module_hold waits for the end of it */
    __atomic_store_n(&collecting_state, 1u, __ATOMIC_SEQ_CST);
    modlist_synchronize();
    for (size_t i = 0; i < set.size(); i++)   /* != rather than >: a count below the inner references is not ours to judge */
        if (set[i]->refcount != inner[i]) { live[i] = 1; work.push_back((int)i); }
    while (!work.empty()) {
        int i = work.back();
        work.pop_back();
        for (int j : edges[i]) if (!live[j]) { live[j] = 1; work.push_back(j); }
    }
    if (!live[0]) for (size_t i = 0; i < set.size(); i++) if (!live[i]) {
        unit.push_back(set[i]);
        __atomic_store_n(&set[i]->unloading, true, __ATOMIC_RELEASE);
    }
    if (__atomic_exchange_n(&collecting_state, 0u, __ATOMIC_RELEASE) == 2u) {
        tt::KeepErrno keep_errno;
        tt_futex_wake(&collecting_state, INT_MAX);
    }
    tt_nosuspend_leave();
    if (!unit.empty()) {
        TT_TRACE("%s: %zu modules hold only each other, unloading them\n", m->name, unit.size());
        if (unit.size() > 1) reverse_init_order(unit);
        unload_unit(unit.data(), unit.size());
    }
    tt_loader_refs_unsettled_dec(ru_id);
    return !unit.empty();
}
/* a reference given back by FreeLibrary, an unload or a snapshot: the module goes at 0, or with the cycle that alone still holds it */
void tt_loader::release_and_collect(tt_module *m)
{
    if (release_module(m)) collect_cycle(m);
}
/* m, a builtin, is unloaded: so are the DLLs loaded with it that nothing else holds (builtin_load_deps) */
static void builtin_release_deps(tt_module *m)
{
    if (!m->nimport_deps || m->refcount > 0) return;   /* (a callback of the unload loaded it again) */
    const size_t n = (size_t)m->nimport_deps;
    void *small_held[32];
    std::vector<void *> dyn_held;
    void **held = small_held;
    size_t cap = 32;
    if (n > 32 && tt::try_vec_grow(dyn_held, n)) {
        dyn_held.resize(n);
        held = dyn_held.data();
        cap = n;
    }
    const size_t take = n < cap ? n : cap;
    for (size_t i = 0; i < take; i++) held[i] = m->import_deps[i]->base;
    free(m->import_deps);
    m->import_deps = NULL; m->nimport_deps = 0;
    for (size_t i = 0; i < take; i++) if (tt_module *d = tt::find_module_by_addr_locked(held[i])) release_and_collect(d);
}
unsigned tt_loader::module_releases;
/* a snapshot's temporary references: only when a callback gave a reference back meanwhile can they be all that still
 * holds a cycle (thread start and exit stay plain decrements, no graph walk) */
void tt_loader::release_snapshot(const std::vector<tt_module *> &snap, unsigned rel0)
{
    bool collect = module_releases != rel0;
    if (!collect) {
        for (tt_module *m : snap) release_module(m);
        __atomic_sub_fetch(&refs_unsettled, 1, __ATOMIC_SEQ_CST);
        return;
    }
    const size_t n = snap.size();
    void *small_bases[64];
    std::vector<void *> dyn_bases;
    void **bases = small_bases;
    if (n > 64) {
        if (!tt::try_vec_grow(dyn_bases, n)) {
            for (tt_module *m : snap) {
                bool live = false;
                TT_FOR_EACH_MODULE(x) if (x == m) { live = true; break; }
                if (live) release_and_collect(m);
            }
            __atomic_sub_fetch(&refs_unsettled, 1, __ATOMIC_SEQ_CST);
            return;
        }
        dyn_bases.resize(n);
        bases = dyn_bases.data();
    }
    for (size_t i = 0; i < n; i++) bases[i] = snap[i]->base;
    for (size_t i = 0; i < n; i++) {
        if (tt::find_module_by_addr_locked(bases[i]) == snap[i])
            release_and_collect(snap[i]);
    }
    __atomic_sub_fetch(&refs_unsettled, 1, __ATOMIC_SEQ_CST);
}
namespace tt_loader {
void release_snapshot_one(tt_module *m, void *base, bool collect)
{
    if (!collect) {
        release_module(m);
        return;
    }
    if (tt::find_module_by_addr_locked(base) == m)
        release_and_collect(m);
}
}
bool tt_loader::release_module(tt_module *m)
{
    if (m->unloading) return false;
    module_releases++;
    /* user32, gdi32 and win32u stay once they are loaded (Windows 26100, RUN1 Q11, RUN18: no entry in the unload ring either) */
    auto stays = [&] { return m->builtin && (!strcmp(m->name, "user32.dll") || !strcmp(m->name, "gdi32.dll") || !strcmp(m->name, "win32u.dll")); };
    if (m == tt_main_module || m->pinned || stays()) { module_ref_above_0(m, -1); ldr_sync_refs(m); return true; }
    if (m->builtin) {
        if (m->refcount > 0 && module_unref(m) == 0) {
            ldr_sync_refs(m);
            bool was_hooked = hooked_builtin_drop(m);
            void *ep = nullptr;
            if (m->ldr && tt_peek_ptr(&m->ldr->EntryPoint, &ep) && ep && ep != m->entry && was_hooked && tt_code_callable(ep)) {
                struct detach_call { void *fn; HMODULE h; };
                detach_call dc = { ep, (HMODULE)m->base };
                DWORD code = 0;
                bool ok;
                bool callout_bumped = tl_loader_callout_depth.inc();
                uintptr_t saved_ru = tt_loader_active_ru_id;
                {
                    tt::AppCall app;
                    ok = tt_seh_guard([](void *p) {
                        auto *c = (detach_call *)p;
                        ((BOOL (WINAPI *)(HMODULE, DWORD, void *))c->fn)(c->h, 0 /* DLL_PROCESS_DETACH */, nullptr);
                    }, &dc, nullptr, nullptr, &code);
                }
                tt_loader_active_ru_id = saved_ru;
                if (callout_bumped) tl_loader_callout_depth.dec();
                if (!ok)
                    tt_log("%s: exception %08x in hooked builtin DllMain(DLL_PROCESS_DETACH)\n", m->name, (unsigned)code);
            }
            if (!strcmp(m->name, "riched20.dll") || !strcmp(m->name, "riched32.dll") || !strcmp(m->name, "msftedit.dll"))
                ::tt_richedit_detach(m->name);
            notify_dll(m, 2 /* LDR_DLL_NOTIFICATION_REASON_UNLOADED */);
            builtin_listed(m, false);
            pe_unload_info pe = read_pe_unload_info(m->base, m->size);
            record_unload(m, pe);
            tt_alt_res_unload((HMODULE)m->base);
            if (m->ldr) tt_poke(&m->ldr->EntryPoint, m->entry);
            builtin_release_deps(m);
            return false;
        }
        ldr_sync_refs(m);
        return true;
    }
    if (module_unref(m) > 0) { ldr_sync_refs(m); return true; }
    ldr_sync_refs(m);
    unload_module(m);
    return false;
}
int tt_loader::refs_unsettled;
bool tt_loader::forwarder_unattached;
/* Is there a cycle of DLLs that need each other? Any release may be the one after which only the cycle holds itself
 * (collect_cycle), so from then on the counts of the program's DLLs stay under the lock. Asked where an edge is made: it
 * closes a cycle when t leads back to owner. Imports: resolve_imports. Loader lock held. */
bool tt_loader::import_cycles;
void tt_loader::forwarder_edge(const tt_module *owner, tt_module *t)
{
    if (owner->builtin || owner == tt_main_module) return;
    auto mark_cycles = [] {
        __atomic_store_n(&import_cycles, true, __ATOMIC_SEQ_CST);
        modlist_synchronize();   /* a FreeLibrary that saw it false is over before the cycle is one: nobody would look again */
    };
    std::vector<tt_module *> seen;
    if (!tt::try_vec_grow(seen, 1)) { mark_cycles(); return; }
    seen.push_back(t);
    std::unordered_set<tt_module *> seen_set;
    bool use_set = tt::try_hash_insert_probe(seen_set);
    if (use_set) seen_set.insert(t);
    for (size_t i = 0; i < seen.size(); i++) {
        if (seen[i] == owner) { mark_cycles(); return; }
        tt_module *cur = seen[i];
        bool oom = false;
        auto visit_dep = [&](tt_module *d) {
            if (oom || d->builtin || d == tt_main_module) return;
            bool is_new = false;
            if (use_set) {
                if (seen_set.find(d) != seen_set.end()) return;
                if (tt::try_hash_insert_probe(seen_set)) { seen_set.insert(d); is_new = true; }
                else { use_set = false; seen_set.clear(); }
            }
            if (!use_set) is_new = (std::find(seen.begin(), seen.end(), d) == seen.end());
            if (is_new) {
                if (!tt::try_vec_grow(seen, seen.size() + 1)) { oom = true; return; }
                seen.push_back(d);
            }
        };
        for (int k = 0; k < cur->nimport_deps; k++) visit_dep(cur->import_deps[k]);
        for (int k = 0; k < cur->nfwd_deps; k++) visit_dep(cur->fwd_deps[k]);
        if (oom) { mark_cycles(); return; }
    }
}
static bool count_unlocked(tt_module *m, int d)
{
    if (!m->builtin) {
        /* (exe_as_library: DONT_RESOLVE_DLL_REFERENCES says initialized before the last check that can refuse the load) */
        if (!__atomic_load_n(&m->initialized, __ATOMIC_ACQUIRE) || m->exe_as_library || m->init_failed || module_dying(m)) return false;
        if (__atomic_load_n(&import_cycles, __ATOMIC_SEQ_CST) && !m->pinned && m != tt_main_module) return false;
    }
    if (!module_ref_above_0(m, d)) return false;
    ldr_sync_refs(m);
    return true;
}
bool tt_loader::ref_unlocked(tt_module *m, int d) { return !__atomic_load_n(&refs_unsettled, __ATOMIC_SEQ_CST) && count_unlocked(m, d); }
void tt_loader::refs_settle(void)   /* it began just before the count changed: wait until it is over */
{
    if (__atomic_load_n(&refs_unsettled, __ATOMIC_SEQ_CST)) tt::LoaderScopedLock l;
}
static bool handle_ref_unlocked(HMODULE h, int d)
{
    {
        tt::ModListRead rd;
        tt_module *m = tt::find_module_by_addr_locked(h);
        if (!m || m->base != (uint8_t *)h || !ref_unlocked(m, d)) return false;
    }
    refs_settle();
    return true;
}
/* The thread pool's references (threadpool.cpp): one more (1) or less (-1) on the DLL h. Never waits for the loader lock: a DllMain that
 * holds it may wait for the pool. 1: done; 0: h is not loaded, or goes; -1: not done, h stays mapped, or for -1 it may be the last one
 * (FreeLibrary then): with an import cycle, also when all others are references of modules, which may be the ones m itself keeps loaded.
 * -2: not done, another thread has the loader lock (-1 with an import cycle only).
 * Also for a DLL still in its DllMain(ATTACH), or whose DllMain returned FALSE (NCH-1): the load gives back a reference of its own, and a
 * count above 0 is all it takes here.
 * A snapshot under way (refs_unsettled) does not matter: it gives its own reference back later, and that one can be the last. */
int tt_module_hold(HMODULE h, int d)
{
    auto find = [h]() -> tt_module * {
        tt_module *m = tt::find_module_by_addr_locked(h);
        return m && m->base == (uint8_t *)h && !module_dying(m) ? m : nullptr;
    };
    for (int spins = 0;;) {
        bool wait_collect = false;
        {
            tt::ModListRead rd;
            tt_module *m = find();
            if (!m) return 0;
            if (m->builtin || m->pinned || m == tt_main_module) return -1;
            if (d > 0) {
                if (__atomic_load_n(&collecting_state, __ATOMIC_SEQ_CST) != 0) {
                    wait_collect = true;
                } else {
                    if (!module_ref_above_0(m, d)) return 0;
                    ldr_sync_refs(m);
                    return 1;
                }
            } else {
                const bool cycles = __atomic_load_n(&import_cycles, __ATOMIC_SEQ_CST);
                if (!cycles && module_ref_above_0(m, d)) { ldr_sync_refs(m); return 1; }
                if (cycles) break;
                return -1;
            }
        }
        if (wait_collect) {
            if (spins < 16) {
                spins++;
                __builtin_ia32_pause();
            } else {
                uint32_t st = __atomic_load_n(&collecting_state, __ATOMIC_ACQUIRE);
                if (st == 1u && __atomic_compare_exchange_n(&collecting_state, &st, 2u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                    st = 2u;
                if (st == 2u) {
                    tt::KeepErrno keep_errno;
                    tt_nosuspend_enter();
                    tt_ns_blocked++;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_promote_nested_suspend();
                    tt_futex_wait(&collecting_state, 2u, nullptr);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_ns_blocked--;
                    tt_nosuspend_leave();
                }
            }
        }
    }
    tt::LoaderScopedLock lk(tt::LoaderScopedLock::TryTag{});
    if (!lk.locked) return -2;
    tt_module *m = find();
    int r = m != nullptr;
    if (m) {
        int internal_refs = 0;
        TT_FOR_EACH_MODULE(x) {
            for (int i = 0; i < x->nimport_deps; i++) if (x->import_deps[i] == m) internal_refs++;
            for (int i = 0; i < x->nfwd_deps; i++) if (x->fwd_deps[i] == m) internal_refs++;
        }
        if (__atomic_load_n(&m->refcount, __ATOMIC_ACQUIRE) - 1 <= internal_refs) r = -1;
    }
    if (r > 0) { __atomic_fetch_add(&m->refcount, d, __ATOMIC_SEQ_CST); ldr_sync_refs(m); }
    return r;
}
/* The other half of tt_module_hold(h, -1) when that could not do it, with the waiters of the callback woken. While others hold the DLL, or its
 * own load that another thread is in, it does not wait for the loader lock: the DllMain that has it may wait for the next callback of this
 * thread (PCV-1). What has to go goes here when the lock is free, else with the one who has it (refs_left_check). The last reference on a
 * DLL that is loaded is FreeLibrary's, lock and all: DETACH comes in this thread, as recorded (sweep393). */
void tt_module_free(HMODULE h)
{
    bool look = false;
    {
        tt::ModListRead rd;
        tt_module *m = tt::find_module_by_addr_locked(h);
        if (m && m->base == (uint8_t *)h && !m->builtin && !m->pinned && m != tt_main_module && !module_dying(m)) {
            look = module_ref_above_0(m, -1);
            /* the program has freed the DLL inside its load: it goes with that, as in tt_free_library */
            int one = 1;
            if (!look && !__atomic_load_n(&m->initialized, __ATOMIC_ACQUIRE) && !m->init_failed)
                look = __atomic_compare_exchange_n(&m->refcount, &one, 0, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE);
            if (look) ldr_sync_refs(m);
        }
    }
    if (!look) { tt_free_library(h); return; }
    __atomic_store_n(&refs_left, true, __ATOMIC_SEQ_CST);
    refs_left_go();
}
bool tt_loader::refs_left;
WINAPI __attribute__((noinline, cold)) void tt_loader::refs_left_go(void)
{
    if (tt_nosuspend != 0 || tt_loader_cm.owned_by_self()) return;
    while (__atomic_load_n(&refs_left, __ATOMIC_SEQ_CST)) {
        tt::LoaderUnwindGuard ldr_guard;
        tt::UnwindUndo lk_u(nullptr, tt_loader_unlock_unwind, /*at_end=*/true);
        bool got = false;
        {
            tt::NoStop ns;
            if ((got = tt::loader_trylock())) lk_u.held(&tt_loader_cm);
        }
        if (!got) break;
        ldr_guard.enter_ru();
        const bool inside = tt_loader_cm.self_depth() > 1;   /* (a DllMain that loads or frees: after the outermost one) */
        if (!inside) {
            __atomic_store_n(&refs_left, false, __ATOMIC_SEQ_CST);
            unload_freed_in_load();
            for (tt_module *x = tt_modules; x; ) x = collect_cycle(x) ? tt_modules : x->next;
        }
        ldr_guard.leave_ru();
        {
            tt::NoStop ns;
            lk_u.end();
            tt::loader_unlock();
        }
        if (inside) return;
    }
}
/* FreeLibrary / LdrUnloadDll: false for a handle that is no loaded module */
BOOL tt_free_library(HMODULE h)
{
    {
        extern bool tt_process_is_shutting_down(void);
        if (tt_process_is_shutting_down()) return TRUE;   /* Win11 LdrUnloadDll is a no-op during LdrShutdownProcess */
    }
    if (handle_ref_unlocked(h, -1)) return TRUE;   /* not the last one */
    {
        tt::LoaderUnwindLock lk;
        tt_module *m = tt::find_module_by_addr_locked(h);
        if (!m || m->base != (uint8_t *)h || (m->builtin && m->refcount <= 0)) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return FALSE; }
        if (!m->builtin && !m->initialized && !m->init_failed && !m->unloading && !m->pinned && m != tt_main_module && m->refcount <= 1 &&
            tt_loader_cm.self_depth() > 1) {   /* from inside its own load, which goes on with it */
            const bool held = m->refcount > 0;
            if (held) { module_unref(m); ldr_sync_refs(m); freed_in_load = true; }
            if (!held) tt_set_last_error(ERROR_MOD_NOT_FOUND);
            return held;
        }
        release_and_collect(m);
    }
    refs_left_check();
    return TRUE;
}
static WINAPI NTSTATUS tt_LdrUnloadDll(HMODULE h)
{
    DWORD e = tt_get_last_error();
    NTSTATUS lsv = tt_thread_has_teb() ? TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) : 0;
    BOOL ok = tt_free_library(h);
    tt_set_last_error(e);
    if (tt_thread_has_teb()) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = lsv;
    return ok ? 0 : (NTSTATUS)0xC0000135 /* STATUS_DLL_NOT_FOUND */;
}
/* a tagged handle that is no datafile: ERROR_BAD_EXE_FORMAT (Windows finds no image header there) */
static WINAPI BOOL tt_FreeLibrary(HMODULE h)
{
    if (!((uintptr_t)h & 3)) {
        static void *s_lud = nullptr;
        if (void *fn = tt_ntdll_hooked(&s_lud, "LdrUnloadDll")) {
            NTSTATUS st = tt_hooked_nt(fn, h);
            if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
            return TRUE;
        }
        return tt_free_library(h);
    }
    if (free_datafile(h)) return TRUE;
    tt_set_last_error(ERROR_BAD_EXE_FORMAT);
    return FALSE;
}

/* GetModuleHandle of a full path: the module mapped from that file; a system-directory path without a real file
 * there names what Titania has in its place (DXVK's d3d9, else the builtin), as LoadLibrary of it loads */
static bool same_win_path(const char *name, const WCHAR *path)   /* letters beyond ASCII: not compared, false */
{
    for (;; name++, path++) {
        const unsigned char c = (unsigned char)*name;
        if (c >= 0x80 || tt_ascii_tolower(c == '/' ? '\\' : c) != tt_ascii_tolower(*path)) return false;
        if (!c) return true;
    }
}
static void *module_base_by_path(const char *name, bool current_only = false)
{
    tt::KeepErrno keep_errno;
    if (name[0] && name[1] == ':') {   /* as Windows: the full names of the loaded modules; the files only when none is it */
        char want[tt::module_name_max];
        tt::module_lname_normalize(name, want, sizeof want);
        size_t wl = strlen(want);
        uint32_t h = tt::module_lname_hash(want, wl);
        tt::ModListRead rd;
        void *b = NULL;
        for (int tries = 0; tries < 4; tries++) {
            unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
            const tt_modtab *t = __atomic_load_n(&tt_modtab_cur, __ATOMIC_ACQUIRE);
            if (!t || !t->cap) break;
            if (s & 1u) { __builtin_ia32_pause(); continue; }
            unsigned mask = t->cap * 2u - 1u;
            const tt::modname_slot *slots = tt::modtab_name_slots(t);
            void *nat = NULL, *bi = NULL;
            for (unsigned step = 0, idx = h & mask; step <= mask; step++, idx = (idx + 1u) & mask) {
                tt_module *m = __atomic_load_n(&slots[idx].mod, __ATOMIC_RELAXED);
                if (!m) break;
                if (__atomic_load_n(&slots[idx].hash, __ATOMIC_RELAXED) != h) continue;
                if (!m->win_path || module_dying(m) || !same_win_path(name, m->win_path)) continue;
                if (!m->builtin) { nat = m->base; break; }
                if (!bi && !(tt_module_ldr_flags(m) & LDRP_REDIRECTED) && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) > 0) bi = m->base;
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED) == s) {
                b = nat ? nat : bi;
                break;
            }
        }
        /* Only skip list scan when the hashed basename matched: 8.3/hardlink/stands_for win_paths may differ from m->name. */
        if (!b) {
            TT_FOR_EACH_MODULE(m) {
                if (!m->win_path || module_dying(m) || !same_win_path(name, m->win_path)) continue;
                if (!m->builtin) return m->base;
                if (!b && !(tt_module_ldr_flags(m) & LDRP_REDIRECTED) && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) > 0) b = m->base;
            }
        }
        if (b) return b;
    }
    if (wow64_system_dll(name)) return NULL;
    char *up = dll_unix_path(name, current_only);
    if (!up) return NULL;
    bool sys = in_system_dir(up);
    char *rp = realpath(up, NULL);
    /* Relative subpath like "System32\kernel32.dll": Windows LdrGetDllHandle searches WindowsDir too (Win11 26100). */
    if (!sys && !rp && name[0] != '\\' && name[0] != '/' && !strchr(name, ':')) {
        char win_cand[512];
        if (snprintf(win_cand, sizeof win_cand, "C:\\windows\\%s", name) < (int)sizeof win_cand) {
            char *wp = dll_unix_path(win_cand);
            if (wp) {
                bool wsys = in_system_dir(wp);
                char *wrp = realpath(wp, NULL);
                if (wsys || wrp) { free(up); up = wp; sys = wsys; rp = wrp; }
                else free(wp);
            }
        }
    }
    free(up);
    if (rp && sys && tt_builtin_stub_file(rp)) { free(rp); rp = NULL; }
    char bn[tt::module_name_max], lname[64];
    base_name_lower(name, bn, sizeof bn, false);
    base_name_lower(name, lname, sizeof lname, true);
    if (!rp && sys) {
        std::unique_ptr<char[]> found(new (std::nothrow) char[4096]);
        if (found && search_dll(bn, found.get(), 4096, true) && !tt_builtin_stub_file(found.get())) rp = realpath(found.get(), NULL);
    }
    void *b = NULL;
    if (rp) {
        if (tt_module *fm = module_by_file(rp)) b = fm->base;
    }
    if (!b) {
        tt::ModListRead rd;
        if (rp) {
            if (const void *ib = ::tt_share_image_by_inode(rp)) {
                tt_module *im = tt::find_module_by_addr_locked(ib);
                if (im && !im->builtin && im->base == ib && !module_dying(im)) b = im->base;
            }
            if (!b) {
                TT_FOR_EACH_MODULE(m) {
                    if (!m->builtin && m->unix_path && !strcmp(m->unix_path, rp)) { b = m->base; break; }
                }
            }
        }
        if (!b && sys) {
            size_t wl = strlen(lname);
            uint32_t h = tt::module_lname_hash(lname, wl);
            bool hashed = false;
            for (int tries = 0; tries < 4; tries++) {
                unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
                const tt_modtab *t = __atomic_load_n(&tt_modtab_cur, __ATOMIC_ACQUIRE);
                if (!t || !t->cap) break;
                if (s & 1u) { __builtin_ia32_pause(); continue; }
                unsigned mask = t->cap * 2u - 1u;
                const tt::modname_slot *slots = tt::modtab_name_slots(t);
                void *hit = NULL;
                for (unsigned step = 0, idx = h & mask; step <= mask; step++, idx = (idx + 1u) & mask) {
                    tt_module *m = __atomic_load_n(&slots[idx].mod, __ATOMIC_RELAXED);
                    if (!m) break;
                    if (__atomic_load_n(&slots[idx].hash, __ATOMIC_RELAXED) != h) continue;
                    if (!m->builtin || (tt_module_ldr_flags(m) & LDRP_REDIRECTED) ||
                        __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) continue;
                    if (tt::module_lname_eq(tt::module_full_name(m), lname, wl)) { hit = m->base; break; }
                }
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED) == s) { b = hit; hashed = true; break; }
            }
            if (!hashed) {
                char have[64];
                TT_FOR_EACH_MODULE(m) {
                    if (!m->builtin || (tt_module_ldr_flags(m) & LDRP_REDIRECTED) ||
                        __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) continue;
                    base_name_lower(m->name, have, sizeof have, true);
                    if (!strcmp(have, lname)) { b = m->base; break; }
                }
            }
        }
        if (!b && !sys && !strcmp(lname, "comctl32") && strcasestr(name, "winsxs") != nullptr) {
            char have[64];
            TT_FOR_EACH_MODULE(m) {
                if (!m->builtin || !(tt_module_ldr_flags(m) & LDRP_REDIRECTED) ||
                    __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0 || module_dying(m)) continue;
                base_name_lower(m->name, have, sizeof have, true);
                if (!strcmp(have, lname)) { b = m->base; break; }
            }
        }
    }
    free(rp);
    if (!b && !current_only && !in_program_dir(name).empty()) return module_base_by_path(name, true);   /* (what ALTERED loaded from the current folder) */
    return b;
}
extern "C" char *tt_sxs_dll_path(tt_module *importer, const char *name, bool *missing);   /* src/actctx.cpp */
/* a DLL an activation context redirected is found by its bare name only while that context (or the program's) is
 * active, as LoadLibrary finds it (tt_load_library): the module mapped from the file the context names */
static __attribute__((noinline, cold)) void *sxs_module_base(const char *name)
{
    tt::KeepErrno keep_errno;
    char *p = tt_sxs_dll_path(nullptr, name, nullptr);
    void *b = p ? module_base_by_path(p) : NULL;
    free(p);
    return b;
}
/* the file the context names is not at `path` (sweep442 res): NULL, but one loaded from there before, one of the system or beside the program is found as before (not recorded) */
static __attribute__((noinline, cold)) void *sxs_gone_base(const char *name, const char *lname, const char *path)
{
    tt::KeepErrno keep_errno;
    if (tt_module *m = module_of_gone_file(path)) return m->base;
    bool redirected = false;
    if (void *b = module_base_by_name(lname, &redirected, true)) return b;
    const std::string at = in_program_dir(name);
    return at.empty() ? NULL : module_base_by_path(at.c_str());
}
static thread_local uint32_t gmh_trace_cnt;
static WINAPI __attribute__((noinline, cold)) void trace_gmh(const char *api, const char *name, HMODULE h, const void *ra)
{
    if (!(tt_trace_syscalls || (!h && tt_debug >= 2)) || gmh_trace_cnt >= 2000u || tt_code_is_titania(ra)) return;
    gmh_trace_cnt++;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(ra, c, sizeof c);
    if (h) tt_log("%s(%s) -> %p from %s\n", api, name ? name : "(null)", (void *)h, c);
    else tt_log("%s(%s) -> NULL from %s\n", api, name ? name : "(null)", c);
}
static bool is_known_core_dll(const char *lname)
{
    return !strcmp(lname, "ntdll") || !strcmp(lname, "kernel32") || !strcmp(lname, "kernelbase") ||
           !strcmp(lname, "msvcrt") || !strcmp(lname, "advapi32");
}
extern "C" WINAPI bool tt_thread_has_teb_ms(void);   /* process_thread.cpp: 0-spill ms_abi leaf */
static WINAPI __attribute__((always_inline)) inline HMODULE peb_image_base(void)
{
    void *peb = tt_peb;
    if (tt_thread_has_teb_ms()) {
        void *tpeb = nullptr;
        if (tt_peek_ptr(tt_teb() + TEB_Peb, &tpeb)) peb = tpeb;
    }
    void *img = nullptr;
    if (peb && tt_peek_ptr((uint8_t *)peb + PEB_ImageBaseAddress, &img))
        return (HMODULE)img;
    return tt_main_module ? (HMODULE)tt_main_module->base : NULL;
}
static HMODULE u8_GetModuleHandle(LPCSTR name)
{
    if (!name) return peb_image_base();
    /* Windows 10/11 API-Set redirection: resolve api-ms-win-* / ext-ms-win-* / api-ms-onecore-* / ext-ms-onecore-*
     * to the real host DLL so callers and manual PE EAT walkers receive the host module's HMODULE. */
    char lname[tt::module_name_max];
    base_name_lower(name, lname, sizeof lname, true);
    bool by_path = strchr(name, '\\') || strchr(name, '/');
    bool from_apiset = false;
    if (is_apiset_name(lname)) {
        const char *host_dll = apiset_resolve_host_dll(lname);
        if (!host_dll) {
            tt_set_last_error(ERROR_MOD_NOT_FOUND);
            return NULL;
        }
        name = host_dll;
        by_path = false;
        from_apiset = true;
        base_name_lower(name, lname, sizeof lname, true);
    }
    bool redirected = false;
    HMODULE h = NULL;
    if (!by_path && !from_apiset) {
        /* (no buffer of a path's size: this runs on the program's stack, of which Windows commits 12 KB at the start) */
        bool missing = false;
        char *sxs_p = nullptr;
        { tt::KeepErrno keep_errno; sxs_p = tt_sxs_dll_path(nullptr, name, &missing); }
        if (sxs_p) {
            h = (HMODULE)(missing ? sxs_gone_base(name, lname, sxs_p) : module_base_by_path(sxs_p));
            free(sxs_p);
            if (!h && !(missing && is_builtin_only(lname))) {   /* (a built-in one is there all the same, as for LoadLibrary) */
                tt_set_last_error(ERROR_MOD_NOT_FOUND);
                return NULL;
            }
        }
    }
    if (!h) h = (HMODULE)(by_path ? module_base_by_path(name) : module_base_by_name(lname, &redirected, from_apiset));
    if (!h && redirected && !from_apiset) {
        char bname[tt::module_name_max];
        base_name_lower(name, bname, sizeof bname, false);
        h = (HMODULE)sxs_module_base(bname);
    }
    if (!h && !by_path) {
        /* Only core KnownDLLs auto-load on bare GetModuleHandle; never auto-load unrelated satellites
         * (amsi, apphelp, softpub, wintrust, etc.) or fallback builtins (ucrtbase) from disk. */
        tt_module *m = is_known_core_dll(lname) && is_builtin_only(lname)
                           ? tt_load_library(name, NULL) : NULL;
        if (m) h = (HMODULE)m->base;   /* builtin modules are never freed */
    }
    if (!h) tt_set_last_error(ERROR_MOD_NOT_FOUND);
    return h;
}
static WINAPI __attribute__((noinline)) HMODULE gmh_w_named(LPCWSTR name)
{
    char buf[520], *s = buf;   /* no heap allocation for a name or a MAX_PATH path (programs call this per frame) */
    if (tt_utf16_to_utf8(name, -1, buf, sizeof buf) < 0) s = tt_w2u(name, -1);
    HMODULE h = u8_GetModuleHandle(s);
    if (s != buf) free(s);
    return h;
}
static TT_COLD_FN HMODULE gmh_w_via_hooked_ldr(LPCWSTR name, bool *handled)
{
    *handled = false;
    if (!name) return NULL;
    static void *s_ldh = nullptr, *s_ldhe = nullptr;
    void *fn = nullptr;
    int kind = 0;
    if ((fn = tt_ntdll_hooked(&s_ldh, "LdrGetDllHandle"))) kind = 1;
    else if ((fn = tt_ntdll_hooked(&s_ldhe, "LdrGetDllHandleEx"))) kind = 2;
    if (!fn) return NULL;
    *handled = true;
    size_t wlen = 0;
    if (!tt_safe_cwcsnlen(name, 0x7FFEu, &wlen)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return NULL;
    }
    struct sc_t { UNICODE_STRING us; HMODULE h; };
    UnwindGuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    sc->us.Length = (USHORT)(wlen * 2u);
    sc->us.MaximumLength = (USHORT)((wlen + 1u) * 2u);
    sc->us.Buffer = (WCHAR *)name;
    sc->h = nullptr;
    NTSTATUS st = (kind == 1)
        ? tt_hooked_nt(fn, (const WCHAR *)nullptr, (ULONG *)nullptr, &sc->us, &sc->h)
        : tt_hooked_nt(fn, (ULONG)1u /* UNCHANGED_REFCOUNT */, (const WCHAR *)nullptr, (ULONG *)nullptr, &sc->us, &sc->h);
    if (st >= 0) return sc->h;
    tt_set_last_nt_error(st);
    return NULL;
}
static TT_COLD_FN HMODULE gmh_w_slow_or_chained(LPCWSTR name, const void *ra)
{
    bool handled = false;
    HMODULE h = gmh_w_via_hooked_ldr(name, &handled);
    if (!handled) h = name ? gmh_w_named(name) : peb_image_base();
    if (__builtin_expect(tt_syscall_record, 0))
        trace_gmh("GetModuleHandleW", name ? tt::U8(name).c_str() : NULL, h, tt_ntb_caller(ra));
    return h;
}
WINAPI __attribute__((no_stack_protector)) HMODULE tt_gmh_w_internal(LPCWSTR name) { return name ? gmh_w_named(name) : peb_image_base(); }
static WINAPI __attribute__((noinline, no_stack_protector)) HMODULE tt_GetModuleHandleW(LPCWSTR name)   /* (noinline: not split either, so the return address is the program's) */
{
    const bool need_trace = (tt_trace_syscalls || tt_debug >= 2) && gmh_trace_cnt < 2000u;
    if (__builtin_expect((uint8_t)need_trace | (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0))
        return gmh_w_slow_or_chained(name, __builtin_return_address(0));
    return __builtin_expect(!name, 1) ? peb_image_base() : gmh_w_named(name);
}
void tt_trace_builtin_probe(const char *api, const void *addr, const void *caller);   /* loader.cpp (TITANIA_DEBUG=1) */
/* Validate, reference/pin, and publish `h` into guest `*out` without refcount/pin leaks on tt_poke fault.
 * allow_unlisted_any: NULL-name PEB->ImageBaseAddress canary (always allowed even if no live tt_module).
 * allow_unlisted_missing: hooked RtlPcToFileHeader synthetic base (allowed when !m, rejected if m exists and is invalid). */
static bool module_handle_ex_ref_and_publish(HMODULE h, DWORD flags, bool allow_unlisted_any, bool allow_unlisted_missing, HMODULE *out, DWORD *err_out)
{
    if ((flags & 3) == 2 /* UNCHANGED_REFCOUNT */) {
        if (!allow_unlisted_any) {
            bool ok = false;
            {
                tt::ModListRead rd;
                tt_module *m = tt::find_module_by_addr_locked(h);
                if (m) ok = (m->base == (uint8_t *)h && !(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0));
                else ok = allow_unlisted_missing;
            }
            if (!ok) { *err_out = ERROR_MOD_NOT_FOUND; return false; }
        }
        if (!tt_poke(out, h)) { *err_out = 998 /* ERROR_NOACCESS */; return false; }
        return true;
    }
    if (!(flags & 1 /* PIN */) && handle_ref_unlocked(h, 1)) {
        if (!tt_poke(out, h)) {
            tt_free_library(h);
            *err_out = 998 /* ERROR_NOACCESS */;
            return false;
        }
        return true;
    }
    tt::LoaderScopedLock l;
    tt_module *m = tt::find_module_by_addr_locked(h);
    if (m && m->base == (uint8_t *)h && !module_dying(m) && !(m->builtin && m->refcount <= 0)) {
        if (!tt_poke(out, h)) { *err_out = 998 /* ERROR_NOACCESS */; return false; }
        if (flags & 1 /* PIN */) m->pinned = true;
        else module_ref(m);
        ldr_sync_refs(m);
        return true;
    }
    if (allow_unlisted_any || (allow_unlisted_missing && !m)) {
        if (!tt_poke(out, h)) { *err_out = 998 /* ERROR_NOACCESS */; return false; }
        return true;
    }
    *err_out = ERROR_MOD_NOT_FOUND;
    return false;
}
/* GetModuleHandleEx takes a reference (released with FreeLibrary) unless UNCHANGED_REFCOUNT; PIN keeps
 * the module for good */
static WINAPI __attribute__((noinline)) BOOL module_handle_ex_slow(DWORD flags, const void *name, bool wide, HMODULE *out, const void *caller)
{
    caller = tt_ntb_caller(caller);
    if (!out || (flags & ~7u) || (flags & 3) == 3 || ((flags & 4) && !name)) {
        if (out) (void)tt_poke(out, (HMODULE)NULL);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke(out, (HMODULE)NULL)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    char sbuf[520], *u8 = NULL;
    if (!(flags & 4) && name) {
        bool oom = false;
        if (wide) {
            std::u16string wsnap;
            if (!tt_peek_guest_wstr((const WCHAR *)name, wsnap, false, &oom)) {
                tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            if (wsnap.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            const WCHAR *wp = reinterpret_cast<const WCHAR *>(wsnap.c_str());
            int n = tt_utf16_to_utf8(wp, (int)wsnap.size(), sbuf, (int)sizeof sbuf - 1);
            if (n >= 0) { sbuf[n] = 0; u8 = sbuf; }
            else u8 = tt_w2u(wp, (int)wsnap.size());
        } else {
            std::string asnap;
            if (!tt_peek_guest_astr((const char *)name, asnap, false, &oom)) {
                tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            if (asnap.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (asnap.size() < sizeof sbuf) {
                bool ascii = true;
                for (size_t i = 0; i < asnap.size(); i++) {
                    unsigned char ch = (unsigned char)asnap[i];
                    if (ch >= 0x80) { ascii = false; break; }
                    sbuf[i] = (char)ch;
                }
                if (ascii) { sbuf[asnap.size()] = 0; u8 = sbuf; }
            }
            if (!u8) u8 = tt_a2u(asnap.c_str(), (int)asnap.size(), tt_acp);
        }
        if (!u8) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    bool null_name = !(flags & 4 /* FROM_ADDRESS */) && !name;
    HMODULE h = (flags & 4 /* FROM_ADDRESS */) ? (HMODULE)module_base_by_addr(name)
                                               : u8_GetModuleHandle(u8);
    DWORD err = ERROR_MOD_NOT_FOUND;
    bool ok = h && module_handle_ex_ref_and_publish(h, flags, null_name, false, out, &err);
    if (__builtin_expect(tt_syscall_record, 0)) {
        const char *api = wide ? "GetModuleHandleExW" : "GetModuleHandleExA";
        if (!(flags & 4)) trace_gmh(api, u8, ok ? h : NULL, caller);
        else if (!ok) tt_trace_builtin_probe(api, name, caller);
    }
    if (u8 && u8 != sbuf) free(u8);
    if (!ok) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL gmh_ex_w_named(DWORD flags, LPCWSTR name, HMODULE *out)
{
    HMODULE h = name ? gmh_w_named(name) : peb_image_base();
    DWORD err = ERROR_MOD_NOT_FOUND;
    bool ok = h && module_handle_ex_ref_and_publish(h, flags, !name, false, out, &err);
    if (!ok) {
        if (out) *out = NULL;
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}
WINAPI __attribute__((no_stack_protector)) BOOL tt_gmh_ex_w_internal(DWORD flags, LPCWSTR name, HMODULE *out)
{
    return gmh_ex_w_named(flags, name, out);
}
static TT_COLD_FN BOOL module_handle_ex_chained(DWORD flags, const void *name, bool wide, HMODULE *out, const void *caller)
{
    caller = tt_ntb_caller(caller);
    if (!out || (flags & ~7u) || (flags & 3) == 3 || ((flags & 4) && !name)) {
        if (out) (void)tt_poke(out, (HMODULE)NULL);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(out, sizeof *out)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!wide) {
        static void *s_gmhexw = nullptr;
        if (void *kb_fn = tt_kb_hooked(&s_gmhexw, "GetModuleHandleExW")) {
            typedef BOOL (WINAPI *gmhexw_t)(DWORD, LPCWSTR, HMODULE *);
            if ((flags & 4) || !name) return ((gmhexw_t)kb_fn)(flags, (LPCWSTR)name, out);
            size_t alen = 0;
            if (!tt_safe_cstrnlen((const char *)name, 32768u, &alen)) {
                (void)tt_poke(out, (HMODULE)NULL);
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            WCHAR *w = a2w_guest((const char *)name, alen);
            if (!w) { (void)tt_poke(out, (HMODULE)NULL); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            tt::UnwindUndo uw(w, heap_free_if_nonnull);
            BOOL ok = ((gmhexw_t)kb_fn)(flags, w, out);
            uw.end();
            tt_heap_free(w);
            return ok;
        }
    }
    if (__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE)) {
        if (!(flags & 4) && name) {
            static void *s_ldhe = nullptr;
            if (void *fn = tt_ntdll_hooked(&s_ldhe, "LdrGetDllHandleEx")) {
                if (!tt_poke(out, (HMODULE)NULL)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
                WCHAR *w_alloc = nullptr;
                const WCHAR *wname = nullptr;
                size_t wlen = 0;
                if (wide) {
                    if (!tt_safe_cwcsnlen((const WCHAR *)name, 0x7FFEu, &wlen)) {
                        tt_set_last_error(998 /* ERROR_NOACCESS */);
                        return FALSE;
                    }
                    wname = (const WCHAR *)name;
                } else {
                    size_t alen = 0;
                    if (!tt_safe_cstrnlen((const char *)name, 32768u, &alen)) {
                        tt_set_last_error(998 /* ERROR_NOACCESS */);
                        return FALSE;
                    }
                    w_alloc = a2w_guest((const char *)name, alen, &wlen);
                    if (!w_alloc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    if (wlen > 0x7FFEu) { tt_heap_free(w_alloc); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                    wname = w_alloc;
                }
                tt::UnwindUndo uw(w_alloc, heap_free_if_nonnull);
                UnwindGuestScratch<UNICODE_STRING> us;
                if (!us) { uw.end(); if (w_alloc) tt_heap_free(w_alloc); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                us->Length = (USHORT)(wlen * 2u);
                us->MaximumLength = (USHORT)((wlen + 1u) * 2u);
                us->Buffer = (WCHAR *)wname;
                ULONG ldr_flags = ((flags & 1u) ? 2u : 0u) | ((flags & 2u) ? 1u : 0u);
                NTSTATUS st = tt_hooked_nt(fn, ldr_flags, (const WCHAR *)nullptr, (ULONG *)nullptr, us.get(), out);
                uw.end();
                if (w_alloc) tt_heap_free(w_alloc);
                if (st >= 0) return TRUE;
                if (!tt_poke(out, (HMODULE)NULL)) {
                    tt_set_last_error(998 /* ERROR_NOACCESS */);
                    return FALSE;
                }
                tt_set_last_nt_error(st);
                return FALSE;
            }
        } else if ((flags & 4) && name) {
            static void *s_pcfh = nullptr;
            if (void *fn = tt_ntdll_hooked(&s_pcfh, "RtlPcToFileHeader")) {
                if (!tt_poke(out, (HMODULE)NULL)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
                UnwindGuestScratch<PVOID> base;
                if (!base) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                *base.get() = nullptr;
                (void)tt_hooked_nt(fn, (PVOID)name, base.get());
                if (!*base.get()) {
                    tt_set_last_error(ERROR_MOD_NOT_FOUND);
                    return FALSE;
                }
                HMODULE h = (HMODULE)*base.get();
                DWORD err = ERROR_MOD_NOT_FOUND;
                if (!module_handle_ex_ref_and_publish(h, flags, false, true, out, &err)) {
                    tt_set_last_error(err);
                    return FALSE;
                }
                return TRUE;
            }
        }
    }
    return module_handle_ex_slow(flags, name, wide, out, caller);
}
static inline __attribute__((always_inline)) BOOL module_handle_ex_fast(DWORD flags, const void *name, bool wide, HMODULE *out, const void *ra)
{
    if (__builtin_expect((wide ? (uint8_t)0 : (uint8_t)__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE)) |
                         (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0))
        return module_handle_ex_chained(flags, name, wide, out, ra);
    if (__builtin_expect((flags == 2u /* UNCHANGED_REFCOUNT */ && !name) ||
                         (flags == 6u /* FROM_ADDRESS | UNCHANGED_REFCOUNT */ && name != NULL), 1) &&
        __builtin_expect(out != NULL, 1)) {
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_write_range(out, sizeof *out, &pst), 0)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (flags == 2u) {
            HMODULE h = peb_image_base();
            if (__builtin_expect(h != NULL && !tt_trace_syscalls, 1)) {
                *out = h;
                return TRUE;
            }
        } else {
            tt_module *tm = tt_main_module;
            if (__builtin_expect(tm && (uintptr_t)name >= (uintptr_t)tm->base &&
                                 (uintptr_t)name < (uintptr_t)tm->base + tm->size, 1)) {
                *out = (HMODULE)tm->base;
                return TRUE;
            }
            if (void *b = module_base_by_addr_unchanged(name)) {
                *out = (HMODULE)b;
                return TRUE;
            }
        }
    }
    return module_handle_ex_slow(flags, name, wide, out, ra);
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_GetModuleHandleExW(DWORD flags, LPCWSTR name, HMODULE *out)
{
    return module_handle_ex_fast(flags, name, true, out, __builtin_return_address(0));
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE *out)
{
    return module_handle_ex_fast(flags, name, false, out, __builtin_return_address(0));
}
/* the A functions: names in the ANSI code page */
static WINAPI HMODULE tt_LoadLibraryA(LPCSTR name)
{
    if (__builtin_expect((uint8_t)__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE) |
                         (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0)) {
        bool handled = false;
        HMODULE h = load_library_a_chained(name, nullptr, 0, false, &handled);
        if (handled) return h;
    }
    tt::AU u(name);
    if (name && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return u8_LoadLibrary(u, nullptr, 0, tt_ntb_caller(__builtin_return_address(0)));
}
static WINAPI HMODULE tt_LoadLibraryExA(LPCSTR name, HANDLE f, DWORD flags)
{
    if (__builtin_expect((uint8_t)__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE) |
                         (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0)) {
        bool handled = false;
        HMODULE h = load_library_a_chained(name, f, flags, true, &handled);
        if (handled) return h;
    }
    tt::AU u(name);
    if (name && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return u8_LoadLibraryEx(u, f, flags, tt_ntb_caller(__builtin_return_address(0)));
}
static WINAPI __attribute__((noinline)) HMODULE gmh_a_named(LPCSTR name)
{
    tt::AU u(name);
    if (name && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return u8_GetModuleHandle(u);
}
HMODULE tt_gmh_a_internal(LPCSTR name) { return name ? gmh_a_named(name) : peb_image_base(); }
static TT_COLD_FN HMODULE gmh_a_slow_or_chained(LPCSTR name, const void *ra)
{
    bool handled = false;
    HMODULE h = nullptr;
    if (name) {
        static void *s_gmhw = nullptr, *s_ldh = nullptr, *s_ldhe = nullptr;
        void *kb_fn = tt_kb_hooked(&s_gmhw, "GetModuleHandleW");
        void *nt_fn = !kb_fn ? tt_ntdll_hooked(&s_ldh, "LdrGetDllHandle") : nullptr;
        if (!kb_fn && !nt_fn) nt_fn = tt_ntdll_hooked(&s_ldhe, "LdrGetDllHandleEx");
        if (kb_fn || nt_fn) {
            size_t alen = 0;
            if (!tt_safe_cstrnlen(name, 32768u, &alen)) {
                handled = true;
                tt_set_last_error(998 /* ERROR_NOACCESS */);
            } else if (WCHAR *w = a2w_guest(name, alen)) {
                tt::UnwindUndo uw(w, heap_free_if_nonnull);
                if (kb_fn) {
                    handled = true;
                    h = ((HMODULE (WINAPI *)(LPCWSTR))kb_fn)(w);
                } else {
                    h = gmh_w_via_hooked_ldr(w, &handled);
                }
                uw.end();
                tt_heap_free(w);
            } else {
                handled = true;
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            }
        }
    }
    if (!handled) h = name ? gmh_a_named(name) : peb_image_base();
    if (__builtin_expect(tt_syscall_record, 0))
        trace_gmh("GetModuleHandleA", name ? (const char *)tt::AU(name) : NULL, h, tt_ntb_caller(ra));
    return h;
}
static WINAPI __attribute__((noinline, no_stack_protector)) HMODULE tt_GetModuleHandleA(LPCSTR name)
{
    const bool need_trace = (tt_trace_syscalls || tt_debug >= 2) && gmh_trace_cnt < 2000u;
    if (__builtin_expect((uint8_t)need_trace |
                         (uint8_t)__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE) |
                         (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0))
        return gmh_a_slow_or_chained(name, __builtin_return_address(0));
    return __builtin_expect(!name, 1) ? peb_image_base() : gmh_a_named(name);
}

/* GetProcAddress on a builtin module: per-module export arrays, filled on first use. Ordinals are
 * an array index, names one probe of a small open-addressing table; the answers are the ones the
 * full lookup gives (group fallbacks, the ordinal-name table, kernelbase-only names, relay
 * trampolines), never recomputed. Builtin modules are never unloaded, so a thread may keep the
 * last one it looked at. The hot path makes no SysV call (no xmm6-15 spills: docs/arch/process.md). */
#define GPA_NOTFOUND ((void *)(uintptr_t)1)
enum { GPA_ORDS = 4096, GPA_INIT_NAMES = 256, GPA_TLS_SLOTS = 8 };
struct gpa_name { uint32_t h; void *fn; char name[1]; };
struct gpa_name_tab { uint32_t mask; gpa_name_tab *prev; gpa_name *slots[]; };
struct builtin_exports { void *ords[GPA_ORDS]; gpa_name_tab *tab; uint32_t nnames; };
static __thread tt_module *gpa_tls_mods[GPA_TLS_SLOTS];
static pthread_mutex_t gpa_lock = PTHREAD_MUTEX_INITIALIZER;
static inline __attribute__((always_inline)) tt_module *gpa_tls_find(HMODULE h)
{
    tt_module *m = gpa_tls_mods[0];
    if (__builtin_expect(m && (HMODULE)m->base == h, 1))
        return (!(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0)) ? m : nullptr;
    for (unsigned i = 1; i < GPA_TLS_SLOTS; i++) {
        m = gpa_tls_mods[i];
        if (!m) return nullptr;
        if ((HMODULE)m->base == h) {
            if (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) return nullptr;
            for (unsigned j = i; j > 0; j--) gpa_tls_mods[j] = gpa_tls_mods[j - 1];
            gpa_tls_mods[0] = m;
            return m;
        }
    }
    return nullptr;
}
static inline void gpa_tls_remember(tt_module *m)
{
    if (gpa_tls_mods[0] == m) return;
    unsigned pos = GPA_TLS_SLOTS - 1;
    for (unsigned i = 1; i < GPA_TLS_SLOTS; i++) {
        if (gpa_tls_mods[i] == m || !gpa_tls_mods[i]) { pos = i; break; }
    }
    for (unsigned j = pos; j > 0; j--) gpa_tls_mods[j] = gpa_tls_mods[j - 1];
    gpa_tls_mods[0] = m;
}
static gpa_name_tab *gpa_tab_alloc(uint32_t cap)
{
    size_t sbytes = 0, total = 0;
    if (!tt::checked_mul((size_t)cap, sizeof(gpa_name *), &sbytes) ||
        !tt::checked_add(sizeof(gpa_name_tab), sbytes, &total))
        return nullptr;
    gpa_name_tab *t = (gpa_name_tab *)calloc(1, total);
    if (t) t->mask = cap - 1u;
    return t;
}
static inline uint32_t gpa_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) { h ^= (unsigned char)*s; h *= 16777619u; }
    return h;
}
/* Fault-safe inline helpers for tt_GetProcAddress hot path: zero syscalls, zero SysV calls, zero XMM spills. */
static inline bool gpa_hash_peek(const char *s, uint32_t *out)
{
    uint32_t h = 2166136261u;
    for (;; s++) {
        uint8_t c = 0;
        if (!tt_peek_u8(s, &c)) return false;
        if (!c) { *out = h; return true; }
        h ^= c; h *= 16777619u;
    }
}
static inline bool gpa_name_readable(const char *s)
{
    uintptr_t p = (uintptr_t)s;
    for (;;) {
        uint8_t c = 0;
        if (!tt_peek_u8((const void *)p, &c)) return false;
        if (!c) return true;
        if (++p == 0) return false;
    }
}
static inline bool gpa_streq_peek(const char *a, const char *b, bool *eq)
{
    for (;; a++, b++) {
        uint8_t cb = 0;
        if (!tt_peek_u8(b, &cb)) return false;
        uint8_t ca = (uint8_t)*a;
        if (ca != cb) { *eq = false; return true; }
        if (!ca) { *eq = true; return true; }
    }
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS rtl_image_nt_header_ex_impl(ULONG flags, PVOID base, ULONGLONG size, IMAGE_NT_HEADERS_N **out, bool probe_out);

/* Page-striding fault-safe read probe using tt_peek_u8 (zero syscalls, no external tt_peek_fault_vm).
 * Callers MUST bounds-check offsets against image size first so ASan fuzzers never peek out of bounds. */
static bool pe_readable_range(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1;
    if (last < a) return false;
    uintptr_t cur = a;
    for (;;) {
        uint8_t b = 0;
        if (!tt_peek_u8((const void *)cur, &b)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}

/* Validate an unregistered manually-mapped PE base in memory. Probes ONLY DOS + NT + OptionalHeader
 * fields — NEVER the full SizeOfImage, because manually-mapped PEs have unmapped/PAGE_NOACCESS gaps
 * between sections. */
static bool manual_pe_validate(HMODULE h, const uint8_t **nt_out, size_t *size_out)
{
    if (!h || ((uintptr_t)h & 3u)) return false;
    IMAGE_NT_HEADERS_N *nt_hdr = NULL;
    if (rtl_image_nt_header_ex_impl(1u /* RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK */, h, 0, &nt_hdr, false) != 0 || !nt_hdr)
        return false;
    const uint8_t *nt = (const uint8_t *)nt_hdr;
    const uint8_t *opt = nt + 4u + sizeof(IMAGE_FILE_HEADER);
    uint16_t opt_magic = 0;
    if (!tt_peek_u16(opt, &opt_magic) || (opt_magic != 0x020Bu && opt_magic != 0x010Bu)) return false;
    uint16_t opt_sz = 0;
    if (!tt_peek_u16(nt + 4u + offsetof(IMAGE_FILE_HEADER, SizeOfOptionalHeader), &opt_sz)) return false;
    size_t min_opt = (opt_magic == 0x020Bu) ? 112u : 96u;
    if (opt_sz < min_opt) return false;
    uint32_t soi = 0;
    if (!tt_peek_u32(opt + 56u, &soi) || soi < 0x100u) return false;
    uintptr_t baddr = (uintptr_t)h;
    uintptr_t umax = tt_probe_user_max();
    if (baddr > umax || (uint64_t)soi - 1u > (uint64_t)(umax - baddr)) return false;
    uint64_t nt_off = (uint64_t)(nt - (const uint8_t *)h);
    if (nt_off > (uint64_t)soi || (uint64_t)soi - nt_off < 24u + (uint64_t)opt_sz) return false;
    if (nt_out) *nt_out = nt;
    if (size_out) *size_out = (size_t)soi;
    return true;
}

/* test hook TITANIA_TEST_EXPORTS_CLOSE: the page goes now, as when another thread unloads that DLL */
extern bool tt_test_hooks;   /* loader_builtin.cpp */
static __attribute__((noinline, cold)) void test_exports_close(const uint8_t *p)
{
    DWORD old;
    if (getenv("TITANIA_TEST_EXPORTS_CLOSE")) tt_virtual_protect((void *)p, 1, 1 /* PAGE_NOACCESS */, &old);
}

/* Fault-safe export resolution from a manually-mapped PE base (with possible section gaps).
 * Never probes the full SizeOfImage; only touches PE header + EAT directory + probed entries. */
static __attribute__((noinline)) FARPROC manual_pe_get_proc_address(HMODULE h, LPCSTR name, bool *valid_pe)
{
    const uint8_t *nt = NULL;
    size_t img_size = 0;
    if (!manual_pe_validate(h, &nt, &img_size)) {
        *valid_pe = false;
        return NULL;
    }
    *valid_pe = true;
    const uint8_t *base = (const uint8_t *)h;
    const uint8_t *opt = nt + 4u + sizeof(IMAGE_FILE_HEADER);
    uint16_t opt_magic = 0, opt_sz = 0;
    if (!tt_peek_u16(opt, &opt_magic) || !tt_peek_u16(nt + 20u, &opt_sz)) return NULL;
    bool pe64 = (opt_magic == 0x020Bu);
    size_t min_opt = pe64 ? 112u : 96u;
    uint32_t ndirs = 0;
    if (!tt_peek_u32(opt + (pe64 ? 108u : 92u), &ndirs) || ndirs == 0 || opt_sz < min_opt + 8u) return NULL;
    uint32_t exp_rva = 0, exp_sz = 0;
    if (!tt_peek_u32(opt + min_opt, &exp_rva) || !tt_peek_u32(opt + min_opt + 4u, &exp_sz)) return NULL;
    if (!exp_rva || !exp_sz || !rva_in(img_size, exp_rva, sizeof(IMAGE_EXPORT_DIRECTORY))) return NULL;
    if (__builtin_expect(tt_test_hooks, 0)) test_exports_close(base + exp_rva);
    IMAGE_EXPORT_DIRECTORY ed;
    if (!tt_peek_copy(&ed, base + exp_rva, sizeof ed)) return NULL;   /* (another thread may unload it at this moment) */
    if (!ed.NumberOfFunctions) return NULL;
    if (!rva_in(img_size, ed.AddressOfFunctions, (uint64_t)ed.NumberOfFunctions * 4u)) return NULL;

    bool by_name = ((uintptr_t)name >> 16) != 0;
    DWORD idx = (DWORD)-1;
    if (by_name) {
        if (!ed.NumberOfNames) return NULL;
        if (!rva_in(img_size, ed.AddressOfNames, (uint64_t)ed.NumberOfNames * 4u)) return NULL;
        if (!rva_in(img_size, ed.AddressOfNameOrdinals, (uint64_t)ed.NumberOfNames * 2u)) return NULL;
        /* Read caller-supplied export name safely before binary searching (fast stack path, heap fallback for long mangled names) */
        char sbuf[512];
        std::string heap_target;
        size_t tlen = 0;
        for (;;) {
            uint8_t ch = 0;
            if (!tt_peek_u8((const uint8_t *)name + tlen, &ch)) return NULL;
            if (heap_target.empty()) {
                if (tlen < sizeof sbuf) {
                    sbuf[tlen] = (char)ch;
                } else {
                    if (!tt::try_str_reserve(heap_target, sizeof sbuf * 2u)) return NULL;
                    heap_target.assign(sbuf, sizeof sbuf);
                    if (ch) {
                        if (!tt::try_str_reserve(heap_target, tlen + 1u)) return NULL;
                        heap_target.push_back((char)ch);
                    }
                }
            } else if (ch) {
                if (!tt::try_str_reserve(heap_target, tlen + 1u)) return NULL;
                heap_target.push_back((char)ch);
            }
            if (!ch) break;
            tlen++;
        }
        const char *target = heap_target.empty() ? sbuf : heap_target.c_str();
        uint32_t lo = 0, hi = ed.NumberOfNames;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            uint32_t nrva = 0;
            if (!tt_peek_u32(base + ed.AddressOfNames + (size_t)mid * 4u, &nrva) || nrva >= img_size) break;
            size_t lim = img_size - nrva;
            int cmp = 0;
            for (size_t k = 0;; k++) {
                uint8_t a = (uint8_t)target[k];
                uint8_t b = 0;
                if (k >= lim) { if (!a) return NULL; cmp = 1; break; }
                if (!tt_peek_u8(base + nrva + k, &b)) return NULL;
                if (a != b) { cmp = (int)a - (int)b; break; }
                if (!a) break;
            }
            if (!cmp) {
                uint16_t ord_idx = 0;
                if (!tt_peek_u16(base + ed.AddressOfNameOrdinals + (size_t)mid * 2u, &ord_idx)) return NULL;
                idx = ord_idx;
                break;
            }
            if (cmp < 0) hi = mid; else lo = mid + 1;
        }
    } else {
        DWORD ord = (DWORD)((uintptr_t)name & 0xFFFFu);
        if (ord && ord >= ed.Base && ord - ed.Base < ed.NumberOfFunctions) idx = ord - ed.Base;
    }
    if (idx == (DWORD)-1 || idx >= ed.NumberOfFunctions) return NULL;
    uint32_t f_rva = 0;
    if (!tt_peek_u32(base + ed.AddressOfFunctions + (size_t)idx * 4u, &f_rva) || !f_rva) return NULL;
    if (f_rva >= exp_rva && (uint64_t)(f_rva - exp_rva) < (uint64_t)exp_sz) {
        if (f_rva >= img_size) return NULL;
        std::string fwd;
        size_t lim = img_size - f_rva;
        for (size_t flen = 0;; flen++) {
            if (flen >= lim) return NULL;
            uint8_t ch = 0;
            if (!tt_peek_u8(base + f_rva + flen, &ch)) return NULL;
            if (!ch) break;
            if (!tt::try_str_reserve(fwd, flen + 1u)) return NULL;
            fwd.push_back((char)ch);
        }
        size_t dot_pos = fwd.rfind('.');
        if (dot_pos == std::string::npos || dot_pos == 0 || dot_pos + 1 >= fwd.size()) return NULL;
        std::string dll = fwd.substr(0, dot_pos) + ".dll";
        const char *sym = fwd.c_str() + dot_pos + 1;
        WORD ord = 0;
        if (sym[0] == '#') {
            if (sym[1] < '0' || sym[1] > '9') return NULL;
            char *endp = NULL;
            unsigned long o = strtoul(sym + 1, &endp, 10);
            if (!endp || *endp || !o || o > 0xFFFFu) return NULL;
            ord = (WORD)o;
        }
        /* a loaded target (API sets resolved) takes no new reference (one per call leaked); a first use loads it like
         * LoadLibrary, so its DllMain and TLS callbacks run (the manual image cannot own that one reference). Under the
         * (recursive) loader lock: two threads' first lookups load it once, and a native target stays pinned against a
         * concurrent FreeLibrary, as gpa_slow */
        const char *saved_exp = nullptr;
        bool restore_exp = false;
        struct ExpRestore { const char *&p; bool &on; ~ExpRestore() { if (on) tt_loader_swap_explicit_path(p); } } exp_restore{ saved_exp, restore_exp };
        tt::UnwindUndo exp_u((void *)nullptr, [](void *p) { if (p) tt_loader_swap_explicit_path((const char *)p); });
        FARPROC fp = NULL;
        {
            tt::LoaderUnwindLock l;
            DWORD le = tt_get_last_error();
            HMODULE th = u8_GetModuleHandle(dll.c_str());
            tt_module *tm = th ? tt::find_module_by_addr_locked(th) : nullptr;
            if (!tm) {
                tt_set_last_error(le);
                DWORD err = 0;
                tm = tt_load_library_impl(dll.c_str(), &err, nullptr, false);
                if (!tm) return NULL;
                if (!tm->builtin) {
                    const char *prev_exp = tt_loader_swap_explicit_path(nullptr);
                    saved_exp = prev_exp;
                    restore_exp = true;
                    if (prev_exp) exp_u.held((void *)prev_exp);
                    tt_process_attach_module(tm);
                    exp_u.end();
                    if (prev_exp) tt_loader_swap_explicit_path(prev_exp);
                    if (tm->init_failed) {
                        if (tm->refcount > 0) tt_free_library((HMODULE)tm->base);
                        else unload_freed_in_load();
                        return NULL;
                    }
                    if (__builtin_expect(freed_in_load, 0)) unload_freed_in_load();
                } else if (__builtin_expect(tm->nfwd_deps && __atomic_load_n(&forwarder_unattached, __ATOMIC_ACQUIRE), 0)) {
                    const char *prev_exp = tt_loader_swap_explicit_path(nullptr);
                    saved_exp = prev_exp;
                    restore_exp = true;
                    if (prev_exp) exp_u.held((void *)prev_exp);
                    tt_process_attach_module(tm);
                    exp_u.end();
                    if (prev_exp) tt_loader_swap_explicit_path(prev_exp);
                }
            }
            fp = (FARPROC)(ord ? tt_get_proc_address(tm, NULL, ord) : tt_get_proc_address(tm, sym, 0));
        }
        refs_left_check();
        return fp;
    }
    if (f_rva >= img_size) return NULL;
    return (FARPROC)(base + f_rva);
}

/* GetProcAddress's error for a name or ordinal not found: ordinal 0 (a NULL name) ERROR_INVALID_PARAMETER, another
 * ordinal ERROR_INVALID_ORDINAL, a name ERROR_PROC_NOT_FOUND (Windows 26100 oracle p10.ldr.gpa.ord*, p16.lsv.ldr.*) */
static NTSTATUS gpa_not_found_nt(LPCSTR name)
{
    uintptr_t v = (uintptr_t)name;
    return v >> 16 ? (NTSTATUS)0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */
                   : v ? (NTSTATUS)0xC0000138 /* STATUS_ORDINAL_NOT_FOUND */
                       : (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */;
}
static WINAPI __attribute__((noinline, cold)) void gpa_set_not_found(LPCSTR name)
{
    tt_set_last_nt_error(gpa_not_found_nt(name));
}
static __attribute__((noinline)) FARPROC gpa_slow_sysv(HMODULE h, LPCSTR name)
{
    /* Builtins and tt_main_module are never unloaded, so they stay lock-free on this path.
     * Native PE DLLs stay mapped for the duration of tt::ModListRead (finish_unload runs
     * modlist_synchronize() before unmapping), so non-forwarded EAT lookups finish lock-free
     * inside the first ModListRead; tt_loader_lock is taken ONLY on forwarder RVAs. */
    tt_module *perm = nullptr;
    bool found = false, native_done = false, bad_name = false;
    void *p = NULL;
    bool by_name = (uintptr_t)name >> 16;
    if (!h) {
        perm = tt_main_module;
        found = perm != nullptr;
    } else {
        bool closed;
        do {
            closed = native_done = false;
            tt::with_module_by_addr(h, [&](tt_module *m) {
                if (!m || m->base != (uint8_t *)h) return;
                if (m->builtin || m == tt_main_module) {
                    if (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) return;
                    found = true;
                    perm = m;
                    return;
                }
                found = true;
                if (by_name && !gpa_name_readable(name)) { bad_name = true; return; }
                uint32_t f;
                bool forwarder;
                int r = by_name ? native_export(m, name, -1, &f, &forwarder) : native_export_ord(m, (WORD)(uintptr_t)name, &f, &forwarder);
                if (r > 0) {
                    if (forwarder) return;   /* -> loader lock */
                    p = rva(m, f);
                } else closed = r < 0;
                native_done = true;
            });
        } while (closed && closed_page());
    }
    if (bad_name) {
        tt_set_last_nt_error((NTSTATUS)0xC0000005);   /* STATUS_ACCESS_VIOLATION */
        return NULL;
    }
    if (!found) {
        bool valid_pe = false;
        FARPROC mp = manual_pe_get_proc_address(h, name, &valid_pe);
        if (!valid_pe) { tt_set_last_nt_error((NTSTATUS)0xC0000135); return NULL; }   /* no module there (Windows: STATUS_DLL_NOT_FOUND) */
        if (!mp) {
            static unsigned gpa_mp_null_n;
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (__builtin_expect(tt_debug, 0) && tt_trace_budget(&gpa_mp_null_n, "GetProcAddress NULL")) {
                if (by_name) {
                    if (pe_readable_range(name, 1)) {
                        char safe[128];
                        size_t i = 0;
                        for (; i + 1 < sizeof safe; i++) {
                            uint8_t ch = 0;
                            if (!tt_peek_u8((const uint8_t *)name + i, &ch) || !ch) break;
                            safe[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
                        }
                        safe[i] = '\0';
                        TT_TRACE("GetProcAddress(%p, %s) -> NULL\n", (void *)h, safe);
                    } else {
                        TT_TRACE("GetProcAddress(%p, <unreadable:%p>) -> NULL\n", (void *)h, (const void *)name);
                    }
                } else {
                    TT_TRACE("GetProcAddress(%p, #%u) -> NULL\n", (void *)h, (unsigned)(uintptr_t)name);
                }
            }
            if (tt_fwd_loop_err) { tt_fwd_loop_err = false; tt_set_last_nt_error((NTSTATUS)0xC000007B /* STATUS_INVALID_IMAGE_FORMAT -> ERROR_BAD_EXE_FORMAT */); }
        else tt_set_last_nt_error(gpa_not_found_nt(name));
        }
        return mp;
    }
    /* Snapshot guest `name` off-lock (unbounded) so concurrent VirtualProtect/VirtualFree cannot fault under gpa_lock/tt_loader_lock. */
    std::string name_snap;
    const char *safe_name = name;
    if (!native_done && by_name) {
        bool oom = false;
        if (!tt_peek_guest_astr(name, name_snap, false, &oom)) {
            tt_set_last_nt_error(oom ? (NTSTATUS)0xC0000017 : (NTSTATUS)0xC0000005);
            return NULL;
        }
        safe_name = name_snap.c_str();
    }
    if (native_done) {
        /* resolved lock-free above */
    } else if (perm) {
        if (perm->builtin && (HMODULE)perm->base == h) {
            gpa_tls_remember(perm);
            if (builtin_exports *x = (builtin_exports *)__atomic_load_n(&perm->exports, __ATOMIC_ACQUIRE)) {
                void *cached = NULL;
                if (!by_name) {
                    if ((uintptr_t)name < GPA_ORDS) cached = __atomic_load_n(&x->ords[(uintptr_t)name], __ATOMIC_ACQUIRE);
                } else if (gpa_name_tab *tab = __atomic_load_n(&x->tab, __ATOMIC_ACQUIRE)) {
                    uint32_t hh = gpa_hash(safe_name), mask = tab->mask;
                    for (uint32_t i = hh;; i++) {
                        gpa_name *e = __atomic_load_n(&tab->slots[i & mask], __ATOMIC_ACQUIRE);
                        if (!e) break;
                        if (e->h == hh && !strcmp(e->name, safe_name)) { cached = e->fn; break; }
                    }
                }
                if (cached) {
                    p = (cached == GPA_NOTFOUND) ? NULL : cached;
                    goto perm_resolved;
                }
            }
        }
        p = by_name ? tt_get_proc_address(perm, safe_name, 0) : tt_get_proc_address(perm, NULL, (WORD)(uintptr_t)name);
        if (perm->builtin && (HMODULE)perm->base == h && (p || !tt_fwd_loop_err)) {
            pthread_mutex_lock(&gpa_lock);
            builtin_exports *x = (builtin_exports *)perm->exports;
            if (!x && (x = (builtin_exports *)calloc(1, sizeof *x))) __atomic_store_n(&perm->exports, (void *)x, __ATOMIC_RELEASE);
            if (!x) { /* out of memory: return p uncached */ }
            else if (!by_name) { if ((uintptr_t)name < GPA_ORDS) __atomic_store_n(&x->ords[(uintptr_t)name], p ? p : GPA_NOTFOUND, __ATOMIC_RELEASE); }
            else {
                gpa_name_tab *tab = x->tab;
                uint32_t cap = tab ? (tab->mask + 1u) : 0u;
                if (!tab || (uint64_t)(x->nnames + 1u) * 4u > (uint64_t)cap * 3u) {
                    uint32_t ncap = cap ? (cap <= 0x40000000u ? cap * 2u : 0u) : (uint32_t)GPA_INIT_NAMES;
                    if (ncap) {
                        if (gpa_name_tab *nt = gpa_tab_alloc(ncap)) {
                            uint32_t nmask = nt->mask;
                            if (tab) {
                                for (uint32_t k = 0; k < cap; k++) {
                                    gpa_name *oe = tab->slots[k];
                                    if (!oe) continue;
                                    uint32_t ni = oe->h;
                                    while (nt->slots[ni & nmask]) ni++;
                                    nt->slots[ni & nmask] = oe;
                                }
                                nt->prev = tab;
                            }
                            __atomic_store_n(&x->tab, nt, __ATOMIC_RELEASE);
                            tab = nt;
                        }
                    }
                }
                if (tab && x->nnames < tab->mask) {
                    uint32_t hh = gpa_hash(safe_name), mask = tab->mask;
                    uint32_t i = hh;
                    while (tab->slots[i & mask]) {
                        if (tab->slots[i & mask]->h == hh && !strcmp(tab->slots[i & mask]->name, safe_name)) break;
                        i++;
                    }
                    size_t l = strlen(safe_name);
                    gpa_name *e;   /* out of memory: return p unmemoized */
                    if (!tab->slots[i & mask] && (e = (gpa_name *)malloc(sizeof *e + l))) {
                        e->h = hh; e->fn = p ? p : GPA_NOTFOUND; memcpy(e->name, safe_name, l + 1);
                        __atomic_store_n(&tab->slots[i & mask], e, __ATOMIC_RELEASE);
                        x->nnames++;
                    }
                }
            }
            pthread_mutex_unlock(&gpa_lock);
        }
    perm_resolved:;
    } else {
        tt::LoaderUnwindLock l;
        tt_module *m = tt::find_module_by_addr_locked(h);
        if (!m || m->base != (uint8_t *)h || (m->builtin && m->refcount <= 0)) { tt_set_last_nt_error((NTSTATUS)0xC0000135); return NULL; }
        p = by_name ? tt_get_proc_address(m, safe_name, 0) : tt_get_proc_address(m, NULL, (WORD)(uintptr_t)name);
    }
    if (!p) {
        static unsigned gpa_slow_null_n;
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (__builtin_expect(tt_debug, 0) && tt_trace_budget(&gpa_slow_null_n, "GetProcAddress NULL")) {
            const char *null_h = h ? "" : "NULL = ";   /* a NULL handle is the main module: say which the program passed */
            const tt::module_loc m = tt::locate_module_by_addr(h ? (void *)h : perm ? perm->base : NULL);
            if (by_name) {
                char tr[128];
                const char *tn = !native_done ? safe_name : tr;
                if (native_done) {
                    size_t i = 0;
                    for (; i + 1 < sizeof tr; i++) {
                        uint8_t ch = 0;
                        if (!tt_peek_u8((const uint8_t *)name + i, &ch) || !ch) break;
                        tr[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
                    }
                    tr[i] = '\0';
                }
                TT_TRACE("GetProcAddress(%s%s, %s) -> NULL\n", null_h, m.name, tn);
            }
            else TT_TRACE("GetProcAddress(%s%s, #%u) -> NULL\n", null_h, m.name, (unsigned)(uintptr_t)name);
        }
        if (tt_fwd_loop_err) { tt_fwd_loop_err = false; tt_set_last_nt_error((NTSTATUS)0xC000007B /* STATUS_INVALID_IMAGE_FORMAT -> ERROR_BAD_EXE_FORMAT */); }
        else tt_set_last_nt_error(gpa_not_found_nt(name));
    }
    return p;
}
static WINAPI __attribute__((noinline)) FARPROC gpa_slow(HMODULE h, LPCSTR name)
{
    return gpa_slow_sysv(h, name);
}
/* a file of the Steam client install (STEAM_COMPAT_CLIENT_INSTALL_PATH, resolved like unix_path), not of a game in its
 * steamapps library */
bool tt_steam_client_file(const char *p)
{
    static const char *const dir = [] {
        tt::KeepErrno keep_errno;
        const char *e = getenv("STEAM_COMPAT_CLIENT_INSTALL_PATH");
        return e && e[0] == '/' ? (const char *)realpath(e, NULL) : (const char *)NULL;   /* relative: cwd is arbitrary */
    }();
    if (!dir || !p) return false;
    size_t l = strlen(dir);
    while (l > 1 && dir[l - 1] == '/') l--;
    return !strncmp(p, dir, l) && p[l] == '/' && strncasecmp(p + l, "/steamapps/", 11);   /* old libraries: SteamApps */
}
/* ---- Caller gating for opengl32's internal wglWine*WINE DmaBuf helpers.
 * Note: ntdll/kernel32 wine_* and __wine_* exports are intentionally exported globally in the PE EAT (matching
 * Wine/Proton for DXVK, VKD3D-Proton, lsteamclient, and Proton-aware anti-cheats) — only wglWine* is gated and
 * omitted from export directories (loader.cpp wine_internal_name). GetProcAddress resolves wglWine* only for
 *   (a) code of a module loaded from a Wine/Proton directory (Wine's layout ".../x86_64-windows/", ".../i386-windows/",
 *       or under TITANIA_WINE_DLLS: lsteamclient, Wine's PE DLLs, unix-call split DLLs), an anti-cheat runtime's
 *       bridge DLL (loader.cpp marks it), and Titania's own code,
 *   (b) every caller in an anti-cheat process (EOS Easy Anti-Cheat, BattlEye: anticheat.cpp, DECISIONS 19/33/35),
 *   (c) the translation layers Titania ships, by name (DXVK d3d8/9/10core/11, dxgi; VKD3D-Proton d3d12, d3d12core;
 *       dxvk-nvapi nvapi/nvapi64, d7vk ddraw, winevulkan),
 *   (d) a module of the Steam client install (STEAM_COMPAT_CLIENT_INSTALL_PATH, outside steamapps/) in a process whose
 *       main executable is one too (not its overlay DLL inside a game);
 * everything else gets NULL and ERROR_PROC_NOT_FOUND. The caller is the return address; its module's answer is kept in
 * the module (wine_names), so only the first lookup per module looks at its path. A GetProcAddress hook (Steam's
 * gameoverlayrenderer64, ReShade, RTSS, Discord's overlay) is the return address of every lookup it forwards: when
 * the caller is a DLL that is not allowed, up to 8 frames above it are walked (tt_backtrace_from: PE unwind tables,
 * the EBP chain on i386, inside the thread's stack, stops at code outside any module) and one frame in an allowed
 * module allows the lookup. Not for a caller in the main executable (its own code asking, not a hook forwarding).
 * Delay-load imports (ResolveDelayLoadedAPI) are decided on the module whose descriptor it is, static imports
 * resolve as before (docs/ANTICHEAT.md). (DECISIONS 46) */
static bool wine_caller_module(tt_module *c)
{
    static const char *const layers[] = { "d3d8.dll", "d3d9.dll", "d3d10core.dll", "d3d10.dll", "d3d10_1.dll", "d3d11.dll", "dxgi.dll",
        "d3d12.dll", "d3d12core.dll", "nvapi.dll", "nvapi64.dll", "nvofapi.dll", "nvofapi64.dll", "ddraw.dll", "winevulkan.dll", NULL };
    for (int i = 0; layers[i]; i++) if (!strcmp(c->name, layers[i])) return true;
    const char *p = c->unix_path;
    if (!p) return false;
    if (strstr(p, "/x86_64-windows/") || strstr(p, "/i386-windows/")) return true;   /* Wine's layout (lib/wine/<arch>-windows) */
    /* Steam's own Windows helpers run through the tool (legacycompat/iscriptevaluator.exe asks kernel32 for
     * wine_get_dos_file_name, as under Proton); only in their own processes: the overlay DLL from the same dir hooks
     * GetProcAddress in games */
    if (tt_steam_client_file(p) && tt_main_module && tt_steam_client_file(tt_main_module->unix_path)) return true;
    static const char *const env = getenv("TITANIA_WINE_DLLS");
    if (env && *env) {
        for (const char *d = env; *d;) {
            const char *e = strchr(d, ':'); size_t l = e ? (size_t)(e - d) : strlen(d);
            while (l > 1 && d[l - 1] == '/') l--;   /* "/opt/wine/" names the same directory as "/opt/wine" */
            if (l && !strncmp(p, d, l) && p[l] == '/') return true;
            if (!e) break;
            d = e + 1;
        }
    }
    return false;
}
/* the answer for the module at code address a: 1 allowed, -1 not, 0 no module. Inside one module list read section
 * (FreeLibrary on another thread frees the module once it ends; wine_caller_module reads strings and getenv, and once realpath + malloc; no loader re-entry) */
static int wine_module_answer(const void *a, bool *main_exe)
{
    return tt::with_module_by_addr(a, [main_exe](tt_module *c) -> int {
        if (!c) return 0;
        if (main_exe) *main_exe = c == tt_main_module;
        signed char w = __atomic_load_n(&c->wine_names, __ATOMIC_RELAXED);
        if (!w) { w = wine_caller_module(c) ? 1 : -1; __atomic_store_n(&c->wine_names, w, __ATOMIC_RELAXED); }
        return w;
    });
}
static bool wine_name_process_allowed(void)
{
    extern int tt_anticheat_main_launcher(void);
    extern bool tt_anticheat_eos_process(void);
    return tt_anticheat_main_launcher() || tt_anticheat_eos_process();
}
bool tt_wine_name_allowed(const void *caller)
{
    if (tt_code_is_titania(caller) || wine_name_process_allowed()) return true;
    return wine_module_answer(caller, nullptr) > 0;
}
extern "C" WINAPI USHORT tt_backtrace_from(void *ctxp, ULONG skip, ULONG n, void **frames, ULONG *hash);   /* kernel32.cpp */
/* the caller and the frames above it (ctx: seh_asm.S tt_gpa_wine_entry, the form tt_backtrace_from takes) */
static bool wine_name_allowed_stack(void *ctx)
{
#ifdef __x86_64__
    const void *caller = (const void *)((CONTEXT *)ctx)->Rip;
#else
    const void *caller = (const void *)((ULONG_PTR *)ctx)[1];
#endif
    if (tt_code_is_titania(caller) || wine_name_process_allowed()) return true;
    bool main_exe = false;
    int w = wine_module_answer(caller, &main_exe);
    if (w > 0) return true;
    if (!w || main_exe) return false;
    void *fr[9];
    USHORT n = tt_backtrace_from(ctx, 1, 8, fr, nullptr);   /* skip 1: the caller, checked above */
    for (USHORT i = 0; i < n; i++)
        if (wine_module_answer(fr[i], nullptr) > 0) return true;
    return false;
}
static inline bool wine_name(const char *n)   /* inline: no SysV call on the hot path */
{
    /* Standard Wine/Proton ntdll, kernel32, and imm32 exports are exposed to all callers; only
     * Proton's internal opengl32 wglWine*WINE DmaBuf helpers remain gated. */
    if (n[0] == 'w' && n[1] == 'g')
        return n[2] == 'l' && n[3] == 'W' && n[4] == 'i' && n[5] == 'n' && n[6] == 'e';
    return false;
}
bool tt_is_wine_name(const char *n) { return (uintptr_t)n >> 16 && wine_name(n); }
static bool wine_name_denied(HMODULE h, const void *caller, void *ctx)   /* only the builtins have them */
{
    bool is_builtin = h ? tt::with_module_by_addr(h, [h](tt_module *m) { return m && m->base == (uint8_t *)h && m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) > 0; })
                        : (tt_main_module && tt_main_module->builtin);
    if (!is_builtin) return false;
    return ctx ? !wine_name_allowed_stack(ctx) : !tt_wine_name_allowed(caller);
}
static WINAPI __attribute__((noinline, cold)) void trace_gpa_guest(HMODULE h, LPCSTR name, FARPROC ret, const void *caller);
FARPROC tt_gpa_via_hooked_ldr(HMODULE h, LPCSTR lpProcName, const void *caller, bool *handled);
static FARPROC gpa_wine(HMODULE h, LPCSTR name, const void *caller, void *ctx)
{
    char pfx[7];
    if (((uintptr_t)name >> 16) && tt_peek_copy(pfx, name, sizeof(pfx)) && wine_name(pfx) &&
        wine_name_denied(h, caller, ctx)) {
        std::string name_snap;
        if (tt_peek_guest_astr(name, name_snap) && wine_name(name_snap.c_str())) {
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned gpa_wine_n;
                extern bool tt_trace_budget(unsigned *n, const char *what);
                if (tt_trace_budget(&gpa_wine_n, "GetProcAddress denied Wine name"))
                    TT_TRACE("GetProcAddress(%p, %s) from %p -> NULL (a Wine name)\n", (void *)h, name_snap.c_str(), caller);
            }
            tt_set_last_nt_error((NTSTATUS)0xC0000139);
            if (__builtin_expect(tt_syscall_record, 0)) trace_gpa_guest(h, name_snap.c_str(), NULL, caller);
            return NULL;
        }
    }
    if (__builtin_expect((uint8_t)__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE) |
                         (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0)) {
        static void *s_gpafc = nullptr;
        if (void *fn = tt_kb_hooked(&s_gpafc, "GetProcAddressForCaller")) {
            FARPROC r = ((FARPROC (WINAPI *)(HMODULE, LPCSTR, void *))fn)(h, name, (void *)caller);
            if (__builtin_expect(tt_syscall_record, 0)) trace_gpa_guest(h, name, r, caller);
            return r;
        }
        bool handled = false;
        FARPROC r = tt_gpa_via_hooked_ldr(h, name, caller, &handled);
        if (handled) {
            if (__builtin_expect(tt_syscall_record, 0)) trace_gpa_guest(h, name, r, caller);
            return r;
        }
    }
    FARPROC r = gpa_slow_sysv(h, name);
    if (__builtin_expect(tt_syscall_record, 0)) trace_gpa_guest(h, name, r, caller);
    return r;
}
/* GetProcAddress's wine-name path: seh_asm.S tt_gpa_wine_entry, reached by a tail call (the registers are
 * GetProcAddress's caller's), captures that caller's context and calls this */
extern "C" WINAPI FARPROC tt_gpa_wine(HMODULE h, LPCSTR name, void *ctx)
{
#ifdef __x86_64__
    const void *caller = (const void *)((CONTEXT *)ctx)->Rip;
#else
    const void *caller = (const void *)((ULONG_PTR *)ctx)[1];
#endif
    return gpa_wine(h, name, caller, ctx);
}
extern "C" __attribute__((visibility("hidden"))) WINAPI FARPROC tt_gpa_wine_entry(HMODULE h, LPCSTR name);   /* seh_asm.S */
/* The export is seh_asm.S tt_gpa_entry64 / tt_gpa_entry32, which tests for a wine name and jumps here or to
 * tt_gpa_wine_entry (GCC makes no tail calls with -mincoming-stack-boundary=3 / =2); this is the rest. Titania's own
 * calls of it are Titania's code, allowed anyway. */
#ifdef __x86_64__
extern "C" __attribute__((visibility("hidden"))) WINAPI FARPROC tt_gpa_entry64(HMODULE h, LPCSTR name);
#else
extern "C" __attribute__((visibility("hidden"))) WINAPI FARPROC tt_gpa_entry32(HMODULE h, LPCSTR name);
#endif
/* TITANIA_TRACE_SYSCALLS=1: trace guest GetProcAddress failures and all guest GetProcAddress calls from
 * non-module/private-memory callers (unpacked/obfuscated code). Cold WINAPI helper keeps 0 XMM spills on hot path. */
static thread_local uint32_t gpa_found_said;
static WINAPI __attribute__((noinline, cold)) void trace_gpa_guest(HMODULE h, LPCSTR name, FARPROC ret, const void *caller)
{
    if ((ret && !tt_trace_syscalls && tt_debug < 2) || tt_code_is_titania(caller)) return;
    if (ret) {
        if (gpa_found_said > 2000u) return;
        bool in_mod = tt::with_module_by_addr(caller, [](tt_module *m) { return m != nullptr; });
        if (in_mod && tt_debug < 2) return;
        if (gpa_found_said >= 2000u) {
            gpa_found_said = 2001u;
            tt_log("GetProcAddress: 2000 names on this thread, the others that are found are not logged\n");
            return;
        }
        gpa_found_said++;
    }
    char mod_name[64] = "";
    if (!h) {
        snprintf(mod_name, sizeof mod_name, "%s", tt_main_module ? tt_main_module->name : "(main)");
    } else {
        bool found = tt::with_module_by_addr(h, [&](tt_module *m) {
            if (!m) return false;
            snprintf(mod_name, sizeof mod_name, "%s", m->name);
            return true;
        });
        if (!found) snprintf(mod_name, sizeof mod_name, "%p", (void *)h);
    }
    static unsigned gpa_null_n;
    extern bool tt_trace_budget(unsigned *n, const char *what);
    bool log_null = !ret && tt_trace_syscalls && tt_trace_budget(&gpa_null_n, "GetProcAddress NULL");
    char c[96] = "";
    if (ret || log_null) {
        void tt_code_name(const void *pc, char *out, size_t n);
        tt_code_name(caller, c, sizeof c);
    }
    if ((uintptr_t)name >> 16) {
        char pname[128];
        size_t i = 0;
        bool ok = true;
        for (; i + 1 < sizeof pname; i++) {
            uint8_t ch = 0;
            if (!tt_peek_u8((const uint8_t *)name + i, &ch)) { ok = false; break; }
            if (!ch) break;
            pname[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
        }
        pname[i] = '\0';
        if (!ok && i == 0) snprintf(pname, sizeof pname, "<unreadable:%p>", (const void *)name);
        else if (!ok && i + 4 <= sizeof pname) memcpy(pname + i, "...", 4);
        if (!ret && tt_debug) {
            char detail[96];
            snprintf(detail, sizeof detail, "%s!%s", mod_name, pname);
            tt_diag_note_fail_slow("sym", detail, tt_get_last_error(), caller);
        }
        if (ret || log_null)
            tt_log("GetProcAddress(%s, %s) -> %p from %s\n", mod_name, pname, (void *)ret, c);
    } else {
        if (!ret && tt_debug) {
            char detail[96];
            snprintf(detail, sizeof detail, "%s!#%u", mod_name, (unsigned)(uintptr_t)name);
            tt_diag_note_fail_slow("sym", detail, tt_get_last_error(), caller);
        }
        if (ret || log_null)
            tt_log("GetProcAddress(%s, #%u) -> %p from %s\n", mod_name, (unsigned)(uintptr_t)name, (void *)ret, c);
    }
}
extern "C" WINAPI __attribute__((no_stack_protector)) FARPROC tt_gpa_builtin_cache_hit(HMODULE h, LPCSTR name)
{
    tt_module *m = gpa_tls_find(h);
    if (__builtin_expect(m != nullptr, 1)) {
        builtin_exports *x = (builtin_exports *)__atomic_load_n(&m->exports, __ATOMIC_ACQUIRE);
        if (__builtin_expect(x != NULL, 1)) {
            uintptr_t v = (uintptr_t)name;
            void *p = NULL;
            if (!(v >> 16)) {
                if (v < GPA_ORDS) p = __atomic_load_n(&x->ords[v], __ATOMIC_ACQUIRE);
            } else if (gpa_name_tab *tab = __atomic_load_n(&x->tab, __ATOMIC_ACQUIRE)) {
                uint32_t hh = 0;
                if (gpa_hash_peek(name, &hh)) {
                    uint32_t mask = tab->mask;
                    for (uint32_t i = hh;; i++) {
                        gpa_name *e = __atomic_load_n(&tab->slots[i & mask], __ATOMIC_ACQUIRE);
                        if (!e) break;
                        if (e->h == hh) {
                            bool eq = false;
                            if (!gpa_streq_peek(e->name, name, &eq)) break;
                            if (eq) { p = e->fn; break; }
                        }
                    }
                }
            }
            if (__builtin_expect(p != NULL && p != GPA_NOTFOUND, 1)) return (FARPROC)p;
        }
    }
    return NULL;
}
/* TITANIA_DEBUG: a memoized miss. It looks the entry up again, so that tt_GetProcAddress keeps no register for it. */
static WINAPI __attribute__((noinline, cold)) void gpa_note_miss(const tt_module *m, const builtin_exports *x, LPCSTR name, const void *caller)
{
    uintptr_t v = (uintptr_t)name;
    if (!(v >> 16)) {
        tt_diag_note_gpa_miss_slow(m->name, NULL, (uint16_t)v, (const void *)(v ^ (uintptr_t)m->base), tt_get_last_error(), caller);
        return;
    }
    const gpa_name_tab *tab = __atomic_load_n(&x->tab, __ATOMIC_ACQUIRE);
    if (!tab) return;
    uint32_t hh = 0;
    if (!gpa_hash_peek(name, &hh)) return;
    uint32_t mask = tab->mask;
    for (uint32_t i = hh;; i++) {
        const gpa_name *e = __atomic_load_n(&tab->slots[i & mask], __ATOMIC_ACQUIRE);
        bool eq = false;
        if (!e || (e->h == hh && !gpa_streq_peek(e->name, name, &eq))) return;
        if (eq) { tt_diag_note_gpa_miss_slow(m->name, e->name, 0, e, tt_get_last_error(), caller); return; }
    }
}
/* tt_GetProcAddress; `caller` is NULL without logging, so that nothing is kept or tested for the lines */
static inline __attribute__((always_inline)) FARPROC gpa_lookup(HMODULE h, LPCSTR name, const void *caller)
{
    tt_module *m = gpa_tls_find(h);
    if (m) {
        builtin_exports *x = (builtin_exports *)__atomic_load_n(&m->exports, __ATOMIC_ACQUIRE);
        if (x) {
            uintptr_t v = (uintptr_t)name;
            void *p = NULL;
            bool faulted = false;
            if (!(v >> 16)) { if (v < GPA_ORDS) p = __atomic_load_n(&x->ords[v], __ATOMIC_ACQUIRE); }
            else if (gpa_name_tab *tab = __atomic_load_n(&x->tab, __ATOMIC_ACQUIRE)) {
                uint32_t hh = 0;
                if (!gpa_hash_peek(name, &hh)) {
                    faulted = true;
                } else {
                    uint32_t mask = tab->mask;
                    for (uint32_t i = hh;; i++) {
                        gpa_name *e = __atomic_load_n(&tab->slots[i & mask], __ATOMIC_ACQUIRE);
                        if (!e) break;
                        if (e->h == hh) {
                            bool eq = false;
                            if (!gpa_streq_peek(e->name, name, &eq)) { faulted = true; break; }
                            if (eq) { p = e->fn; break; }
                        }
                    }
                }
            }
            if (!faulted && p == GPA_NOTFOUND) {
                gpa_set_not_found(name);
                if (caller) {
                    if (tt_trace_syscalls) trace_gpa_guest(h, name, NULL, caller);
                    else gpa_note_miss(m, x, name, caller);
                }
                return NULL;
            }
            if (!faulted && p) {
                if (caller) trace_gpa_guest(h, name, (FARPROC)p, caller);
                return (FARPROC)p;
            }
        }
    }
    FARPROC r = gpa_slow(h, name);
    if (caller) trace_gpa_guest(h, name, r, caller);
    return r;
}
WINAPI FARPROC tt_gpa_internal(HMODULE h, LPCSTR name)
{
    return gpa_lookup(h, name, nullptr);
}
/* Rank 4/3 -> Ranks 2/1/0: route through hooked ntdll!LdrGetProcedureAddress{,Ex,ForCaller}
 * preserving raw hModule (mapping ONLY NULL -> PEB->ImageBaseAddress), raw as.Buffer pointer
 * (no copy, so binary payloads past leading NUL stay writable in place), NULL, and ordinals. */
FARPROC tt_gpa_via_hooked_ldr(HMODULE h, LPCSTR lpProcName, const void *caller, bool *handled)
{
    *handled = false;
    if (__builtin_expect(!__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 1))
        return NULL;
    static void *s_lgpa = nullptr, *s_lgpa_ex = nullptr, *s_lgpa_fc = nullptr;
    void *fn = nullptr;
    int kind = 0;
    if ((fn = tt_ntdll_hooked(&s_lgpa, "LdrGetProcedureAddress"))) kind = 1;
    else if ((fn = tt_ntdll_hooked(&s_lgpa_ex, "LdrGetProcedureAddressEx"))) kind = 2;
    else if ((fn = tt_ntdll_hooked(&s_lgpa_fc, "LdrGetProcedureAddressForCaller"))) kind = 3;
    if (!fn) return NULL;
    *handled = true;

    HMODULE target_h = h ? h : peb_image_base();
    struct ANSI_STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };
    struct sc_t { ANSI_STRING_ as; void *proc; };
    UnwindGuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    const ANSI_STRING_ *p_as = nullptr;
    ULONG ord = 0;
    bool by_name = ((uintptr_t)lpProcName >> 16) != 0;
    if (by_name) {
        size_t len = 0;
        if (!tt_safe_cstrnlen(lpProcName, 0xFFFEu, &len)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return NULL;
        }
        sc->as.Length = (USHORT)len;
        sc->as.MaximumLength = (USHORT)(len + 1);
        sc->as.Buffer = (char *)lpProcName;
        p_as = &sc->as;
    } else {
        ord = (ULONG)((uintptr_t)lpProcName & 0xFFFFu);
    }
    sc->proc = nullptr;
    NTSTATUS st = 0;
    if (kind == 1)      st = tt_hooked_nt(fn, target_h, p_as, ord, &sc->proc);
    else if (kind == 2) st = tt_hooked_nt(fn, target_h, p_as, ord, &sc->proc, (ULONG)0);
    else                st = tt_hooked_nt(fn, target_h, p_as, ord, &sc->proc, (ULONG)0, caller);
    if (st >= 0) return (FARPROC)sc->proc;
    if (!lpProcName && (st == (NTSTATUS)0xC0000138 /* STATUS_ORDINAL_NOT_FOUND */ ||
                        st == (NTSTATUS)0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    } else if (by_name && st == (NTSTATUS)0xC0000138 /* STATUS_ORDINAL_NOT_FOUND */) {
        tt_set_last_error(ERROR_PROC_NOT_FOUND);
    } else {
        tt_set_last_nt_error(st);
    }
    return NULL;
}
static TT_COLD_FN FARPROC gpa_slow_or_chained(HMODULE h, LPCSTR name, const void *caller)
{
    static void *s_gpafc = nullptr;
    if (void *fn = tt_kb_hooked(&s_gpafc, "GetProcAddressForCaller")) {
        FARPROC r = ((FARPROC (WINAPI *)(HMODULE, LPCSTR, void *))fn)(h, name, (void *)caller);
        if (__builtin_expect(tt_syscall_record, 0)) trace_gpa_guest(h, name, r, caller);
        return r;
    }
    bool handled = false;
    FARPROC r = tt_gpa_via_hooked_ldr(h, name, caller, &handled);
    if (handled) {
        if (__builtin_expect(tt_syscall_record, 0)) trace_gpa_guest(h, name, r, caller);
        return r;
    }
    return gpa_lookup(h, name, tt_syscall_record ? caller : nullptr);
}
extern "C" WINAPI FARPROC tt_GetProcAddress(HMODULE h, LPCSTR name)
{
    const bool trace_found = tt_trace_syscalls || (tt_debug >= 2 && gpa_found_said <= 2000u);
    if (__builtin_expect((uint8_t)trace_found |
                         (uint8_t)__atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE) |
                         (uint8_t)__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0))
        return gpa_slow_or_chained(h, name, __builtin_return_address(0));
    FARPROC r = gpa_lookup(h, name, nullptr);
    if (__builtin_expect(!r && tt_syscall_record, 0))
        trace_gpa_guest(h, name, nullptr, tt_ntb_caller(__builtin_return_address(0)));
    return r;
}

/* delay-load helpers (kernel32/kernelbase): what the linker's __delayLoadHelper2 does, for DLLs built
 * with /DELAYLOAD against the system helper (Wine's PE DLLs, newer MSVC code) */
struct delay_desc { DWORD attrs, dll_name, module_handle, iat, int_, bound_iat, unload_iat, timestamp; };
struct delay_info { DWORD size; const delay_desc *desc; void **thunk; LPCSTR dll; struct { BOOL by_name; union { LPCSTR name; DWORD ordinal; }; } proc; HMODULE mod; void *result; DWORD error; };
typedef void *(WINAPI *delay_hook_t)(unsigned reason, delay_info *info);
typedef void *(WINAPI *delay_sys_hook_t)(LPCSTR dll, LPCSTR proc);
static LONG_PTR WINAPI delay_failed_proc(void) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return 0; }
static WINAPI void *tt_DelayLoadFailureHook(LPCSTR dll, LPCSTR proc)
{
    size_t n = 0;
    if ((dll && !tt_peek_len(dll, &n)) || (((uintptr_t)proc >> 16) && !tt_peek_len(proc, &n)))
        return nullptr;
    if (__builtin_expect(tt_debug, 0)) {
        static unsigned delay_fail_n;
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (tt_trace_budget(&delay_fail_n, "delay load failed")) {
            if ((uintptr_t)proc >> 16) TT_TRACE("delay load failed: %s!%s\n", dll ? dll : "(null)", proc);
            else TT_TRACE("delay load failed: %s!#%u\n", dll ? dll : "(null)", (unsigned)(uintptr_t)proc);
        }
    }
#ifndef __x86_64__
    /* i386: the program calls this as the real stdcall import; a stub that pops its argument bytes (ret N, as
     * resolve_imports' stubs) keeps ESP balanced, delay_failed_proc would pop none */
    char ord[8];
    const char *fn = (uintptr_t)proc >> 16 ? proc : (snprintf(ord, sizeof ord, "#%u", (unsigned)(uintptr_t)proc), ord);
    if (void *s = make_delay_fail_stub(dll ? dll : "?", fn)) return s;
#endif
    return (void *)delay_failed_proc;
}
static pthread_mutex_t delay_iat_lock = PTHREAD_MUTEX_INITIALIZER;
static bool write_delay_thunk(void **thunk, void *val)
{
    tt::KeepErrno keep_errno;
    tt::ScopedLock l(delay_iat_lock);
    if (tt_mem_writable(thunk, sizeof(*thunk)))
        return tt_poke<true>(thunk, val);
    DWORD old_prot = 0, tmp = 0;
    if (tt_virtual_protect(thunk, sizeof(*thunk), 0x04 /* PAGE_READWRITE */, &old_prot) != 0) return false;
    bool ok = tt_poke<true>(thunk, val);
    tt_virtual_protect(thunk, sizeof(*thunk), old_prot, &tmp);
    return ok;
}
/* As recorded (RUN23 GG 1): a hook is asked once, with reason 4 for a missing DLL too, and gives the result; nothing is written, so
 * the next call asks again; NULL without a hook. The last error stays the program's. */
static void *delay_failed(delay_info *info, LPCSTR proc, DWORD error, DWORD old_err, delay_hook_t dll_hook, delay_sys_hook_t sys_hook)
{
    DWORD le = tt_get_last_error();
    info->error = le ? le : error;
    tt_set_last_error(old_err);
    void *r = dll_hook ? dll_hook(4 /* dliFailGetProc */, info) : nullptr;
    return r || !sys_hook ? r : sys_hook(info->dll, proc);
}
static bool cmpxchg_ptr_safe(void **p, void **expected, void *desired, bool *exchanged)
{
    void *exp = *expected;
    int ok = 1;
    uint8_t zf = 0;
    __asm__ volatile(
        "1: lock cmpxchg %3, (%2)\n\t"
        "sete %1\n\t"
        "movl $1, %0\n\t"
        "jmp 3f\n"
        "2: xorl %0, %0\n"
        "3:\n"
        ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long 2b - .\n.popsection\n"
        : "=&r"(ok), "=&q"(zf), "+r"(p), "+r"(desired), "+a"(exp)
        :
        : "memory", "cc");
    if (!ok) return false;
    *expected = exp;
    *exchanged = zf != 0;
    return true;
}
static WINAPI void *tt_ResolveDelayLoadedAPI(void *base, const delay_desc *d, delay_hook_t dll_hook, delay_sys_hook_t sys_hook, void **thunk, ULONG flags)
{
    if (!base || !d || !thunk || flags) return nullptr;
    delay_desc desc{};
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(d, &desc, &pst) || !tt_probe_read_range(thunk, sizeof(*thunk), &pst))
        return nullptr;
    if (!tt_mem_readable(base, 2)) return nullptr;
    const DWORD old_err = tt_get_last_error();
    /* an entry that leads out of the image is resolved already (recorded); 0 was not recorded */
    void *now = nullptr;
    if (!tt_peek_ptr(thunk, &now)) return nullptr;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (now) {
        tt::module_loc self = tt::locate_module_by_addr(base);
        if (self.base == (uint8_t *)base && (uintptr_t)now - (uintptr_t)base >= self.size) return now;
    }
    uintptr_t b = (uintptr_t)base;
    uintptr_t iat_addr = b + (uintptr_t)desc.iat;
    uintptr_t int_addr = b + (uintptr_t)desc.int_;
    uintptr_t dll_addr = b + (uintptr_t)desc.dll_name;
    if (iat_addr < b || int_addr < b || dll_addr < b) return nullptr;
    uintptr_t t_addr = (uintptr_t)thunk;
    if (t_addr < iat_addr || ((t_addr - iat_addr) % sizeof(void *)) != 0) return nullptr;
    size_t idx = (t_addr - iat_addr) / sizeof(void *);
    if (idx > (UINTPTR_MAX - int_addr) / sizeof(ULONG_PTR)) return nullptr;
    ULONG_PTR n = 0;
    if (!tt_probe_read_val((const ULONG_PTR *)(int_addr + idx * sizeof(ULONG_PTR)), &n, &pst))
        return nullptr;
    size_t dll_len = 0;
    const char *dll_name = (const char *)dll_addr;
    if (!tt_peek_len(dll_name, &dll_len) || dll_len == SIZE_MAX) return nullptr;
    tt::guest_array<char, 256> dll_snap(dll_len + 1);
    if (!dll_snap.p || !tt_peek_copy(dll_snap.p, dll_name, dll_len)) return nullptr;
    dll_snap.p[dll_len] = '\0';
    delay_info info = {};
    info.size = sizeof info; info.desc = d; info.thunk = thunk; info.dll = dll_name;
    bool proc_is_wine = false;
    if (n & ((ULONG_PTR)1 << (sizeof(ULONG_PTR) * 8 - 1))) { info.proc.by_name = FALSE; info.proc.ordinal = (DWORD)(n & 0xFFFF); }
    else {
        size_t plen = 0;
        uintptr_t name_off = (uintptr_t)(DWORD)n + 2;
        uintptr_t name_addr = b + name_off;
        if (name_off < 2 || name_addr < b || !tt_peek_len((const char *)name_addr, &plen))
            return nullptr;
        char head[8] = {};
        if (!tt_peek_copy(head, (const void *)name_addr, plen < 7 ? plen : 7)) return nullptr;
        proc_is_wine = wine_name(head);
        info.proc.by_name = TRUE; info.proc.name = (LPCSTR)name_addr;
    }   /* IMAGE_IMPORT_BY_NAME: Hint, Name */
    LPCSTR proc = info.proc.by_name ? info.proc.name : (LPCSTR)(uintptr_t)info.proc.ordinal;
    HMODULE *slot = nullptr;
    if (desc.module_handle) {
        uintptr_t slot_addr = b + (uintptr_t)desc.module_handle;
        if (slot_addr < b || !tt_probe_write_range((void *)slot_addr, sizeof(HMODULE), &pst))
            return nullptr;
        slot = (HMODULE *)slot_addr;
    }
    HMODULE m = nullptr;
    if (slot) {
        void *sv = nullptr;
        if (!tt_peek_ptr(slot, &sv)) return nullptr;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        m = (HMODULE)sv;
    }
    if (!m) {
        bool from_load = false;
        m = u8_LoadLibrary(dll_snap.p);
        if (m) {
            from_load = true;
        } else {
            return delay_failed(&info, proc, ERROR_MOD_NOT_FOUND, old_err, dll_hook, sys_hook);
        }
        if (slot) {
            void *expected = nullptr;
            bool exchanged = false;
            if (!cmpxchg_ptr_safe((void **)slot, &expected, (void *)m, &exchanged)) {
                if (from_load) tt_FreeLibrary(m);
                return nullptr;
            }
            if (!exchanged) {
                if (from_load) tt_FreeLibrary(m);
                m = (HMODULE)expected;
            }
        }
    }
    info.mod = m;
    /* a Wine name: decided on the module whose delay-load descriptor this is (base), as if it had called
     * GetProcAddress itself; this code is Titania's and would always be allowed (DECISIONS 46).
     * Never bounce upward to kernelbase!GetProcAddressForCaller (also exported as ntdll!LdrResolveDelayLoadedAPI). */
    void *p = nullptr;
    if (proc_is_wine && wine_name_denied(m, base, nullptr)) {
        tt_set_last_nt_error((NTSTATUS)0xC0000139);
    } else {
        bool handled = false;
        p = (void *)tt_gpa_via_hooked_ldr(m, proc, base, &handled);
        if (!handled) p = (void *)tt_gpa_internal(m, proc);
    }
    if (!p) {
        p = delay_failed(&info, proc, ERROR_PROC_NOT_FOUND, old_err, dll_hook, sys_hook);
        if (info.proc.by_name || !p) return p;   /* (Windows writes what a hook gives for an ordinal, not for a name) */
    }
    write_delay_thunk(thunk, p);
    return p;
}

static WINAPI __attribute__((noinline, cold)) DWORD get_module_file_name_w_heap_ms(HMODULE h, LPWSTR buf, DWORD size)
{
    void *target = (void *)h;
    bool from_peb = false;
    if (!target) {
        uint8_t *peb = tt_current_peb();
        void *img_base = nullptr;
        if (peb && tt_peek_ptr(peb + PEB_ImageBaseAddress, &img_base) && img_base) {
            target = img_base;
            from_peb = true;
        }
    }
    /* the path is copied inside a module list read section (FreeLibrary on another thread frees it),
     * the caller's buffer is written outside it (a fault there raises an exception) */
    WCHAR sbo[512];
    WCHAR *heap_path = NULL;
    const WCHAR *path = NULL;
    auto copy_win_path = [&](tt_module *m) {
        if (!m || (target && m->base != (uint8_t *)target) || (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0))
            return;
        UNICODE_STRING fdn = {};
        if (m->ldr && tt_peek_copy(&fdn, &m->ldr->FullDllName, sizeof fdn)) {
            size_t chars = fdn.Length / sizeof(WCHAR);
            if (chars > 0 && fdn.Buffer) {
                if (chars < 512) {
                    if (tt_peek_copy(sbo, fdn.Buffer, chars * sizeof(WCHAR))) {
                        sbo[chars] = 0;
                        path = sbo;
                        return;
                    }
                } else {
                    WCHAR *tmp = (WCHAR *)malloc((chars + 1) * sizeof(WCHAR));
                    if (tmp && tt_peek_copy(tmp, fdn.Buffer, chars * sizeof(WCHAR))) {
                        tmp[chars] = 0;
                        heap_path = tmp;
                        path = tmp;
                        return;
                    }
                    free(tmp);
                }
            }
        }
        if (m->win_path) {
            size_t chars = tt_wcslen(m->win_path);
            if (chars < 512) {
                memcpy(sbo, m->win_path, (chars + 1) * sizeof(WCHAR));
                path = sbo;
            } else {
                WCHAR *tmp = (WCHAR *)malloc((chars + 1) * sizeof(WCHAR));
                if (tmp) {
                    memcpy(tmp, m->win_path, (chars + 1) * sizeof(WCHAR));
                    heap_path = tmp;
                    path = tmp;
                }
            }
        }
    };
    if (target) tt::with_module_by_addr(target, copy_win_path);
    else if (!from_peb) copy_win_path(tt_main_module);
    if (!path) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return 0; }
    if (!size) { free(heap_path); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    size_t n = tt_wcslen(path);
    DWORD r = (DWORD)n;
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); r = 0; }
    else if (n >= size) { memcpy(buf, path, (size - 1) * 2); buf[size - 1] = 0; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); r = size; }
    else { memcpy(buf, path, (n + 1) * 2); tt_set_last_error(0); }
    free(heap_path);
    return r;
}
static WINAPI __attribute__((noinline, no_stack_protector)) DWORD get_module_file_name_w_ms(HMODULE h, LPWSTR buf, DWORD size)
{
    /* Win11 26100 (S121-LC-43): validate hModule before checking size == 0; NULL resolves via live PEB->ImageBaseAddress */
    void *target = (void *)h;
    bool from_peb = false;
    if (!target) {
        uint8_t *peb = tt_current_peb();
        void *img_base = nullptr;
        if (peb && tt_peek_ptr(peb + PEB_ImageBaseAddress, &img_base) && img_base) {
            target = img_base;
            from_peb = true;
        }
    }
    /* Copy into a stack buffer inside ModListRead (FreeLibrary on another thread frees it) and write
     * the caller's buffer outside it (a fault there raises an exception). Paths >= 512 chars fall back to heap. */
    WCHAR sbo[512];
    bool found = false;
    bool overflow = false;
    auto copy_win_path = [&](tt_module *m) {
        if (!m || (target && m->base != (uint8_t *)target) || (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0))
            return;
        UNICODE_STRING fdn = {};
        if (m->ldr && tt_peek_copy(&fdn, &m->ldr->FullDllName, sizeof fdn)) {
            size_t chars = fdn.Length / sizeof(WCHAR);
            if (chars > 0 && fdn.Buffer) {
                if (__builtin_expect(chars >= 512, 0)) { overflow = true; return; }
                if (tt_peek_copy(sbo, fdn.Buffer, chars * sizeof(WCHAR))) {
                    sbo[chars] = 0;
                    found = true;
                    return;
                }
            }
        }
        if (m->win_path) {
            const WCHAR *src = m->win_path;
            size_t l = tt_wcslen(src);
            if (__builtin_expect(l >= 512, 0)) { overflow = true; return; }
            for (size_t i = 0; i <= l; i++) { sbo[i] = src[i]; __asm__ volatile("" ::: "memory"); }
            found = true;
        }
    };
    if (target) tt::with_module_by_addr(target, copy_win_path);
    else if (!from_peb) copy_win_path(tt_main_module);
    if (__builtin_expect(overflow, 0)) return get_module_file_name_w_heap_ms(h, buf, size);
    if (!found) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return 0; }
    if (!size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    size_t n = tt_wcslen(sbo);
    if (__builtin_expect(n >= 512, 0)) return get_module_file_name_w_heap_ms(h, buf, size);
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (n >= size) {
        size_t copy = (size_t)size - 1;
        for (size_t i = 0; i < copy; i++) { buf[i] = sbo[i]; __asm__ volatile("" ::: "memory"); }
        buf[copy] = 0;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return size;
    }
    for (size_t i = 0; i <= n; i++) { buf[i] = sbo[i]; __asm__ volatile("" ::: "memory"); }
    tt_set_last_error(0);
    return (DWORD)n;
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetModuleFileNameW(HMODULE h, LPWSTR buf, DWORD size)
{
    return get_module_file_name_w_ms(h, buf, size);
}
/* *size is in characters, without the terminator; PROCESS_NAME_NATIVE (0x1) returns the NT device path. */
/* the image of the process a handle refers to: ours, or another one a program can see (proclist.h). Of one that has
 * ended only the NT path is left, as on Windows (kept in its object): its file object, which the Win32 one is made
 * from, is gone (STATUS_UNSUCCESSFUL, ERROR_GEN_FAILURE) */
static WCHAR *image_of(HANDLE process, DWORD *err, bool native)
{
    tt::KeepErrno keep_errno;
    DWORD pid;
    tt::Ref proc_obj;
    if (process == (HANDLE)(LONG_PTR)-1) {
        pid = tt_self_pid();
    } else {
        DWORD rights = 0;
        proc_obj = tt_ref_rights(process, TT_OBJ_PROCESS, &rights);
        if (!proc_obj) { if (err) *err = ERROR_INVALID_HANDLE; return NULL; }
        if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) {
            if (err) *err = ERROR_ACCESS_DENIED;
            return NULL;
        }
        extern bool tt_spawn_obj_ended(tt_object *o);
        if (tt_spawn_obj_ended(proc_obj.get())) {
            if (native && proc_obj->u.process.image) return tt_u2w(proc_obj->u.process.image, -1);
            if (err) *err = 31 /* ERROR_GEN_FAILURE */;
            return NULL;
        }
        pid = (DWORD)proc_obj->u.process.pid;
    }
    WCHAR *img = tt_process_image_path(pid);
    if (!img && proc_obj && proc_obj->u.process.image) img = tt_u2w(proc_obj->u.process.image, -1);
    if (!img && err) *err = ERROR_ACCESS_DENIED;
    return img;
}
static bool query_process_image(HANDLE process, DWORD flags, std::u16string &out)
{
    if (flags & ~1u /* PROCESS_NAME_NATIVE */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    DWORD err = 0;
    WCHAR *img = image_of(process, &err, flags & 1u);
    if (!img) { tt_set_last_error(err ? err : ERROR_ACCESS_DENIED); return false; }
    out.assign((const char16_t *)img);
    free(img);
    if ((flags & 1u) && out.size() > 2) out = tt_fp::nt_path(out);
    return true;
}
static __attribute__((noinline)) bool query_process_image_via_nt(void *fn, HANDLE process, DWORD flags, std::u16string &out)
{
    UnwindGuestScratch<ULONG> ret_len;
    if (!ret_len) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    ULONG cap = (ULONG)sizeof(UNICODE_STRING) + 1024u;
    uint8_t *qbuf = (uint8_t *)tt_heap_alloc(cap, true);
    if (!qbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    int cls = (flags & 1u) ? 27 /* ProcessImageFileName */ : 43 /* ProcessImageFileNameWin32 */;
    *ret_len.get() = 0;
    NTSTATUS st = 0;
    {
        tt::UnwindUndo uq(qbuf, heap_free_if_nonnull);
        st = tt_hooked_nt(fn, process, cls, qbuf, cap, ret_len.get());
        uq.end();
    }
    if (st == (NTSTATUS)0xC0000004 /* STATUS_INFO_LENGTH_MISMATCH */ && *ret_len.get() > cap && *ret_len.get() <= (ULONG)(sizeof(UNICODE_STRING) + 65536u)) {
        tt_heap_free(qbuf);
        cap = *ret_len.get();
        qbuf = (uint8_t *)tt_heap_alloc(cap, true);
        if (!qbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        tt::UnwindUndo uq2(qbuf, heap_free_if_nonnull);
        st = tt_hooked_nt(fn, process, cls, qbuf, cap, ret_len.get());
        uq2.end();
    }
    if (st < 0) { tt_heap_free(qbuf); tt_set_last_nt_error(st); return false; }
    UNICODE_STRING us = {};
    memcpy(&us, qbuf, sizeof us);
    size_t n = us.Length / 2u;
    if (n && us.Buffer && tt_mem_readable(us.Buffer, n * 2u))
        out.assign((const char16_t *)us.Buffer, n);
    else
        out.clear();
    tt_heap_free(qbuf);
    return true;
}
static WINAPI BOOL tt_QueryFullProcessImageNameW(HANDLE process, DWORD flags, LPWSTR buf, DWORD *size)
{
    if ((flags & ~1u) || !size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, size, sizeof(cap))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::u16string img;
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) {
        if (!query_process_image_via_nt(fn, process, flags, img)) return FALSE;
    } else if (!query_process_image(process, flags, img)) {
        return FALSE;
    }
    size_t n = img.size();
    if (n + 1 > cap) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    DWORD out_n = (DWORD)n;
    size_t bytes = (n + 1) * 2;
    if (!buf || !tt_mem_writable(buf, bytes) || !tt_mem_writable(size, sizeof(out_n)) ||
        !tt_probe_poke_copy(buf, img.c_str(), bytes) || !tt_probe_poke_copy(size, &out_n, sizeof(out_n))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
WCHAR *tt_image_of_handle(HANDLE process, bool native, DWORD *err) { return image_of(process, err, native); }
static WINAPI BOOL tt_QueryFullProcessImageNameA(HANDLE process, DWORD flags, LPSTR buf, DWORD *size)
{
    if ((flags & ~1u) || !size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, size, sizeof(cap))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::u16string img;
    static void *s_qip;
    if (void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) {
        if (!query_process_image_via_nt(fn, process, flags, img)) return FALSE;
    } else if (!query_process_image(process, flags, img)) {
        return FALSE;
    }
    char *s = tt_w2acp((const WCHAR *)img.c_str(), -1);
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t n = strlen(s);
    BOOL ok = n + 1 <= cap;
    if (ok) {
        DWORD out_n = (DWORD)n;
        if (!buf || !tt_mem_writable(buf, n + 1) || !tt_mem_writable(size, sizeof(out_n)) ||
            !tt_probe_poke_copy(buf, s, n + 1) || !tt_probe_poke_copy(size, &out_n, sizeof(out_n))) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            ok = FALSE;
        }
    } else tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
    free(s);
    return ok;
}
static inline __attribute__((always_inline)) DWORD get_module_file_name_a_write(const char *s, size_t l, LPSTR buf, DWORD size)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    size_t write_len = l >= size ? (size_t)size : l + 1;
    if (!tt_mem_writable(buf, write_len)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    if (l >= size) {
        char z = 0;
        if ((size > 1 && !tt_probe_poke_copy(buf, s, size - 1)) || !tt_probe_poke_copy(buf + size - 1, &z, 1)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return 0;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return size;
    }
    if (!tt_probe_poke_copy(buf, s, l + 1)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    tt_set_last_error(0);
    return (DWORD)l;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_module_file_name_a_acp_ms(const WCHAR *w, LPSTR buf, DWORD size)
{
    char *s = tt_w2acp(w, -1);
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    size_t l = strlen(s);
    DWORD r = get_module_file_name_a_write(s, l, buf, size);
    free(s);
    return r;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_module_file_name_a_long_ms(HMODULE h, LPSTR buf, DWORD size)
{
    std::vector<WCHAR> wdyn;
    DWORD wcap = 2048;
    for (;;) {
        if (!tt::try_vec_grow(wdyn, wcap)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        wdyn.resize(wcap);
        DWORD n = get_module_file_name_w_ms(h, wdyn.data(), wcap);
        if (!n) return 0;
        if (n < wcap) break;
        if (wcap == UINT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        wcap = (wcap <= UINT32_MAX / 2u) ? (wcap * 2u) : UINT32_MAX;
    }
    if (!size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    return get_module_file_name_a_acp_ms(wdyn.data(), buf, size);
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetModuleFileNameA(HMODULE h, LPSTR buf, DWORD size)
{
    WCHAR ws[1024];
    DWORD n = get_module_file_name_w_ms(h, ws, 1024);
    if (__builtin_expect(n >= 1024, 0)) return get_module_file_name_a_long_ms(h, buf, size);
    if (!n) return 0;
    if (!size) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    char abuf[1024];
    for (DWORD i = 0; i < n; i++) {
        if (__builtin_expect(ws[i] >= 0x80u, 0)) return get_module_file_name_a_acp_ms(ws, buf, size);
        abuf[i] = (char)ws[i];
    }
    abuf[n] = '\0';
    return get_module_file_name_a_write(abuf, n, buf, size);
}
/* a module's base only: NULL, an address inside a module or a datafile handle is ERROR_MOD_NOT_FOUND (Windows) */
static WINAPI BOOL tt_DisableThreadLibraryCalls(HMODULE h)
{
    bool found = h && tt::with_module_by_addr(h, [h](tt_module *m) {
        if (!m || m->base != (uint8_t *)h || (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0)) return false;
        __atomic_store_n(&m->no_thread_calls, true, __ATOMIC_RELAXED);
        if (m->ldr) __atomic_fetch_or(&m->ldr->Flags, LDRP_DONT_CALL_FOR_THREADS, __ATOMIC_RELEASE);
        return true;
    });
    if (!found) tt_set_last_error(ERROR_MOD_NOT_FOUND);
    return found;
}

/* RtlPcToFileHeader / RtlImageNtHeader / RtlImageNtHeaderEx */
static WINAPI __attribute__((noinline, cold)) PVOID rtl_pc_to_file_header_slow_ms(PVOID pc, PVOID *base, void *caller)
{
    void *b = module_base_by_addr(pc);
    if (__builtin_expect(tt_debug && !b, 0))
        tt_trace_builtin_probe("RtlPcToFileHeader", pc, caller);
    if (base) *base = b;
    return b;
}
static WINAPI __attribute__((no_stack_protector)) PVOID tt_RtlPcToFileHeader(PVOID pc, PVOID *base)
{
    if (__builtin_expect(pc != NULL, 1)) {
        uintptr_t a = (uintptr_t)pc;
        unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        const tt_modtab *t = __atomic_load_n(&tt_modtab_cur, __ATOMIC_ACQUIRE);
        if (__builtin_expect(t != NULL && (s & 1u) == 0, 1)) {
                unsigned lo = 0, hi = __atomic_load_n(&t->n, __ATOMIC_RELAXED);
                if (hi > t->cap) hi = t->cap;
                while (lo < hi) {
                    unsigned mid = lo + (hi - lo) / 2;
                    if (__atomic_load_n(&t->r[mid].base, __ATOMIC_RELAXED) <= a) lo = mid + 1;
                    else hi = mid;
                }
                uintptr_t found = 0;
                if (lo) {
                    uintptr_t mbase = __atomic_load_n(&t->r[lo - 1].base, __ATOMIC_RELAXED);
                    uintptr_t mend  = __atomic_load_n(&t->r[lo - 1].end, __ATOMIC_RELAXED);
                    if (a < mend) found = mbase;
                }
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__builtin_expect(__atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED) == s && found != 0, 1)) {
                    void *b = (void *)found;
                    if (base) *base = b;
                    return b;
                }
        }
    }
    return rtl_pc_to_file_header_slow_ms(pc, base, __builtin_return_address(0));
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS rtl_image_nt_header_ex_impl(ULONG flags, PVOID base, ULONGLONG size, IMAGE_NT_HEADERS_N **out, bool probe_out)
{
    const NTSTATUS ST_OK = 0;
    const NTSTATUS ST_INVALID_PARAM = (NTSTATUS)0xC000000Du;
    const NTSTATUS ST_INVALID_IMAGE = (NTSTATUS)0xC000007Bu;
    const ULONG RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK = 0x00000001u;
    const uint64_t NT32_SIZE = 4u + sizeof(IMAGE_FILE_HEADER) + 224u;   /* sizeof(IMAGE_NT_HEADERS32) */
    const uint64_t NT64_SIZE = 4u + sizeof(IMAGE_FILE_HEADER) + 240u;   /* sizeof(IMAGE_NT_HEADERS64) */

    if (!out) return ST_INVALID_PARAM;
    if (probe_out) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(out, sizeof(*out), &pst)) return pst;
    }
    *out = NULL;
    if (flags & ~RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK) return ST_INVALID_PARAM;
    if (!base || base == (void *)(intptr_t)-1) return ST_INVALID_PARAM;

    bool range_check = !(flags & RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK);
    if (range_check && size < sizeof(IMAGE_DOS_HEADER)) return ST_INVALID_IMAGE;

    uintptr_t baddr = (uintptr_t)base;
    uintptr_t umax = tt_probe_user_max();
    if (baddr > umax || umax - baddr < sizeof(IMAGE_DOS_HEADER) - 1u)
        return STATUS_ACCESS_VIOLATION;

    uint16_t magic = 0;
    if (!tt_peek_u16(base, &magic))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : STATUS_ACCESS_VIOLATION;
    if (magic != 0x5A4Du) return ST_INVALID_IMAGE;

    uint32_t raw_lfanew = 0;
    if (!tt_peek_u32((const uint8_t *)base + offsetof(IMAGE_DOS_HEADER, e_lfanew), &raw_lfanew))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : STATUS_ACCESS_VIOLATION;
    int32_t lfanew = (int32_t)raw_lfanew;
    if (lfanew <= 0 || (uint32_t)lfanew >= 0x10000000u) return ST_INVALID_IMAGE; /* Win11 user-mode ntdll!RtlImageNtHeaderEx 256 MiB limit */

    uint64_t off = (uint64_t)(uint32_t)lfanew;
    if (range_check) {
        if (off > size || size - off < NT32_SIZE) return ST_INVALID_IMAGE;
    }

    if (off > (uint64_t)(umax - baddr) || umax - (baddr + (uintptr_t)off) < 4u + sizeof(IMAGE_FILE_HEADER) + 2u - 1u)
        return STATUS_ACCESS_VIOLATION;

    uint8_t *nt = (uint8_t *)base + (uintptr_t)off;
    uint32_t sig = 0;
    if (!tt_peek_u32(nt, &sig))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : STATUS_ACCESS_VIOLATION;
    if (sig != 0x00004550u) return ST_INVALID_IMAGE;

    if (range_check) {
        uint16_t opt_magic = 0;
        if (!tt_peek_u16(nt + 4u + sizeof(IMAGE_FILE_HEADER), &opt_magic))
            return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001u : STATUS_ACCESS_VIOLATION;
        if (opt_magic == 0x20Bu) {
            if (size - off < NT64_SIZE) return ST_INVALID_IMAGE;
        } else if (opt_magic != 0x10Bu) {
            return ST_INVALID_IMAGE;
        }
    }

    *out = (IMAGE_NT_HEADERS_N *)(void *)nt;
    return ST_OK;
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_RtlImageNtHeaderEx(ULONG flags, PVOID base, ULONGLONG size, IMAGE_NT_HEADERS_N **out)
{
    return rtl_image_nt_header_ex_impl(flags, base, size, out, true);
}
static WINAPI __attribute__((no_stack_protector)) PVOID tt_RtlImageNtHeader(HMODULE h)
{
    IMAGE_NT_HEADERS_N *nt = NULL;
    return rtl_image_nt_header_ex_impl(1u /* RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK */, h, 0, &nt, false) == 0 ? nt : NULL;
}

/* Resource APIs: PE resources are parsed directly from the image via src/util/pe_res.h. */
using RES_DIR = tt_pe_res_dir;
using RES_ENTRY = tt_pe_res_entry;
using RES_DATA = tt_pe_res_data;
using res_ctx = tt_pe_res_ctx;
static inline bool res_rva_to_off(const uint8_t *base, size_t size, uint32_t rva, uint32_t need, size_t *off_out)
{ return tt_pe_res_rva_to_off(base, size, rva, need, off_out); }
static inline RES_DIR *res_dir(const res_ctx &c, DWORD off, int *n)
{ uint32_t k = 0; RES_DIR *d = tt_pe_res_dir_at(c, off, &k); if (d) *n = (int)k; return d; }
/* Fault-safe snapshot + ACP->UTF-16 conversion for a caller-supplied LPCSTR resource ID. */
static WCHAR *res_id_w(LPCSTR id, bool *faulted, bool *oom = nullptr)
{
    if (!((uintptr_t)id >> 16)) return (WCHAR *)id;
    std::string snap;
    bool o = false;
    if (!tt_peek_guest_astr(id, snap, false, &o)) {
        if (o) { if (oom) *oom = true; }
        else *faulted = true;
        return NULL;
    }
    WCHAR *w = tt_acp2w(snap.c_str(), -1);
    if (!w && oom) *oom = true;
    return w;
}
static void res_id_w_free(LPCSTR id, WCHAR *s) { if ((uintptr_t)id >> 16) free(s); }
static inline RES_ENTRY *res_find(const res_ctx &c, DWORD dir_off, LPCWSTR id, bool *faulted = nullptr)
{ return tt_pe_res_find(c, dir_off, id, faulted); }
/* the image base of a module or datafile handle and its size */
static uint8_t *res_image(HMODULE h, size_t *size = nullptr)
{
    if ((uintptr_t)h & 3) {   /* a datafile: its size as mapped, from its record (review 116 F1: not from its header) */
        uint8_t *b = (uint8_t *)((uintptr_t)h & ~(uintptr_t)3);
        if (size) {
            *size = 0;
            pthread_mutex_lock(&datafile_lock);
            for (datafile *d = datafiles; d; d = d->next) if (d->base == b) { *size = d->size; break; }
            pthread_mutex_unlock(&datafile_lock);
            if (!*size) return NULL;   /* not (or no longer) a datafile */
        }
        return b;
    }
    if (!h) {
        h = peb_image_base();
        if (!h || ((uintptr_t)h & 3)) return NULL;
        if (tt_main_module && (uint8_t *)h == tt_main_module->base) {
            if (size) *size = tt_main_module->size;
            return tt_main_module->base;
        }
    }
    uint8_t *mod_base = tt::with_module_by_addr(h, [h, size](tt_module *m) -> uint8_t * {
        if (!m || m->base != (uint8_t *)h || (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0)) return NULL;
        if (size) *size = m->size;
        return m->base;
    });
    if (mod_base) return mod_base;
    /* Fallback: manually-mapped PE image not registered in PEB->Ldr (e.g. Embark runtime.dll, XignCode3).
     * Validate only PE headers (never contiguous SizeOfImage, which may have unmapped/PAGE_NOACCESS gaps). */
    size_t soi = 0;
    if (manual_pe_validate(h, NULL, &soi)) {
        if (size) *size = soi;
        return (uint8_t *)h;
    }
    return NULL;
}
static WINAPI __attribute__((noinline)) uint8_t *res_image_ms(HMODULE h, size_t *size = nullptr)
{
    return res_image(h, size);
}
static inline bool res_root_at(uint8_t *base, size_t size, res_ctx *c, bool raw_file = false)
{ return tt_pe_res_root_at(base, size, c, raw_file); }
static bool res_root(HMODULE h, res_ctx *c)
{
    size_t size = 0;
    uint8_t *base = res_image(h, &size);
    return base && res_root_at(base, size, c, ((uintptr_t)h & 3u) == 1u);
}
static WINAPI __attribute__((noinline)) bool res_root_ms(HMODULE h, res_ctx *c)
{
    return res_root(h, c);
}
extern "C" WINAPI TT_NOSP bool tt_res_resolve_module_ms(HMODULE h, uint8_t **base_out, size_t *size_out, bool *raw_file_out)
{
    if (!h) return false;
    size_t sz = 0;
    uint8_t *b = res_image_ms(h, &sz);
    if (!b || !sz) return false;
    if (base_out) *base_out = b;
    if (size_out) *size_out = sz;
    if (raw_file_out) *raw_file_out = (((uintptr_t)h & 3u) == 1u);
    return true;
}
extern "C" bool tt_res_resolve_module(HMODULE h, uint8_t **base_out, size_t *size_out, bool *raw_file_out)
{
    if (!h) return false;
    size_t sz = 0;
    uint8_t *b = res_image(h, &sz);
    if (!b || !sz) return false;
    if (base_out) *base_out = b;
    if (size_out) *size_out = sz;
    if (raw_file_out) *raw_file_out = (((uintptr_t)h & 3u) == 1u);
    return true;
}
extern "C" bool tt_res_root(HMODULE h, tt_pe_res_ctx *out)
{
    uint8_t *base = nullptr;
    size_t size = 0;
    bool raw_file = false;
    return tt_res_resolve_module(h, &base, &size, &raw_file) && tt_pe_res_root_at(base, size, out, raw_file);
}
constexpr NTSTATUS RES_DATA_NOT_FOUND = TT_RES_DATA_NOT_FOUND, RES_TYPE_NOT_FOUND = TT_RES_TYPE_NOT_FOUND,
    RES_NAME_NOT_FOUND = TT_RES_NAME_NOT_FOUND, RES_LANG_NOT_FOUND = TT_RES_LANG_NOT_FOUND;
static inline NTSTATUS res_locate(const res_ctx *c, LPCWSTR type, LPCWSTR name, WORD lang, ULONG level, bool dir, void **out)
{ return tt_pe_res_locate(c, type, name, lang, level, dir, false, out); }
/* the program's manifest (RT_MANIFEST, CREATEPROCESS_MANIFEST_RESOURCE_ID) for codepage.cpp, or NULL */
const char *tt_main_manifest(size_t *len)
{
    void *r = NULL;
    res_ctx c;
    if (!res_root(NULL, &c) || res_locate(&c, (LPCWSTR)(uintptr_t)24, (LPCWSTR)(uintptr_t)1, 0, 3, false, &r)) return NULL;
    const RES_DATA *d = (const RES_DATA *)r;
    *len = d->Size;
    return (const char *)c.base + d->OffsetToData;
}
static WINAPI __attribute__((noinline, cold)) void trace_findres_fail(HMODULE h, LPCWSTR type, LPCWSTR name, WORD lang, NTSTATUS st, DWORD err, const void *ra)
{
    if (!tt_debug || tt_code_is_titania(ra)) return;
    static unsigned fr_fail_n[64];
    extern bool tt_trace_budget(unsigned *n, const char *what);
    if (!tt_trace_budget(&fr_fail_n[(unsigned)err % 64u], "FindResourceExW failures")) return;
    tt::module_loc loc = h && !((uintptr_t)h & 3) ? tt::locate_module_by_addr(h) : tt::module_loc{};
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(ra, c, sizeof c);
    TT_TRACE("FindResourceExW(%p [%s], type=%#lx name=%#lx lang=%#x) failed: status=%#x err=%u from %s\n",
             h, loc.found ? loc.name : (h ? "?" : "(main)"), (unsigned long)(uintptr_t)type, (unsigned long)(uintptr_t)name,
             (unsigned)lang, (unsigned)st, (unsigned)err, c);
}
/* NLS2-2: check whether a module has a valid "MUI" (#1) RC_CONFIG resource (signature 0xFECDFECD). */
static bool res_has_mui_config(const res_ctx &c, WCHAR *fallback_buf = nullptr, size_t fallback_cap = 0)
{
    static const WCHAR kMui[] = { 'M', 'U', 'I', 0 };
    void *r = NULL;
    if (res_locate(&c, kMui, (LPCWSTR)(uintptr_t)1, 0, 3, false, &r) != 0 || !r) return false;
    RES_DATA ent = {};
    memcpy(&ent, r, sizeof ent);
    /* MuiResHdr_ is 0x84 bytes (dwUltimateFallbackOffset at +0x7C, dwUltimateFallbackLength at +0x80..0x83). */
    if (ent.Size < 0x84u) return false;
    size_t off = ent.OffsetToData;
    if (c.raw_file) {
        if (!res_rva_to_off(c.base, c.size, ent.OffsetToData, ent.Size, &off)) return false;
    } else if (!rva_in(c.size, ent.OffsetToData, ent.Size)) return false;
    const uint8_t *p = c.base + off;
    uint32_t sig = 0;
    if (!tt_peek_u32(p, &sig) || sig != 0xFECDFECDu) return false;
    if (fallback_buf && fallback_cap > 0) {
        fallback_buf[0] = 0;
        uint32_t loff = 0, llen = 0;
        /* Check dwUltimateFallbackOffset (+0x7C) then dwLanguageOffset (+0x74) */
        for (size_t fld : { (size_t)0x7Cu, (size_t)0x74u }) {
            if (fld + 8u <= ent.Size && tt_peek_u32(p + fld, &loff) && tt_peek_u32(p + fld + 4, &llen) &&
                llen >= 4 && loff < ent.Size && llen <= ent.Size - loff) {
                size_t chars = llen / 2;
                if (chars >= fallback_cap) chars = fallback_cap - 1;
                size_t out = 0;
                for (; out < chars; out++) {
                    uint16_t ch = 0;
                    if (!tt_peek_u16(p + loff + out * 2, &ch) || !ch) break;
                    fallback_buf[out] = ch;
                }
                fallback_buf[out] = 0;
                if (out > 0) break;
            }
        }
    }
    return true;
}
extern "C" bool tt_res_mui_config(HMODULE h, WCHAR *fallback_buf, size_t fallback_cap)
{
    res_ctx c;
    return res_root(h, &c) && res_has_mui_config(c, fallback_buf, fallback_cap);
}
extern "C" WINAPI bool tt_alt_res_resolve(HMODULE h, WORD lang_id, HMODULE *out_alt, DWORD *out_err);   /* ntdll_ldr.cpp */
extern "C" WINAPI bool tt_alt_res_find_entry(HMODULE h, const void *res, uint8_t **out_base, size_t *out_size, bool *out_raw);

static WINAPI __attribute__((noinline, cold)) HANDLE find_res_mui_slow(HMODULE h, const res_ctx &c, LPCWSTR type, LPCWSTR name, WORD lang, DWORD *mui_err_out)
{
    if (!res_has_mui_config(c)) return NULL;
    HMODULE real_h = h ? h : peb_image_base();
    HMODULE alt = NULL;
    DWORD mui_err = 0;
    if (tt_alt_res_resolve(real_h, lang, &alt, &mui_err) && alt) {
        res_ctx ac;
        void *r = NULL;
        if (res_root(alt, &ac) && res_locate(&ac, type, name, lang, 3, false, &r) == 0)
            return r;
    } else if (mui_err) {
        *mui_err_out = mui_err;
    }
    return NULL;
}

static WINAPI TT_NOSP HANDLE tt_FindResourceExW(HMODULE h, LPCWSTR type, LPCWSTR name, WORD lang)
{
    void *r = NULL;
    res_ctx c;
    bool have = res_root_ms(h, &c);
    NTSTATUS st = res_locate(have ? &c : NULL, type, name, lang, 3, false, &r);
    if (!st) return r;
    if (have && st != (NTSTATUS)0xC0000005 && st != (NTSTATUS)0xC000000D) {
        DWORD mui_err = 0;
        if (HANDLE mr = find_res_mui_slow(h, c, type, name, lang, &mui_err)) return mr;
        if (mui_err) {
            tt_set_last_error(mui_err);
            return NULL;
        }
    }
    DWORD err;
    switch (st) {
    case (NTSTATUS)0xC0000005: err = 998 /* ERROR_NOACCESS */; break;
    case RES_NAME_NOT_FOUND: err = 1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */; break;
    case RES_LANG_NOT_FOUND: err = 1815 /* ERROR_RESOURCE_LANG_NOT_FOUND */; break;
    case RES_DATA_NOT_FOUND: err = 1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */; break;
    default: err = 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */; break;
    }
    if (__builtin_expect(tt_debug >= 2, 0))
        trace_findres_fail(h, type, name, lang, st, err, __builtin_return_address(0));
    tt_set_last_error(err);
    return NULL;
}
/* LDR_RESOURCE_INFO { Type, Name, Language } (ULONG_PTR, ULONG_PTR, ULONG). A NULL module has no
 * resources here (Wine: STATUS_RESOURCE_DATA_NOT_FOUND). */
struct LDR_RESOURCE_INFO_ { ULONG_PTR Type, Name; ULONG Language; };
static NTSTATUS ldr_find_impl(HMODULE h, LPCWSTR type, LPCWSTR name, WORD lang, ULONG level, bool dir, void **out)
{
    if (!h) return RES_DATA_NOT_FOUND;
    if (level > 3 || (dir && level == 3)) return (NTSTATUS)0xC000000D;
    res_ctx c;
    bool have = res_root(h, &c);
    NTSTATUS st = res_locate(have ? &c : NULL, type, name, lang, level, dir, out);
    if (st && have && level == 3 && !dir && st != (NTSTATUS)0xC0000005 && st != (NTSTATUS)0xC000000D && res_has_mui_config(c)) {
        HMODULE alt = NULL;
        DWORD mui_err = 0;
        if (tt_alt_res_resolve(h, lang, &alt, &mui_err) && alt) {
            res_ctx ac;
            if (res_root(alt, &ac) && res_locate(&ac, type, name, lang, level, dir, out) == 0)
                return 0;
        } else if (mui_err == 15100u) {
            return (NTSTATUS)0xC00B0001u; /* STATUS_MUI_FILE_NOT_FOUND */
        } else if (mui_err == 15105u) {
            return (NTSTATUS)0xC00B0006u; /* STATUS_MUI_FILE_NOT_LOADED */
        }
    }
    return st;
}
static NTSTATUS ldr_find(HMODULE h, const LDR_RESOURCE_INFO_ *info, ULONG level, bool dir, void **out)
{
    NTSTATUS pst = 0;
    if (!out || !tt_probe_write_range(out, sizeof *out, &pst))
        return out ? pst : (NTSTATUS)0xC0000005;
    if (!h) return RES_DATA_NOT_FOUND;
    if (level > 3 || (dir && level == 3)) return (NTSTATUS)0xC000000D;
    LDR_RESOURCE_INFO_ ri{};
    size_t need = level == 1 ? sizeof(ULONG_PTR) : level == 2 ? 2 * sizeof(ULONG_PTR) : sizeof(LDR_RESOURCE_INFO_);
    if (level) {
        if (!info || !tt_probe_read_range(info, need, &pst))
            return info ? pst : (NTSTATUS)0xC0000005;
        if (!tt_peek_copy(&ri, info, need))
            return (NTSTATUS)0xC0000005;
    }
    LPCWSTR type = level ? (LPCWSTR)ri.Type : NULL;
    LPCWSTR name = level > 1 ? (LPCWSTR)ri.Name : NULL;
    WORD lang = level > 2 ? (WORD)ri.Language : 0;
    void *found = NULL;
    NTSTATUS st = ldr_find_impl(h, type, name, lang, level, dir, &found);
    if (!st && !tt_poke_copy(out, &found, sizeof found))
        return (NTSTATUS)0xC0000005;
    return st;
}
static WINAPI NTSTATUS tt_LdrFindResource_U(HMODULE h, const LDR_RESOURCE_INFO_ *info, ULONG level, void **entry)
{
    NTSTATUS st = ldr_find(h, info, level, false, entry);
    if (st && tt_debug) {
        static unsigned ldr_fr_n[64];
        extern bool tt_trace_budget(unsigned *n, const char *what);
        if (tt_trace_budget(&ldr_fr_n[(unsigned)st % 64u], "LdrFindResource_U failures")) {
            tt::module_loc loc = h && !((uintptr_t)h & 3) ? tt::locate_module_by_addr(h) : tt::module_loc{};
            LDR_RESOURCE_INFO_ ri{};
            if (level >= 1 && info) {
                size_t need = level == 1 ? sizeof(ULONG_PTR) : level == 2 ? 2 * sizeof(ULONG_PTR) : sizeof(LDR_RESOURCE_INFO_);
                if (!tt_peek_copy(&ri, info, need)) ri = {};
            }
            ULONG_PTR t = level >= 1 ? ri.Type : 0;
            ULONG_PTR nm = level >= 2 ? ri.Name : 0;
            ULONG lg = level >= 3 ? ri.Language : 0;
            TT_TRACE("LdrFindResource_U(%p [%s], type=%#lx name=%#lx lang=%#x level=%u) -> %#x\n",
                     h, loc.found ? loc.name : "?", (unsigned long)t, (unsigned long)nm, (unsigned)lg, (unsigned)level, (unsigned)st);
        }
    }
    return st;
}
static WINAPI NTSTATUS tt_LdrFindResourceDirectory_U(HMODULE h, const LDR_RESOURCE_INFO_ *info, ULONG level, void **dir) { return ldr_find(h, info, level, true, dir); }
namespace tt_loader {
NTSTATUS ldr_find_resource_dir(HMODULE h, const ULONG_PTR *path, ULONG level, void **out)
{
    if (!out) return (NTSTATUS)0xC0000005;
    LPCWSTR type = level ? (LPCWSTR)path[0] : NULL;
    LPCWSTR name = level > 1 ? (LPCWSTR)path[1] : NULL;
    return ldr_find_impl(h, type, name, 0, level, true, out);
}
NTSTATUS ldr_access_resource(HMODULE h, const void *entry_p, void **ptr, ULONG *size)
{
    const RES_DATA *entry = (const RES_DATA *)entry_p;
    RES_DATA ent = {};
    if (!entry || !tt_peek_copy(&ent, entry, sizeof ent)) return (NTSTATUS)0xC0000005;
    size_t img_size = 0;
    uint8_t *base = h ? res_image(h, &img_size) : NULL;
    if (!base) return RES_DATA_NOT_FOUND;
    bool raw_file = (((uintptr_t)h & 3u) == 1u);
    if ((uintptr_t)entry < (uintptr_t)base || (uintptr_t)entry - (uintptr_t)base >= img_size) {
        uint8_t *ab = nullptr; size_t asz = 0; bool araw = false;
        if (tt_alt_res_find_entry(h, entry, &ab, &asz, &araw)) { base = ab; img_size = asz; raw_file = araw; }
    }
    size_t data_off = ent.OffsetToData;
    if (raw_file) {
        if (!res_rva_to_off(base, img_size, ent.OffsetToData, ent.Size, &data_off)) return RES_DATA_NOT_FOUND;
    } else if (!rva_in(img_size, ent.OffsetToData, ent.Size)) return RES_DATA_NOT_FOUND;
    if (ptr) *ptr = base + data_off;
    if (size) *size = ent.Size;
    return 0;
}
}   // namespace tt_loader
static WINAPI NTSTATUS tt_LdrAccessResource(HMODULE h, const RES_DATA *entry, void **ptr, ULONG *size)
{
    NTSTATUS pst = 0;
    if (!entry || !tt_probe_read_range(entry, sizeof *entry, &pst)) return entry ? pst : (NTSTATUS)0xC0000005;
    if (ptr && !tt_probe_write_range(ptr, sizeof *ptr, &pst)) return pst;
    if (size && !tt_probe_write_range(size, sizeof *size, &pst)) return pst;
    return tt_loader::ldr_access_resource(h, entry, ptr, size);
}
static WINAPI HANDLE tt_FindResourceExA(HMODULE h, LPCSTR type, LPCSTR name, WORD lang)
{
    bool faulted = false, oom = false;
    WCHAR *wn = res_id_w(name, &faulted, &oom);
    if (faulted || oom) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return NULL;
    }
    WCHAR *wt = res_id_w(type, &faulted, &oom);
    if (faulted || oom) {
        res_id_w_free(name, wn);
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return NULL;
    }
    HANDLE r = tt_FindResourceExW(h, wt, wn, lang);
    res_id_w_free(type, wt);
    res_id_w_free(name, wn);
    return r;
}
static WINAPI TT_NOSP HANDLE tt_FindResourceW(HMODULE h, LPCWSTR name, LPCWSTR type) { return tt_FindResourceExW(h, type, name, 0); }
static WINAPI HANDLE tt_FindResourceA(HMODULE h, LPCSTR name, LPCSTR type) { return tt_FindResourceExA(h, type, name, 0); }
static WINAPI TT_NOSP HANDLE tt_LoadResource(HMODULE h, HANDLE res)
{
    size_t size = 0;
    if (!res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }   /* Windows 26100 (oracle p13.res.load_null) */
    uint8_t *base = res_image_ms(h, &size);
    if (!base) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return NULL; }
    RES_DATA ent = {};
    if (!tt_peek_copy(&ent, res, sizeof ent)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return NULL; }
    bool raw_file = (((uintptr_t)h & 3u) == 1u);
    if ((uintptr_t)res < (uintptr_t)base || (uintptr_t)res - (uintptr_t)base >= size) {
        HMODULE real_h = h ? h : peb_image_base();
        uint8_t *ab = nullptr; size_t asz = 0; bool araw = false;
        if (tt_alt_res_find_entry(real_h, res, &ab, &asz, &araw)) { base = ab; size = asz; raw_file = araw; }
    }
    size_t data_off = ent.OffsetToData;
    if (raw_file) {
        if (!res_rva_to_off(base, size, ent.OffsetToData, ent.Size, &data_off)) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return NULL; }
    } else if (!rva_in(size, ent.OffsetToData, ent.Size)) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return NULL; }
    return base + data_off;
}

/* EnumResourceTypes/Names/Languages: string ids are passed as NUL-terminated copies, as on Windows */
typedef BOOL (WINAPI *enum_types_w)(HMODULE, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *enum_names_w)(HMODULE, LPCWSTR, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *enum_langs_w)(HMODULE, LPCWSTR, LPCWSTR, WORD, LONG_PTR);
/* NULL for a string id that does not fit inside the image (the entry is skipped) */
static inline WCHAR *res_id(const res_ctx &c, const RES_ENTRY *e, WCHAR *buf, size_t n)
{ return tt_pe_res_id_copy(c, e, buf, n); }
/* a callback that returns FALSE ends the enumeration: FALSE, ERROR_RESOURCE_ENUM_USER_STOP */
static BOOL enum_user_stop() { tt_set_last_error(15106 /* ERROR_RESOURCE_ENUM_USER_STOP */); return FALSE; }
/* An exception in the callback of Types and Names (not of Languages) ends the enumeration, no handler of the program sees
 * it (all recorded, 26100): FALSE with its code as the last error, an access violation is ERROR_NOACCESS */
template <class F> static BOOL enum_guarded(F run)
{
    struct call { F *run; BOOL r; } c = { &run, FALSE };
    DWORD code = 0;
    if (tt_seh_guard([](void *p) { call *c = (call *)p; c->r = (*c->run)(); }, &c, nullptr, nullptr, &code)) return c.r;
    tt_set_last_error(tt_ntstatus_to_dos_error((NTSTATUS)code));
    return FALSE;
}
static WINAPI BOOL tt_EnumResourceTypesW(HMODULE h, enum_types_w fn, LONG_PTR p)
{
    res_ctx c;
    int n = 0;
    if (!res_root(h, &c) || !fn) { tt_set_last_error(1813); return FALSE; }
    RES_DIR *d = res_dir(c, 0, &n); RES_ENTRY *e = (RES_ENTRY *)(d + 1);   /* res_root checked it */
    return enum_guarded([&]() -> BOOL {
        for (int i = 0; i < n; i++) {
            WCHAR b[256], *id = res_id(c, &e[i], b, 256);
            if (!id) continue;
            if (!tt_code_callable((const void *)fn)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            BOOL cont = FALSE;
            { tt::AppCall app; cont = fn(h, id, p); }
            if (!cont) return enum_user_stop();
        }
        return TRUE;
    });
}
static WINAPI BOOL tt_EnumResourceNamesW(HMODULE h, LPCWSTR type, enum_names_w fn, LONG_PTR p)
{
    res_ctx c;
    int n;
    if (!res_root(h, &c)) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return FALSE; }
    if (!fn) { tt_set_last_error(1813); return FALSE; }
    bool faulted = false;
    RES_ENTRY *t = res_find(c, 0, type, &faulted);
    if (faulted) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    RES_DIR *d = t && (t->OffsetToData & 0x80000000) ? res_dir(c, t->OffsetToData & 0x7FFFFFFF, &n) : NULL;
    if (!d) { tt_set_last_error(1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */); return FALSE; }
    RES_ENTRY *e = (RES_ENTRY *)(d + 1);
    return enum_guarded([&]() -> BOOL {
        for (int i = 0; i < n; i++) {
            WCHAR b[256], *id = res_id(c, &e[i], b, 256);
            if (!id) continue;
            if (!tt_code_callable((const void *)fn)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            BOOL cont = FALSE;
            { tt::AppCall app; cont = fn(h, type, id, p); }
            if (!cont) return enum_user_stop();
        }
        return TRUE;
    });
}
/* ANSI variants pass guest-heap ANSI strings guarded by UnwindUndo so callbacks never see host malloc and SEH unwinds never leak. */
namespace { struct enum_a_ctx { void *fn; LONG_PTR p; bool bad_cb; bool oom; }; }
static char *res_id_a(LPCWSTR id, char **owned)
{
    if (!((uintptr_t)id >> 16)) return (char *)id;
    char *tmp = tt_w2acp(id, -1);
    if (!tmp) return nullptr;
    size_t len = strlen(tmp) + 1u;
    char *s = (char *)tt_heap_alloc(len, false);
    if (s) memcpy(s, tmp, len);
    free(tmp);
    *owned = s;
    return s;
}
static BOOL enum_langs_impl(HMODULE h, LPCWSTR type, LPCWSTR name, bool filter_lang, WORD lang, void *fn, LONG_PTR p, bool ansi)
{
    res_ctx c;
    int n;
    if (!res_root(h, &c)) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return FALSE; }
    if (!fn) { tt_set_last_error(1813); return FALSE; }
    bool faulted = false;
    RES_ENTRY *t = res_find(c, 0, type, &faulted);
    if (faulted) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    RES_ENTRY te = {};
    if (!t || !tt_peek_copy(&te, t, sizeof te)) { tt_set_last_error(t ? 998 : 1813); return FALSE; }
    if (!(te.OffsetToData & 0x80000000) || !res_dir(c, te.OffsetToData & 0x7FFFFFFF, &n)) { tt_set_last_error(1813); return FALSE; }
    RES_ENTRY *ne = res_find(c, te.OffsetToData & 0x7FFFFFFF, name, &faulted);
    if (faulted) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    RES_ENTRY nee = {};
    if (!ne || !tt_peek_copy(&nee, ne, sizeof nee)) { tt_set_last_error(ne ? 998 : 1814); return FALSE; }
    RES_DIR *d = (nee.OffsetToData & 0x80000000) ? res_dir(c, nee.OffsetToData & 0x7FFFFFFF, &n) : NULL;
    if (!d) { tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */); return FALSE; }
    RES_ENTRY *e = (RES_ENTRY *)(d + 1);
    for (int i = 0; i < n; i++) {
        RES_ENTRY ent = {};
        if (!tt_peek_copy(&ent, &e[i], sizeof ent)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        WORD l = (WORD)(ent.Name & 0xFFFF);
        if (filter_lang && l != lang) continue;
        if (!tt_code_callable(fn)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        BOOL cont = FALSE;
        if (ansi) {
            char *a1 = nullptr, *a2 = nullptr;
            char *ta = res_id_a(type, &a1);
            char *na = res_id_a(name, &a2);
            if ((((uintptr_t)type >> 16) && !ta) || (((uintptr_t)name >> 16) && !na)) {
                heap_free_if_nonnull(a2); heap_free_if_nonnull(a1); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
            }
            tt::UnwindUndo u1(a1, heap_free_if_nonnull);
            tt::UnwindUndo u2(a2, heap_free_if_nonnull);
            { tt::AppCall app; cont = ((BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, WORD, LONG_PTR))fn)(h, ta, na, l, p); }
            u2.end(); u1.end();
            heap_free_if_nonnull(a2); heap_free_if_nonnull(a1);
        } else {
            { tt::AppCall app; cont = ((enum_langs_w)fn)(h, type, name, l, p); }
        }
        if (!cont) return enum_user_stop();
    }
    tt_set_last_error(0);   /* Windows 26100 clears LastError here (oracle p13.res.enum_langs), not in Types/Names */
    return TRUE;
}
static WINAPI BOOL tt_EnumResourceLanguagesW(HMODULE h, LPCWSTR type, LPCWSTR name, enum_langs_w fn, LONG_PTR p)
{ return enum_langs_impl(h, type, name, false, 0, (void *)fn, p, false); }
static WINAPI BOOL types_a_thunk(HMODULE h, LPWSTR t, LONG_PTR p)
{
    enum_a_ctx *c = (enum_a_ctx *)p;
    if (!tt_code_callable(c->fn)) { c->bad_cb = true; return FALSE; }
    char *a1 = nullptr;
    char *a = res_id_a(t, &a1);
    if (((uintptr_t)t >> 16) && !a) { c->oom = true; return FALSE; }
    tt::UnwindUndo u1(a1, heap_free_if_nonnull);
    BOOL r = FALSE;
    { tt::AppCall app; r = ((BOOL (WINAPI *)(HMODULE, LPSTR, LONG_PTR))c->fn)(h, a, c->p); }
    u1.end();
    heap_free_if_nonnull(a1);
    return r;
}
static WINAPI BOOL names_a_thunk(HMODULE h, LPCWSTR t, LPWSTR n, LONG_PTR p)
{
    enum_a_ctx *c = (enum_a_ctx *)p;
    if (!tt_code_callable(c->fn)) { c->bad_cb = true; return FALSE; }
    char *a1 = nullptr, *a2 = nullptr;
    char *ta = res_id_a(t, &a1), *na = res_id_a(n, &a2);
    if ((((uintptr_t)t >> 16) && !ta) || (((uintptr_t)n >> 16) && !na)) {
        heap_free_if_nonnull(a2); heap_free_if_nonnull(a1); c->oom = true; return FALSE;
    }
    tt::UnwindUndo u1(a1, heap_free_if_nonnull);
    tt::UnwindUndo u2(a2, heap_free_if_nonnull);
    BOOL r = FALSE;
    { tt::AppCall app; r = ((BOOL (WINAPI *)(HMODULE, LPCSTR, LPSTR, LONG_PTR))c->fn)(h, ta, na, c->p); }
    u2.end(); u1.end();
    heap_free_if_nonnull(a2); heap_free_if_nonnull(a1);
    return r;
}
static WINAPI BOOL tt_EnumResourceTypesA(HMODULE h, void *fn, LONG_PTR p)
{
    enum_a_ctx c = { fn, p, false, false };
    BOOL r = tt_EnumResourceTypesW(h, fn ? types_a_thunk : nullptr, (LONG_PTR)&c);
    if (c.bad_cb) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (c.oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return r;
}
static WINAPI BOOL tt_EnumResourceNamesA(HMODULE h, LPCSTR type, void *fn, LONG_PTR p)
{
    bool faulted = false;
    enum_a_ctx c = { fn, p, false, false }; WCHAR *t = res_id_w(type, &faulted);
    if (faulted) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (((uintptr_t)type >> 16) && !t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL r = FALSE;
    {
        tt::UnwindUndo ut(((uintptr_t)type >> 16) ? (void *)t : nullptr, free_if_nonnull);
        r = tt_EnumResourceNamesW(h, t, fn ? names_a_thunk : nullptr, (LONG_PTR)&c);
        ut.end();
    }
    DWORD e = tt_get_last_error();
    res_id_w_free(type, t);
    tt_set_last_error(e);
    if (c.bad_cb) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (c.oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return r;
}
/* the Ex variants: flags RESOURCE_ENUM_LN (1) / RESOURCE_ENUM_MUI (2) / RESOURCE_ENUM_VALIDATE (8),
 * a language filter (0 = every language); builtin modules have no MUI satellites, so a MUI-only
 * enumeration finds nothing */
static bool res_enum_ln(HMODULE h, DWORD flags)
{
    if (!flags || (flags & 1u)) return true;
    if ((flags & 2u) && h && !((uintptr_t)h & 3u))
        return tt::with_module_by_addr(h, [h](tt_module *m) { return m && m->base == (uint8_t *)h && m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) > 0; });
    return false;
}
static WINAPI BOOL tt_EnumResourceLanguagesExW(HMODULE h, LPCWSTR type, LPCWSTR name, enum_langs_w fn, LONG_PTR p, DWORD flags, WORD lang)
{
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!res_enum_ln(h, flags)) return TRUE;
    bool filter_lang = lang != 0 && !(flags & 1u) && (flags & 2u);
    return enum_langs_impl(h, type, name, filter_lang, lang, (void *)fn, p, false);
}
static WINAPI BOOL tt_EnumResourceLanguagesExA(HMODULE h, LPCSTR type, LPCSTR name, void *fn, LONG_PTR p, DWORD flags, WORD lang)
{
    bool faulted = false;
    WCHAR *t = res_id_w(type, &faulted), *n = res_id_w(name, &faulted);
    if (faulted) { res_id_w_free(type, t); res_id_w_free(name, n); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if ((((uintptr_t)type >> 16) && !t) || (((uintptr_t)name >> 16) && !n)) {
        res_id_w_free(type, t); res_id_w_free(name, n); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    BOOL r = FALSE;
    if (flags & ~0xBu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    } else if (!res_enum_ln(h, flags)) {
        r = TRUE;
    } else {
        tt::UnwindUndo ut(((uintptr_t)type >> 16) ? (void *)t : nullptr, free_if_nonnull);
        tt::UnwindUndo un(((uintptr_t)name >> 16) ? (void *)n : nullptr, free_if_nonnull);
        bool filter_lang = lang != 0 && !(flags & 1u) && (flags & 2u);
        r = enum_langs_impl(h, t, n, filter_lang, lang, fn, p, true);
        un.end(); ut.end();
    }
    DWORD e = tt_get_last_error();
    res_id_w_free(type, t); res_id_w_free(name, n);
    tt_set_last_error(e);
    return r;
}
static WINAPI BOOL tt_EnumResourceLanguagesA(HMODULE h, LPCSTR type, LPCSTR name, void *fn, LONG_PTR p)
{ return tt_EnumResourceLanguagesExA(h, type, name, fn, p, 0, 0); }
static WINAPI PVOID tt_LockResource(HANDLE h) { return h; }
static WINAPI TT_NOSP DWORD tt_SizeofResource(HMODULE h, HANDLE res)
{
    if (!res) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* Windows 26100 (oracle p13.res.size_null) */
    size_t img_size = 0;
    uint8_t *base = res_image_ms(h, &img_size);
    if (!base) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return 0; }
    RES_DATA ent = {};
    if (!tt_peek_copy(&ent, res, sizeof ent)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    bool raw_file = (((uintptr_t)h & 3u) == 1u);
    if ((uintptr_t)res < (uintptr_t)base || (uintptr_t)res - (uintptr_t)base >= img_size) {
        HMODULE real_h = h ? h : peb_image_base();
        uint8_t *ab = nullptr; size_t asz = 0; bool araw = false;
        if (tt_alt_res_find_entry(real_h, res, &ab, &asz, &araw)) { base = ab; img_size = asz; raw_file = araw; }
    }
    if (raw_file) {
        if (!res_rva_to_off(base, img_size, ent.OffsetToData, ent.Size, nullptr)) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return 0; }
    } else if (!rva_in(img_size, ent.OffsetToData, ent.Size)) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return 0; }
    return ent.Size;
}
static WINAPI BOOL tt_FreeResource(HANDLE h)
{
    /* Win32 FreeResource is a legacy no-op returning 0 (FALSE) on success; validate handle readability cleanly. */
    if (!h || !tt_mem_readable(h, 1)) return FALSE;
    return FALSE;
}

#ifdef __x86_64__
#define GPA_EXPORT { "GetProcAddress", (void *)tt_gpa_entry64 }   /* the wine-name test in front (seh_asm.S) */
#else
#define GPA_EXPORT { "GetProcAddress", (void *)tt_gpa_entry32 }   /* the wine-name test in front (seh_asm.S) */
#endif
#ifdef __x86_64__
/* Gate TT_NT_BRIDGE for loader exports that may invoke guest code directly (kernelbase hooks, DllMain,
 * TLS/DLL notifications) when their ntdll target is NOT hooked: only switch to tt_ntb_stack when pred()
 * confirms the call will route through tt_hooked_nt (which switches %rsp back to the guest stack). */
__asm__(".pushsection .text\n\t.globl tt_ldr_ntb_gate\n\t.hidden tt_ldr_ntb_gate\n\t"
        ".type tt_ldr_ntb_gate, @function\ntt_ldr_ntb_gate:\n\t.cfi_startproc\n\t"
        "subq $0x48, %rsp\n\t.cfi_adjust_cfa_offset 0x48\n\t"
        "movq %rax, 0x20(%rsp)\n\tmovq %rcx, 0x28(%rsp)\n\tmovq %rdx, 0x30(%rsp)\n\t"
        "movq %r8, 0x38(%rsp)\n\tmovq %r9, 0x40(%rsp)\n\t"
        "call *%r10\n\tmovzbl %al, %r10d\n\t"
        "movq 0x40(%rsp), %r9\n\tmovq 0x38(%rsp), %r8\n\tmovq 0x30(%rsp), %rdx\n\t"
        "movq 0x28(%rsp), %rcx\n\tmovq 0x20(%rsp), %rax\n\t"
        "addq $0x48, %rsp\n\t.cfi_adjust_cfa_offset -0x48\n\t"
        "testl %r10d, %r10d\n\tjnz tt_ntb_bridge\n\tjmp *%rax\n\t"
        ".cfi_endproc\n\t.size tt_ldr_ntb_gate, .-tt_ldr_ntb_gate\n\t.popsection");
#define TT_NT_BRIDGE_IF(n, pred)                                                                                 \
    extern "C" void *const tt_ntb_##n##_impl = (void *)tt_##n;                                                   \
    extern "C" void *const tt_ntb_##n##_pred = (void *)pred;                                                     \
    extern "C" void tt_ntb_##n(void);                                                                            \
    __asm__(".pushsection .text\n\t.globl tt_ntb_" #n "\n\t.type tt_ntb_" #n ", @function\ntt_ntb_" #n ":\n\t"   \
            ".cfi_startproc\n\tcmpb $0, tt_ntdll_patched(%rip)\n\tjne 1f\n\tjmp *tt_ntb_" #n "_impl(%rip)\n"     \
            "1:\tmovq tt_ntb_" #n "_impl(%rip), %rax\n\tmovq tt_ntb_" #n "_pred(%rip), %r10\n\t"                 \
            "jmp tt_ldr_ntb_gate\n\t.cfi_endproc\n\t.size tt_ntb_" #n ", .-tt_ntb_" #n "\n\t.popsection");
static WINAPI bool ntb_need_LoadLibraryA(LPCSTR name)
{
    static void *s_llea = nullptr, *s_llew = nullptr, *s_lld = nullptr;
    return name && !tt_kb_hooked(&s_llea, "LoadLibraryExA") && !tt_kb_hooked(&s_llew, "LoadLibraryExW") &&
           tt_ntdll_hooked(&s_lld, "LdrLoadDll") != nullptr;
}
static WINAPI bool ntb_need_LoadLibraryW(LPCWSTR name)
{
    static void *s_llew = nullptr, *s_lld = nullptr;
    return name && !tt_kb_hooked(&s_llew, "LoadLibraryExW") && tt_ntdll_hooked(&s_lld, "LdrLoadDll") != nullptr;
}
static WINAPI bool ntb_need_LoadLibraryExA(LPCSTR name, HANDLE f, DWORD flags)
{
    static void *s_llew = nullptr, *s_lld = nullptr;
    return name && !f && !(flags & 0xFFFF0066u) && !tt_kb_hooked(&s_llew, "LoadLibraryExW") &&
           tt_ntdll_hooked(&s_lld, "LdrLoadDll") != nullptr;
}
static WINAPI bool ntb_need_LoadLibraryExW(LPCWSTR name, HANDLE f, DWORD flags)
{
    static void *s_lld = nullptr;
    return name && !f && !(flags & 0xFFFF0066u) && tt_ntdll_hooked(&s_lld, "LdrLoadDll") != nullptr;
}
static WINAPI bool ntb_need_FreeLibrary(HMODULE h)
{
    static void *s_lud = nullptr;
    return !((uintptr_t)h & 3) && tt_ntdll_hooked(&s_lud, "LdrUnloadDll") != nullptr;
}
static WINAPI bool ntb_need_GetModuleHandleA(LPCSTR name)
{
    static void *s_gmhw = nullptr, *s_ldh = nullptr, *s_ldhe = nullptr;
    return name && !tt_kb_hooked(&s_gmhw, "GetModuleHandleW") &&
           (tt_ntdll_hooked(&s_ldh, "LdrGetDllHandle") || tt_ntdll_hooked(&s_ldhe, "LdrGetDllHandleEx"));
}
static WINAPI bool ntb_need_GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE *out)
{
    (void)out;
    static void *s_gmhexw = nullptr, *s_ldhe = nullptr, *s_pcfh = nullptr;
    if (tt_kb_hooked(&s_gmhexw, "GetModuleHandleExW") || !name) return false;
    return (flags & 4) ? tt_ntdll_hooked(&s_pcfh, "RtlPcToFileHeader") != nullptr
                       : tt_ntdll_hooked(&s_ldhe, "LdrGetDllHandleEx") != nullptr;
}
#else
#define TT_NT_BRIDGE_IF(n, pred)
#endif
TT_NT_BRIDGE_IF(LoadLibraryA, ntb_need_LoadLibraryA)
TT_NT_BRIDGE_IF(LoadLibraryW, ntb_need_LoadLibraryW)
TT_NT_BRIDGE_IF(LoadLibraryExA, ntb_need_LoadLibraryExA)
TT_NT_BRIDGE_IF(LoadLibraryExW, ntb_need_LoadLibraryExW)
TT_NT_BRIDGE_IF(FreeLibrary, ntb_need_FreeLibrary)
TT_NT_BRIDGE_IF(GetModuleHandleA, ntb_need_GetModuleHandleA)
TT_NT_BRIDGE(GetModuleHandleW)
TT_NT_BRIDGE_IF(GetModuleHandleExA, ntb_need_GetModuleHandleExA)
TT_NT_BRIDGE(GetModuleHandleExW)
TT_NT_BRIDGE(QueryFullProcessImageNameA)
TT_NT_BRIDGE(QueryFullProcessImageNameW)
TT_EXPORTS("kernel32", loader, TT_XNT(LoadLibraryA), TT_XNT(LoadLibraryW), TT_XNT(LoadLibraryExA), TT_XNT(LoadLibraryExW), TT_XNT(FreeLibrary),
    TT_X(ResolveDelayLoadedAPI), TT_X(DelayLoadFailureHook), TT_XNT(GetModuleHandleA), TT_XNT(GetModuleHandleW), TT_XNT(GetModuleHandleExA),
    TT_XNT(GetModuleHandleExW), GPA_EXPORT, TT_X(GetModuleFileNameA), TT_X(GetModuleFileNameW), TT_XNT(QueryFullProcessImageNameA),
    TT_XNT(QueryFullProcessImageNameW), TT_X(DisableThreadLibraryCalls), TT_X(RtlPcToFileHeader), TT_X(FindResourceA),
    TT_X(FindResourceW), TT_X(FindResourceExA), TT_X(FindResourceExW), TT_X(LoadResource), TT_X(LockResource), TT_X(EnumResourceTypesW), TT_X(EnumResourceTypesA),
    TT_X(EnumResourceNamesW), TT_X(EnumResourceNamesA), TT_X(EnumResourceLanguagesW), TT_X(EnumResourceLanguagesA), TT_X(EnumResourceLanguagesExW),
    TT_X(EnumResourceLanguagesExA), TT_X(SizeofResource), TT_X(FreeResource))
TT_EXPORTS("ntdll", loader_ntdll, TT_X(LdrUnloadDll), TT_X(LdrFindResource_U), TT_X(LdrFindResourceDirectory_U), TT_X(LdrAccessResource),
    TT_X(LdrRegisterDllNotification), TT_X(LdrUnregisterDllNotification), { "LdrResolveDelayLoadedAPI", (void *)tt_ResolveDelayLoadedAPI },
    TT_X(RtlImageNtHeader), TT_X(RtlImageNtHeaderEx), TT_X(RtlGetUnloadEventTrace), TT_X(RtlGetUnloadEventTraceEx))
TT_EXPORTS("shlwapi", shlwapi_delayload, TT_X(DelayLoadFailureHook))
