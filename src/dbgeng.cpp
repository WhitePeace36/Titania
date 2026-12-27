/*
 * dbgeng.dll: Windows Debugger Engine COM API.
 *
 * Exports:
 *   DebugCreate, DebugCreateEx, DebugConnect, DebugExtensionInitialize
 *
 * Implements a shared COM object exposing:
 *   IDebugClient .. IDebugClient7
 *   IDebugDataSpaces
 *   IDebugSymbols .. IDebugSymbols3
 *   IDebugControl .. IDebugControl4
 *   IDebugAdvanced .. IDebugAdvanced3
 *   IDebugSystemObjects
 *
 * Backed by live process/module/PE/version/memory inspection via Win32 kernel32/psapi/version/dbghelp.
 */
#include "titania.h"
#include "fingerprint.h"
#include "com.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstring>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <vector>

extern BOOL tt_vm_read(HANDLE p, const void *addr, void *buf, SIZE_T n, SIZE_T *done, bool probe_buf); /* kernel32_ext.cpp */
extern DWORD tt_vm_query_other(pid_t pid, uintptr_t a, tt_vm_mbi *v);                                   /* kernel32_ext.cpp */
extern NTSTATUS tt_vm_target_nt_any(HANDLE p, DWORD need, pid_t *pid);                                  /* kernel32_vm.cpp */
#ifdef __x86_64__
extern bool tt_k32_wow64_host_mod_at(HANDLE p, pid_t pid, const void *addr,
                                     uintptr_t *base_out, SIZE_T *size_out,
                                     WCHAR *wpath_out, size_t wpath_cap,
                                     void *mbi_out);                                                    /* kernel32_ext.cpp */
#endif

namespace dbgeng_com {

constexpr HRESULT E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
constexpr DWORD ERROR_PARTIAL_COPY_ = 299;
static inline HRESULT hr_from_win32(DWORD e) { return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : S_OK; }
static inline bool hr_failed(HRESULT hr) { return hr < 0; }

struct IID_ {
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
};
static_assert(sizeof(IID_) == 16, "IID size");

static inline bool iid_eq(const IID_ *a, const IID_ &b)
{
    return a && tt_mem_readable(a, sizeof *a) && memcmp(a, &b, sizeof b) == 0;
}

constexpr IID_ IID_IUnknown_            = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
constexpr IID_ IID_IDebugClient_        = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
constexpr IID_ IID_IDebugClient2_       = { 0xedbed635, 0x372e, 0x4dab, { 0xbb,0xfe,0xed,0x0d,0x2f,0x63,0xbe,0x81 } };
constexpr IID_ IID_IDebugClient3_       = { 0xdd492d7f, 0x71b8, 0x4ad6, { 0xa8,0xdc,0x1c,0x88,0x74,0x79,0xff,0x91 } };
constexpr IID_ IID_IDebugClient4_       = { 0xca83c3de, 0x5089, 0x4cf8, { 0x93,0xc8,0xd8,0x92,0x38,0x7f,0x2a,0x5e } };
constexpr IID_ IID_IDebugClient5_       = { 0xe3acb9d7, 0x7ec2, 0x4f0c, { 0xa0,0xda,0xe8,0x1e,0x0c,0xbb,0xe6,0x28 } };
constexpr IID_ IID_IDebugClient6_       = { 0xfd28b4c5, 0xc498, 0x4686, { 0xa2,0x8e,0x62,0xca,0xd2,0x15,0x4e,0xb3 } };
constexpr IID_ IID_IDebugClient7_       = { 0x13586be3, 0x542e, 0x481e, { 0xb1,0xf2,0x84,0x97,0xba,0x74,0xf9,0xa9 } };
constexpr IID_ IID_IDebugDataSpaces_    = { 0x88f7dfab, 0x3ea7, 0x4c3a, { 0xae,0xfb,0xc4,0xe8,0x10,0x61,0x73,0xaa } };
constexpr IID_ IID_IDebugSymbols_       = { 0x8c31e98c, 0x983a, 0x48a5, { 0x90,0x16,0x6f,0xe5,0xd6,0x67,0xa9,0x50 } };
constexpr IID_ IID_IDebugSymbols2_      = { 0x3a707211, 0xafdd, 0x4495, { 0xad,0x4f,0x56,0xfe,0xcd,0xf8,0x16,0x3f } };
constexpr IID_ IID_IDebugSymbols3_      = { 0xf02fbecc, 0x50ac, 0x4f36, { 0x9a,0xd9,0xc9,0x75,0xe8,0xf3,0x2f,0xf8 } };
constexpr IID_ IID_IDebugControl_       = { 0x5182e668, 0x105e, 0x416e, { 0xad,0x92,0x24,0xef,0x80,0x04,0x24,0xba } };
constexpr IID_ IID_IDebugControl2_      = { 0xd4366723, 0x44df, 0x4bed, { 0x8c,0x7e,0x4c,0x05,0x42,0x4f,0x45,0x88 } };
constexpr IID_ IID_IDebugControl3_      = { 0x7df74a86, 0xb03f, 0x407f, { 0x90,0xab,0xa2,0x0d,0xad,0xce,0xad,0x08 } };
constexpr IID_ IID_IDebugControl4_      = { 0x94e60ce9, 0x9b41, 0x4b19, { 0x9f,0xc0,0x6d,0x9e,0xb3,0x52,0x72,0xb3 } };
constexpr IID_ IID_IDebugAdvanced_      = { 0xf2df5f53, 0x071f, 0x47bd, { 0x9d,0xe6,0x57,0x34,0xc3,0xfe,0xd6,0x89 } };
constexpr IID_ IID_IDebugAdvanced2_     = { 0x716d14c9, 0x119b, 0x4ba5, { 0xaf,0x1f,0x08,0x90,0xe6,0x72,0x41,0x6a } };
constexpr IID_ IID_IDebugAdvanced3_     = { 0xcba4abb4, 0x84c4, 0x444d, { 0x87,0xca,0xa0,0x4e,0x13,0x28,0x67,0x39 } };
constexpr IID_ IID_IDebugSystemObjects_ = { 0x6b86fe2c, 0x2c4f, 0x4f0c, { 0x9d,0xa2,0x17,0x43,0x11,0xac,0xc3,0x27 } };

/* App-supplied COM callback interfaces (must not be in an anonymous namespace) */
struct IUnknown_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const IID_ *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
};
struct IUnknown_Obj { const IUnknown_Vtbl *lpVtbl; };

struct DEBUG_MODULE_PARAMETERS_ {
    alignas(8) uint64_t Base;
    ULONG Size;
    ULONG TimeDateStamp;
    ULONG Checksum;
    ULONG Flags;
    ULONG SymbolType;
    ULONG ImageNameSize;
    ULONG ModuleNameSize;
    ULONG LoadedImageNameSize;
    ULONG SymbolFileNameSize;
    ULONG MappedImageNameSize;
    alignas(8) uint64_t Reserved[2];
};
static_assert(sizeof(DEBUG_MODULE_PARAMETERS_) == 64, "DEBUG_MODULE_PARAMETERS size");

struct ModuleInfo {
    uint64_t base = 0;
    ULONG size = 0;
    ULONG timestamp = 0;
    ULONG checksum = 0;
    WORD machine = 0;
    std::string image_path;
    std::string module_name;
};

struct IfaceStub { const void *const *vtbl; };

struct CbHolder {
    IUnknown_Obj *ptr;
    uint32_t refs;
};

struct DebugClientObj {
    IfaceStub client_iface;
    IfaceStub dataspaces_iface;
    IfaceStub symbols_iface;
    IfaceStub control_iface;
    IfaceStub advanced_iface;
    IfaceStub sysobj_iface;

    LONG ref = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    ~DebugClientObj() { pthread_mutex_destroy(&lock); }

    /* Attached target state */
    HANDLE proc_handle = nullptr;
    DWORD proc_id = 0;
    DWORD attach_flags = 0;
    bool attached = false;
    bool self_target = false;
    bool event_waited = false;
    bool target_64bit = (sizeof(void *) == 8);
    ULONG exec_status = 7; /* DEBUG_STATUS_NO_DEBUGGEE */

    /* Options */
    ULONG engine_options = 0;
    ULONG process_options = 0;
    ULONG symbol_options = 0;
    ULONG output_mask = 0x3FF;
    ULONG output_width = 80;
    ULONG code_level = 1; /* DEBUG_LEVEL_ASSEMBLY */
    ULONG radix = 16;
    std::string output_prefix;
    std::string sym_path;
    std::string img_path;
    std::string src_path;

    /* Callbacks (refcounted holders prevent Set* Release racing Get* AddRef off-lock) */
    CbHolder *input_cb = nullptr;
    CbHolder *output_cb = nullptr;
    CbHolder *output_cb_w = nullptr;
    CbHolder *event_cb = nullptr;
    CbHolder *event_cb_w = nullptr;

    /* Cached loaded modules of attached target */
    std::vector<ModuleInfo> modules;
};

static inline DebugClientObj *from_client(void *p)     { return (DebugClientObj *)((char *)p - offsetof(DebugClientObj, client_iface)); }
static inline DebugClientObj *from_dataspaces(void *p) { return (DebugClientObj *)((char *)p - offsetof(DebugClientObj, dataspaces_iface)); }
static inline DebugClientObj *from_symbols(void *p)    { return (DebugClientObj *)((char *)p - offsetof(DebugClientObj, symbols_iface)); }
static inline DebugClientObj *from_control(void *p)    { return (DebugClientObj *)((char *)p - offsetof(DebugClientObj, control_iface)); }
static inline DebugClientObj *from_advanced(void *p)   { return (DebugClientObj *)((char *)p - offsetof(DebugClientObj, advanced_iface)); }
static inline DebugClientObj *from_sysobj(void *p)     { return (DebugClientObj *)((char *)p - offsetof(DebugClientObj, sysobj_iface)); }

static void com_release(IUnknown_Obj *&p)
{
    if (p) {
        IUnknown_Obj *t = p;
        p = nullptr;
        if (tt_probe_com_iface(t, 3, true)) {
            tt::AppCall app;
            t->lpVtbl->Release(t);
        }
    }
}
static void com_addref(IUnknown_Obj *p)
{
    if (p && tt_probe_com_iface(p, 3, true)) {
        tt::AppCall app;
        p->lpVtbl->AddRef(p);
    }
}
static void cb_holder_release(CbHolder *&h)
{
    CbHolder *t = h;
    h = nullptr;
    if (t && __atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        IUnknown_Obj *p = t->ptr;
        delete t;
        com_release(p);
    }
}
static void cb_holder_undo(void *p) { CbHolder *h = (CbHolder *)p; cb_holder_release(h); }

/* ABI-exact E_NOTIMPL thunks for i386 (__stdcall stack cleanup) and x64 (ms_abi) */
static WINAPI HRESULT ni_1(DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_2(DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_3(DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_4(DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_5(DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_6(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_7(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_8(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_9(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_10(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_11(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static WINAPI HRESULT ni_12(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) { return E_NOTIMPL; }
static CDECL HRESULT ni_va(void *, ...) { return E_NOTIMPL; }

static void close_target_locked(DebugClientObj *o)
{
    if (o->proc_handle && !o->self_target) {
        typedef BOOL (WINAPI *close_t)(HANDLE);
        auto fn = (close_t)tt_builtin_lookup("kernel32", "CloseHandle");
        if (fn) fn(o->proc_handle);
    }
    o->proc_handle = nullptr;
    o->proc_id = 0;
    o->attach_flags = 0;
    o->attached = false;
    o->self_target = false;
    o->event_waited = false;
    o->exec_status = 7; /* DEBUG_STATUS_NO_DEBUGGEE */
    o->modules.clear();
}

struct TargetHandle {
    HANDLE h = nullptr;
    bool owns = false;
    bool target_64bit = false;
    ~TargetHandle() {
        if (owns && h) tt_handle_close(h);
    }
};

static HRESULT snap_target(DebugClientObj *o, TargetHandle &th)
{
    tt::ScopedLock l(o->lock);
    if (!o->attached) return E_UNEXPECTED_;
    th.target_64bit = o->target_64bit;
    if (o->self_target) {
        th.h = (HANDLE)(LONG_PTR)-1;
        th.owns = false;
        return S_OK;
    }
    if (!o->proc_handle) return E_FAIL;
    HANDLE self = (HANDLE)(LONG_PTR)-1;
    HANDLE dup = nullptr;
    if (!tt_duplicate_handle_internal(self, o->proc_handle, self, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */) || !dup)
        return hr_from_win32(tt_get_last_error());
    th.h = dup;
    th.owns = true;
    return S_OK;
}

static bool read_target_mem_h(HANDLE h, uint64_t addr, void *buf, size_t len, size_t *got_out, bool probe_buf = false)
{
    if (got_out) *got_out = 0;
    if (!len) return true;
    if (!h || addr > (uint64_t)(uintptr_t)-1) return false;
    SIZE_T rd = 0;
    if (!tt_vm_read(h, (const void *)(uintptr_t)addr, buf, (SIZE_T)len, &rd, probe_buf)) return false;
    if (got_out) *got_out = (size_t)rd;
    return true;
}

static bool read_target_mem(const DebugClientObj *o, uint64_t addr, void *buf, size_t len, size_t *got_out)
{
    if (got_out) *got_out = 0;
    if (!o->attached || !len) return !len;
    HANDLE h = o->self_target ? (HANDLE)(LONG_PTR)-1 : o->proc_handle;
    return read_target_mem_h(h, addr, buf, len, got_out);
}

static std::string strip_mod_name(const std::string &path)
{
    size_t slash = path.find_last_of("\\/");
    std::string base = (slash == std::string::npos) ? path : path.substr(slash + 1);
    size_t dot = base.find_last_of('.');
    if (dot != std::string::npos) base.resize(dot);
    return base;
}

static bool ieq_str(const std::string &a, const char *b)
{
    if (!b) return false;
    size_t bl = strlen(b);
    if (a.size() != bl) return false;
    for (size_t i = 0; i < bl; i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

static void parse_pe_meta(const DebugClientObj *o, ModuleInfo &mi)
{
    BYTE dos[0x40];
    size_t got = 0;
    if (!read_target_mem(o, mi.base, dos, sizeof dos, &got) || got < sizeof dos) return;
    if (dos[0] != 'M' || dos[1] != 'Z') return;
    DWORD lfanew = 0;
    memcpy(&lfanew, dos + 0x3C, 4);
    if (lfanew < 0x40 || mi.base > UINT64_MAX - lfanew) return;
    BYTE nt[24 + 68];
    got = 0;
    if (!read_target_mem(o, mi.base + lfanew, nt, sizeof nt, &got) || got < 24) return;
    if (memcmp(nt, "PE\0\0", 4) != 0) return;
    memcpy(&mi.machine, nt + 4, 2);
    memcpy(&mi.timestamp, nt + 8, 4);
    WORD opt_sz = 0;
    memcpy(&opt_sz, nt + 20, 2);
    if (opt_sz >= 68 && got >= 24 + 68) {
        ULONG img_sz = 0, csum = 0;
        memcpy(&img_sz, nt + 24 + 56, 4);
        memcpy(&csum, nt + 24 + 64, 4);
        if (img_sz) mi.size = img_sz;
        mi.checksum = csum;
    }
}

static void refresh_modules_locked(DebugClientObj *o)
{
    o->modules.clear();
    if (!o->attached || !o->proc_handle) return;
    typedef BOOL (WINAPI *enum_t)(HANDLE, HANDLE *, DWORD, DWORD *);
    typedef DWORD (WINAPI *fname_t)(HANDLE, HANDLE, char *, DWORD);
    struct MODINFO_ { void *lpBaseOfDll; DWORD SizeOfImage; void *EntryPoint; };
    typedef BOOL (WINAPI *minfo_t)(HANDLE, HANDLE, MODINFO_ *, DWORD);
    auto penum = (enum_t)tt_builtin_lookup("psapi", "EnumProcessModules");
    auto pfname = (fname_t)tt_builtin_lookup("psapi", "GetModuleFileNameExA");
    auto pminfo = (minfo_t)tt_builtin_lookup("psapi", "GetModuleInformation");
    if (!penum) return;
    DWORD needed = 0;
    std::vector<HANDLE> mods(128);
    if (!penum(o->proc_handle, mods.data(), (DWORD)(mods.size() * sizeof(HANDLE)), &needed)) return;
    for (int i = 0; i < 8 && needed > mods.size() * sizeof(HANDLE); i++) {   /* (more may be loaded meanwhile) */
        size_t count = needed / sizeof(HANDLE);
        if (count > 8192) count = 8192;
        if (count == mods.size()) break;
        mods.resize(count);
        if (!penum(o->proc_handle, mods.data(), (DWORD)(mods.size() * sizeof(HANDLE)), &needed)) return;
    }
    size_t count = std::min<size_t>(mods.size(), needed / sizeof(HANDLE));
    for (size_t i = 0; i < count; i++) {
        ModuleInfo mi{};
        mi.base = (uint64_t)(uintptr_t)mods[i];
        if (pminfo) {
            MODINFO_ info{};
            if (pminfo(o->proc_handle, mods[i], &info, sizeof info)) {
                mi.base = (uint64_t)(uintptr_t)info.lpBaseOfDll;
                mi.size = info.SizeOfImage;
            }
        }
        char path[1024] = {};
        if (pfname && pfname(o->proc_handle, mods[i], path, sizeof path))
            mi.image_path = path;
        mi.module_name = strip_mod_name(mi.image_path);
        parse_pe_meta(o, mi);
        o->modules.push_back(std::move(mi));
    }
    if (!o->modules.empty() && o->modules[0].machine)
        o->target_64bit = (o->modules[0].machine == 0x8664 || o->modules[0].machine == 0xAA64);
}

static HRESULT copy_ansi_out(const std::string &s, char *buf, ULONG buf_sz, ULONG *needed)
{
    ULONG need = (ULONG)(s.size() + 1);
    if (needed) {
        if (!tt_mem_writable(needed, sizeof *needed) || !tt_poke_copy(needed, &need, sizeof need)) return E_INVALIDARG;
    }
    if (!buf) return (buf_sz && buf_sz < need) ? S_FALSE : S_OK;
    if (!buf_sz) return E_INVALIDARG;
    if (!tt_mem_writable(buf, buf_sz)) return E_INVALIDARG;
    if (buf_sz < need) {
        if (buf_sz > 1 && !tt_poke_copy(buf, s.c_str(), buf_sz - 1)) return E_INVALIDARG;
        char nul = 0;
        if (!tt_poke_copy(buf + buf_sz - 1, &nul, 1)) return E_INVALIDARG;
        return S_FALSE;
    }
    if (!tt_poke_copy(buf, s.c_str(), need)) return E_INVALIDARG;
    return S_OK;
}

static HRESULT copy_wide_out(const std::string &s, WCHAR *buf, ULONG buf_chars, ULONG *needed)
{
    WCHAR *w = tt_u2w(s.c_str(), -1);
    if (!w) return E_OUTOFMEMORY;
    size_t wlen = 0;
    while (w[wlen]) wlen++;
    ULONG need = (ULONG)(wlen + 1);
    if (needed) {
        if (!tt_mem_writable(needed, sizeof *needed) || !tt_poke_copy(needed, &need, sizeof need)) { free(w); return E_INVALIDARG; }
    }
    if (!buf) { free(w); return (buf_chars && buf_chars < need) ? S_FALSE : S_OK; }
    if (!buf_chars) { free(w); return E_INVALIDARG; }
    if (buf_chars > ((~(size_t)0) / 2) || !tt_mem_writable(buf, (size_t)buf_chars * 2)) { free(w); return E_INVALIDARG; }
    if (buf_chars < need) {
        if (buf_chars > 1 && !tt_poke_copy(buf, w, ((size_t)buf_chars - 1) * 2)) { free(w); return E_INVALIDARG; }
        WCHAR nul = 0;
        if (!tt_poke_copy(buf + buf_chars - 1, &nul, sizeof nul)) { free(w); return E_INVALIDARG; }
        free(w);
        return S_FALSE;
    }
    bool ok = tt_poke_copy(buf, w, (size_t)need * 2);
    free(w);
    return ok ? S_OK : E_INVALIDARG;
}

/* ---- shared IUnknown ---- */
static HRESULT obj_qi(DebugClientObj *o, const IID_ *riid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof *riid)) return E_INVALIDARG;
    if (iid_eq(riid, IID_IUnknown_) || iid_eq(riid, IID_IDebugClient_) ||
        iid_eq(riid, IID_IDebugClient2_) || iid_eq(riid, IID_IDebugClient3_) ||
        iid_eq(riid, IID_IDebugClient4_) || iid_eq(riid, IID_IDebugClient5_) ||
        iid_eq(riid, IID_IDebugClient6_) || iid_eq(riid, IID_IDebugClient7_)) {
        *out = &o->client_iface;
    } else if (iid_eq(riid, IID_IDebugDataSpaces_)) {
        *out = &o->dataspaces_iface;
    } else if (iid_eq(riid, IID_IDebugSymbols_) || iid_eq(riid, IID_IDebugSymbols2_) || iid_eq(riid, IID_IDebugSymbols3_)) {
        *out = &o->symbols_iface;
    } else if (iid_eq(riid, IID_IDebugControl_) || iid_eq(riid, IID_IDebugControl2_) ||
               iid_eq(riid, IID_IDebugControl3_) || iid_eq(riid, IID_IDebugControl4_)) {
        *out = &o->control_iface;
    } else if (iid_eq(riid, IID_IDebugAdvanced_) || iid_eq(riid, IID_IDebugAdvanced2_) || iid_eq(riid, IID_IDebugAdvanced3_)) {
        *out = &o->advanced_iface;
    } else if (iid_eq(riid, IID_IDebugSystemObjects_)) {
        *out = &o->sysobj_iface;
    } else {
        return E_NOINTERFACE;
    }
    __atomic_add_fetch(&o->ref, 1, __ATOMIC_RELAXED);
    return S_OK;
}

static ULONG obj_addref(DebugClientObj *o)
{
    return (ULONG)__atomic_add_fetch(&o->ref, 1, __ATOMIC_RELAXED);
}

static ULONG obj_release(DebugClientObj *o)
{
    LONG r = __atomic_sub_fetch(&o->ref, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        {
            tt::ScopedLock l(o->lock);
            close_target_locked(o);
        }
        CbHolder *cbs[5] = { o->input_cb, o->output_cb, o->output_cb_w, o->event_cb, o->event_cb_w };
        o->input_cb = o->output_cb = o->output_cb_w = o->event_cb = o->event_cb_w = nullptr;
        delete o;
        tt::UnwindUndo u4(cbs[4], cb_holder_undo);
        tt::UnwindUndo u3(cbs[3], cb_holder_undo);
        tt::UnwindUndo u2(cbs[2], cb_holder_undo);
        tt::UnwindUndo u1(cbs[1], cb_holder_undo);
        tt::UnwindUndo u0(cbs[0], cb_holder_undo);
        u0.end(); cb_holder_release(cbs[0]);
        u1.end(); cb_holder_release(cbs[1]);
        u2.end(); cb_holder_release(cbs[2]);
        u3.end(); cb_holder_release(cbs[3]);
        u4.end(); cb_holder_release(cbs[4]);
    }
    return (ULONG)r;
}

/* Forward declaration for CreateClient */
static DebugClientObj *new_debug_client();

/* ---- IDebugClient7 methods ---- */
static WINAPI HRESULT dc_QI(void *s, const IID_ *riid, void **out) { return obj_qi(from_client(s), riid, out); }
static WINAPI ULONG   dc_AddRef(void *s) { return obj_addref(from_client(s)); }
static WINAPI ULONG   dc_Release(void *s) { return obj_release(from_client(s)); }

static WINAPI HRESULT dc_GetRunningProcessSystemIds(void *s, uint64_t server, ULONG *ids, ULONG count, ULONG *actual)
{
    (void)s;
    if (server != 0) return E_NOTIMPL;
    size_t id_bytes = 0;
    if (ids && count && (!tt::checked_mul((size_t)count, sizeof(ULONG), &id_bytes) || !tt_mem_writable(ids, id_bytes)))
        return E_INVALIDARG;
    if (actual && !tt_mem_writable(actual, sizeof *actual)) return E_INVALIDARG;
    typedef BOOL (WINAPI *enum_p_t)(DWORD *, DWORD, DWORD *);
    auto fn = (enum_p_t)tt_builtin_lookup("psapi", "EnumProcesses");
    std::vector<DWORD> pids(256);
    DWORD bytes = 0;
    bool ok = fn && fn(pids.data(), (DWORD)(pids.size() * sizeof(DWORD)), &bytes);
    while (ok && bytes >= pids.size() * sizeof(DWORD)) {   /* (full: there may be more; bug: 256 at most) */
        pids.resize(pids.size() * 2);
        ok = fn(pids.data(), (DWORD)(pids.size() * sizeof(DWORD)), &bytes);
    }
    if (ok) {
        ULONG n = bytes / sizeof(DWORD);
        if (actual) *actual = n;
        if (ids && count) {
            ULONG copy = std::min(n, count);
            for (ULONG i = 0; i < copy; i++) ids[i] = pids[i];
            if (count < n) return S_FALSE;
        }
        return S_OK;
    }
    DWORD cur = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCurrentProcessId"))();
    if (actual) *actual = 1;
    if (ids && count) ids[0] = cur;
    return S_OK;
}

static WINAPI HRESULT dc_AttachProcess(void *s, uint64_t server, ULONG pid, ULONG flags)
{
    DebugClientObj *o = from_client(s);
    if (server != 0) return E_NOTIMPL;
    if (!pid) return E_INVALIDARG;
    typedef DWORD (WINAPI *gpid_t)(void);
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    DWORD self_pid = ((gpid_t)tt_builtin_lookup("kernel32", "GetCurrentProcessId"))();
    tt::ScopedLock l(o->lock);
    close_target_locked(o);
    if (pid == self_pid) {
        o->proc_handle = (HANDLE)(LONG_PTR)-1;
        o->self_target = true;
    } else {
        auto open_proc = (op_t)tt_builtin_lookup("kernel32", "OpenProcess");
        HANDLE h = open_proc ? open_proc(0x0410 /* PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */, FALSE, pid) : nullptr;
        if (!h) return hr_from_win32(tt_get_last_error());
        o->proc_handle = h;
        o->self_target = false;
    }
    o->proc_id = pid;
    o->attach_flags = flags;
    o->attached = true;
    o->exec_status = 6; /* DEBUG_STATUS_BREAK */
    refresh_modules_locked(o);
    return S_OK;
}

static WINAPI HRESULT dc_GetProcessOptions(void *s, ULONG *opts)
{
    if (!opts || !tt_mem_writable(opts, sizeof *opts)) return E_INVALIDARG;
    DebugClientObj *o = from_client(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->process_options; }
    return tt_poke_copy(opts, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT dc_AddProcessOptions(void *s, ULONG opts)
{
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    o->process_options |= opts;
    return S_OK;
}
static WINAPI HRESULT dc_RemoveProcessOptions(void *s, ULONG opts)
{
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    o->process_options &= ~opts;
    return S_OK;
}
static WINAPI HRESULT dc_SetProcessOptions(void *s, ULONG opts)
{
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    o->process_options = opts;
    return S_OK;
}
static WINAPI HRESULT dc_DetachProcesses(void *s)
{
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    close_target_locked(o);
    return S_OK;
}
static WINAPI HRESULT dc_EndSession(void *s, ULONG flags)
{
    (void)flags;
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    close_target_locked(o);
    return S_OK;
}
static WINAPI HRESULT dc_CreateClient(void *s, void **out)
{
    (void)s;
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    DebugClientObj *n = new_debug_client();
    if (!n) { *out = nullptr; return E_OUTOFMEMORY; }
    *out = &n->client_iface;
    return S_OK;
}
static HRESULT dc_get_cb(DebugClientObj *o, CbHolder *DebugClientObj::*slot, void **cb)
{
    if (!cb || !tt_mem_writable(cb, sizeof *cb)) return E_POINTER;
    CbHolder *h = nullptr;
    {
        tt::ScopedLock l(o->lock);
        h = o->*slot;
        if (h) __atomic_add_fetch(&h->refs, 1, __ATOMIC_RELAXED);
    }
    tt::UnwindUndo undo_h(h, cb_holder_undo);
    IUnknown_Obj *cur = h ? h->ptr : nullptr;
    com_addref(cur);
    undo_h.end();
    cb_holder_release(h);
    if (!tt_poke_copy(cb, &cur, sizeof cur)) {
        com_release(cur);
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT dc_set_cb(DebugClientObj *o, CbHolder *DebugClientObj::*slot, void *cb)
{
    IUnknown_Obj *p = (IUnknown_Obj *)cb;
    CbHolder *nh = nullptr;
    if (p) {
        com_addref(p);
        nh = new (std::nothrow) CbHolder{ p, 1 };
        if (!nh) { com_release(p); return E_OUTOFMEMORY; }
    }
    CbHolder *old = nullptr;
    {
        tt::ScopedLock l(o->lock);
        old = o->*slot;
        o->*slot = nh;
    }
    cb_holder_release(old);
    return S_OK;
}
static WINAPI HRESULT dc_GetInputCallbacks(void *s, void **cb) { return dc_get_cb(from_client(s), &DebugClientObj::input_cb, cb); }
static WINAPI HRESULT dc_SetInputCallbacks(void *s, void *cb) { return dc_set_cb(from_client(s), &DebugClientObj::input_cb, cb); }
static WINAPI HRESULT dc_GetOutputCallbacks(void *s, void **cb) { return dc_get_cb(from_client(s), &DebugClientObj::output_cb, cb); }
static WINAPI HRESULT dc_SetOutputCallbacks(void *s, void *cb) { return dc_set_cb(from_client(s), &DebugClientObj::output_cb, cb); }
static WINAPI HRESULT dc_GetOutputMask(void *s, ULONG *mask)
{
    if (!mask || !tt_mem_writable(mask, sizeof *mask)) return E_INVALIDARG;
    DebugClientObj *o = from_client(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->output_mask; }
    return tt_poke_copy(mask, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT dc_SetOutputMask(void *s, ULONG mask)
{
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    o->output_mask = mask;
    return S_OK;
}
static WINAPI HRESULT dc_GetOutputWidth(void *s, ULONG *cols)
{
    if (!cols || !tt_mem_writable(cols, sizeof *cols)) return E_INVALIDARG;
    DebugClientObj *o = from_client(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->output_width; }
    return tt_poke_copy(cols, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT dc_SetOutputWidth(void *s, ULONG cols)
{
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    o->output_width = cols;
    return S_OK;
}
static WINAPI HRESULT dc_GetOtherOutputMask(void *s, void *client, ULONG *mask)
{
    (void)s;
    if (!mask || !tt_mem_writable(mask, sizeof *mask)) return E_INVALIDARG;
    if (!client || !tt_probe_com_iface(client, 36, true)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *get_mask_t)(void *, ULONG *);
    auto *vtbl = *(const void *const **)client;
    auto fn = (get_mask_t)vtbl[35];
    tt::AppCall app;
    return fn(client, mask);
}
static WINAPI HRESULT dc_SetOtherOutputMask(void *s, void *client, ULONG mask)
{
    (void)s;
    if (!client || !tt_probe_com_iface(client, 37, true)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *set_mask_t)(void *, ULONG);
    auto *vtbl = *(const void *const **)client;
    auto fn = (set_mask_t)vtbl[36];
    tt::AppCall app;
    return fn(client, mask);
}
static WINAPI HRESULT dc_GetOutputLinePrefix(void *s, char *buf, ULONG sz, ULONG *need)
{
    DebugClientObj *o = from_client(s);
    std::string p;
    { tt::ScopedLock l(o->lock); p = o->output_prefix; }
    return copy_ansi_out(p, buf, sz, need);
}
static WINAPI HRESULT dc_SetOutputLinePrefix(void *s, const char *p)
{
    size_t n = 0;
    if (p && !tt_safe_strnlen(p, 1, 4096, &n)) return E_INVALIDARG;
    std::string tmp(n, '\0');
    if (n && !tt_peek_copy(&tmp[0], p, n)) return E_INVALIDARG;
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    o->output_prefix = std::move(tmp);
    return S_OK;
}
static WINAPI HRESULT dc_GetOutputLinePrefixWide(void *s, WCHAR *buf, ULONG sz, ULONG *need)
{
    DebugClientObj *o = from_client(s);
    std::string p;
    { tt::ScopedLock l(o->lock); p = o->output_prefix; }
    return copy_wide_out(p, buf, sz, need);
}
static WINAPI HRESULT dc_SetOutputLinePrefixWide(void *s, const WCHAR *p)
{
    std::string s8;
    if (p) {
        size_t wn = 0;
        if (!tt_safe_wcsnlen(p, 4096, &wn)) return E_INVALIDARG;
        char *u8 = tt_w2u(p, (int)wn);
        if (!u8) return E_OUTOFMEMORY;
        s8 = u8;
        free(u8);
    }
    DebugClientObj *o = from_client(s);
    tt::ScopedLock l(o->lock);
    o->output_prefix = std::move(s8);
    return S_OK;
}
static WINAPI HRESULT dc_GetIdentity(void *s, char *buf, ULONG sz, ULONG *need)
{
    (void)s;
    return copy_ansi_out("Local client", buf, sz, need);
}
static WINAPI HRESULT dc_GetIdentityWide(void *s, WCHAR *buf, ULONG sz, ULONG *need)
{
    (void)s;
    return copy_wide_out("Local client", buf, sz, need);
}
static WINAPI HRESULT dc_GetEventCallbacks(void *s, void **cb) { return dc_get_cb(from_client(s), &DebugClientObj::event_cb, cb); }
static WINAPI HRESULT dc_SetEventCallbacks(void *s, void *cb) { return dc_set_cb(from_client(s), &DebugClientObj::event_cb, cb); }
static WINAPI HRESULT dc_FlushCallbacks(void *s) { (void)s; return S_OK; }
static WINAPI HRESULT dc_IsKernelDebuggerEnabled(void *s) { (void)s; return S_FALSE; }
static WINAPI HRESULT dc_GetOutputCallbacksWide(void *s, void **cb) { return dc_get_cb(from_client(s), &DebugClientObj::output_cb_w, cb); }
static WINAPI HRESULT dc_SetOutputCallbacksWide(void *s, void *cb) { return dc_set_cb(from_client(s), &DebugClientObj::output_cb_w, cb); }
static WINAPI HRESULT dc_GetEventCallbacksWide(void *s, void **cb) { return dc_get_cb(from_client(s), &DebugClientObj::event_cb_w, cb); }
static WINAPI HRESULT dc_SetEventCallbacksWide(void *s, void *cb) { return dc_set_cb(from_client(s), &DebugClientObj::event_cb_w, cb); }

static const void *const g_client_vtbl[97] = {
    (void *)dc_QI, (void *)dc_AddRef, (void *)dc_Release, (void *)ni_3,
    (void *)ni_4, (void *)ni_2, (void *)ni_4, (void *)ni_3,
    (void *)ni_3, (void *)dc_GetRunningProcessSystemIds, (void *)ni_6, (void *)ni_11,
    (void *)dc_AttachProcess, (void *)ni_5, (void *)ni_7, (void *)dc_GetProcessOptions,
    (void *)dc_AddProcessOptions, (void *)dc_RemoveProcessOptions, (void *)dc_SetProcessOptions, (void *)ni_2,
    (void *)ni_3, (void *)ni_3, (void *)ni_2, (void *)ni_4,
    (void *)ni_1, (void *)dc_DetachProcesses, (void *)dc_EndSession, (void *)ni_2,
    (void *)ni_2, (void *)ni_2, (void *)dc_CreateClient, (void *)dc_GetInputCallbacks,
    (void *)dc_SetInputCallbacks, (void *)dc_GetOutputCallbacks, (void *)dc_SetOutputCallbacks, (void *)dc_GetOutputMask,
    (void *)dc_SetOutputMask, (void *)dc_GetOtherOutputMask, (void *)dc_SetOtherOutputMask, (void *)dc_GetOutputWidth,
    (void *)dc_SetOutputWidth, (void *)dc_GetOutputLinePrefix, (void *)dc_SetOutputLinePrefix, (void *)dc_GetIdentity,
    (void *)ni_4, (void *)dc_GetEventCallbacks, (void *)dc_SetEventCallbacks, (void *)dc_FlushCallbacks,
    (void *)ni_5, (void *)ni_3, (void *)ni_3, (void *)ni_2,
    (void *)dc_IsKernelDebuggerEnabled, (void *)ni_1, (void *)dc_DetachProcesses, (void *)dc_DetachProcesses,
    (void *)ni_6, (void *)ni_11, (void *)ni_5, (void *)ni_7,
    (void *)ni_4, (void *)ni_7, (void *)ni_5, (void *)ni_2,
    (void *)ni_7, (void *)ni_7, (void *)ni_3, (void *)ni_4,
    (void *)ni_2, (void *)ni_4, (void *)ni_3, (void *)ni_2,
    (void *)ni_4, (void *)dc_GetOutputCallbacksWide, (void *)dc_SetOutputCallbacksWide, (void *)dc_GetOutputLinePrefixWide,
    (void *)dc_SetOutputLinePrefixWide, (void *)dc_GetIdentityWide, (void *)ni_4, (void *)dc_GetEventCallbacksWide,
    (void *)dc_SetEventCallbacksWide, (void *)ni_8, (void *)ni_8, (void *)ni_10,
    (void *)ni_10, (void *)ni_3, (void *)ni_3, (void *)ni_3,
    (void *)ni_2, (void *)ni_2, (void *)ni_3, (void *)ni_4,
    (void *)ni_2, (void *)ni_4, (void *)ni_2, (void *)ni_2,
    (void *)ni_3,
};

/* ---- IDebugDataSpaces methods ---- */
static WINAPI HRESULT ds_QI(void *s, const IID_ *riid, void **out) { return obj_qi(from_dataspaces(s), riid, out); }
static WINAPI ULONG   ds_AddRef(void *s) { return obj_addref(from_dataspaces(s)); }
static WINAPI ULONG   ds_Release(void *s) { return obj_release(from_dataspaces(s)); }

static WINAPI HRESULT ds_ReadVirtual(void *s, uint64_t offset, void *buf, ULONG buf_sz, ULONG *bytes_read)
{
    if (bytes_read && !tt_mem_writable(bytes_read, sizeof *bytes_read)) return E_INVALIDARG;
    if (buf_sz && (!buf || !tt_mem_writable(buf, buf_sz))) return E_INVALIDARG;
    TargetHandle th;
    HRESULT hr = snap_target(from_dataspaces(s), th);
    if (hr_failed(hr)) return hr;
    size_t got = 0;
    bool ok = read_target_mem_h(th.h, offset, buf, buf_sz, &got, true);
    if (bytes_read) {
        ULONG g = (ULONG)got;
        if (!tt_poke_copy(bytes_read, &g, sizeof g)) return E_INVALIDARG;
    }
    return ok ? S_OK : hr_from_win32(ERROR_PARTIAL_COPY_);
}

static WINAPI HRESULT ds_WriteVirtual(void *s, uint64_t offset, void *buf, ULONG buf_sz, ULONG *bytes_written)
{
    if (bytes_written && !tt_mem_writable(bytes_written, sizeof *bytes_written)) return E_INVALIDARG;
    if (buf_sz && (!buf || !tt_mem_readable(buf, buf_sz))) return E_INVALIDARG;
    TargetHandle th;
    HRESULT hr = snap_target(from_dataspaces(s), th);
    if (hr_failed(hr)) return hr;
    if (offset > (uint64_t)(uintptr_t)-1) return hr_from_win32(ERROR_PARTIAL_COPY_);
    if (!buf_sz) {
        ULONG z = 0;
        if (bytes_written && !tt_poke_copy(bytes_written, &z, sizeof z)) return E_INVALIDARG;
        return S_OK;
    }
    if (!th.h) return E_FAIL;
    SIZE_T wr = 0;
    if (DWORD e = tt_vm_write(th.h, (void *)(uintptr_t)offset, buf, buf_sz, &wr, true)) return hr_from_win32(e);
    if (bytes_written) {
        ULONG w = (ULONG)wr;
        if (!tt_poke_copy(bytes_written, &w, sizeof w)) return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT ds_ReadPointersVirtual(void *s, ULONG count, uint64_t offset, uint64_t *ptrs)
{
    if (!count) return S_OK;
    if (!ptrs || count > ((~(size_t)0) / 8) || !tt_mem_writable(ptrs, (size_t)count * 8)) return E_INVALIDARG;
    TargetHandle th;
    HRESULT hr = snap_target(from_dataspaces(s), th);
    if (hr_failed(hr)) return hr;
    size_t psize = th.target_64bit ? 8 : 4;
    for (ULONG i = 0; i < count; i++) {
        uint64_t val = 0, addr = 0;
        size_t got = 0;
        if (!tt::checked_add(offset, (uint64_t)i * (uint64_t)psize, &addr) ||
            !read_target_mem_h(th.h, addr, &val, psize, &got) || got != psize)
            return hr_from_win32(ERROR_PARTIAL_COPY_);
        if (!tt_poke_copy(&ptrs[i], &val, sizeof val)) return E_INVALIDARG;
    }
    return S_OK;
}

struct DbgMbiLocal {
    void *BaseAddress;
    void *AllocationBase;
    DWORD AllocationProtect;
#if defined(__x86_64__)
    WORD PartitionId;
    WORD Pad;
#endif
    SIZE_T RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
};

static bool query_target_mbi(HANDLE h, const void *addr, DbgMbiLocal *mbi)
{
    if (!h) return false;
    pid_t pid = 0;
    if (tt_vm_target_nt_any(h, 0x1400u /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */, &pid) != 0)
        return false;
    if (!pid) {
        DWORD e = 0;
        return tt_virtual_query(addr, mbi, sizeof *mbi, &e) >= sizeof *mbi;
    }
#ifdef __x86_64__
    if ((uintptr_t)addr >= UINT64_C(0x100000000) &&
        tt_k32_wow64_host_mod_at(h, pid, addr, nullptr, nullptr, nullptr, 0, mbi))
        return true;
#endif
    tt_vm_mbi v{};
    return tt_vm_query_other(pid, (uintptr_t)addr, &v) == 0 && tt_vm_mbi_native(v, mbi);
}

static WINAPI HRESULT ds_SearchVirtual(void *s, uint64_t offset, uint64_t length, void *pattern, ULONG pat_sz, ULONG gran, uint64_t *match_out)
{
    if (!match_out || !tt_mem_writable(match_out, sizeof *match_out)) return E_INVALIDARG;
    if (!pattern || !pat_sz || !tt_mem_readable(pattern, pat_sz)) return E_INVALIDARG;
    if (!gran) return E_INVALIDARG;
    std::unique_ptr<BYTE, decltype(&free)> pat((BYTE *)malloc(pat_sz), free);
    if (!pat) return E_OUTOFMEMORY;
    if (!tt_peek_copy(pat.get(), pattern, pat_sz)) return E_INVALIDARG;
    TargetHandle th;
    HRESULT hr = snap_target(from_dataspaces(s), th);
    if (hr_failed(hr)) return hr;
    if (length < pat_sz) return E_FAIL;
    HANDLE h = th.h;
    auto align_up = [&](uint64_t step) -> uint64_t {
        if (step < gran) step = gran;
        uint64_t rem = step % gran;
        if (rem) {
            uint64_t add = gran - rem;
            if (!tt::checked_add(step, add, &step)) return 0;
        }
        return step;
    };
    constexpr size_t CHUNK = 65536;
    size_t buf_sz = 0;
    if (!tt::checked_add(CHUNK, (size_t)pat_sz, &buf_sz)) return E_OUTOFMEMORY;
    std::unique_ptr<BYTE, decltype(&free)> buf((BYTE *)malloc(buf_sz), free);
    if (!buf) return E_OUTOFMEMORY;
    uint64_t pos = 0;
    while (pos <= length - pat_sz) {
        uint64_t addr = 0;
        if (!tt::checked_add(offset, pos, &addr)) break;
        if (addr > (uint64_t)(uintptr_t)-1) break;
        uint64_t avail_len = length - pos;
        if (h) {
            DbgMbiLocal mbi{};
            if (query_target_mbi(h, (const void *)(uintptr_t)addr, &mbi) && mbi.RegionSize) {
                uint64_t reg_base = (uint64_t)(uintptr_t)mbi.BaseAddress;
                uint64_t reg_end = 0;
                if (tt::checked_add(reg_base, (uint64_t)mbi.RegionSize, &reg_end) && reg_end > addr) {
                    uint64_t reg_rem = reg_end - addr;
                    DWORD p = mbi.Protect & 0xFF;
                    bool readable = (mbi.State == 0x1000 /* MEM_COMMIT */) &&
                                    !(mbi.Protect & 0x100 /* PAGE_GUARD */) &&
                                    p != 0 && p != 0x01 /* PAGE_NOACCESS */;
                    if (!readable) {
                        uint64_t step = align_up(reg_rem);
                        if (!step || !tt::checked_add(pos, step, &pos)) break;
                        continue;
                    }
                    if (avail_len > reg_rem) avail_len = reg_rem;
                }
            }
        }
        size_t to_read = (size_t)std::min<uint64_t>((uint64_t)buf_sz - 1, avail_len);
        size_t got = 0;
        bool ok = read_target_mem_h(h, addr, buf.get(), to_read, &got);
        if (!ok || got < pat_sz) {
            /* If a multi-page read crossed into an unmapped/guard page, retry capped to the current page */
            size_t page_rem = (size_t)(4096 - (addr & 4095));
            if (to_read > page_rem && page_rem >= pat_sz) {
                got = 0;
                ok = read_target_mem_h(h, addr, buf.get(), page_rem, &got);
            }
        }
        if (!ok || got < pat_sz) {
            uint64_t step = align_up(4096 - (addr & 4095));
            if (!step || !tt::checked_add(pos, step, &pos)) break;
            continue;
        }
        size_t limit = got - pat_sz;
        for (size_t i = 0; i <= limit; i += gran) {
            if (memcmp(buf.get() + i, pat.get(), pat_sz) == 0) {
                uint64_t found = addr + i;
                return tt_poke_copy(match_out, &found, sizeof found) ? S_OK : E_INVALIDARG;
            }
        }
        uint64_t adv = (limit / gran + 1) * (uint64_t)gran;
        if (!adv || !tt::checked_add(pos, adv, &pos)) break;
    }
    return E_FAIL;
}

static WINAPI HRESULT ds_WritePointersVirtual(void *s, ULONG count, uint64_t offset, uint64_t *ptrs)
{
    if (!count) return S_OK;
    if (!ptrs || count > ((~(size_t)0) / 8) || !tt_mem_readable(ptrs, (size_t)count * 8)) return E_INVALIDARG;
    TargetHandle th;
    HRESULT hr = snap_target(from_dataspaces(s), th);
    if (hr_failed(hr)) return hr;
    if (!th.h) return E_FAIL;
    tt::GuestScratch<uint64_t> val;
    if (!val) return E_OUTOFMEMORY;
    size_t psize = th.target_64bit ? 8 : 4;
    for (ULONG i = 0; i < count; i++) {
        uint64_t addr = 0;
        *val.get() = 0;
        if (!tt_peek_copy(val.get(), &ptrs[i], sizeof(uint64_t))) return E_INVALIDARG;
        SIZE_T wr = 0;
        if (!tt::checked_add(offset, (uint64_t)i * (uint64_t)psize, &addr) || addr > (uint64_t)(uintptr_t)-1)
            return hr_from_win32(ERROR_PARTIAL_COPY_);
        DWORD e = tt_vm_write(th.h, (void *)(uintptr_t)addr, val.get(), psize, &wr, true);
        if (e || wr != psize)
            return hr_from_win32(e ? e : ERROR_PARTIAL_COPY_);
    }
    return S_OK;
}

static const void *const g_dataspaces_vtbl[23] = {
    (void *)ds_QI, (void *)ds_AddRef, (void *)ds_Release, (void *)ds_ReadVirtual,
    (void *)ds_WriteVirtual, (void *)ds_SearchVirtual, (void *)ds_ReadVirtual, (void *)ds_WriteVirtual,
    (void *)ds_ReadPointersVirtual, (void *)ds_WritePointersVirtual, (void *)ni_6, (void *)ni_6,
    (void *)ni_7, (void *)ni_7, (void *)ni_9, (void *)ni_9,
    (void *)ni_3, (void *)ni_4, (void *)ni_8, (void *)ni_8,
    (void *)ni_1, (void *)ni_5, (void *)ni_6,
};

/* ---- IDebugSymbols3 methods ---- */
static WINAPI HRESULT sym_QI(void *s, const IID_ *riid, void **out) { return obj_qi(from_symbols(s), riid, out); }
static WINAPI ULONG   sym_AddRef(void *s) { return obj_addref(from_symbols(s)); }
static WINAPI ULONG   sym_Release(void *s) { return obj_release(from_symbols(s)); }

static WINAPI HRESULT sym_GetSymbolOptions(void *s, ULONG *opts)
{
    if (!opts || !tt_mem_writable(opts, sizeof *opts)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->symbol_options; }
    return tt_poke_copy(opts, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT sym_AddSymbolOptions(void *s, ULONG opts)
{
    DebugClientObj *o = from_symbols(s);
    tt::ScopedLock l(o->lock);
    o->symbol_options |= opts;
    return S_OK;
}
static WINAPI HRESULT sym_RemoveSymbolOptions(void *s, ULONG opts)
{
    DebugClientObj *o = from_symbols(s);
    tt::ScopedLock l(o->lock);
    o->symbol_options &= ~opts;
    return S_OK;
}
static WINAPI HRESULT sym_SetSymbolOptions(void *s, ULONG opts)
{
    DebugClientObj *o = from_symbols(s);
    tt::ScopedLock l(o->lock);
    o->symbol_options = opts;
    return S_OK;
}
static WINAPI HRESULT sym_GetNumberModules(void *s, ULONG *loaded, ULONG *unloaded)
{
    if (loaded && !tt_mem_writable(loaded, sizeof *loaded)) return E_INVALIDARG;
    if (unloaded && !tt_mem_writable(unloaded, sizeof *unloaded)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s);
    ULONG n = 0;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        n = (ULONG)o->modules.size();
    }
    ULONG z = 0;
    if (loaded && !tt_poke_copy(loaded, &n, sizeof n)) return E_INVALIDARG;
    if (unloaded && !tt_poke_copy(unloaded, &z, sizeof z)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT sym_GetModuleByIndex(void *s, ULONG index, uint64_t *base)
{
    if (!base || !tt_mem_writable(base, sizeof *base)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s);
    uint64_t b = 0;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        if (index >= o->modules.size()) return E_INVALIDARG;
        b = o->modules[index].base;
    }
    return tt_poke_copy(base, &b, sizeof b) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT sym_GetModuleByModuleName2(void *s, const char *name, ULONG start_idx, ULONG flags, ULONG *index, uint64_t *base)
{
    (void)flags;
    size_t nlen = 0;
    if (!tt_safe_cstrnlen(name, 1024, &nlen) || !nlen) return E_INVALIDARG;
    if (index && !tt_mem_writable(index, sizeof *index)) return E_INVALIDARG;
    if (base && !tt_mem_writable(base, sizeof *base)) return E_INVALIDARG;
    std::string key(nlen, '\0');
    if (!tt_peek_copy(&key[0], name, nlen)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s);
    ULONG found_idx = 0;
    uint64_t found_base = 0;
    bool found = false;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        for (size_t i = start_idx; i < o->modules.size(); i++) {
            if (ieq_str(o->modules[i].module_name, key.c_str())) {
                found_idx = (ULONG)i;
                found_base = o->modules[i].base;
                found = true;
                break;
            }
        }
    }
    if (!found) return E_NOINTERFACE;
    if (index && !tt_poke_copy(index, &found_idx, sizeof found_idx)) return E_INVALIDARG;
    if (base && !tt_poke_copy(base, &found_base, sizeof found_base)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT sym_GetModuleByModuleName(void *s, const char *name, ULONG start_idx, ULONG *index, uint64_t *base)
{
    return sym_GetModuleByModuleName2(s, name, start_idx, 0, index, base);
}
static WINAPI HRESULT sym_GetModuleByModuleName2Wide(void *s, const WCHAR *name, ULONG start_idx, ULONG flags, ULONG *index, uint64_t *base)
{
    size_t wlen = 0;
    if (!tt_safe_wcsnlen(name, 1024, &wlen) || !wlen) return E_INVALIDARG;
    char *u8 = tt_w2u(name, (int)wlen);
    if (!u8) return E_OUTOFMEMORY;
    HRESULT hr = sym_GetModuleByModuleName2(s, u8, start_idx, flags, index, base);
    free(u8);
    return hr;
}
static WINAPI HRESULT sym_GetModuleByModuleNameWide(void *s, const WCHAR *name, ULONG start_idx, ULONG *index, uint64_t *base)
{
    return sym_GetModuleByModuleName2Wide(s, name, start_idx, 0, index, base);
}
static WINAPI HRESULT sym_GetModuleByOffset2(void *s, uint64_t offset, ULONG start_idx, ULONG flags, ULONG *index, uint64_t *base)
{
    (void)flags;
    if (index && !tt_mem_writable(index, sizeof *index)) return E_INVALIDARG;
    if (base && !tt_mem_writable(base, sizeof *base)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s);
    ULONG found_idx = 0;
    uint64_t found_base = 0;
    bool found = false;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        for (size_t i = start_idx; i < o->modules.size(); i++) {
            uint64_t b = o->modules[i].base;
            uint64_t sz = o->modules[i].size;
            if (offset >= b && offset - b < sz) {
                found_idx = (ULONG)i;
                found_base = b;
                found = true;
                break;
            }
        }
    }
    if (!found) return E_NOINTERFACE;
    if (index && !tt_poke_copy(index, &found_idx, sizeof found_idx)) return E_INVALIDARG;
    if (base && !tt_poke_copy(base, &found_base, sizeof found_base)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT sym_GetModuleByOffset(void *s, uint64_t offset, ULONG start_idx, ULONG *index, uint64_t *base)
{
    return sym_GetModuleByOffset2(s, offset, start_idx, 0, index, base);
}

static const ModuleInfo *find_module_locked(const DebugClientObj *o, ULONG index, uint64_t base)
{
    if (index != 0xFFFFFFFFu)
        return index < o->modules.size() ? &o->modules[index] : nullptr;
    for (const auto &m : o->modules) if (m.base == base) return &m;
    return nullptr;
}

static WINAPI HRESULT sym_GetModuleNames(void *s, ULONG index, uint64_t base,
                                         char *img_buf, ULONG img_sz, ULONG *img_need,
                                         char *mod_buf, ULONG mod_sz, ULONG *mod_need,
                                         char *lim_buf, ULONG lim_sz, ULONG *lim_need)
{
    DebugClientObj *o = from_symbols(s);
    std::string img_path, mod_name;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        const ModuleInfo *m = find_module_locked(o, index, base);
        if (!m) return E_INVALIDARG;
        img_path = m->image_path;
        mod_name = m->module_name;
    }
    HRESULT hr = S_OK, r;
    r = copy_ansi_out(img_path, img_buf, img_sz, img_need); if (hr_failed(r)) return r; if (r == S_FALSE) hr = S_FALSE;
    r = copy_ansi_out(mod_name, mod_buf, mod_sz, mod_need); if (hr_failed(r)) return r; if (r == S_FALSE) hr = S_FALSE;
    r = copy_ansi_out(img_path, lim_buf, lim_sz, lim_need); if (hr_failed(r)) return r; if (r == S_FALSE) hr = S_FALSE;
    return hr;
}

static WINAPI HRESULT sym_GetModuleParameters(void *s, ULONG count, uint64_t *bases, ULONG start, DEBUG_MODULE_PARAMETERS_ *params)
{
    if (!count) return S_OK;
    if (!params || count > ((~(size_t)0) / sizeof *params) || !tt_mem_writable(params, (size_t)count * sizeof *params))
        return E_INVALIDARG;
    if (bases && (count > ((~(size_t)0) / 8) || !tt_mem_readable(bases, (size_t)count * 8)))
        return E_INVALIDARG;
    uint64_t *in_bases = nullptr;
    if (bases) {
        in_bases = (uint64_t *)malloc((size_t)count * sizeof(uint64_t));
        if (!in_bases) return E_OUTOFMEMORY;
        if (!tt_peek_copy(in_bases, bases, (size_t)count * sizeof(uint64_t))) { free(in_bases); return E_INVALIDARG; }
    }
    DEBUG_MODULE_PARAMETERS_ *out_params = (DEBUG_MODULE_PARAMETERS_ *)malloc((size_t)count * sizeof(DEBUG_MODULE_PARAMETERS_));
    if (!out_params) { free(in_bases); return E_OUTOFMEMORY; }
    DebugClientObj *o = from_symbols(s);
    bool oob = false;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) { free(out_params); free(in_bases); return E_UNEXPECTED_; }
        for (ULONG i = 0; i < count; i++) {
            const ModuleInfo *m = nullptr;
            if (in_bases) {
                m = find_module_locked(o, 0xFFFFFFFFu, in_bases[i]);
            } else {
                uint64_t idx64 = (uint64_t)start + (uint64_t)i;
                if (idx64 < o->modules.size()) m = &o->modules[(size_t)idx64];
                else oob = true;
            }
            DEBUG_MODULE_PARAMETERS_ p{};
            if (m) {
                p.Base = m->base;
                p.Size = m->size;
                p.TimeDateStamp = m->timestamp;
                p.Checksum = m->checksum;
                p.Flags = 0x00000001; /* DEBUG_MODULE_LOADED */
                p.SymbolType = 0;     /* DEBUG_SYMTYPE_NONE */
                p.ImageNameSize = (ULONG)m->image_path.size() + 1;
                p.ModuleNameSize = (ULONG)m->module_name.size() + 1;
                p.LoadedImageNameSize = (ULONG)m->image_path.size() + 1;
            } else {
                p.Base = 0xFFFFFFFFFFFFFFFFull;
            }
            out_params[i] = p;
        }
    }
    bool ok = tt_poke_copy(params, out_params, (size_t)count * sizeof(DEBUG_MODULE_PARAMETERS_));
    free(out_params);
    free(in_bases);
    if (!ok) return E_INVALIDARG;
    return oob ? E_INVALIDARG : S_OK;
}

static WINAPI HRESULT sym_GetModuleNameString(void *s, ULONG which, ULONG index, uint64_t base, char *buf, ULONG buf_sz, ULONG *needed)
{
    DebugClientObj *o = from_symbols(s);
    std::string out;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        const ModuleInfo *m = find_module_locked(o, index, base);
        if (!m) return E_INVALIDARG;
        switch (which) {
        case 0: /* DEBUG_MODNAME_IMAGE */
        case 2: /* DEBUG_MODNAME_LOADED_IMAGE */
        case 4: /* DEBUG_MODNAME_MAPPED_IMAGE */
            out = m->image_path; break;
        case 1: /* DEBUG_MODNAME_MODULE */
            out = m->module_name; break;
        case 3: /* DEBUG_MODNAME_SYMBOL_FILE */
            break;
        default:
            return E_INVALIDARG;
        }
    }
    return copy_ansi_out(out, buf, buf_sz, needed);
}

static WINAPI HRESULT sym_GetModuleNameStringWide(void *s, ULONG which, ULONG index, uint64_t base, WCHAR *buf, ULONG buf_chars, ULONG *needed)
{
    DebugClientObj *o = from_symbols(s);
    std::string out;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        const ModuleInfo *m = find_module_locked(o, index, base);
        if (!m) return E_INVALIDARG;
        switch (which) {
        case 0: case 2: case 4:
            out = m->image_path; break;
        case 1:
            out = m->module_name; break;
        case 3:
            break;
        default:
            return E_INVALIDARG;
        }
    }
    return copy_wide_out(out, buf, buf_chars, needed);
}

static WINAPI HRESULT sym_GetModuleVersionInformation(void *s, ULONG index, uint64_t base, const char *item, void *buf, ULONG buf_sz, ULONG *ver_sz)
{
    size_t ilen = 0;
    if (!tt_safe_cstrnlen(item, 512, &ilen) || !ilen) return E_INVALIDARG;
    char item_buf[513];
    if (!tt_peek_copy(item_buf, item, ilen)) return E_INVALIDARG;
    item_buf[ilen] = '\0';
    if (ver_sz && !tt_mem_writable(ver_sz, sizeof *ver_sz)) return E_INVALIDARG;
    if (buf_sz && (!buf || !tt_mem_writable(buf, buf_sz))) return E_INVALIDARG;
    std::string path;
    {
        DebugClientObj *o = from_symbols(s);
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        const ModuleInfo *m = find_module_locked(o, index, base);
        if (!m) return E_INVALIDARG;
        path = m->image_path;
    }
    if (path.empty()) return E_FAIL;
    typedef DWORD (WINAPI *gvsz_t)(const char *, DWORD *);
    typedef BOOL  (WINAPI *gvi_t)(const char *, DWORD, DWORD, void *);
    typedef BOOL  (WINAPI *vqv_t)(const void *, const char *, void **, UINT *);
    auto pgvsz = (gvsz_t)tt_builtin_lookup("version", "GetFileVersionInfoSizeA");
    auto pgvi  = (gvi_t)tt_builtin_lookup("version", "GetFileVersionInfoA");
    auto pvqv  = (vqv_t)tt_builtin_lookup("version", "VerQueryValueA");
    if (!pgvsz || !pgvi || !pvqv) return E_FAIL;
    DWORD dummy = 0;
    DWORD sz = pgvsz(path.c_str(), &dummy);
    if (!sz) return hr_from_win32(tt_get_last_error());
    std::unique_ptr<BYTE[]> data(new (std::nothrow) BYTE[sz]);
    if (!data) return E_OUTOFMEMORY;
    if (!pgvi(path.c_str(), 0, sz, data.get())) return hr_from_win32(tt_get_last_error());
    void *val = nullptr;
    UINT vlen = 0;
    if (!pvqv(data.get(), item_buf, &val, &vlen)) return E_NOINTERFACE;
    ULONG out_len = vlen;
    if (ver_sz && !tt_poke_copy(ver_sz, &out_len, sizeof out_len)) return E_INVALIDARG;
    if (!buf) return S_OK;
    if (buf_sz < vlen) return S_FALSE;
    if (vlen && !tt_poke_copy(buf, val, vlen)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT sym_Reload(void *s, const char *mod)
{
    (void)mod;
    DebugClientObj *o = from_symbols(s);
    tt::ScopedLock l(o->lock);
    if (!o->attached) return E_UNEXPECTED_;
    refresh_modules_locked(o);
    return S_OK;
}
static WINAPI HRESULT sym_ReloadWide(void *s, const WCHAR *mod) { (void)mod; return sym_Reload(s, nullptr); }

static WINAPI HRESULT sym_GetSymbolPath(void *s, char *buf, ULONG sz, ULONG *need)
{ std::string p; { DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); p = o->sym_path; } return copy_ansi_out(p, buf, sz, need); }
static WINAPI HRESULT sym_SetSymbolPath(void *s, const char *p)
{
    size_t n = 0;
    if (p && !tt_safe_strnlen(p, 1, 32768, &n)) return E_INVALIDARG;
    std::string tmp(n, '\0');
    if (n && !tt_peek_copy(&tmp[0], p, n)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); o->sym_path = std::move(tmp); return S_OK;
}
static WINAPI HRESULT sym_AppendSymbolPath(void *s, const char *p)
{
    size_t n = 0;
    if (!tt_safe_strnlen(p, 1, 32768, &n)) return E_INVALIDARG;
    std::string tmp(n, '\0');
    if (n && !tt_peek_copy(&tmp[0], p, n)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock);
    if (!o->sym_path.empty() && !tmp.empty()) o->sym_path.push_back(';');
    o->sym_path.append(tmp);
    return S_OK;
}
static WINAPI HRESULT sym_GetImagePath(void *s, char *buf, ULONG sz, ULONG *need)
{ std::string p; { DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); p = o->img_path; } return copy_ansi_out(p, buf, sz, need); }
static WINAPI HRESULT sym_SetImagePath(void *s, const char *p)
{
    size_t n = 0;
    if (p && !tt_safe_strnlen(p, 1, 32768, &n)) return E_INVALIDARG;
    std::string tmp(n, '\0');
    if (n && !tt_peek_copy(&tmp[0], p, n)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); o->img_path = std::move(tmp); return S_OK;
}
static WINAPI HRESULT sym_AppendImagePath(void *s, const char *p)
{
    size_t n = 0;
    if (!tt_safe_strnlen(p, 1, 32768, &n)) return E_INVALIDARG;
    std::string tmp(n, '\0');
    if (n && !tt_peek_copy(&tmp[0], p, n)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock);
    if (!o->img_path.empty() && !tmp.empty()) o->img_path.push_back(';');
    o->img_path.append(tmp);
    return S_OK;
}
static WINAPI HRESULT sym_GetSymbolPathWide(void *s, WCHAR *buf, ULONG sz, ULONG *need)
{ std::string p; { DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); p = o->sym_path; } return copy_wide_out(p, buf, sz, need); }
static WINAPI HRESULT sym_SetSymbolPathWide(void *s, const WCHAR *p)
{
    std::string s8;
    if (p) {
        size_t wn = 0;
        if (!tt_safe_wcsnlen(p, 32768, &wn)) return E_INVALIDARG;
        char *u8 = tt_w2u(p, (int)wn);
        if (!u8) return E_OUTOFMEMORY;
        s8 = u8; free(u8);
    }
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); o->sym_path = std::move(s8); return S_OK;
}
static WINAPI HRESULT sym_AppendSymbolPathWide(void *s, const WCHAR *p)
{
    size_t wn = 0;
    if (!tt_safe_wcsnlen(p, 32768, &wn)) return E_INVALIDARG;
    char *u8 = tt_w2u(p, (int)wn);
    if (!u8) return E_OUTOFMEMORY;
    std::string add(u8); free(u8);
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock);
    if (!o->sym_path.empty() && !add.empty()) o->sym_path.push_back(';');
    o->sym_path.append(add);
    return S_OK;
}
static WINAPI HRESULT sym_GetImagePathWide(void *s, WCHAR *buf, ULONG sz, ULONG *need)
{ std::string p; { DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); p = o->img_path; } return copy_wide_out(p, buf, sz, need); }
static WINAPI HRESULT sym_SetImagePathWide(void *s, const WCHAR *p)
{
    std::string s8;
    if (p) {
        size_t wn = 0;
        if (!tt_safe_wcsnlen(p, 32768, &wn)) return E_INVALIDARG;
        char *u8 = tt_w2u(p, (int)wn);
        if (!u8) return E_OUTOFMEMORY;
        s8 = u8; free(u8);
    }
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); o->img_path = std::move(s8); return S_OK;
}
static WINAPI HRESULT sym_AppendImagePathWide(void *s, const WCHAR *p)
{
    size_t wn = 0;
    if (!tt_safe_wcsnlen(p, 32768, &wn)) return E_INVALIDARG;
    char *u8 = tt_w2u(p, (int)wn);
    if (!u8) return E_OUTOFMEMORY;
    std::string add(u8); free(u8);
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock);
    if (!o->img_path.empty() && !add.empty()) o->img_path.push_back(';');
    o->img_path.append(add);
    return S_OK;
}
static WINAPI HRESULT sym_GetSourcePath(void *s, char *buf, ULONG sz, ULONG *need)
{ std::string p; { DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); p = o->src_path; } return copy_ansi_out(p, buf, sz, need); }
static WINAPI HRESULT sym_SetSourcePath(void *s, const char *p)
{
    size_t n = 0;
    if (p && !tt_safe_strnlen(p, 1, 32768, &n)) return E_INVALIDARG;
    std::string tmp(n, '\0');
    if (n && !tt_peek_copy(&tmp[0], p, n)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); o->src_path = std::move(tmp); return S_OK;
}
static WINAPI HRESULT sym_AppendSourcePath(void *s, const char *p)
{
    size_t n = 0;
    if (!tt_safe_strnlen(p, 1, 32768, &n)) return E_INVALIDARG;
    std::string tmp(n, '\0');
    if (n && !tt_peek_copy(&tmp[0], p, n)) return E_INVALIDARG;
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock);
    if (!o->src_path.empty() && !tmp.empty()) o->src_path.push_back(';');
    o->src_path.append(tmp);
    return S_OK;
}
static WINAPI HRESULT sym_GetSourcePathWide(void *s, WCHAR *buf, ULONG sz, ULONG *need)
{ std::string p; { DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); p = o->src_path; } return copy_wide_out(p, buf, sz, need); }
static WINAPI HRESULT sym_SetSourcePathWide(void *s, const WCHAR *p)
{
    std::string s8;
    if (p) {
        size_t wn = 0;
        if (!tt_safe_wcsnlen(p, 32768, &wn)) return E_INVALIDARG;
        char *u8 = tt_w2u(p, (int)wn);
        if (!u8) return E_OUTOFMEMORY;
        s8 = u8; free(u8);
    }
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock); o->src_path = std::move(s8); return S_OK;
}
static WINAPI HRESULT sym_AppendSourcePathWide(void *s, const WCHAR *p)
{
    size_t wn = 0;
    if (!tt_safe_wcsnlen(p, 32768, &wn)) return E_INVALIDARG;
    char *u8 = tt_w2u(p, (int)wn);
    if (!u8) return E_OUTOFMEMORY;
    std::string add(u8); free(u8);
    DebugClientObj *o = from_symbols(s); tt::ScopedLock l(o->lock);
    if (!o->src_path.empty() && !add.empty()) o->src_path.push_back(';');
    o->src_path.append(add);
    return S_OK;
}
static WINAPI HRESULT sym_GetModuleVersionInformationWide(void *s, ULONG index, uint64_t base, const WCHAR *item, void *buf, ULONG buf_sz, ULONG *ver_sz)
{
    size_t ilen = 0;
    if (!tt_safe_cwcsnlen(item, 512, &ilen) || !ilen) return E_INVALIDARG;
    WCHAR item_buf[513];
    if (!tt_peek_copy(item_buf, item, ilen * sizeof(WCHAR))) return E_INVALIDARG;
    item_buf[ilen] = 0;
    std::u16string item_local((const char16_t *)item_buf, ilen);
    if (ver_sz && !tt_mem_writable(ver_sz, sizeof *ver_sz)) return E_INVALIDARG;
    if (buf_sz && (!buf || !tt_mem_writable(buf, buf_sz))) return E_INVALIDARG;
    std::string path;
    {
        DebugClientObj *o = from_symbols(s);
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        const ModuleInfo *m = find_module_locked(o, index, base);
        if (!m) return E_INVALIDARG;
        path = m->image_path;
    }
    if (path.empty()) return E_FAIL;
    WCHAR *wpath = tt_u2w(path.c_str(), -1);
    if (!wpath) return E_OUTOFMEMORY;
    typedef DWORD (WINAPI *gvsz_t)(const WCHAR *, DWORD *);
    typedef BOOL  (WINAPI *gvi_t)(const WCHAR *, DWORD, DWORD, void *);
    typedef BOOL  (WINAPI *vqv_t)(const void *, const WCHAR *, void **, UINT *);
    auto pgvsz = (gvsz_t)tt_builtin_lookup("version", "GetFileVersionInfoSizeW");
    auto pgvi  = (gvi_t)tt_builtin_lookup("version", "GetFileVersionInfoW");
    auto pvqv  = (vqv_t)tt_builtin_lookup("version", "VerQueryValueW");
    if (!pgvsz || !pgvi || !pvqv) { free(wpath); return E_FAIL; }
    DWORD dummy = 0;
    DWORD sz = pgvsz(wpath, &dummy);
    if (!sz) { free(wpath); return hr_from_win32(tt_get_last_error()); }
    std::unique_ptr<BYTE[]> data(new (std::nothrow) BYTE[sz]);
    if (!data) { free(wpath); return E_OUTOFMEMORY; }
    if (!pgvi(wpath, 0, sz, data.get())) { free(wpath); return hr_from_win32(tt_get_last_error()); }
    free(wpath);
    void *val = nullptr;
    UINT vlen = 0;
    if (!pvqv(data.get(), (const WCHAR *)item_local.c_str(), &val, &vlen)) return E_NOINTERFACE;
    ULONG byte_len = vlen;
    if (item_local.size() == 1 && item_local[0] == u'\\') {
        byte_len = vlen; /* VS_FIXEDFILEINFO bytes */
    } else if (item_local.size() >= 15 && item_local[0] == u'\\') {
        static const char kSfi[] = "stringfileinfo";
        bool is_sfi = true;
        for (size_t i = 0; i < 14; i++) {
            char16_t ch = item_local[1 + i];
            if (ch >= u'A' && ch <= u'Z') ch = (char16_t)(ch - u'A' + u'a');
            if (ch != (char16_t)kSfi[i]) { is_sfi = false; break; }
        }
        if (is_sfi) byte_len = vlen * sizeof(WCHAR); /* StringFileInfo wide chars */
    }
    if (ver_sz && !tt_poke_copy(ver_sz, &byte_len, sizeof byte_len)) return E_INVALIDARG;
    if (!buf) return S_OK;
    if (buf_sz < byte_len) return S_FALSE;
    if (byte_len && !tt_poke_copy(buf, val, byte_len)) return E_INVALIDARG;
    return S_OK;
}

static const void *const g_symbols_vtbl[126] = {
    (void *)sym_QI, (void *)sym_AddRef, (void *)sym_Release, (void *)sym_GetSymbolOptions,
    (void *)sym_AddSymbolOptions, (void *)sym_RemoveSymbolOptions, (void *)sym_SetSymbolOptions, (void *)ni_7,
    (void *)ni_3, (void *)ni_8, (void *)ni_8, (void *)ni_4,
    (void *)sym_GetNumberModules, (void *)sym_GetModuleByIndex, (void *)sym_GetModuleByModuleName, (void *)sym_GetModuleByOffset,
    (void *)sym_GetModuleNames, (void *)sym_GetModuleParameters, (void *)ni_3, (void *)ni_7,
    (void *)ni_5, (void *)ni_5, (void *)ni_6, (void *)ni_4,
    (void *)ni_5, (void *)ni_9, (void *)ni_9, (void *)ni_8,
    (void *)ni_9, (void *)ni_9, (void *)ni_8, (void *)ni_5,
    (void *)ni_6, (void *)ni_1, (void *)ni_4, (void *)ni_2,
    (void *)ni_3, (void *)ni_7, (void *)ni_3, (void *)sym_Reload,
    (void *)sym_GetSymbolPath, (void *)sym_SetSymbolPath, (void *)sym_AppendSymbolPath, (void *)sym_GetImagePath,
    (void *)sym_SetImagePath, (void *)sym_AppendImagePath, (void *)sym_GetSourcePath, (void *)ni_5,
    (void *)sym_SetSourcePath, (void *)sym_AppendSourcePath, (void *)ni_8, (void *)ni_5,
    (void *)sym_GetModuleVersionInformation, (void *)sym_GetModuleNameString, (void *)ni_9, (void *)ni_8,
    (void *)ni_2, (void *)ni_2, (void *)ni_2, (void *)ni_2,
    (void *)ni_7, (void *)ni_3, (void *)ni_8, (void *)ni_8,
    (void *)ni_4, (void *)sym_GetModuleByModuleNameWide, (void *)ni_3, (void *)ni_7,
    (void *)ni_5, (void *)ni_6, (void *)ni_4, (void *)ni_4,
    (void *)ni_2, (void *)ni_3, (void *)ni_7, (void *)sym_ReloadWide,
    (void *)sym_GetSymbolPathWide, (void *)sym_SetSymbolPathWide, (void *)sym_AppendSymbolPathWide, (void *)sym_GetImagePathWide,
    (void *)sym_SetImagePathWide, (void *)sym_AppendImagePathWide, (void *)sym_GetSourcePathWide, (void *)ni_5,
    (void *)sym_SetSourcePathWide, (void *)sym_AppendSourcePathWide, (void *)ni_8, (void *)ni_5,
    (void *)sym_GetModuleVersionInformationWide, (void *)sym_GetModuleNameStringWide, (void *)ni_9, (void *)ni_8,
    (void *)ni_4, (void *)sym_GetModuleByModuleName2, (void *)sym_GetModuleByModuleName2Wide, (void *)sym_GetModuleByOffset2,
    (void *)ni_7, (void *)ni_7, (void *)ni_3, (void *)ni_2,
    (void *)ni_2, (void *)ni_4, (void *)ni_1, (void *)ni_5,
    (void *)ni_7, (void *)ni_7, (void *)ni_7, (void *)ni_7,
    (void *)ni_7, (void *)ni_2, (void *)ni_8, (void *)ni_6,
    (void *)ni_6, (void *)ni_5, (void *)ni_3, (void *)ni_6,
    (void *)ni_6, (void *)ni_6, (void *)ni_4, (void *)ni_7,
    (void *)ni_7, (void *)ni_7, (void *)ni_6, (void *)ni_6,
    (void *)ni_6, (void *)ni_4,
};

/* ---- IDebugControl4 methods ---- */
static WINAPI HRESULT ctl_QI(void *s, const IID_ *riid, void **out) { return obj_qi(from_control(s), riid, out); }
static WINAPI ULONG   ctl_AddRef(void *s) { return obj_addref(from_control(s)); }
static WINAPI ULONG   ctl_Release(void *s) { return obj_release(from_control(s)); }

static WINAPI HRESULT ctl_GetDebuggeeType(void *s, ULONG *cls, ULONG *qual)
{
    if (!cls || !qual || !tt_mem_writable(cls, sizeof *cls) || !tt_mem_writable(qual, sizeof *qual)) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    bool attached = false;
    { tt::ScopedLock l(o->lock); attached = o->attached; }
    ULONG c = attached ? 2u : 0u, q = 0u;
    if (!tt_poke_copy(cls, &c, sizeof c) || !tt_poke_copy(qual, &q, sizeof q)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT ctl_GetExecutingProcessorType(void *s, ULONG *type)
{
    if (!type || !tt_mem_writable(type, sizeof *type)) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    ULONG val = 0;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        val = o->target_64bit ? 0x8664 /* IMAGE_FILE_MACHINE_AMD64 */ : 0x014C /* IMAGE_FILE_MACHINE_I386 */;
    }
    return tt_poke_copy(type, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT ctl_GetNumberProcessors(void *s, ULONG *n)
{
    (void)s;
    if (!n || !tt_mem_writable(n, sizeof *n)) return E_INVALIDARG;
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    *n = cpus > 0 ? (ULONG)cpus : 1;
    return S_OK;
}
static WINAPI HRESULT ctl_GetPageSize(void *s, ULONG *sz)
{
    (void)s;
    if (!sz || !tt_mem_writable(sz, sizeof *sz)) return E_INVALIDARG;
    *sz = 4096;
    return S_OK;
}
static WINAPI HRESULT ctl_IsPointer64Bit(void *s)
{
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    if (!o->attached || (!o->self_target && !o->event_waited)) return E_UNEXPECTED_;
    return o->target_64bit ? S_OK : S_FALSE;
}
static WINAPI HRESULT ctl_GetExecutionStatus(void *s, ULONG *status)
{
    if (!status || !tt_mem_writable(status, sizeof *status)) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->exec_status; }
    return tt_poke_copy(status, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT ctl_SetExecutionStatus(void *s, ULONG status)
{
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    o->exec_status = status;
    return S_OK;
}
static WINAPI HRESULT ctl_GetEngineOptions(void *s, ULONG *opts)
{
    if (!opts || !tt_mem_writable(opts, sizeof *opts)) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->engine_options; }
    return tt_poke_copy(opts, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT ctl_AddEngineOptions(void *s, ULONG opts)
{
    if (opts & ~0x001FFFFFu) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    o->engine_options |= opts;
    return S_OK;
}
static WINAPI HRESULT ctl_RemoveEngineOptions(void *s, ULONG opts)
{
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    o->engine_options &= ~opts;
    return S_OK;
}
static WINAPI HRESULT ctl_SetEngineOptions(void *s, ULONG opts)
{
    if (opts & ~0x001FFFFFu) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    o->engine_options = opts;
    return S_OK;
}
static WINAPI HRESULT ctl_WaitForEvent(void *s, ULONG flags, ULONG timeout)
{
    (void)flags; (void)timeout;
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    if (!o->attached) return E_UNEXPECTED_;
    o->event_waited = true;
    refresh_modules_locked(o);
    return S_OK;
}
static WINAPI HRESULT ctl_GetSystemVersion(void *s, ULONG *plat, ULONG *major, ULONG *minor,
                                           char *sp_str, ULONG sp_sz, ULONG *sp_used, ULONG *sp_num,
                                           char *build_str, ULONG build_sz, ULONG *build_used)
{
    (void)s;
    if (plat) { if (!tt_mem_writable(plat, 4)) return E_INVALIDARG; *plat = 2; }
    if (major) { if (!tt_mem_writable(major, 4)) return E_INVALIDARG; *major = 15; }
    if (minor) { if (!tt_mem_writable(minor, 4)) return E_INVALIDARG; *minor = TT_WIN_BUILD; }
    if (sp_num) { if (!tt_mem_writable(sp_num, 4)) return E_INVALIDARG; *sp_num = 0; }
    HRESULT r1 = copy_ansi_out("", sp_str, sp_sz, sp_used);
    if (hr_failed(r1)) return r1;
    HRESULT r2 = copy_ansi_out("Windows 11 Version " TT_WIN_BUILD_STR, build_str, build_sz, build_used);
    if (hr_failed(r2)) return r2;
    return (r1 == S_FALSE || r2 == S_FALSE) ? S_FALSE : S_OK;
}
static WINAPI HRESULT ctl_GetCodeLevel(void *s, ULONG *level)
{
    if (!level || !tt_mem_writable(level, sizeof *level)) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->code_level; }
    return tt_poke_copy(level, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT ctl_SetCodeLevel(void *s, ULONG level)
{
    if (level > 1) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    o->code_level = level;
    return S_OK;
}
static WINAPI HRESULT ctl_GetRadix(void *s, ULONG *rad)
{
    if (!rad || !tt_mem_writable(rad, sizeof *rad)) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->radix; }
    return tt_poke_copy(rad, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT ctl_SetRadix(void *s, ULONG rad)
{
    if (rad != 8 && rad != 10 && rad != 16) return E_INVALIDARG;
    DebugClientObj *o = from_control(s);
    tt::ScopedLock l(o->lock);
    o->radix = rad;
    return S_OK;
}
static WINAPI HRESULT ctl_GetSystemVersionValues(void *s, ULONG *plat, ULONG *major, ULONG *minor, ULONG *kd_major, ULONG *kd_minor)
{
    (void)s;
    if (plat) { if (!tt_mem_writable(plat, 4)) return E_INVALIDARG; *plat = 2; /* VER_PLATFORM_WIN32_NT */ }
    if (major) { if (!tt_mem_writable(major, 4)) return E_INVALIDARG; *major = 10; }
    if (minor) { if (!tt_mem_writable(minor, 4)) return E_INVALIDARG; *minor = 0; }
    if (kd_major) { if (!tt_mem_writable(kd_major, 4)) return E_INVALIDARG; *kd_major = 15; }
    if (kd_minor) { if (!tt_mem_writable(kd_minor, 4)) return E_INVALIDARG; *kd_minor = TT_WIN_BUILD; }
    return S_OK;
}
static WINAPI HRESULT ctl_GetSystemVersionString(void *s, ULONG which, char *buf, ULONG sz, ULONG *need)
{
    (void)s; (void)which;
    return copy_ansi_out("Windows 11 Version " TT_WIN_BUILD_STR, buf, sz, need);
}
static WINAPI HRESULT ctl_GetSystemVersionStringWide(void *s, ULONG which, WCHAR *buf, ULONG sz, ULONG *need)
{
    (void)s; (void)which;
    return copy_wide_out("Windows 11 Version " TT_WIN_BUILD_STR, buf, sz, need);
}

static const void *const g_control_vtbl[169] = {
    (void *)ctl_QI, (void *)ctl_AddRef, (void *)ctl_Release, (void *)ni_1,
    (void *)ni_2, (void *)ni_2, (void *)ni_2, (void *)ni_5,
    (void *)ni_3, (void *)ni_1, (void *)ni_2, (void *)ni_2,
    (void *)ni_4, (void *)ni_2, (void *)ni_va, (void *)ni_4,
    (void *)ni_va, (void *)ni_5, (void *)ni_va, (void *)ni_4,
    (void *)ni_4, (void *)ni_3, (void *)ni_2, (void *)ni_2,
    (void *)ni_3, (void *)ni_5, (void *)ni_8, (void *)ni_2,
    (void *)ni_6, (void *)ni_11, (void *)ni_5, (void *)ni_10,
    (void *)ni_2, (void *)ni_5, (void *)ctl_GetDebuggeeType, (void *)ctl_GetExecutingProcessorType,
    (void *)ctl_GetExecutingProcessorType, (void *)ni_2, (void *)ni_4, (void *)ctl_GetNumberProcessors,
    (void *)ctl_GetSystemVersion, (void *)ctl_GetPageSize, (void *)ctl_IsPointer64Bit, (void *)ni_6,
    (void *)ni_2, (void *)ni_4, (void *)ni_8, (void *)ctl_GetExecutingProcessorType,
    (void *)ni_2, (void *)ctl_GetExecutionStatus, (void *)ctl_SetExecutionStatus, (void *)ctl_GetCodeLevel,
    (void *)ctl_SetCodeLevel, (void *)ctl_GetEngineOptions, (void *)ctl_AddEngineOptions, (void *)ctl_RemoveEngineOptions,
    (void *)ctl_SetEngineOptions, (void *)ni_3, (void *)ni_3, (void *)ni_5,
    (void *)ni_3, (void *)ctl_GetRadix, (void *)ctl_SetRadix, (void *)ni_5,
    (void *)ni_11, (void *)ni_5, (void *)ni_4, (void *)ni_4,
    (void *)ni_2, (void *)ni_3, (void *)ni_3, (void *)ni_5,
    (void *)ni_4, (void *)ni_2, (void *)ni_4, (void *)ni_3,
    (void *)ni_3, (void *)ni_5, (void *)ni_5, (void *)ni_2,
    (void *)ni_2, (void *)ni_4, (void *)ni_5, (void *)ni_5,
    (void *)ni_3, (void *)ni_4, (void *)ni_4, (void *)ni_5,
    (void *)ni_3, (void *)ni_5, (void *)ni_3, (void *)ni_5,
    (void *)ni_3, (void *)ctl_WaitForEvent, (void *)ni_10, (void *)ni_2,
    (void *)ni_2, (void *)ni_2, (void *)ni_2, (void *)ni_9,
    (void *)ni_3, (void *)ni_1, (void *)ni_3, (void *)ni_2,
    (void *)ni_2, (void *)ni_2, (void *)ni_2, (void *)ni_2,
    (void *)ni_2, (void *)ni_2, (void *)ni_2, (void *)ni_8,
    (void *)ni_2, (void *)ni_6, (void *)ni_2, (void *)ni_4,
    (void *)ni_5, (void *)ni_3, (void *)ni_4, (void *)ni_2,
    (void *)ni_va, (void *)ni_4, (void *)ni_va, (void *)ni_5,
    (void *)ni_va, (void *)ni_4, (void *)ni_4, (void *)ni_5,
    (void *)ni_8, (void *)ni_8, (void *)ni_5, (void *)ni_3,
    (void *)ni_5, (void *)ni_4, (void *)ni_4, (void *)ni_3,
    (void *)ni_3, (void *)ni_4, (void *)ni_2, (void *)ni_4,
    (void *)ni_3, (void *)ni_5, (void *)ni_5, (void *)ni_5,
    (void *)ni_5, (void *)ni_3, (void *)ni_5, (void *)ni_3,
    (void *)ni_5, (void *)ni_3, (void *)ni_10, (void *)ni_9,
    (void *)ni_3, (void *)ni_2, (void *)ni_8, (void *)ni_6,
    (void *)ni_5, (void *)ni_3, (void *)ni_5, (void *)ni_3,
    (void *)ctl_GetSystemVersionValues, (void *)ctl_GetSystemVersionString, (void *)ctl_GetSystemVersionStringWide, (void *)ni_9,
    (void *)ni_8, (void *)ni_10, (void *)ni_6, (void *)ni_6,
    (void *)ni_2,
};

/* ---- IDebugAdvanced3 methods ---- */
static WINAPI HRESULT adv_QI(void *s, const IID_ *riid, void **out) { return obj_qi(from_advanced(s), riid, out); }
static WINAPI ULONG   adv_AddRef(void *s) { return obj_addref(from_advanced(s)); }
static WINAPI ULONG   adv_Release(void *s) { return obj_release(from_advanced(s)); }

static const void *const g_advanced_vtbl[13] = {
    (void *)adv_QI, (void *)adv_AddRef, (void *)adv_Release, (void *)ni_3,
    (void *)ni_3, (void *)ni_7, (void *)ni_9, (void *)ni_12,
    (void *)ni_11, (void *)ni_8, (void *)ni_9, (void *)ni_12,
    (void *)ni_11,
};

/* ---- IDebugSystemObjects methods ---- */
static WINAPI HRESULT so_QI(void *s, const IID_ *riid, void **out) { return obj_qi(from_sysobj(s), riid, out); }
static WINAPI ULONG   so_AddRef(void *s) { return obj_addref(from_sysobj(s)); }
static WINAPI ULONG   so_Release(void *s) { return obj_release(from_sysobj(s)); }

static WINAPI HRESULT so_GetCurrentThreadId(void *s, ULONG *id)
{
    if (!id || !tt_mem_writable(id, sizeof *id)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; }
    ULONG z = 0;
    return tt_poke_copy(id, &z, sizeof z) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetCurrentProcessId(void *s, ULONG *id)
{
    if (!id || !tt_mem_writable(id, sizeof *id)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; }
    ULONG z = 0;
    return tt_poke_copy(id, &z, sizeof z) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetCurrentThreadSystemId(void *s, ULONG *tid)
{
    if (!tid || !tt_mem_writable(tid, sizeof *tid)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; }
    ULONG val = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCurrentThreadId"))();
    return tt_poke_copy(tid, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetNumberProcesses(void *s, ULONG *n)
{
    if (!n || !tt_mem_writable(n, sizeof *n)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->attached ? 1 : 0; }
    return tt_poke_copy(n, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetCurrentProcessSystemId(void *s, ULONG *pid)
{
    if (!pid || !tt_mem_writable(pid, sizeof *pid)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; val = o->proc_id; }
    return tt_poke_copy(pid, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetCurrentProcessHandle(void *s, uint64_t *h)
{
    if (!h || !tt_mem_writable(h, sizeof *h)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    uint64_t val = 0;
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; val = (uint64_t)(uintptr_t)o->proc_handle; }
    return tt_poke_copy(h, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetNumberThreads(void *s, ULONG *n)
{
    if (!n || !tt_mem_writable(n, sizeof *n)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    ULONG val = 0;
    { tt::ScopedLock l(o->lock); val = o->attached ? 1 : 0; }
    return tt_poke_copy(n, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetTotalNumberThreads(void *s, ULONG *total, ULONG *largest)
{
    if (total && !tt_mem_writable(total, sizeof *total)) return E_INVALIDARG;
    if (largest && !tt_mem_writable(largest, sizeof *largest)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    ULONG n = 0;
    { tt::ScopedLock l(o->lock); n = o->attached ? 1 : 0; }
    if (total && !tt_poke_copy(total, &n, sizeof n)) return E_INVALIDARG;
    if (largest && !tt_poke_copy(largest, &n, sizeof n)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT so_GetThreadIdsByIndex(void *s, ULONG start, ULONG count, ULONG *ids, ULONG *sys_ids)
{
    size_t bytes = 0;
    if (ids && count && (!tt::checked_mul((size_t)count, sizeof(ULONG), &bytes) || !tt_mem_writable(ids, bytes)))
        return E_INVALIDARG;
    if (sys_ids && count && (!tt::checked_mul((size_t)count, sizeof(ULONG), &bytes) || !tt_mem_writable(sys_ids, bytes)))
        return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; }
    if (!count) return S_OK;
    if (start > 0 || count > 1) return E_INVALIDARG;
    ULONG z = 0;
    if (ids && !tt_poke_copy(&ids[0], &z, sizeof z)) return E_INVALIDARG;
    if (sys_ids) {
        ULONG tid = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCurrentThreadId"))();
        if (!tt_poke_copy(&sys_ids[0], &tid, sizeof tid)) return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI HRESULT so_GetThreadIdBySystemId(void *s, ULONG sys_id, ULONG *id)
{
    if (!id || !tt_mem_writable(id, sizeof *id)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; }
    DWORD cur = ((DWORD (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetCurrentThreadId"))();
    if (sys_id != cur) return E_NOINTERFACE;
    ULONG z = 0;
    return tt_poke_copy(id, &z, sizeof z) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetCurrentThreadHandle(void *s, uint64_t *h)
{
    if (!h || !tt_mem_writable(h, sizeof *h)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    uint64_t val = 0;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        val = o->self_target ? (uint64_t)(uintptr_t)(HANDLE)(LONG_PTR)-2 : 0;
    }
    return tt_poke_copy(h, &val, sizeof val) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetProcessIdsByIndex(void *s, ULONG start, ULONG count, ULONG *ids, ULONG *sys_ids)
{
    size_t bytes = 0;
    if (ids && count && (!tt::checked_mul((size_t)count, sizeof(ULONG), &bytes) || !tt_mem_writable(ids, bytes)))
        return E_INVALIDARG;
    if (sys_ids && count && (!tt::checked_mul((size_t)count, sizeof(ULONG), &bytes) || !tt_mem_writable(sys_ids, bytes)))
        return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    ULONG pid = 0;
    { tt::ScopedLock l(o->lock); if (!o->attached) return E_UNEXPECTED_; pid = o->proc_id; }
    if (!count) return S_OK;
    if (start > 0 || count > 1) return E_INVALIDARG;
    ULONG z = 0;
    if (ids && !tt_poke_copy(&ids[0], &z, sizeof z)) return E_INVALIDARG;
    if (sys_ids && !tt_poke_copy(&sys_ids[0], &pid, sizeof pid)) return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT so_GetProcessIdBySystemId(void *s, ULONG sys_id, ULONG *id)
{
    if (!id || !tt_mem_writable(id, sizeof *id)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        if (sys_id != o->proc_id) return E_NOINTERFACE;
    }
    ULONG z = 0;
    return tt_poke_copy(id, &z, sizeof z) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetProcessIdByHandle(void *s, uint64_t handle, ULONG *id)
{
    if (!id || !tt_mem_writable(id, sizeof *id)) return E_INVALIDARG;
    DebugClientObj *o = from_sysobj(s);
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        if (handle != (uint64_t)(uintptr_t)o->proc_handle) return E_NOINTERFACE;
    }
    ULONG z = 0;
    return tt_poke_copy(id, &z, sizeof z) ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT so_GetCurrentProcessExecutableName(void *s, char *buf, ULONG sz, ULONG *need)
{
    DebugClientObj *o = from_sysobj(s);
    std::string exe;
    {
        tt::ScopedLock l(o->lock);
        if (!o->attached) return E_UNEXPECTED_;
        if (!o->modules.empty()) exe = o->modules[0].image_path;
    }
    return copy_ansi_out(exe, buf, sz, need);
}

static const void *const g_sysobj_vtbl[32] = {
    (void *)so_QI, (void *)so_AddRef, (void *)so_Release, (void *)so_GetCurrentThreadId,
    (void *)so_GetCurrentProcessId, (void *)so_GetCurrentThreadId, (void *)ni_2, (void *)so_GetCurrentProcessId,
    (void *)ni_2, (void *)so_GetNumberThreads, (void *)so_GetTotalNumberThreads, (void *)so_GetThreadIdsByIndex,
    (void *)ni_3, (void *)ni_2, (void *)ni_4, (void *)ni_2,
    (void *)ni_4, (void *)so_GetCurrentThreadSystemId, (void *)so_GetThreadIdBySystemId, (void *)so_GetCurrentThreadHandle,
    (void *)ni_4, (void *)so_GetNumberProcesses, (void *)so_GetProcessIdsByIndex, (void *)ni_2,
    (void *)ni_4, (void *)ni_2, (void *)ni_4, (void *)so_GetCurrentProcessSystemId,
    (void *)so_GetProcessIdBySystemId, (void *)so_GetCurrentProcessHandle, (void *)so_GetProcessIdByHandle, (void *)so_GetCurrentProcessExecutableName,
};

static DebugClientObj *new_debug_client()
{
    DebugClientObj *o = new (std::nothrow) DebugClientObj();
    if (!o) return nullptr;
    o->client_iface.vtbl = g_client_vtbl;
    o->dataspaces_iface.vtbl = g_dataspaces_vtbl;
    o->symbols_iface.vtbl = g_symbols_vtbl;
    o->control_iface.vtbl = g_control_vtbl;
    o->advanced_iface.vtbl = g_advanced_vtbl;
    o->sysobj_iface.vtbl = g_sysobj_vtbl;
    return o;
}

} // namespace dbgeng_com

using namespace dbgeng_com;

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI HRESULT tt_DebugCreate(const IID_ *riid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) {
        ULONG_PTR info[2] = { 1 /* write */, (ULONG_PTR)out };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return E_POINTER;
    }
    *out = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof *riid)) return E_INVALIDARG;
    DebugClientObj *o = new_debug_client();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = obj_qi(o, riid, out);
    obj_release(o);
    return hr;
}

static WINAPI HRESULT tt_DebugCreateEx(const IID_ *riid, DWORD flags, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) {
        ULONG_PTR info[2] = { 1 /* write */, (ULONG_PTR)out };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return E_POINTER;
    }
    *out = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof *riid)) return E_INVALIDARG;
    DebugClientObj *o = new_debug_client();
    if (!o) return E_OUTOFMEMORY;
    o->engine_options = flags;
    HRESULT hr = obj_qi(o, riid, out);
    obj_release(o);
    return hr;
}

static WINAPI HRESULT tt_DebugConnect(const char *remote_options, const IID_ *riid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    size_t len = 0;
    if (!tt_safe_strnlen(remote_options, 1, 4096, &len) || !len || !riid || !tt_mem_readable(riid, sizeof *riid))
        return E_INVALIDARG;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_DebugConnectWide(const WCHAR *remote_options, const IID_ *riid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    size_t len = 0;
    if (!tt_safe_strnlen(remote_options, 2, 4096, &len) || !len || !riid || !tt_mem_readable(riid, sizeof *riid))
        return E_INVALIDARG;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_DebugExtensionInitialize(ULONG *pVersion, ULONG *pFlags)
{
    if (!pVersion || !tt_mem_writable(pVersion, sizeof *pVersion) ||
        !pFlags || !tt_mem_writable(pFlags, sizeof *pFlags))
        return E_INVALIDARG;
    *pVersion = 0x00010000; /* DEBUG_EXTENSION_VERSION(1, 0) */
    *pFlags = 0;
    return S_OK;
}

TT_EXPORTS("dbgeng", dbgeng,
    TT_X(DebugCreate),
    TT_X(DebugCreateEx),
    TT_X(DebugConnect),
    TT_X(DebugConnectWide),
    TT_X(DebugExtensionInitialize))
