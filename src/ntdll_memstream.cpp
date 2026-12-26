/*
 * ntdll RtlMemoryStream exports (Wave 6, tests/ntdll_wave6_534.c):
 *
 *   init/rel   RtlInitMemoryStream, RtlInitOutOfProcessMemoryStream,
 *              RtlFinalReleaseOutOfProcessMemoryStream
 *   IUnknown   RtlQueryInterfaceMemoryStream, RtlAddRefMemoryStream, RtlReleaseMemoryStream
 *   IStream    RtlReadMemoryStream, RtlReadOutOfProcessMemoryStream, RtlWriteMemoryStream,
 *              RtlSeekMemoryStream, RtlSetMemoryStreamSize, RtlCopyMemoryStreamTo,
 *              RtlCopyOutOfProcessMemoryStreamTo, RtlCommitMemoryStream, RtlRevertMemoryStream,
 *              RtlLockMemoryStreamRegion, RtlUnlockMemoryStreamRegion, RtlStatMemoryStream,
 *              RtlCloneMemoryStream
 */
#include "titania.h"
#include "nt_internal.h"
#include "com.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

/* Keep COM / IStream ABI structs in a named namespace (never anonymous) so GCC IPA cannot
 * devirtualize or elide indirect calls through caller-supplied IStream vtables. */
namespace tt_memstream {

struct RtlIStream_;
struct RTL_MEMORY_STREAM_;

struct FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(FILETIME_) == 8, "FILETIME size");

struct STATSTG_ {
    WCHAR *pwcsName;                     /* +0x00 (x86 & x64) */
    DWORD type;                          /* +0x04 (x86) / +0x08 (x64) */
    alignas(8) uint64_t cbSize;          /* +0x08 (x86) / +0x10 (x64) */
    FILETIME_ mtime;                     /* +0x10 (x86) / +0x18 (x64) */
    FILETIME_ ctime;                     /* +0x18 (x86) / +0x20 (x64) */
    FILETIME_ atime;                     /* +0x20 (x86) / +0x28 (x64) */
    DWORD grfMode;                       /* +0x28 (x86) / +0x30 (x64) */
    DWORD grfLocksSupported;             /* +0x2C (x86) / +0x34 (x64) */
    GUID clsid;                          /* +0x30 (x86) / +0x38 (x64) */
    DWORD grfStateBits;                  /* +0x40 (x86) / +0x48 (x64) */
    DWORD reserved;                      /* +0x44 (x86) / +0x4C (x64) */
};
static_assert(offsetof(STATSTG_, cbSize) == (TT_64 ? 0x10 : 0x08), "STATSTG.cbSize");
static_assert(offsetof(STATSTG_, clsid) == (TT_64 ? 0x38 : 0x30), "STATSTG.clsid");
static_assert(sizeof(STATSTG_) == (TT_64 ? 0x50 : 0x48), "STATSTG size");

struct RtlIStreamVtbl_ {
    HRESULT (WINAPI *QueryInterface)(RtlIStream_ *This, const GUID *riid, void **ppvObject);
    ULONG   (WINAPI *AddRef)(RtlIStream_ *This);
    ULONG   (WINAPI *Release)(RtlIStream_ *This);
    HRESULT (WINAPI *Read)(RtlIStream_ *This, void *pv, ULONG cb, ULONG *pcbRead);
    HRESULT (WINAPI *Write)(RtlIStream_ *This, const void *pv, ULONG cb, ULONG *pcbWritten);
    HRESULT (WINAPI *Seek)(RtlIStream_ *This, int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition);
    HRESULT (WINAPI *SetSize)(RtlIStream_ *This, uint64_t libNewSize);
    HRESULT (WINAPI *CopyTo)(RtlIStream_ *This, RtlIStream_ *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten);
    HRESULT (WINAPI *Commit)(RtlIStream_ *This, DWORD grfCommitFlags);
    HRESULT (WINAPI *Revert)(RtlIStream_ *This);
    HRESULT (WINAPI *LockRegion)(RtlIStream_ *This, uint64_t libOffset, uint64_t cb, DWORD dwLockType);
    HRESULT (WINAPI *UnlockRegion)(RtlIStream_ *This, uint64_t libOffset, uint64_t cb, DWORD dwLockType);
    HRESULT (WINAPI *Stat)(RtlIStream_ *This, STATSTG_ *pstatstg, DWORD grfStatFlag);
    HRESULT (WINAPI *Clone)(RtlIStream_ *This, RtlIStream_ **ppstm);
};
static_assert(sizeof(RtlIStreamVtbl_) == 14u * sizeof(void *), "IStreamVtbl has 14 slots");

struct RtlIStream_ {
    const RtlIStreamVtbl_ *lpVtbl;
};

typedef void (WINAPI *PRTL_MEMORY_STREAM_FINAL_RELEASE_ROUTINE_)(RTL_MEMORY_STREAM_ *Stream);

/* Exact Windows _RTL_MEMORY_STREAM ABI layout */
struct RTL_MEMORY_STREAM_ {
    const RtlIStreamVtbl_ *Vtbl;                            /* +0x00 (x86 & x64) */
    LONG RefCount;                                          /* +0x04 (x86) / +0x08 (x64) */
    ULONG Flags;                                            /* +0x08 (x86) / +0x0C (x64) */
    BYTE *Current;                                          /* +0x0C (x86) / +0x10 (x64) */
    BYTE *Begin;                                            /* +0x10 (x86) / +0x18 (x64) */
    BYTE *End;                                              /* +0x14 (x86) / +0x20 (x64) */
    PRTL_MEMORY_STREAM_FINAL_RELEASE_ROUTINE_ FinalRelease; /* +0x18 (x86) / +0x28 (x64) */
    HANDLE ProcessHandle;                                   /* +0x1C (x86) / +0x30 (x64) */
};
static_assert(offsetof(RTL_MEMORY_STREAM_, Vtbl) == 0x00, "RTL_MEMORY_STREAM.Vtbl");
static_assert(offsetof(RTL_MEMORY_STREAM_, RefCount) == (TT_64 ? 0x08 : 0x04), "RTL_MEMORY_STREAM.RefCount");
static_assert(offsetof(RTL_MEMORY_STREAM_, Flags) == (TT_64 ? 0x0C : 0x08), "RTL_MEMORY_STREAM.Flags");
static_assert(offsetof(RTL_MEMORY_STREAM_, Current) == (TT_64 ? 0x10 : 0x0C), "RTL_MEMORY_STREAM.Current");
static_assert(offsetof(RTL_MEMORY_STREAM_, Begin) == (TT_64 ? 0x18 : 0x10), "RTL_MEMORY_STREAM.Begin");
static_assert(offsetof(RTL_MEMORY_STREAM_, End) == (TT_64 ? 0x20 : 0x14), "RTL_MEMORY_STREAM.End");
static_assert(offsetof(RTL_MEMORY_STREAM_, FinalRelease) == (TT_64 ? 0x28 : 0x18), "RTL_MEMORY_STREAM.FinalRelease");
static_assert(offsetof(RTL_MEMORY_STREAM_, ProcessHandle) == (TT_64 ? 0x30 : 0x1C), "RTL_MEMORY_STREAM.ProcessHandle");
static_assert(sizeof(RTL_MEMORY_STREAM_) == (TT_64 ? 0x38 : 0x20), "RTL_MEMORY_STREAM size");

} // namespace tt_memstream

using namespace tt_memstream;

namespace {

TT_GUID(IID_IUnknown_,          0x00000000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_, 0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IStream_,           0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

constexpr HRESULT HR_OK               = 0x00000000;
constexpr HRESULT HR_NOTIMPL          = (HRESULT)0x80004001;
constexpr HRESULT HR_NOINTERFACE      = (HRESULT)0x80004002;
constexpr HRESULT HR_POINTER          = (HRESULT)0x80004003;
constexpr HRESULT HR_FAIL             = (HRESULT)0x80004005;
constexpr HRESULT HR_INVALIDARG       = (HRESULT)0x80070057;
constexpr HRESULT HR_STG_INVALIDFLAG  = (HRESULT)0x800300FF;
constexpr HRESULT HR_STG_ACCESSDENIED = (HRESULT)0x80030005;

constexpr DWORD STGTY_STREAM_ = 2;
constexpr DWORD STREAM_SEEK_SET_ = 0;
constexpr DWORD STREAM_SEEK_CUR_ = 1;
constexpr DWORD STREAM_SEEK_END_ = 2;

#define API(var, dll, name, ...) \
    typedef __VA_ARGS__; \
    static void *var##_slot_ = nullptr; \
    name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

inline bool guid_eq(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) == 0; }

inline HRESULT hresult_from_nt(NTSTATUS st)
{
    if (st >= 0) return HR_OK;
    return (HRESULT)((ULONG)st | 0x10000000u);
}

inline bool stream_bounds_ok(const RTL_MEMORY_STREAM_ *s)
{
    return s->Begin <= s->End && s->Current >= s->Begin && s->Current <= s->End;
}

} // namespace

static WINAPI HRESULT tt_RtlQueryInterfaceMemoryStream(RtlIStream_ *This, const GUID *riid, void **ppvObject);
static WINAPI ULONG   tt_RtlAddRefMemoryStream(RtlIStream_ *This);
static WINAPI ULONG   tt_RtlReleaseMemoryStream(RtlIStream_ *This);
static WINAPI HRESULT tt_RtlReadMemoryStream(RtlIStream_ *This, void *Buffer, ULONG Length, ULONG *BytesRead);
static WINAPI HRESULT tt_RtlReadOutOfProcessMemoryStream(RtlIStream_ *This, void *Buffer, ULONG Length, ULONG *BytesRead);
static WINAPI HRESULT tt_RtlWriteMemoryStream(RtlIStream_ *This, const void *Buffer, ULONG Length, ULONG *BytesWritten);
static WINAPI HRESULT tt_RtlSeekMemoryStream(RtlIStream_ *This, int64_t RelativeOffset, DWORD Origin, uint64_t *ResultOffset);
static WINAPI HRESULT tt_RtlSetMemoryStreamSize(RtlIStream_ *This, uint64_t NewSize);
static WINAPI HRESULT tt_RtlCopyMemoryStreamTo(RtlIStream_ *This, RtlIStream_ *Target, uint64_t Length, uint64_t *BytesRead, uint64_t *BytesWritten);
static WINAPI HRESULT tt_RtlCopyOutOfProcessMemoryStreamTo(RtlIStream_ *This, RtlIStream_ *Target, uint64_t Length, uint64_t *BytesRead, uint64_t *BytesWritten);
static WINAPI HRESULT tt_RtlCommitMemoryStream(RtlIStream_ *This, DWORD Flags);
static WINAPI HRESULT tt_RtlRevertMemoryStream(RtlIStream_ *This);
static WINAPI HRESULT tt_RtlLockMemoryStreamRegion(RtlIStream_ *This, uint64_t Offset, uint64_t Length, DWORD LockType);
static WINAPI HRESULT tt_RtlUnlockMemoryStreamRegion(RtlIStream_ *This, uint64_t Offset, uint64_t Length, DWORD LockType);
static WINAPI HRESULT tt_RtlStatMemoryStream(RtlIStream_ *This, STATSTG_ *Stats, DWORD Flags);
static WINAPI HRESULT tt_RtlCloneMemoryStream(RtlIStream_ *This, RtlIStream_ **ResultStream);
static WINAPI void    tt_RtlFinalReleaseOutOfProcessMemoryStream(RTL_MEMORY_STREAM_ *Stream);

static const RtlIStreamVtbl_ g_inproc_vtbl = {
    tt_RtlQueryInterfaceMemoryStream,
    tt_RtlAddRefMemoryStream,
    tt_RtlReleaseMemoryStream,
    tt_RtlReadMemoryStream,
    tt_RtlWriteMemoryStream,
    tt_RtlSeekMemoryStream,
    tt_RtlSetMemoryStreamSize,
    tt_RtlCopyMemoryStreamTo,
    tt_RtlCommitMemoryStream,
    tt_RtlRevertMemoryStream,
    tt_RtlLockMemoryStreamRegion,
    tt_RtlUnlockMemoryStreamRegion,
    tt_RtlStatMemoryStream,
    tt_RtlCloneMemoryStream,
};

static const RtlIStreamVtbl_ g_oop_vtbl = {
    tt_RtlQueryInterfaceMemoryStream,
    tt_RtlAddRefMemoryStream,
    tt_RtlReleaseMemoryStream,
    tt_RtlReadOutOfProcessMemoryStream,
    tt_RtlWriteMemoryStream,
    tt_RtlSeekMemoryStream,
    tt_RtlSetMemoryStreamSize,
    tt_RtlCopyOutOfProcessMemoryStreamTo,
    tt_RtlCommitMemoryStream,
    tt_RtlRevertMemoryStream,
    tt_RtlLockMemoryStreamRegion,
    tt_RtlUnlockMemoryStreamRegion,
    tt_RtlStatMemoryStream,
    tt_RtlCloneMemoryStream,
};

static pthread_mutex_t g_vtbl_lock = PTHREAD_MUTEX_INITIALIZER;
static const RtlIStreamVtbl_ *g_inproc_vtbl_guest = nullptr;
static const RtlIStreamVtbl_ *g_oop_vtbl_guest = nullptr;
static PRTL_MEMORY_STREAM_FINAL_RELEASE_ROUTINE_ g_oop_final_release_guest = nullptr;

static void *resolve_ntdll_export(HANDLE hnt, void *(WINAPI *get_proc)(HANDLE, const char *),
                                  const char *name, void *fallback)
{
    if (hnt && get_proc) {
        void *p = get_proc(hnt, name);
        if (p) return p;
    }
    return fallback;
}

/* Populate both singleton IStream vtables and the OOP FinalRelease pointer with real in-image
 * ntdll.dll PE export addresses in read-only guest user memory (zero host ELF pointer leaks). */
static void ensure_memstream_vtables(void)
{
    if (__atomic_load_n(&g_inproc_vtbl_guest, __ATOMIC_ACQUIRE)) return;

    struct KeepLastError {
        bool ok;
        DWORD e;
        KeepLastError() : ok(tt_thread_has_teb()), e(ok ? tt_get_last_error() : 0) {}
        ~KeepLastError() { if (ok) tt_set_last_error(e); }
    } keep;

    tt::ScopedLock l(g_vtbl_lock);
    if (g_inproc_vtbl_guest) return;

    API(get_mod, "kernel32", GetModuleHandleA, HANDLE (WINAPI *GetModuleHandleA_t)(const char *));
    API(get_proc, "kernel32", GetProcAddress, void *(WINAPI *GetProcAddress_t)(HANDLE, const char *));
    HANDLE hnt = get_mod ? get_mod("ntdll.dll") : nullptr;

    RtlIStreamVtbl_ inproc = {};
    inproc.QueryInterface = (decltype(inproc.QueryInterface))resolve_ntdll_export(hnt, get_proc, "RtlQueryInterfaceMemoryStream", (void *)tt_RtlQueryInterfaceMemoryStream);
    inproc.AddRef         = (decltype(inproc.AddRef))        resolve_ntdll_export(hnt, get_proc, "RtlAddRefMemoryStream",         (void *)tt_RtlAddRefMemoryStream);
    inproc.Release        = (decltype(inproc.Release))       resolve_ntdll_export(hnt, get_proc, "RtlReleaseMemoryStream",        (void *)tt_RtlReleaseMemoryStream);
    inproc.Read           = (decltype(inproc.Read))          resolve_ntdll_export(hnt, get_proc, "RtlReadMemoryStream",           (void *)tt_RtlReadMemoryStream);
    inproc.Write          = (decltype(inproc.Write))         resolve_ntdll_export(hnt, get_proc, "RtlWriteMemoryStream",          (void *)tt_RtlWriteMemoryStream);
    inproc.Seek           = (decltype(inproc.Seek))          resolve_ntdll_export(hnt, get_proc, "RtlSeekMemoryStream",           (void *)tt_RtlSeekMemoryStream);
    inproc.SetSize        = (decltype(inproc.SetSize))       resolve_ntdll_export(hnt, get_proc, "RtlSetMemoryStreamSize",        (void *)tt_RtlSetMemoryStreamSize);
    inproc.CopyTo         = (decltype(inproc.CopyTo))        resolve_ntdll_export(hnt, get_proc, "RtlCopyMemoryStreamTo",         (void *)tt_RtlCopyMemoryStreamTo);
    inproc.Commit         = (decltype(inproc.Commit))        resolve_ntdll_export(hnt, get_proc, "RtlCommitMemoryStream",         (void *)tt_RtlCommitMemoryStream);
    inproc.Revert         = (decltype(inproc.Revert))        resolve_ntdll_export(hnt, get_proc, "RtlRevertMemoryStream",         (void *)tt_RtlRevertMemoryStream);
    inproc.LockRegion     = (decltype(inproc.LockRegion))    resolve_ntdll_export(hnt, get_proc, "RtlLockMemoryStreamRegion",     (void *)tt_RtlLockMemoryStreamRegion);
    inproc.UnlockRegion   = (decltype(inproc.UnlockRegion))  resolve_ntdll_export(hnt, get_proc, "RtlUnlockMemoryStreamRegion",   (void *)tt_RtlUnlockMemoryStreamRegion);
    inproc.Stat           = (decltype(inproc.Stat))          resolve_ntdll_export(hnt, get_proc, "RtlStatMemoryStream",           (void *)tt_RtlStatMemoryStream);
    inproc.Clone          = (decltype(inproc.Clone))         resolve_ntdll_export(hnt, get_proc, "RtlCloneMemoryStream",          (void *)tt_RtlCloneMemoryStream);

    RtlIStreamVtbl_ oop = inproc;
    oop.Read   = (decltype(oop.Read))  resolve_ntdll_export(hnt, get_proc, "RtlReadOutOfProcessMemoryStream",   (void *)tt_RtlReadOutOfProcessMemoryStream);
    oop.CopyTo = (decltype(oop.CopyTo))resolve_ntdll_export(hnt, get_proc, "RtlCopyOutOfProcessMemoryStreamTo", (void *)tt_RtlCopyOutOfProcessMemoryStreamTo);

    auto final_oop = (PRTL_MEMORY_STREAM_FINAL_RELEASE_ROUTINE_)resolve_ntdll_export(
        hnt, get_proc, "RtlFinalReleaseOutOfProcessMemoryStream", (void *)tt_RtlFinalReleaseOutOfProcessMemoryStream);

    void *page = tt_vm_mmap_user(4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page && page != MAP_FAILED) {
        auto *vtbls = static_cast<RtlIStreamVtbl_ *>(page);
        vtbls[0] = inproc;
        vtbls[1] = oop;
        mprotect(page, 4096, PROT_READ);
        __atomic_store_n(&g_oop_final_release_guest, final_oop, __ATOMIC_RELEASE);
        __atomic_store_n(&g_oop_vtbl_guest, &vtbls[1], __ATOMIC_RELEASE);
        __atomic_store_n(&g_inproc_vtbl_guest, &vtbls[0], __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&g_oop_final_release_guest, final_oop, __ATOMIC_RELEASE);
        __atomic_store_n(&g_oop_vtbl_guest, &g_oop_vtbl, __ATOMIC_RELEASE);
        __atomic_store_n(&g_inproc_vtbl_guest, &g_inproc_vtbl, __ATOMIC_RELEASE);
    }
}

static WINAPI void tt_RtlInitMemoryStream(RTL_MEMORY_STREAM_ *Stream)
{
    NTSTATUS pst = 0;
    if (!Stream || !tt_probe_write_range(Stream, sizeof(*Stream), &pst)) return;
    ensure_memstream_vtables();
    memset(Stream, 0, sizeof(*Stream));
    Stream->Vtbl = __atomic_load_n(&g_inproc_vtbl_guest, __ATOMIC_ACQUIRE);
}

static WINAPI void tt_RtlInitOutOfProcessMemoryStream(RTL_MEMORY_STREAM_ *Stream)
{
    NTSTATUS pst = 0;
    if (!Stream || !tt_probe_write_range(Stream, sizeof(*Stream), &pst)) return;
    ensure_memstream_vtables();
    memset(Stream, 0, sizeof(*Stream));
    Stream->Vtbl = __atomic_load_n(&g_oop_vtbl_guest, __ATOMIC_ACQUIRE);
    Stream->FinalRelease = __atomic_load_n(&g_oop_final_release_guest, __ATOMIC_ACQUIRE);
}

static WINAPI void tt_RtlFinalReleaseOutOfProcessMemoryStream(RTL_MEMORY_STREAM_ *Stream)
{
    NTSTATUS pst = 0;
    if (!Stream || !tt_probe_write_range(Stream, sizeof(*Stream), &pst)) return;
    HANDLE h = Stream->ProcessHandle;
    if (h) {
        Stream->ProcessHandle = nullptr;
        /* Never close the current-process pseudo-handle (-1). */
        if (h != (HANDLE)(LONG_PTR)-1) {
            API(nt_close, "ntdll", NtClose, NTSTATUS (WINAPI *NtClose_t)(HANDLE));
            if (nt_close) nt_close(h);
        }
    }
}

static WINAPI HRESULT tt_RtlQueryInterfaceMemoryStream(RtlIStream_ *This, const GUID *riid, void **ppvObject)
{
    NTSTATUS pst = 0;
    if (!ppvObject) return HR_POINTER;
    if (!tt_probe_write_range(ppvObject, sizeof(void *), &pst)) return HR_POINTER;
    void *nil = nullptr;
    memcpy(ppvObject, &nil, sizeof(nil));

    if (!This || !riid) return HR_INVALIDARG;
    GUID id = {};
    if (!tt_probe_read_val(riid, &id, &pst)) return HR_INVALIDARG;
    if (!tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return HR_INVALIDARG;

    if (guid_eq(id, IID_IUnknown_) || guid_eq(id, IID_ISequentialStream_) || guid_eq(id, IID_IStream_)) {
        tt_RtlAddRefMemoryStream(This);
        void *res = This;
        memcpy(ppvObject, &res, sizeof(res));
        return HR_OK;
    }
    return HR_NOINTERFACE;
}

static WINAPI ULONG tt_RtlAddRefMemoryStream(RtlIStream_ *This)
{
    NTSTATUS pst = 0;
    if (!This || !tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return 0;
    auto *s = reinterpret_cast<RTL_MEMORY_STREAM_ *>(This);
    return (ULONG)__atomic_add_fetch(&s->RefCount, 1, __ATOMIC_ACQ_REL);
}

static WINAPI ULONG tt_RtlReleaseMemoryStream(RtlIStream_ *This)
{
    NTSTATUS pst = 0;
    if (!This || !tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return 0;
    auto *s = reinterpret_cast<RTL_MEMORY_STREAM_ *>(This);
    LONG r = __atomic_sub_fetch(&s->RefCount, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        PRTL_MEMORY_STREAM_FINAL_RELEASE_ROUTINE_ cb = s->FinalRelease;
        PRTL_MEMORY_STREAM_FINAL_RELEASE_ROUTINE_ oop_final =
            __atomic_load_n(&g_oop_final_release_guest, __ATOMIC_ACQUIRE);
        if (cb == tt_RtlFinalReleaseOutOfProcessMemoryStream ||
            (oop_final && cb == oop_final)) {
            tt_RtlFinalReleaseOutOfProcessMemoryStream(s);
        } else if (cb && tt_code_callable((const void *)cb)) {
            tt::AppCall app;
            cb(s);
        }
    }
    return (ULONG)r;
}

static WINAPI HRESULT tt_RtlReadMemoryStream(RtlIStream_ *This, void *Buffer, ULONG Length, ULONG *BytesRead)
{
    NTSTATUS pst = 0;
    if (BytesRead) {
        if (!tt_probe_write_range(BytesRead, sizeof(ULONG), &pst)) return HR_POINTER;
        ULONG zero = 0;
        memcpy(BytesRead, &zero, sizeof(zero));
    }
    if (!This || !tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return HR_INVALIDARG;
    if (Length > 0 && (!Buffer || !tt_probe_write_range(Buffer, Length, &pst))) return HR_POINTER;

    auto *s = reinterpret_cast<RTL_MEMORY_STREAM_ *>(This);
    if (!stream_bounds_ok(s)) return HR_INVALIDARG;

    size_t avail = (size_t)((uintptr_t)s->End - (uintptr_t)s->Current);
    ULONG to_read = (avail < (size_t)Length) ? (ULONG)avail : Length;
    if (to_read > 0) {
        if (!tt_probe_read_range(s->Current, to_read, &pst)) return hresult_from_nt(pst);
        memcpy(Buffer, s->Current, to_read);
        s->Current += to_read;
    }
    if (BytesRead) memcpy(BytesRead, &to_read, sizeof(to_read));
    return HR_OK;
}

static HRESULT rtl_read_oop_memstream_impl(RtlIStream_ *This, void *Buffer, ULONG Length, ULONG *BytesRead, bool probe_buf)
{
    NTSTATUS pst = 0;
    if (BytesRead) {
        if (probe_buf && !tt_probe_write_range(BytesRead, sizeof(ULONG), &pst)) return HR_POINTER;
        ULONG zero = 0;
        memcpy(BytesRead, &zero, sizeof(zero));
    }
    if (!This || !tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return HR_INVALIDARG;
    if (Length > 0 && (!Buffer || (probe_buf && !tt_probe_write_range(Buffer, Length, &pst)))) return HR_POINTER;

    auto *s = reinterpret_cast<RTL_MEMORY_STREAM_ *>(This);
    if (!stream_bounds_ok(s)) return HR_INVALIDARG;

    size_t avail = (size_t)((uintptr_t)s->End - (uintptr_t)s->Current);
    ULONG to_read = (avail < (size_t)Length) ? (ULONG)avail : Length;
    if (to_read == 0) return HR_OK;

    if (!s->ProcessHandle) return HR_INVALIDARG;

    SIZE_T actual = 0;
    NTSTATUS st = tt_nt_read_virtual_memory_internal(s->ProcessHandle, s->Current, Buffer, (SIZE_T)to_read, &actual);
    if (actual > (SIZE_T)to_read) actual = (SIZE_T)to_read;
    s->Current += actual;
    if (BytesRead) {
        ULONG got = (ULONG)actual;
        memcpy(BytesRead, &got, sizeof(got));
    }
    if (st < 0) return hresult_from_nt(st);
    return HR_OK;
}

static WINAPI HRESULT tt_RtlReadOutOfProcessMemoryStream(RtlIStream_ *This, void *Buffer, ULONG Length, ULONG *BytesRead)
{
    return rtl_read_oop_memstream_impl(This, Buffer, Length, BytesRead, true);
}

static WINAPI HRESULT tt_RtlWriteMemoryStream(RtlIStream_ *This, const void *Buffer, ULONG Length, ULONG *BytesWritten)
{
    (void)This;
    (void)Buffer;
    (void)Length;
    NTSTATUS pst = 0;
    if (BytesWritten && tt_probe_write_range(BytesWritten, sizeof(ULONG), &pst)) {
        ULONG zero = 0;
        memcpy(BytesWritten, &zero, sizeof(zero));
    }
    return HR_NOTIMPL;
}

static WINAPI HRESULT tt_RtlSeekMemoryStream(RtlIStream_ *This, int64_t RelativeOffset, DWORD Origin, uint64_t *ResultOffset)
{
    NTSTATUS pst = 0;
    if (!This || !tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return HR_INVALIDARG;
    if (ResultOffset && !tt_probe_write_range(ResultOffset, sizeof(uint64_t), &pst)) return HR_POINTER;

    auto *s = reinterpret_cast<RTL_MEMORY_STREAM_ *>(This);
    if (!stream_bounds_ok(s)) return HR_INVALIDARG;

    uint64_t size = (uint64_t)((uintptr_t)s->End - (uintptr_t)s->Begin);
    uint64_t cur = (uint64_t)((uintptr_t)s->Current - (uintptr_t)s->Begin);
    if (size > (uint64_t)INT64_MAX || cur > (uint64_t)INT64_MAX) return HR_INVALIDARG;

    int64_t base = 0;
    switch (Origin) {
    case STREAM_SEEK_SET_: base = 0; break;
    case STREAM_SEEK_CUR_: base = (int64_t)cur; break;
    case STREAM_SEEK_END_: base = (int64_t)size; break;
    default: return HR_INVALIDARG;
    }

    int64_t next = 0;
    if (__builtin_add_overflow(base, RelativeOffset, &next)) return HR_INVALIDARG;
    if (next < 0 || (uint64_t)next > size) return HR_INVALIDARG;

    s->Current = s->Begin + (size_t)next;
    if (ResultOffset) {
        uint64_t out = (uint64_t)next;
        memcpy(ResultOffset, &out, sizeof(out));
    }
    return HR_OK;
}

static WINAPI HRESULT tt_RtlSetMemoryStreamSize(RtlIStream_ *This, uint64_t NewSize)
{
    (void)This;
    (void)NewSize;
    return HR_NOTIMPL;
}

static WINAPI HRESULT tt_RtlCopyMemoryStreamTo(RtlIStream_ *This, RtlIStream_ *Target, uint64_t Length,
                                               uint64_t *BytesRead, uint64_t *BytesWritten)
{
    NTSTATUS pst = 0;
    if (BytesRead) {
        if (!tt_probe_write_range(BytesRead, sizeof(uint64_t), &pst)) return HR_POINTER;
        uint64_t z = 0;
        memcpy(BytesRead, &z, sizeof(z));
    }
    if (BytesWritten) {
        if (!tt_probe_write_range(BytesWritten, sizeof(uint64_t), &pst)) return HR_POINTER;
        uint64_t z = 0;
        memcpy(BytesWritten, &z, sizeof(z));
    }
    if (!This || !Target) return HR_INVALIDARG;
    if (!tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return HR_INVALIDARG;

    const RtlIStreamVtbl_ *tvtbl = nullptr;
    if (!tt_probe_read_val(&Target->lpVtbl, &tvtbl, &pst) || !tvtbl ||
        !tt_probe_read_range(tvtbl, sizeof(*tvtbl), &pst))
        return HR_INVALIDARG;
    HRESULT (WINAPI *write_fn)(RtlIStream_ *, const void *, ULONG, ULONG *) = nullptr;
    if (!tt_probe_read_val(&tvtbl->Write, &write_fn, &pst) || !tt_code_callable((const void *)write_fn))
        return HR_INVALIDARG;

    auto *s = reinterpret_cast<RTL_MEMORY_STREAM_ *>(This);
    if (!stream_bounds_ok(s)) return HR_INVALIDARG;

    uint64_t avail = (uint64_t)((uintptr_t)s->End - (uintptr_t)s->Current);
    uint64_t remaining = (Length < avail) ? Length : avail;
    uint64_t total_read = 0, total_written = 0;
    HRESULT hr = HR_OK;

    tt::GuestScratch<ULONG> written_sc;
    if (!written_sc) return E_OUTOFMEMORY;
    tt::UnwindUndo free_w(written_sc.heap ? (void *)written_sc.get() : nullptr,
                          [](void *p) { if (p) tt_heap_free(p); });

    while (remaining > 0) {
        if (!stream_bounds_ok(s)) { hr = HR_INVALIDARG; break; }
        uint64_t cur_avail = (uint64_t)((uintptr_t)s->End - (uintptr_t)s->Current);
        if (cur_avail == 0) break;
        if (remaining > cur_avail) remaining = cur_avail;
        ULONG chunk = (remaining > 0x10000u) ? 0x10000u : (ULONG)remaining;
        BYTE *cur = s->Current;
        if (!tt_probe_read_range(cur, chunk, &pst)) {
            hr = hresult_from_nt(pst);
            break;
        }
        *written_sc.get() = 0;
        {
            tt::AppCall app;
            hr = write_fn(Target, cur, chunk, written_sc.get());
        }
        ULONG got_written = *written_sc.get();
        total_read += chunk;
        total_written += got_written;
        remaining -= chunk;
        if (!tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) {
            if (hr >= 0) hr = hresult_from_nt(pst);
            break;
        }
        if (!stream_bounds_ok(s)) {
            if (hr >= 0) hr = HR_INVALIDARG;
            break;
        }
        uint64_t post_avail = (uint64_t)((uintptr_t)s->End - (uintptr_t)s->Current);
        if ((uint64_t)chunk <= post_avail) {
            s->Current += chunk;
        } else {
            s->Current = s->End;
            if (hr >= 0) hr = HR_INVALIDARG;
            break;
        }
        if (hr < 0) break;
    }

    if (BytesRead && !tt_poke_copy(BytesRead, &total_read, sizeof(total_read))) return HR_POINTER;
    if (BytesWritten && !tt_poke_copy(BytesWritten, &total_written, sizeof(total_written))) return HR_POINTER;
    return hr;
}

static WINAPI HRESULT tt_RtlCopyOutOfProcessMemoryStreamTo(RtlIStream_ *This, RtlIStream_ *Target, uint64_t Length,
                                                           uint64_t *BytesRead, uint64_t *BytesWritten)
{
    NTSTATUS pst = 0;
    if (BytesRead) {
        if (!tt_probe_write_range(BytesRead, sizeof(uint64_t), &pst)) return HR_POINTER;
        uint64_t z = 0;
        memcpy(BytesRead, &z, sizeof(z));
    }
    if (BytesWritten) {
        if (!tt_probe_write_range(BytesWritten, sizeof(uint64_t), &pst)) return HR_POINTER;
        uint64_t z = 0;
        memcpy(BytesWritten, &z, sizeof(z));
    }
    if (!This || !Target) return HR_INVALIDARG;
    if (!tt_probe_write_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return HR_INVALIDARG;

    const RtlIStreamVtbl_ *tvtbl = nullptr;
    if (!tt_probe_read_val(&Target->lpVtbl, &tvtbl, &pst) || !tvtbl ||
        !tt_probe_read_range(tvtbl, sizeof(*tvtbl), &pst))
        return HR_INVALIDARG;
    HRESULT (WINAPI *write_fn)(RtlIStream_ *, const void *, ULONG, ULONG *) = nullptr;
    if (!tt_probe_read_val(&tvtbl->Write, &write_fn, &pst) || !tt_code_callable((const void *)write_fn))
        return HR_INVALIDARG;

    auto *s = reinterpret_cast<RTL_MEMORY_STREAM_ *>(This);
    if (!stream_bounds_ok(s)) return HR_INVALIDARG;

    uint64_t avail = (uint64_t)((uintptr_t)s->End - (uintptr_t)s->Current);
    uint64_t remaining = (Length < avail) ? Length : avail;
    uint64_t total_read = 0, total_written = 0;
    HRESULT hr = HR_OK;

    /* Allocate bounce buffer & written count in guest heap so tvtbl->Write (which may probe its args) succeeds on i386 non-LAA too. */
    struct copy_scratch_ { BYTE buf[4096]; ULONG written; };
    auto *sc = static_cast<copy_scratch_ *>(tt_heap_alloc(sizeof(copy_scratch_), false));
    if (!sc) return E_OUTOFMEMORY;
    tt::UnwindUndo free_sc(sc, [](void *p) { tt_heap_free(p); });
    while (remaining > 0) {
        ULONG want = (remaining > sizeof(sc->buf)) ? (ULONG)sizeof(sc->buf) : (ULONG)remaining;
        ULONG got = 0;
        HRESULT read_hr = rtl_read_oop_memstream_impl(This, sc->buf, want, &got, false);
        if (got > 0) {
            total_read += got;
            sc->written = 0;
            HRESULT write_hr = HR_OK;
            {
                tt::AppCall app;
                write_hr = write_fn(Target, sc->buf, got, &sc->written);
            }
            total_written += sc->written;
            remaining -= got;
            if (write_hr < 0) {
                hr = write_hr;
                break;
            }
        }
        if (read_hr < 0) {
            hr = read_hr;
            break;
        }
        if (got == 0) break;
    }
    free_sc.end();
    tt_heap_free(sc);

    if (BytesRead && !tt_poke_copy(BytesRead, &total_read, sizeof(total_read))) return HR_POINTER;
    if (BytesWritten && !tt_poke_copy(BytesWritten, &total_written, sizeof(total_written))) return HR_POINTER;
    return hr;
}

static WINAPI HRESULT tt_RtlCommitMemoryStream(RtlIStream_ *This, DWORD Flags)
{
    (void)This;
    (void)Flags;
    return HR_NOTIMPL;
}

static WINAPI HRESULT tt_RtlRevertMemoryStream(RtlIStream_ *This)
{
    (void)This;
    return HR_NOTIMPL;
}

static WINAPI HRESULT tt_RtlLockMemoryStreamRegion(RtlIStream_ *This, uint64_t Offset, uint64_t Length, DWORD LockType)
{
    (void)This;
    (void)Offset;
    (void)Length;
    (void)LockType;
    return HR_NOTIMPL;
}

static WINAPI HRESULT tt_RtlUnlockMemoryStreamRegion(RtlIStream_ *This, uint64_t Offset, uint64_t Length, DWORD LockType)
{
    (void)This;
    (void)Offset;
    (void)Length;
    (void)LockType;
    return HR_NOTIMPL;
}

static WINAPI HRESULT tt_RtlStatMemoryStream(RtlIStream_ *This, STATSTG_ *Stats, DWORD Flags)
{
    NTSTATUS pst = 0;
    if (!This || !Stats) return HR_INVALIDARG;
    if (!tt_probe_read_range(This, sizeof(RTL_MEMORY_STREAM_), &pst)) return HR_INVALIDARG;
    if (!tt_probe_write_range(Stats, sizeof(*Stats), &pst)) return HR_POINTER;
    /* STATFLAG_DEFAULT (0), STATFLAG_NONAME (1), STATFLAG_NOOPEN (2) */
    if (Flags & ~3u) return HR_STG_INVALIDFLAG;

    const auto *s = reinterpret_cast<const RTL_MEMORY_STREAM_ *>(This);
    if (!stream_bounds_ok(s)) return HR_INVALIDARG;

    memset(Stats, 0, sizeof(*Stats));
    Stats->type = STGTY_STREAM_;
    Stats->cbSize = (uint64_t)((uintptr_t)s->End - (uintptr_t)s->Begin);
    return HR_OK;
}

static WINAPI HRESULT tt_RtlCloneMemoryStream(RtlIStream_ *This, RtlIStream_ **ResultStream)
{
    (void)This;
    NTSTATUS pst = 0;
    if (ResultStream && tt_probe_write_range(ResultStream, sizeof(void *), &pst)) {
        void *nil = nullptr;
        memcpy(ResultStream, &nil, sizeof(nil));
    }
    return HR_NOTIMPL;
}

TT_EXPORTS("ntdll", ntdll_memstream,
    TT_X(RtlInitMemoryStream),
    TT_X(RtlInitOutOfProcessMemoryStream),
    TT_X(RtlFinalReleaseOutOfProcessMemoryStream),
    TT_X(RtlQueryInterfaceMemoryStream),
    TT_X(RtlAddRefMemoryStream),
    TT_X(RtlReleaseMemoryStream),
    TT_X(RtlReadMemoryStream),
    TT_X(RtlReadOutOfProcessMemoryStream),
    TT_X(RtlWriteMemoryStream),
    TT_X(RtlSeekMemoryStream),
    TT_X(RtlSetMemoryStreamSize),
    TT_X(RtlCopyMemoryStreamTo),
    TT_X(RtlCopyOutOfProcessMemoryStreamTo),
    TT_X(RtlCommitMemoryStream),
    TT_X(RtlRevertMemoryStream),
    TT_X(RtlLockMemoryStreamRegion),
    TT_X(RtlUnlockMemoryStreamRegion),
    TT_X(RtlStatMemoryStream),
    TT_X(RtlCloneMemoryStream))
