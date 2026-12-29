/*
 * Enclave, Profiling, Auxiliary Counter, and File Quota/Copy syscalls
 * (ntdll.dll Wave 4, Topic 533):
 *   Enclave (5):      NtCreateEnclave, NtLoadEnclaveData, NtInitializeEnclave,
 *                     NtCallEnclave, NtTerminateEnclave
 *   Profiling (4):    NtCreateProfile, NtCreateProfileEx, NtStartProfile, NtStopProfile
 *   AuxCounter (1):   NtQueryAuxiliaryCounterFrequency
 *   File/Quota (3):   NtCopyFileChunk, NtQueryQuotaInformationFile, NtSetQuotaInformationFile
 *   (+ paired Zw* exports).
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

extern bool tt_privilege_enabled(DWORD luid);

namespace {

constexpr NTSTATUS ST_OK                       = 0;
constexpr NTSTATUS ST_NO_MORE_ENTRIES          = (NTSTATUS)0x8000001A;
constexpr NTSTATUS ST_ACCESS_VIOLATION         = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE           = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER        = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_END_OF_FILE              = (NTSTATUS)0xC0000011;
constexpr NTSTATUS ST_NO_MEMORY                = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED            = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL         = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH     = (NTSTATUS)0xC0000024;
constexpr NTSTATUS ST_PRIVILEGE_NOT_HELD       = (NTSTATUS)0xC0000061;
constexpr NTSTATUS ST_INVALID_SID              = (NTSTATUS)0xC0000078;
constexpr NTSTATUS ST_DISK_FULL                = (NTSTATUS)0xC000007F;
constexpr NTSTATUS ST_PROFILING_NOT_STARTED    = (NTSTATUS)0xC00000B7;
constexpr NTSTATUS ST_PROFILING_NOT_STOPPED    = (NTSTATUS)0xC00000B8;
constexpr NTSTATUS ST_NOT_SUPPORTED            = (NTSTATUS)0xC00000BB;
constexpr NTSTATUS ST_INVALID_PARAMETER_7      = (NTSTATUS)0xC00000F5;
constexpr NTSTATUS ST_IO_DEVICE_ERROR          = (NTSTATUS)0xC0000185;

constexpr int PROFILE_KIND = 0x50524F46; /* 'PROF' */

constexpr DWORD PROFILE_CONTROL_    = 0x0001u;
constexpr DWORD PROFILE_ALL_ACCESS_ = 0x000F0001u;

constexpr DWORD PROCESS_VM_OPERATION_      = 0x0008u;
constexpr DWORD PROCESS_VM_WRITE_          = 0x0020u;
constexpr DWORD PROCESS_QUERY_INFORMATION_ = 0x0400u;

constexpr DWORD FILE_READ_DATA_      = 0x0001u;
constexpr DWORD FILE_WRITE_DATA_     = 0x0002u;
constexpr DWORD EVENT_MODIFY_STATE_  = 0x0002u;

struct IOSB_ {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
};
static_assert(sizeof(IOSB_) == (sizeof(void *) == 8 ? 16 : 8), "IO_STATUS_BLOCK size");

struct GROUP_AFFINITY_ {
    ULONG_PTR Mask;
    USHORT Group;
    USHORT Reserved[3];
};
static_assert(sizeof(GROUP_AFFINITY_) == (sizeof(void *) == 8 ? 16 : 12), "GROUP_AFFINITY size");

inline bool is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

inline bool probe_rd(const void *p, size_t n, NTSTATUS *st) { return tt_probe_read_range(p, n, st); }
inline bool probe_wr(void *p, size_t n, NTSTATUS *st) { return tt_probe_write_range(p, n, st); }

bool poke_iosb(IOSB_ *iosb, NTSTATUS status, ULONG_PTR info)
{
    if (!tt_mem_writable_ms(iosb, sizeof(*iosb))) return false;
    return tt_probe_poke_copy(&iosb->Status, &status, sizeof(status)) &&
           tt_probe_poke_copy(&iosb->Information, &info, sizeof(info));
}

NTSTATUS validate_process_handle(HANDLE h, DWORD req_access)
{
    if ((LONG_PTR)h == -1) return ST_OK;
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD granted; tt::Ref r = tt_ref_rights(h, 0, &granted);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_PROCESS) return ST_OBJECT_TYPE_MISMATCH;
    if (req_access) {
        if (granted && (granted & req_access) != req_access) return ST_ACCESS_DENIED;
    }
    return ST_OK;
}

DWORD map_profile_access(DWORD access)
{
    DWORD r = access & PROFILE_ALL_ACCESS_;
    if (access & 0x10000000u /* GENERIC_ALL */)     r |= PROFILE_ALL_ACCESS_;
    if (access & 0x80000000u /* GENERIC_READ */)    r |= 0x00020001u;
    if (access & 0x40000000u /* GENERIC_WRITE */)   r |= 0x00020001u;
    if (access & 0x20000000u /* GENERIC_EXECUTE */) r |= 0x00020001u;
    if (access & 0x02000000u /* MAXIMUM_ALLOWED */) r |= PROFILE_ALL_ACCESS_;
    return r ? r : 0x00800000u; /* TT_ACCESS_NONE */
}

struct ProfileObj {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    void *profile_base = nullptr;
    SIZE_T profile_size = 0;
    ULONG bucket_shift = 0;
    ULONG *buffer = nullptr;
    ULONG buffer_size = 0;
    ULONG source = 0;
    bool started = false;

    ~ProfileObj() { pthread_mutex_destroy(&mu); }
};

void profile_destroy(void *p) { delete (ProfileObj *)p; }

NTSTATUS ref_profile(HANDLE h, DWORD req_right, tt::Ref &ref_out, ProfileObj **prof_out)
{
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD granted; ref_out = tt_ref_rights(h, 0, &granted);
    if (!ref_out) return ST_INVALID_HANDLE;
    if (ref_out->type != TT_OBJ_CUSTOM || ref_out->u.custom.kind != PROFILE_KIND || !ref_out->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (req_right) {
        if (granted && (granted & req_right) != req_right) return ST_ACCESS_DENIED;
    }
    *prof_out = (ProfileObj *)ref_out->u.custom.data;
    return ST_OK;
}

NTSTATUS create_profile_common(HANDLE *out, HANDLE proc, void *base, SIZE_T size, ULONG bucket_shift,
                               ULONG *buf, ULONG buf_size, ULONG source)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    if (buf_size == 0) return ST_INVALID_PARAMETER_7;
    if (!buf) return ST_ACCESS_VIOLATION;
    if (!probe_wr(buf, buf_size, &st)) return st;
    if (size == 0 || bucket_shift < 2 || bucket_shift > 31) return ST_INVALID_PARAMETER;
    if (source > 32) return ST_INVALID_PARAMETER;

    size_t buckets = ((size_t)(size - 1) >> bucket_shift) + 1;
    size_t need_bytes = 0;
    if (__builtin_mul_overflow(buckets, sizeof(ULONG), &need_bytes)) return ST_INVALID_PARAMETER;
    if ((size_t)buf_size < need_bytes) return ST_BUFFER_TOO_SMALL;

    if (proc) {
        if ((st = validate_process_handle(proc, PROCESS_QUERY_INFORMATION_))) return st;
    } else {
        /* NULL process requests system-wide profiling, which requires SeSystemProfilePrivilege (11) */
        if (!tt_privilege_enabled(11)) return ST_PRIVILEGE_NOT_HELD;
    }

    auto *p = new (std::nothrow) ProfileObj();
    if (!p) return ST_NO_MEMORY;
    p->profile_base = base;
    p->profile_size = size;
    p->bucket_shift = bucket_shift;
    p->buffer = buf;
    p->buffer_size = buf_size;
    p->source = source;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete p; return ST_NO_MEMORY; }
    o->u.custom.kind = PROFILE_KIND;
    o->u.custom.data = p;
    o->u.custom.destroy = profile_destroy;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_access(o, PROFILE_ALL_ACCESS_);
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

} // namespace

DWORD tt_profile_rights(DWORD access) { return map_profile_access(access); }

/* ================================================================== Enclave (5 syscalls) */

static WINAPI NTSTATUS tt_NtCreateEnclave(HANDLE proc, void **base_addr, ULONG_PTR zero_bits,
                                          SIZE_T size, SIZE_T init_commit, ULONG enclave_type,
                                          void *enclave_info, ULONG enclave_info_len,
                                          ULONG *enclave_error)
{
    (void)zero_bits; (void)size; (void)init_commit; (void)enclave_type;
    NTSTATUS st = 0;
    if (!probe_rd(base_addr, sizeof *base_addr, &st) || !probe_wr(base_addr, sizeof *base_addr, &st)) return st;
    if (enclave_info_len && !probe_rd(enclave_info, enclave_info_len, &st)) return st;
    if (enclave_error && !probe_wr(enclave_error, sizeof *enclave_error, &st)) return st;
    if ((st = validate_process_handle(proc, PROCESS_VM_OPERATION_))) return st;

    if (enclave_error) { ULONG z = 0; if (!tt_probe_poke_copy(enclave_error, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtLoadEnclaveData(HANDLE proc, void *base_addr, void *buf, SIZE_T buf_size,
                                            ULONG protect, void *page_info, ULONG page_info_len,
                                            SIZE_T *bytes_written, ULONG *enclave_error)
{
    (void)protect;
    NTSTATUS st = 0;
    if (buf_size && !probe_rd(buf, buf_size, &st)) return st;
    if (page_info_len && !probe_rd(page_info, page_info_len, &st)) return st;
    if (bytes_written && !probe_wr(bytes_written, sizeof *bytes_written, &st)) return st;
    if (enclave_error && !probe_wr(enclave_error, sizeof *enclave_error, &st)) return st;
    if ((st = validate_process_handle(proc, PROCESS_VM_WRITE_))) return st;

    if (!base_addr || buf_size == 0) return ST_INVALID_PARAMETER;
    if (bytes_written) { SIZE_T z = 0; if (!tt_probe_poke_copy(bytes_written, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    if (enclave_error) { ULONG z = 0; if (!tt_probe_poke_copy(enclave_error, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtInitializeEnclave(HANDLE proc, void *base_addr, void *enclave_info,
                                              ULONG enclave_info_len, ULONG *enclave_error)
{
    NTSTATUS st = 0;
    if (enclave_info_len && !probe_rd(enclave_info, enclave_info_len, &st)) return st;
    if (enclave_error && !probe_wr(enclave_error, sizeof *enclave_error, &st)) return st;
    if ((st = validate_process_handle(proc, PROCESS_VM_OPERATION_))) return st;

    if (!base_addr) return ST_INVALID_PARAMETER;
    if (enclave_error) { ULONG z = 0; if (!tt_probe_poke_copy(enclave_error, &z, sizeof z)) return ST_ACCESS_VIOLATION; }
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtCallEnclave(void *routine, void *reserved, BOOLEAN wait_for_thread, void **param_ret)
{
    (void)reserved; (void)wait_for_thread;
    NTSTATUS st = 0;
    if (!probe_rd(param_ret, sizeof *param_ret, &st) || !probe_wr(param_ret, sizeof *param_ret, &st)) return st;
    if (!routine) return ST_INVALID_PARAMETER;
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtTerminateEnclave(void *base_addr, BOOLEAN wait_for_thread)
{
    (void)wait_for_thread;
    if (!base_addr) return ST_INVALID_PARAMETER;
    return ST_NOT_SUPPORTED;
}

/* ================================================================== Profiling & AuxCounter (5 syscalls) */

static WINAPI NTSTATUS tt_NtCreateProfile(HANDLE *out, HANDLE proc, void *base, SIZE_T size,
                                          ULONG bucket_size, ULONG *buf, ULONG buf_size,
                                          ULONG source, ULONG_PTR affinity)
{
    (void)affinity;
    return create_profile_common(out, proc, base, size, bucket_size, buf, buf_size, source);
}

static WINAPI NTSTATUS tt_NtCreateProfileEx(HANDLE *out, HANDLE proc, void *base, SIZE_T size,
                                            ULONG bucket_size, ULONG *buf, ULONG buf_size,
                                            ULONG source, USHORT group_count, void *group_affinity)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    if (group_count == 0) return ST_INVALID_PARAMETER;
    size_t ga_bytes = (size_t)group_count * sizeof(GROUP_AFFINITY_);
    if (!probe_rd(group_affinity, ga_bytes, &st)) return st;
    return create_profile_common(out, proc, base, size, bucket_size, buf, buf_size, source);
}

static WINAPI NTSTATUS tt_NtStartProfile(HANDLE h)
{
    tt::Ref r;
    ProfileObj *p = nullptr;
    if (NTSTATUS st = ref_profile(h, PROFILE_CONTROL_, r, &p)) return st;
    tt::ScopedLock l(p->mu);
    if (p->started) return ST_PROFILING_NOT_STOPPED;
    p->started = true;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtStopProfile(HANDLE h)
{
    tt::Ref r;
    ProfileObj *p = nullptr;
    if (NTSTATUS st = ref_profile(h, PROFILE_CONTROL_, r, &p)) return st;
    tt::ScopedLock l(p->mu);
    if (!p->started) return ST_PROFILING_NOT_STARTED;
    p->started = false;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtQueryAuxiliaryCounterFrequency(uint64_t *freq)
{
    NTSTATUS st = 0;
    if (!probe_wr(freq, sizeof *freq, &st)) return st;
    return ST_NOT_SUPPORTED;
}

/* ================================================================== File / Quota / Copy (3 syscalls) */

static WINAPI NTSTATUS tt_NtCopyFileChunk(HANDLE src_h, HANDLE dst_h, HANDLE event_h, IOSB_ *iosb,
                                          ULONG length, const int64_t *src_off_p, const int64_t *dst_off_p,
                                          const ULONG *src_key, const ULONG *dst_key, ULONG flags)
{
    /* Probe user pointers before handle lookup (Win11 precedence) */
    NTSTATUS st = 0;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    int64_t src_off = 0, dst_off = 0;
    if (!probe_rd(src_off_p, sizeof src_off, &st)) return st;
    if (!tt_probe_peek_copy(&src_off, src_off_p, sizeof src_off)) return ST_ACCESS_VIOLATION;
    if (!probe_rd(dst_off_p, sizeof dst_off, &st)) return st;
    if (!tt_probe_peek_copy(&dst_off, dst_off_p, sizeof dst_off)) return ST_ACCESS_VIOLATION;
    if (src_key && !probe_rd(src_key, sizeof *src_key, &st)) return st;
    if (dst_key && !probe_rd(dst_key, sizeof *dst_key, &st)) return st;

    if (is_pseudo_handle(src_h) || is_pseudo_handle(dst_h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD srights; tt::Ref sref = tt_ref_rights(src_h, 0, &srights);
    if (!sref) return ST_INVALID_HANDLE;
    if (sref->type != TT_OBJ_FILE || sref->u.file.fd < 0 || sref->u.file.is_dir ||
        sref->u.file.pipe || sref->u.file.sock)
        return ST_OBJECT_TYPE_MISMATCH;
    if (srights && !(srights & FILE_READ_DATA_)) return ST_ACCESS_DENIED;

    DWORD drights; tt::Ref dref = tt_ref_rights(dst_h, 0, &drights);
    if (!dref) return ST_INVALID_HANDLE;
    if (dref->type != TT_OBJ_FILE || dref->u.file.fd < 0 || dref->u.file.is_dir ||
        dref->u.file.pipe || dref->u.file.sock)
        return ST_OBJECT_TYPE_MISMATCH;
    if (drights && !(drights & FILE_WRITE_DATA_)) return ST_ACCESS_DENIED;

    tt::Ref ev_ref;
    if (event_h) {
        if (is_pseudo_handle(event_h)) return ST_OBJECT_TYPE_MISMATCH;
        DWORD erights; ev_ref = tt_ref_rights(event_h, 0, &erights);
        if (!ev_ref) return ST_INVALID_HANDLE;
        if (ev_ref->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH;
        if (erights && !(erights & EVENT_MODIFY_STATE_)) return ST_ACCESS_DENIED;
    }

    if (flags != 0 || src_off < 0 || dst_off < 0 ||
        src_off > INT64_MAX - (int64_t)length || dst_off > INT64_MAX - (int64_t)length)
        return ST_INVALID_PARAMETER;

    if (ev_ref) tt_event_reset(ev_ref.get());

    ULONG total_copied = 0;
    if (length > 0) {
        constexpr size_t CHUNK_SZ = 65536u;
        size_t chunk_sz = std::min<size_t>(length, CHUNK_SZ);
        BYTE *buf = (BYTE *)malloc(chunk_sz);
        if (!buf) return ST_NO_MEMORY;
        struct FreeGuard { BYTE *p; ~FreeGuard() { free(p); } } buf_guard{ buf };
        int sfd = sref->u.file.fd;
        int dfd = dref->u.file.fd;
        while (total_copied < length) {
            size_t want = std::min<size_t>(length - total_copied, chunk_sz);
            ssize_t nr;
            do {
                nr = pread(sfd, buf, want, (off_t)(src_off + total_copied));
            } while (nr < 0 && errno == EINTR);
            if (nr < 0) {
                if (!poke_iosb(iosb, ST_IO_DEVICE_ERROR, total_copied)) return ST_ACCESS_VIOLATION;
                return ST_IO_DEVICE_ERROR;
            }
            if (nr == 0) break;
            size_t written = 0;
            while (written < (size_t)nr) {
                ssize_t nw;
                do {
                    nw = pwrite(dfd, buf + written, (size_t)nr - written,
                                (off_t)(dst_off + total_copied + written));
                } while (nw < 0 && errno == EINTR);
                if (nw <= 0) {
                    NTSTATUS err = (nw < 0 && (errno == ENOSPC || errno == EDQUOT || errno == EFBIG))
                                   ? ST_DISK_FULL : ST_IO_DEVICE_ERROR;
                    if (!poke_iosb(iosb, err, total_copied + written)) return ST_ACCESS_VIOLATION;
                    return err;
                }
                written += (size_t)nw;
            }
            total_copied += (ULONG)nr;
        }
        if (total_copied == 0) {
            if (!poke_iosb(iosb, ST_END_OF_FILE, 0)) return ST_ACCESS_VIOLATION;
            return ST_END_OF_FILE;
        }
    }

    if (!poke_iosb(iosb, ST_OK, total_copied)) return ST_ACCESS_VIOLATION;
    if (ev_ref) tt_event_set(ev_ref.get());
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtQueryQuotaInformationFile(HANDLE file_h, IOSB_ *iosb, void *buf, ULONG len,
                                                     BOOLEAN return_single, const void *sid_list,
                                                     ULONG sid_list_len, const void *start_sid,
                                                     BOOLEAN restart_scan)
{
    (void)return_single; (void)restart_scan;
    NTSTATUS st = 0;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    if (len && !probe_wr(buf, len, &st)) return st;
    if (sid_list_len && !probe_rd(sid_list, sid_list_len, &st)) return st;
    BYTE sid_rev = 0, sid_sub_cnt = 0;
    if (start_sid) {
        if (!probe_rd(start_sid, 8, &st)) return st;
        BYTE sid_hdr[2] = {};
        if (!tt_probe_peek_copy(sid_hdr, start_sid, sizeof sid_hdr)) return ST_ACCESS_VIOLATION;
        sid_rev = sid_hdr[0];
        sid_sub_cnt = sid_hdr[1];
        if (sid_rev == 1 && sid_sub_cnt <= 15) {
            if (!probe_rd(start_sid, 8u + 4u * (size_t)sid_sub_cnt, &st)) return st;
        }
    }

    if (is_pseudo_handle(file_h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD fa; tt::Ref f = tt_ref_rights(file_h, 0, &fa);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
    {
        if (!fa) fa = f->u.file.access;
        if (fa && !(fa & 0x0001u /* FILE_READ_DATA */)) return ST_ACCESS_DENIED;
    }

    if (start_sid && (sid_rev != 1 || sid_sub_cnt > 15)) return ST_INVALID_SID;
    if (!buf || len == 0) return ST_INVALID_PARAMETER;

    if (!poke_iosb(iosb, ST_NO_MORE_ENTRIES, 0)) return ST_ACCESS_VIOLATION;
    return ST_NO_MORE_ENTRIES;
}

static WINAPI NTSTATUS tt_NtSetQuotaInformationFile(HANDLE file_h, IOSB_ *iosb, const void *buf, ULONG len)
{
    NTSTATUS st = 0;
    if (!tt_probe_write_iosb(iosb, &st)) return st;
    if (len && !probe_rd(buf, len, &st)) return st;

    if (is_pseudo_handle(file_h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD rights; tt::Ref f = tt_ref_rights(file_h, 0, &rights);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
    if (!rights) rights = f->u.file.access;
    if (rights && !(rights & FILE_WRITE_DATA_)) return ST_ACCESS_DENIED;

    if (!buf || len == 0) return ST_INVALID_PARAMETER;

    if (!poke_iosb(iosb, ST_NOT_SUPPORTED, 0)) return ST_ACCESS_VIOLATION;
    return ST_NOT_SUPPORTED;
}

/* ================================================================== PssNt* (8) */

namespace {

NTSTATUS pss_win32_to_nt(DWORD err)
{
    switch (err) {
    case 0:   return ST_OK;
    case 5:   return ST_ACCESS_DENIED;
    case 6:   return ST_INVALID_HANDLE;
    case 8:
    case 14:  return ST_NO_MEMORY;
    case 50:  return ST_NOT_SUPPORTED;
    case 87:  return ST_INVALID_PARAMETER;
    case 122: return ST_BUFFER_TOO_SMALL;
    case 259: return ST_NO_MORE_ENTRIES;
    case 998: return ST_ACCESS_VIOLATION;
    default:  return (NTSTATUS)0xC0000001;
    }
}

struct PSSNT_CAPTURE_DESC_ {
    ULONG Size;
    ULONG Flags;
    ULONG ContextFlags;
};

struct KeepLastError {
    bool ok;
    DWORD e;
    KeepLastError() : ok(tt_thread_has_teb()), e(ok ? tt_get_last_error() : 0) {}
    ~KeepLastError() { if (ok) tt_set_last_error(e); }
};

} // namespace

static WINAPI NTSTATUS tt_PssNtCaptureSnapshot(HANDLE *out, HANDLE proc, ULONG flags, ULONG ctx_flags)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    KeepLastError keep;
    static void *s_fn;
    using fn_t = WINAPI DWORD (*)(HANDLE, DWORD, DWORD, HANDLE *);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernel32", "PssCaptureSnapshot");
    if (!fn) return ST_NOT_SUPPORTED;
    return pss_win32_to_nt(fn(proc, flags, ctx_flags, out));
}

static WINAPI NTSTATUS tt_PssNtDuplicateSnapshot(HANDLE src_proc, HANDLE snap, HANDLE dst_proc,
                                                 HANDLE *out, ULONG flags)
{
    NTSTATUS st = 0;
    if (!probe_wr(out, sizeof *out, &st)) return st;
    KeepLastError keep;
    static void *s_fn;
    using fn_t = WINAPI DWORD (*)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernel32", "PssDuplicateSnapshot");
    if (!fn) return ST_NOT_SUPPORTED;
    return pss_win32_to_nt(fn(src_proc, snap, dst_proc, out, flags));
}

static WINAPI NTSTATUS tt_PssNtFreeSnapshot(HANDLE snap)
{
    KeepLastError keep;
    static void *s_fn;
    using fn_t = WINAPI DWORD (*)(HANDLE, HANDLE);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernel32", "PssFreeSnapshot");
    if (!fn) return ST_NOT_SUPPORTED;
    return pss_win32_to_nt(fn((HANDLE)(intptr_t)-1, snap));
}

static WINAPI NTSTATUS tt_PssNtFreeRemoteSnapshot(HANDLE proc, HANDLE snap)
{
    NTSTATUS st = validate_process_handle(proc, 0);
    if (st) return st;
    KeepLastError keep;
    static void *s_fn;
    using fn_t = WINAPI DWORD (*)(HANDLE, HANDLE);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernel32", "PssFreeSnapshot");
    if (!fn) return ST_NOT_SUPPORTED;
    return pss_win32_to_nt(fn(proc, snap));
}

static WINAPI NTSTATUS tt_PssNtFreeWalkMarker(HANDLE marker)
{
    KeepLastError keep;
    static void *s_fn;
    using fn_t = WINAPI DWORD (*)(HANDLE);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernel32", "PssWalkMarkerFree");
    if (!fn) return ST_NOT_SUPPORTED;
    return pss_win32_to_nt(fn(marker));
}

static WINAPI NTSTATUS tt_PssNtQuerySnapshot(HANDLE snap, ULONG info_cls, void *buf, ULONG buf_len)
{
    NTSTATUS st = 0;
    if (buf_len && !probe_wr(buf, buf_len, &st)) return st;
    KeepLastError keep;
    static void *s_fn;
    using fn_t = WINAPI DWORD (*)(HANDLE, DWORD, void *, DWORD);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernel32", "PssQuerySnapshot");
    if (!fn) return ST_NOT_SUPPORTED;
    return pss_win32_to_nt(fn(snap, info_cls, buf, buf_len));
}

static WINAPI NTSTATUS tt_PssNtWalkSnapshot(HANDLE snap, ULONG info_cls, HANDLE marker, void *buf, ULONG buf_len)
{
    NTSTATUS st = 0;
    if (buf_len && !probe_wr(buf, buf_len, &st)) return st;
    KeepLastError keep;
    static void *s_fn;
    using fn_t = WINAPI DWORD (*)(HANDLE, DWORD, HANDLE, void *, DWORD);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernel32", "PssWalkSnapshot");
    if (!fn) return ST_NOT_SUPPORTED;
    return pss_win32_to_nt(fn(snap, info_cls, marker, buf, buf_len));
}

static WINAPI NTSTATUS tt_PssNtValidateDescriptor(HANDLE snap, void *ex_addr)
{
    (void)ex_addr;
    if (!snap) return ST_INVALID_HANDLE;
    return ST_OK;
}

/* ================================================================== Wer* (2) + ShipAssert / Telemetry (5) */

static WINAPI NTSTATUS tt_WerReportExceptionWorker(void *ex_info)
{
    NTSTATUS st = 0;
    if (ex_info && !probe_rd(ex_info, sizeof(void *), &st)) return st;
    return ST_OK;
}

static WINAPI NTSTATUS tt_WerReportSQMEvent(ULONG dp_id, ULONG val, const WCHAR *str, ULONG flags)
{
    (void)dp_id; (void)val; (void)str; (void)flags;
    return ST_OK;
}

static WINAPI void tt_MicrosoftTelemetryAssertTriggeredUM(void *args)
{
    (void)args;
}

static WINAPI void tt_ShipAssert(ULONG code, ULONG param)
{
    (void)code; (void)param;
}

static WINAPI NTSTATUS tt_ShipAssertGetBufferInfo(void **buf, ULONG *size)
{
    NTSTATUS st = 0;
    if (buf && !probe_wr(buf, sizeof *buf, &st)) return st;
    if (size && !probe_wr(size, sizeof *size, &st)) return st;
    void *nil = nullptr;
    ULONG z = 0;
    if (buf && !tt_probe_poke_copy(buf, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    if (size && !tt_probe_poke_copy(size, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI void tt_ShipAssertMsgA(ULONG code, ULONG param, const char *msg)
{
    (void)code; (void)param; (void)msg;
}

static WINAPI void tt_ShipAssertMsgW(ULONG code, ULONG param, const WCHAR *msg)
{
    (void)code; (void)param; (void)msg;
}

/* ================================================================== WinSqm* (24) */

namespace {

struct SqmDpVal {
    ULONG type = 0; /* 1=dword, 2=dword64, 3=string, 4=avg */
    ULONG64 num = 0;
    ULONG count = 0;
    std::u16string str;
};

pthread_mutex_t g_sqm_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<ULONG, SqmDpVal> g_sqm_common;
ULONG64 g_sqm_next_session = 0x514D0001ULL;

bool sqm_copy_wstr(const WCHAR *s, std::u16string &out)
{
    out.clear();
    if (!s) return true;
    size_t len = 0;
    if (tt_probe_user_strnlen(s, sizeof(WCHAR), SIZE_MAX / sizeof(WCHAR), &len) != TT_PROBE_STR_OK)
        return true;
    if (!len) return true;
    if (!tt::try_str_reset_resize(out, len)) return false;
    if (!tt_probe_peek_copy(&out[0], s, len * sizeof(WCHAR))) { out.clear(); return true; }
    return true;
}

SqmDpVal *sqm_get_or_create_locked(ULONG dp_id)
{
    auto it = g_sqm_common.find(dp_id);
    if (it != g_sqm_common.end()) return &it->second;
    size_t need = sizeof(decltype(g_sqm_common)::value_type) + 64u;
    if (g_sqm_common.size() + 1u >= g_sqm_common.bucket_count()) {
        size_t nb = std::max<size_t>(g_sqm_common.bucket_count(), 16u);
        size_t bbytes = 0;
        if (__builtin_mul_overflow(nb, 3u * sizeof(void *), &bbytes) ||
            __builtin_add_overflow(need, bbytes, &need))
            return nullptr;
    }
    if (!tt::try_alloc_probe(need)) return nullptr;
    return &g_sqm_common[dp_id];
}

} // namespace

static WINAPI void tt_WinSqmAddToAverageDWORD(HANDLE sess, ULONG dp_id, ULONG val)
{
    (void)sess;
    tt::ScopedLock lk(g_sqm_mu);
    if (auto *v = sqm_get_or_create_locked(dp_id)) {
        v->type = 4;
        v->num += val;
        v->count++;
    }
}

static WINAPI void tt_WinSqmAddToStream(HANDLE sess, ULONG dp_id, ULONG n_entries, const void *entries)
{
    (void)sess; (void)dp_id; (void)n_entries; (void)entries;
}

static WINAPI void tt_WinSqmAddToStreamEx(HANDLE sess, ULONG dp_id, ULONG n_entries, const void *entries, ULONG flags)
{
    (void)sess; (void)dp_id; (void)n_entries; (void)entries; (void)flags;
}

static WINAPI void tt_WinSqmCheckEscalationAddToStreamEx(HANDLE sess, ULONG dp_id, ULONG n_entries,
                                                         const void *entries, ULONG flags)
{
    (void)sess; (void)dp_id; (void)n_entries; (void)entries; (void)flags;
}

static WINAPI void tt_WinSqmCheckEscalationSetDWORD(HANDLE sess, ULONG dp_id, ULONG val, ULONG flags)
{
    (void)sess; (void)flags;
    tt::ScopedLock lk(g_sqm_mu);
    if (auto *v = sqm_get_or_create_locked(dp_id)) {
        v->type = 1;
        v->num = val;
    }
}

static WINAPI void tt_WinSqmCheckEscalationSetDWORD64(HANDLE sess, ULONG dp_id, ULONG64 val, ULONG flags)
{
    (void)sess; (void)flags;
    tt::ScopedLock lk(g_sqm_mu);
    if (auto *v = sqm_get_or_create_locked(dp_id)) {
        v->type = 2;
        v->num = val;
    }
}

static WINAPI void tt_WinSqmCheckEscalationSetString(HANDLE sess, ULONG dp_id, const WCHAR *val, ULONG flags)
{
    (void)sess; (void)flags;
    std::u16string s;
    if (!sqm_copy_wstr(val, s)) return;
    tt::ScopedLock lk(g_sqm_mu);
    if (auto *v = sqm_get_or_create_locked(dp_id)) {
        v->type = 3;
        v->str = std::move(s);
    }
}

static WINAPI NTSTATUS tt_WinSqmCommonDatapointDelete(ULONG dp_id)
{
    tt::ScopedLock lk(g_sqm_mu);
    g_sqm_common.erase(dp_id);
    return ST_OK;
}

static WINAPI NTSTATUS tt_WinSqmCommonDatapointSetDWORD(ULONG dp_id, ULONG val, ULONG flags)
{
    (void)flags;
    tt::ScopedLock lk(g_sqm_mu);
    auto *v = sqm_get_or_create_locked(dp_id);
    if (!v) return ST_NO_MEMORY;
    v->type = 1;
    v->num = val;
    return ST_OK;
}

static WINAPI NTSTATUS tt_WinSqmCommonDatapointSetDWORD64(ULONG dp_id, ULONG64 val, ULONG flags)
{
    (void)flags;
    tt::ScopedLock lk(g_sqm_mu);
    auto *v = sqm_get_or_create_locked(dp_id);
    if (!v) return ST_NO_MEMORY;
    v->type = 2;
    v->num = val;
    return ST_OK;
}

static WINAPI NTSTATUS tt_WinSqmCommonDatapointSetStreamEx(ULONG dp_id, ULONG n_entries,
                                                           const void *entries, ULONG flags, ULONG r5)
{
    (void)dp_id; (void)n_entries; (void)entries; (void)flags; (void)r5;
    return ST_OK;
}

static WINAPI NTSTATUS tt_WinSqmCommonDatapointSetString(ULONG dp_id, const WCHAR *val, ULONG flags)
{
    (void)flags;
    std::u16string s;
    if (!sqm_copy_wstr(val, s)) return ST_NO_MEMORY;
    tt::ScopedLock lk(g_sqm_mu);
    auto *v = sqm_get_or_create_locked(dp_id);
    if (!v) return ST_NO_MEMORY;
    v->type = 3;
    v->str = std::move(s);
    return ST_OK;
}

static WINAPI BOOLEAN tt_WinSqmEventEnabled(const void *desc, const void *guid)
{
    (void)desc; (void)guid;
    return FALSE;
}

static WINAPI ULONG tt_WinSqmEventWrite(const void *desc, ULONG count, const void *data)
{
    (void)desc; (void)count; (void)data;
    return 0;
}

static WINAPI NTSTATUS tt_WinSqmGetEscalationRuleStatus(const void *guid, ULONG *status)
{
    (void)guid;
    NTSTATUS st = 0;
    if (!status) return ST_INVALID_PARAMETER;
    if (!probe_wr(status, sizeof *status, &st)) return st;
    ULONG z = 0;
    if (!tt_probe_poke_copy(status, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_WinSqmGetInstrumentationProperty(ULONG prop, void *buf, ULONG *size, ULONG flags)
{
    (void)prop; (void)flags;
    NTSTATUS st = 0;
    if (!size) return ST_INVALID_PARAMETER;
    if (!probe_wr(size, sizeof *size, &st)) return st;
    ULONG sz = 0;
    if (!tt_probe_peek_copy(&sz, size, sizeof sz)) return ST_ACCESS_VIOLATION;
    if (buf && sz && !probe_wr(buf, sz, &st)) return st;
    ULONG z = 0;
    if (!tt_probe_poke_copy(size, &z, sizeof z)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI BOOLEAN tt_WinSqmIsOptedInEx(ULONG flags)
{
    (void)flags;
    return FALSE;
}

static WINAPI BOOLEAN tt_WinSqmIsSessionDisabled(const void *guid)
{
    (void)guid;
    return TRUE;
}

static WINAPI void tt_WinSqmSetDWORD64(HANDLE sess, ULONG dp_id, ULONG64 val)
{
    tt_WinSqmCheckEscalationSetDWORD64(sess, dp_id, val, 0);
}

static WINAPI NTSTATUS tt_WinSqmSetEscalationInfo(HANDLE sess, const void *guid, ULONG flags, ULONG r4)
{
    (void)sess; (void)guid; (void)flags; (void)r4;
    return ST_OK;
}

static WINAPI void tt_WinSqmSetIfMinDWORD(HANDLE sess, ULONG dp_id, ULONG val)
{
    (void)sess;
    tt::ScopedLock lk(g_sqm_mu);
    auto it = g_sqm_common.find(dp_id);
    if (it == g_sqm_common.end() || val < it->second.num) {
        if (auto *v = (it != g_sqm_common.end()) ? &it->second : sqm_get_or_create_locked(dp_id)) {
            v->type = 1;
            v->num = val;
        }
    }
}

static WINAPI void tt_WinSqmSetString(HANDLE sess, ULONG dp_id, const WCHAR *val)
{
    tt_WinSqmCheckEscalationSetString(sess, dp_id, val, 0);
}

static WINAPI HANDLE tt_WinSqmStartSessionForPartner(const void *guid, ULONG sess_id, ULONG flags, const WCHAR *partner)
{
    (void)guid; (void)sess_id; (void)flags; (void)partner;
    pthread_mutex_lock(&g_sqm_mu);
    HANDLE h = (HANDLE)(uintptr_t)(g_sqm_next_session++);
    pthread_mutex_unlock(&g_sqm_mu);
    return h;
}

static WINAPI NTSTATUS tt_WinSqmStartSqmOptinListener(void)
{
    return ST_OK;
}

#define TT_NTZW(name) TT_X(Nt##name), { "Zw" #name, (void *)tt_Nt##name }

TT_EXPORTS("ntdll", ntdll_prof_enclave,
    /* Enclave (5) */
    TT_NTZW(CreateEnclave),
    TT_NTZW(LoadEnclaveData),
    TT_NTZW(InitializeEnclave),
    TT_NTZW(CallEnclave),
    TT_NTZW(TerminateEnclave),
    /* Profiling & AuxCounter (5) */
    TT_NTZW(CreateProfile),
    TT_NTZW(CreateProfileEx),
    TT_NTZW(StartProfile),
    TT_NTZW(StopProfile),
    TT_NTZW(QueryAuxiliaryCounterFrequency),
    /* File / Quota / Copy (3) */
    TT_NTZW(CopyFileChunk),
    TT_NTZW(QueryQuotaInformationFile),
    TT_NTZW(SetQuotaInformationFile),
    /* PssNt (8) */
    TT_X(PssNtCaptureSnapshot),
    TT_X(PssNtDuplicateSnapshot),
    TT_X(PssNtFreeRemoteSnapshot),
    TT_X(PssNtFreeSnapshot),
    TT_X(PssNtFreeWalkMarker),
    TT_X(PssNtQuerySnapshot),
    TT_X(PssNtValidateDescriptor),
    TT_X(PssNtWalkSnapshot),
    /* Wer / ShipAssert / Telemetry (7) */
    TT_X(WerReportExceptionWorker),
    TT_X(WerReportSQMEvent),
    TT_X(MicrosoftTelemetryAssertTriggeredUM),
    TT_X(ShipAssert),
    TT_X(ShipAssertGetBufferInfo),
    TT_X(ShipAssertMsgA),
    TT_X(ShipAssertMsgW),
    /* WinSqm (24) */
    TT_X(WinSqmAddToAverageDWORD),
    TT_X(WinSqmAddToStream),
    TT_X(WinSqmAddToStreamEx),
    TT_X(WinSqmCheckEscalationAddToStreamEx),
    TT_X(WinSqmCheckEscalationSetDWORD),
    TT_X(WinSqmCheckEscalationSetDWORD64),
    TT_X(WinSqmCheckEscalationSetString),
    TT_X(WinSqmCommonDatapointDelete),
    TT_X(WinSqmCommonDatapointSetDWORD),
    TT_X(WinSqmCommonDatapointSetDWORD64),
    TT_X(WinSqmCommonDatapointSetStreamEx),
    TT_X(WinSqmCommonDatapointSetString),
    TT_X(WinSqmEventEnabled),
    TT_X(WinSqmEventWrite),
    TT_X(WinSqmGetEscalationRuleStatus),
    TT_X(WinSqmGetInstrumentationProperty),
    TT_X(WinSqmIsOptedInEx),
    TT_X(WinSqmIsSessionDisabled),
    TT_X(WinSqmSetDWORD64),
    TT_X(WinSqmSetEscalationInfo),
    TT_X(WinSqmSetIfMinDWORD),
    TT_X(WinSqmSetString),
    TT_X(WinSqmStartSessionForPartner),
    TT_X(WinSqmStartSqmOptinListener))
