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
#include <algorithm>
#include <cstring>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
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
constexpr NTSTATUS ST_PROFILING_NOT_STOPPED    = (NTSTATUS)0xC00000B7;
constexpr NTSTATUS ST_PROFILING_NOT_STARTED    = (NTSTATUS)0xC00000B8;
constexpr NTSTATUS ST_NOT_SUPPORTED            = (NTSTATUS)0xC00000BB;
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

constexpr ULONG ENCLAVE_TYPE_SGX_       = 0x00000001u;
constexpr ULONG ENCLAVE_TYPE_SGX2_      = 0x00000002u;
constexpr ULONG ENCLAVE_TYPE_VBS_       = 0x00000010u;
constexpr ULONG ENCLAVE_TYPE_VBS_BASIC_ = 0x00000011u;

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

NTSTATUS validate_process_handle(HANDLE h, DWORD req_access)
{
    if ((LONG_PTR)h == -1) return ST_OK;
    if (is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref r = tt::handle(h, 0);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_PROCESS) return ST_OBJECT_TYPE_MISMATCH;
    if (req_access) {
        DWORD granted = tt_handle_access(h);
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
    ref_out = tt::handle(h, 0);
    if (!ref_out) return ST_INVALID_HANDLE;
    if (ref_out->type != TT_OBJ_CUSTOM || ref_out->u.custom.kind != PROFILE_KIND || !ref_out->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (req_right) {
        DWORD granted = tt_handle_access(h);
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
    if (proc) {
        if ((st = validate_process_handle(proc, PROCESS_QUERY_INFORMATION_))) return st;
    } else {
        /* NULL process requests system-wide profiling, which requires SeSystemProfilePrivilege (11) */
        if (!tt_privilege_enabled(11)) return ST_PRIVILEGE_NOT_HELD;
    }
    if (size == 0 || bucket_shift < 2 || bucket_shift > 31) return ST_INVALID_PARAMETER;
    if (source > 32) return ST_INVALID_PARAMETER;
    if (!buf) return ST_ACCESS_VIOLATION;
    if (buf_size == 0) return ST_BUFFER_TOO_SMALL;
    if (!probe_wr(buf, buf_size, &st)) return st;

    size_t buckets = ((size_t)(size - 1) >> bucket_shift) + 1;
    size_t need_bytes = 0;
    if (__builtin_mul_overflow(buckets, sizeof(ULONG), &need_bytes)) return ST_INVALID_PARAMETER;
    if ((size_t)buf_size < need_bytes) return ST_BUFFER_TOO_SMALL;

    auto *p = new ProfileObj();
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
    HANDLE h = tt_handle_alloc_access(o, PROFILE_ALL_ACCESS_);
    if (!h) { tt_object_release(o); return ST_NO_MEMORY; }
    memcpy(out, &h, sizeof h);
    return ST_OK;
}

} // namespace

DWORD tt_profile_rights(DWORD access) { return map_profile_access(access); }

/* ================================================================== Enclave (5 syscalls) */

static WINAPI NTSTATUS tt_NtCreateEnclave(HANDLE proc, void **base_addr, ULONG_PTR zero_bits,
                                          SIZE_T size, SIZE_T init_commit, ULONG enclave_type,
                                          void *enclave_info, ULONG enclave_info_len,
                                          ULONG *enclave_error)
{
    (void)zero_bits;
    NTSTATUS st = 0;
    if ((st = validate_process_handle(proc, PROCESS_VM_OPERATION_))) return st;
    if (!probe_rd(base_addr, sizeof *base_addr, &st) || !probe_wr(base_addr, sizeof *base_addr, &st)) return st;
    if (enclave_info_len && !probe_rd(enclave_info, enclave_info_len, &st)) return st;
    if (enclave_error && !probe_wr(enclave_error, sizeof *enclave_error, &st)) return st;

    if (size == 0 || init_commit > size) return ST_INVALID_PARAMETER;
    if (!enclave_info || enclave_info_len == 0) return ST_INVALID_PARAMETER;
    if (enclave_type != ENCLAVE_TYPE_SGX_ && enclave_type != ENCLAVE_TYPE_SGX2_ &&
        enclave_type != ENCLAVE_TYPE_VBS_ && enclave_type != ENCLAVE_TYPE_VBS_BASIC_)
        return ST_INVALID_PARAMETER;

    if (enclave_error) { ULONG z = 0; memcpy(enclave_error, &z, sizeof z); }
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtLoadEnclaveData(HANDLE proc, void *base_addr, void *buf, SIZE_T buf_size,
                                            ULONG protect, void *page_info, ULONG page_info_len,
                                            SIZE_T *bytes_written, ULONG *enclave_error)
{
    (void)protect;
    NTSTATUS st = 0;
    if ((st = validate_process_handle(proc, PROCESS_VM_WRITE_))) return st;
    if (buf_size && !probe_rd(buf, buf_size, &st)) return st;
    if (page_info_len && !probe_rd(page_info, page_info_len, &st)) return st;
    if (bytes_written && !probe_wr(bytes_written, sizeof *bytes_written, &st)) return st;
    if (enclave_error && !probe_wr(enclave_error, sizeof *enclave_error, &st)) return st;

    if (!base_addr || buf_size == 0) return ST_INVALID_PARAMETER;
    if (bytes_written) { SIZE_T z = 0; memcpy(bytes_written, &z, sizeof z); }
    if (enclave_error) { ULONG z = 0; memcpy(enclave_error, &z, sizeof z); }
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_NtInitializeEnclave(HANDLE proc, void *base_addr, void *enclave_info,
                                              ULONG enclave_info_len, ULONG *enclave_error)
{
    NTSTATUS st = 0;
    if ((st = validate_process_handle(proc, PROCESS_VM_OPERATION_))) return st;
    if (enclave_info_len && !probe_rd(enclave_info, enclave_info_len, &st)) return st;
    if (enclave_error && !probe_wr(enclave_error, sizeof *enclave_error, &st)) return st;

    if (!base_addr) return ST_INVALID_PARAMETER;
    if (enclave_error) { ULONG z = 0; memcpy(enclave_error, &z, sizeof z); }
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
    /* Backed by Titania's QPC clock (10 MHz = 100ns resolution) */
    uint64_t f = 10000000ull;
    memcpy(freq, &f, sizeof f);
    return ST_OK;
}

/* ================================================================== File / Quota / Copy (3 syscalls) */

static WINAPI NTSTATUS tt_NtCopyFileChunk(HANDLE src_h, HANDLE dst_h, HANDLE event_h, IOSB_ *iosb,
                                          ULONG length, const int64_t *src_off_p, const int64_t *dst_off_p,
                                          const ULONG *src_key, const ULONG *dst_key, ULONG flags)
{
    /* Validate handles first */
    if (is_pseudo_handle(src_h) || is_pseudo_handle(dst_h)) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref sref = tt::handle(src_h, 0);
    if (!sref) return ST_INVALID_HANDLE;
    if (sref->type != TT_OBJ_FILE || sref->u.file.fd < 0 || sref->u.file.is_dir ||
        sref->u.file.pipe || sref->u.file.sock)
        return ST_OBJECT_TYPE_MISMATCH;
    DWORD srights = tt_handle_access(src_h);
    if (srights && !(srights & FILE_READ_DATA_)) return ST_ACCESS_DENIED;

    tt::Ref dref = tt::handle(dst_h, 0);
    if (!dref) return ST_INVALID_HANDLE;
    if (dref->type != TT_OBJ_FILE || dref->u.file.fd < 0 || dref->u.file.is_dir ||
        dref->u.file.pipe || dref->u.file.sock)
        return ST_OBJECT_TYPE_MISMATCH;
    DWORD drights = tt_handle_access(dst_h);
    if (drights && !(drights & FILE_WRITE_DATA_)) return ST_ACCESS_DENIED;

    tt::Ref ev_ref;
    if (event_h) {
        if (is_pseudo_handle(event_h)) return ST_OBJECT_TYPE_MISMATCH;
        ev_ref = tt::handle(event_h, 0);
        if (!ev_ref) return ST_INVALID_HANDLE;
        if (ev_ref->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH;
        DWORD erights = tt_handle_access(event_h);
        if (erights && !(erights & EVENT_MODIFY_STATE_)) return ST_ACCESS_DENIED;
    }

    NTSTATUS st = 0;
    if (!probe_wr(iosb, sizeof *iosb, &st)) return st;
    int64_t src_off = 0, dst_off = 0;
    if (!probe_rd(src_off_p, sizeof src_off, &st)) return st;
    memcpy(&src_off, src_off_p, sizeof src_off);
    if (!probe_rd(dst_off_p, sizeof dst_off, &st)) return st;
    memcpy(&dst_off, dst_off_p, sizeof dst_off);
    if (src_key && !probe_rd(src_key, sizeof *src_key, &st)) return st;
    if (dst_key && !probe_rd(dst_key, sizeof *dst_key, &st)) return st;

    if (flags != 0 || src_off < 0 || dst_off < 0 ||
        src_off > INT64_MAX - (int64_t)length || dst_off > INT64_MAX - (int64_t)length)
        return ST_INVALID_PARAMETER;

    if (ev_ref) tt_event_reset(ev_ref.get());

    ULONG total_copied = 0;
    if (length > 0) {
        constexpr size_t CHUNK_SZ = 65536u;
        std::vector<BYTE> buf(std::min<size_t>(length, CHUNK_SZ));
        int sfd = sref->u.file.fd;
        int dfd = dref->u.file.fd;
        while (total_copied < length) {
            size_t want = std::min<size_t>(length - total_copied, buf.size());
            ssize_t nr;
            do {
                nr = pread(sfd, buf.data(), want, (off_t)(src_off + total_copied));
            } while (nr < 0 && errno == EINTR);
            if (nr < 0) {
                IOSB_ io = { { ST_IO_DEVICE_ERROR }, total_copied };
                memcpy(iosb, &io, sizeof io);
                return ST_IO_DEVICE_ERROR;
            }
            if (nr == 0) break;
            size_t written = 0;
            while (written < (size_t)nr) {
                ssize_t nw;
                do {
                    nw = pwrite(dfd, buf.data() + written, (size_t)nr - written,
                                (off_t)(dst_off + total_copied + written));
                } while (nw < 0 && errno == EINTR);
                if (nw <= 0) {
                    IOSB_ io = { { ST_IO_DEVICE_ERROR }, total_copied + written };
                    memcpy(iosb, &io, sizeof io);
                    return ST_IO_DEVICE_ERROR;
                }
                written += (size_t)nw;
            }
            total_copied += (ULONG)nr;
        }
        if (total_copied == 0) {
            IOSB_ io = { { ST_END_OF_FILE }, 0 };
            memcpy(iosb, &io, sizeof io);
            return ST_END_OF_FILE;
        }
    }

    IOSB_ io = { { ST_OK }, total_copied };
    memcpy(iosb, &io, sizeof io);
    if (ev_ref) tt_event_set(ev_ref.get());
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtQueryQuotaInformationFile(HANDLE file_h, IOSB_ *iosb, void *buf, ULONG len,
                                                     BOOLEAN return_single, const void *sid_list,
                                                     ULONG sid_list_len, const void *start_sid,
                                                     BOOLEAN restart_scan)
{
    (void)return_single; (void)restart_scan;
    if (is_pseudo_handle(file_h)) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref f = tt::handle(file_h, 0);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;

    NTSTATUS st = 0;
    if (!probe_wr(iosb, sizeof *iosb, &st)) return st;
    if (len && !probe_wr(buf, len, &st)) return st;
    if (sid_list_len && !probe_rd(sid_list, sid_list_len, &st)) return st;
    if (start_sid) {
        if (!probe_rd(start_sid, 8, &st)) return st;
        BYTE rev = 0, sub_cnt = 0;
        memcpy(&rev, start_sid, 1);
        memcpy(&sub_cnt, (const BYTE *)start_sid + 1, 1);
        if (rev != 1 || sub_cnt > 15) return ST_INVALID_SID;
        if (!probe_rd(start_sid, 8u + 4u * (size_t)sub_cnt, &st)) return st;
    }
    if (!buf || len == 0) return ST_INVALID_PARAMETER;

    IOSB_ io = { { ST_NO_MORE_ENTRIES }, 0 };
    memcpy(iosb, &io, sizeof io);
    return ST_NO_MORE_ENTRIES;
}

static WINAPI NTSTATUS tt_NtSetQuotaInformationFile(HANDLE file_h, IOSB_ *iosb, const void *buf, ULONG len)
{
    if (is_pseudo_handle(file_h)) return ST_OBJECT_TYPE_MISMATCH;
    tt::Ref f = tt::handle(file_h, 0);
    if (!f) return ST_INVALID_HANDLE;
    if (f->type != TT_OBJ_FILE || f->u.file.fd < 0) return ST_OBJECT_TYPE_MISMATCH;
    DWORD rights = tt_handle_access(file_h);
    if (rights && !(rights & FILE_WRITE_DATA_)) return ST_ACCESS_DENIED;

    NTSTATUS st = 0;
    if (!probe_wr(iosb, sizeof *iosb, &st)) return st;
    if (len && !probe_rd(buf, len, &st)) return st;
    if (!buf || len == 0) return ST_INVALID_PARAMETER;

    IOSB_ io = { { ST_NOT_SUPPORTED }, 0 };
    memcpy(iosb, &io, sizeof io);
    return ST_NOT_SUPPORTED;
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
    TT_NTZW(SetQuotaInformationFile))
