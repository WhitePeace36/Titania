/*
 * Internal non-probing C++ entrypoints for NT/RTL primitives called by other
 * Titania subsystems with host stack/heap pointers.
 *
 * Public Nt* / Rtl* exports MUST continue to probe guest pointers against
 * tt_probe_user_max() before delegating here.
 */
#ifndef TITANIA_NT_INTERNAL_H
#define TITANIA_NT_INTERNAL_H

#include "titania.h"
#include <string>

/* src/ntdll_obj.cpp */
bool tt_nt_dir_path(HANDLE h, std::u16string &out);

/* src/ntdll.cpp */
NTSTATUS tt_nt_set_info_file_internal(HANDLE h, void *io, const void *buf, ULONG len, int cls);
NTSTATUS tt_nt_query_virtual_memory_internal(HANDLE hp, void *addr, int cls, void *buf, SIZE_T len, SIZE_T *ret);
NTSTATUS tt_nt_free_virtual_memory_internal(HANDLE hp, void **base, SIZE_T *size, ULONG type);
NTSTATUS tt_nt_query_system_info_internal(int cls, void *buf, ULONG len, ULONG *ret);
NTSTATUS tt_nt_query_info_process_internal(HANDLE hp, int cls, void *buf, ULONG len, ULONG *ret);
NTSTATUS tt_nt_set_info_process_internal(HANDLE hp, int cls, const void *buf, ULONG len);
NTSTATUS tt_nt_query_info_thread_internal(HANDLE ht, int cls, void *buf, ULONG len, ULONG *ret);
NTSTATUS tt_nt_set_info_thread_internal(HANDLE ht, int cls, const void *buf, ULONG len);
NTSTATUS tt_nt_query_license_value_internal(const void *name_us, ULONG *type, void *data, ULONG data_len, ULONG *ret_len);
NTSTATUS tt_nt_read_virtual_memory_internal(HANDLE hp, const void *addr, void *buf, SIZE_T len, SIZE_T *done);

/* Registry (src/ntdll.cpp): probe_oa/probe_data control whether guest OA/data pointers are probed; parents: create missing parents */
NTSTATUS tt_nt_create_key_internal(HANDLE *out, DWORD access, const void *oa, ULONG title, const void *cls, ULONG opts, ULONG *disp, bool probe_oa, bool parents);
NTSTATUS tt_nt_open_key_ex_internal(HANDLE *out, DWORD access, const void *oa, ULONG opts, bool probe_oa);
NTSTATUS tt_nt_query_value_key_internal(HANDLE k, const void *name_us, int cls, void *buf, ULONG len, ULONG *ret);
NTSTATUS tt_nt_set_value_key_internal(HANDLE k, const void *name_us, ULONG title, ULONG type, const void *data, ULONG len, bool probe_data);
NTSTATUS tt_nt_delete_value_key_internal(HANDLE k, const void *name_us);
NTSTATUS tt_nt_enumerate_key_internal(HANDLE k, ULONG idx, int cls, void *buf, ULONG len, ULONG *ret);
NTSTATUS tt_nt_enumerate_value_key_internal(HANDLE k, ULONG idx, int cls, void *buf, ULONG len, ULONG *ret);
NTSTATUS tt_nt_query_key_internal(HANDLE k, int cls, void *buf, ULONG len, ULONG *ret);

/* src/ntdll_vm.cpp */
NTSTATUS tt_nt_allocate_virtual_memory_internal(HANDLE hp, void **base, ULONG_PTR zero_bits, SIZE_T *size, ULONG type, ULONG prot);
WINAPI NTSTATUS tt_nt_flush_virtual_memory_internal(HANDLE hp, void **base, SIZE_T *size, void *iosb);

/* src/ntdll_thread.cpp */
NTSTATUS tt_nt_create_thread_ex_internal(HANDLE *out, DWORD access, const void *oa, HANDLE hp, void *start, void *arg,
                                         ULONG flags, SIZE_T zbits, SIZE_T commit, SIZE_T reserve, const void *attr_list,
                                         bool probe_out, bool probe_oa, bool probe_attr);
NTSTATUS tt_nt_open_thread_internal(HANDLE *out, DWORD access, const void *oa, const void *cid, bool probe_out);
NTSTATUS tt_nt_get_context_thread_internal(HANDLE ht, CONTEXT *ctx);
NTSTATUS tt_nt_set_context_thread_internal(HANDLE ht, const CONTEXT *ctx);

/* src/proton_ntdll.cpp */
NTSTATUS tt_nt_open_process_internal(HANDLE *out, DWORD access, const void *oa, const void *cid, bool probe_out);

/* src/actctx.cpp */
NTSTATUS tt_rtl_find_actctx_section_string_internal(ULONG flags, const void *ext_guid, ULONG section_id, const void *str_us, void *out_data);

/* src/ntdll_nls_ext.cpp */
NTSTATUS tt_rtl_upcase_ustr_to_counted_oem_internal(void *dst_oem, const void *src_us, BOOLEAN alloc_buf);

/* Shared RTL_DEBUG_INFORMATION layout and bump allocator (src/ntdll.cpp, ntdll_proc_rtl.cpp, ntdll_trace_ext.cpp). */
struct tt_rtl_debug_info {
    HANDLE    SectionHandleClient;
    void     *ViewBaseClient;
    void     *ViewBaseTarget;
    ULONG_PTR ViewBaseDelta;
    HANDLE    EventPairClient;
    HANDLE    EventPairTarget;
    HANDLE    TargetProcessId;
    HANDLE    TargetThreadHandle;
    ULONG     Flags;
    SIZE_T    OffsetFree;
    SIZE_T    CommitSize;
    SIZE_T    ViewSize;
    void     *Modules;
    void     *BackTraces;
    void     *Heaps;
    void     *Locks;
    void     *SpecificHeap;
    HANDLE    TargetProcessHandle;
    void     *VerifierOptions;
    void     *ProcessHeap;
    HANDLE    CriticalSectionHandle;
    HANDLE    CriticalSectionOwnerThread;
    void     *Reserved[4];
};
static_assert(offsetof(tt_rtl_debug_info, Modules) == (TT_64 ? 0x60 : 0x30), "RTL_DEBUG_INFORMATION.Modules");
static_assert(offsetof(tt_rtl_debug_info, BackTraces) == (TT_64 ? 0x68 : 0x34), "RTL_DEBUG_INFORMATION.BackTraces");
static_assert(offsetof(tt_rtl_debug_info, Heaps) == (TT_64 ? 0x70 : 0x38), "RTL_DEBUG_INFORMATION.Heaps");
static_assert(offsetof(tt_rtl_debug_info, Locks) == (TT_64 ? 0x78 : 0x3C), "RTL_DEBUG_INFORMATION.Locks");
static_assert(sizeof(tt_rtl_debug_info) == (TT_64 ? 0xD0 : 0x68), "RTL_DEBUG_INFORMATION size");

static inline void *tt_dbg_buf_alloc(tt_rtl_debug_info *buf, SIZE_T bytes, NTSTATUS *err_out)
{
    if (buf->OffsetFree < sizeof(tt_rtl_debug_info)) {
        if (err_out) *err_out = (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
        return nullptr;
    }
    SIZE_T off = (buf->OffsetFree + 7u) & ~(SIZE_T)7u;
    if (off < buf->OffsetFree || bytes > buf->ViewSize || off > buf->ViewSize - bytes) {
        if (err_out) *err_out = (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
        return nullptr;
    }
    void *p = (uint8_t *)buf + off;
    NTSTATUS pst = 0;
    if (bytes && !tt_probe_write_range(p, bytes, &pst)) {
        if (err_out) *err_out = pst;
        return nullptr;
    }
    memset(p, 0, bytes);
    buf->OffsetFree = off + bytes;
    return p;
}

#endif /* TITANIA_NT_INTERNAL_H */
