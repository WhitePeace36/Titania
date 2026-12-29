/*
 * ntdll CSRSS client exports (Wave 6, tests/ntdll_wave6_534.c):
 *
 *   capture    CsrAllocateCaptureBuffer, CsrAllocateCapturePointer, CsrAllocateMessagePointer,
 *              CsrCaptureMessageBuffer, CsrCaptureMessageMultiUnicodeStringsInPlace,
 *              CsrCaptureMessageString, CsrCaptureTimeout, CsrFreeCaptureBuffer
 *   probing    CsrProbeForRead, CsrProbeForWrite, CsrVerifyRegion
 *   client     CsrClientCallServer, CsrClientConnectToServer, CsrClientMaxMessage,
 *              CsrClientSendMessage, CsrClientThreadConnect, CsrIdentifyAlertableThread,
 *              CsrNewThread, CsrSetPriorityClass, CsrpProcessCallbackRequest
 *
 * Note: CsrGetProcessId is already exported in src/ntdll.cpp.
 */
#include "titania.h"
#include "nt_internal.h"
#include "nt_hook_call.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unordered_map>
#include <vector>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

namespace {

constexpr NTSTATUS ST_SUCCESS                = 0;
constexpr NTSTATUS ST_ACCESS_VIOLATION       = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE         = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER      = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY              = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED          = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_PORT_CONNECTION_REFUSED = (NTSTATUS)0xC0000041;
constexpr NTSTATUS ST_NOT_SUPPORTED          = (NTSTATUS)0xC00000BB;
constexpr DWORD    EX_DATATYPE_MISALIGNMENT  = 0x80000002u;
constexpr DWORD    EX_ACCESS_VIOLATION       = 0xC0000005u;

constexpr ULONG CSR_MAX_MESSAGE_SIZE     = 0x10000u;     /* 64 KiB CSR port view default */
constexpr ULONG CSR_MAX_CAPTURE_ARGS     = 0x100000u;
constexpr ULONG CSR_MAX_CAPTURE_BYTES    = 0x04000000u;  /* 64 MiB safety ceiling */

/* Exact Windows _CSR_CAPTURE_HEADER / _CSR_CAPTURE_BUFFER ABI layout */
struct CSR_CAPTURE_BUFFER_ {
    ULONG Size;                                 /* +0x00 (x86 & x64) */
    CSR_CAPTURE_BUFFER_ *PreviousCaptureBuffer; /* +0x04 (x86) / +0x08 (x64) */
    ULONG PointerCount;                         /* +0x08 (x86) / +0x10 (x64) */
    void *BufferEnd;                            /* +0x0C (x86) / +0x18 (x64) */
    ULONG_PTR PointerOffsetsArray[1];           /* +0x10 (x86) / +0x20 (x64) */
};
static_assert(offsetof(CSR_CAPTURE_BUFFER_, Size) == 0x00, "CSR_CAPTURE_BUFFER.Size");
static_assert(offsetof(CSR_CAPTURE_BUFFER_, PreviousCaptureBuffer) == (TT_64 ? 0x08 : 0x04), "CSR_CAPTURE_BUFFER.PreviousCaptureBuffer");
static_assert(offsetof(CSR_CAPTURE_BUFFER_, PointerCount) == (TT_64 ? 0x10 : 0x08), "CSR_CAPTURE_BUFFER.PointerCount");
static_assert(offsetof(CSR_CAPTURE_BUFFER_, BufferEnd) == (TT_64 ? 0x18 : 0x0C), "CSR_CAPTURE_BUFFER.BufferEnd");
static_assert(offsetof(CSR_CAPTURE_BUFFER_, PointerOffsetsArray) == (TT_64 ? 0x20 : 0x10), "CSR_CAPTURE_BUFFER.PointerOffsetsArray");
static_assert(sizeof(CSR_CAPTURE_BUFFER_) == (TT_64 ? 0x28 : 0x14), "CSR_CAPTURE_BUFFER size");

/* Exact Windows _PORT_MESSAGE and _CSR_API_MSG header layout */
struct CSR_PORT_MESSAGE_ {
    USHORT DataLength;
    USHORT TotalLength;
    USHORT Type;
    USHORT DataInfoOffset;
    void *UniqueProcess;
    void *UniqueThread;
    ULONG MessageId;
    ULONG_PTR ClientViewSize;
};
static_assert(sizeof(CSR_PORT_MESSAGE_) == (TT_64 ? 0x28 : 0x18), "CSR_PORT_MESSAGE size");

struct CSR_API_MSG_ {
    CSR_PORT_MESSAGE_ Header;
    CSR_CAPTURE_BUFFER_ *CaptureBuffer;
    ULONG ApiNumber;
    NTSTATUS ReturnValue;
    ULONG Reserved;
};
static_assert(offsetof(CSR_API_MSG_, CaptureBuffer) == (TT_64 ? 0x28 : 0x18), "CSR_API_MSG.CaptureBuffer");
static_assert(offsetof(CSR_API_MSG_, ApiNumber) == (TT_64 ? 0x30 : 0x1C), "CSR_API_MSG.ApiNumber");
static_assert(offsetof(CSR_API_MSG_, ReturnValue) == (TT_64 ? 0x34 : 0x20), "CSR_API_MSG.ReturnValue");
static_assert(sizeof(CSR_API_MSG_) == (TT_64 ? 0x40 : 0x28), "CSR_API_MSG size");

struct ANSI_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
};
static_assert(sizeof(ANSI_STRING_) == (TT_64 ? 0x10 : 0x08), "ANSI_STRING size");

struct PROCESS_PRIORITY_CLASS_ {
    BOOLEAN Foreground;
    BYTE PriorityClass;
};
static_assert(sizeof(PROCESS_PRIORITY_CLASS_) == 2, "PROCESS_PRIORITY_CLASS size");

struct CsrBufMeta {
    ULONG max_ptrs;
    ULONG total_size;
    BYTE *data_start;
};

pthread_mutex_t g_csr_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, CsrBufMeta> g_csr_bufs;

#define API(var, dll, name, ...) \
    typedef __VA_ARGS__; \
    static void *var##_slot_ = nullptr; \
    name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

/* Align a byte length up to 4 bytes (matching Windows CSR capture alignment) with overflow check. */
bool align4_checked(ULONG len, ULONG *out)
{
    if (len > 0xFFFFFFFCu) return false;
    *out = (len + 3u) & ~3u;
    return true;
}

} // namespace

static WINAPI CSR_CAPTURE_BUFFER_ *tt_CsrAllocateCaptureBuffer(ULONG ArgumentCount, ULONG BufferSize)
{
    if (ArgumentCount > CSR_MAX_CAPTURE_ARGS || BufferSize > CSR_MAX_CAPTURE_BYTES)
        return nullptr;

    /* Header up to PointerOffsetsArray[0] + ArgumentCount pointer slots + BufferSize + alignment slack */
    size_t hdr = offsetof(CSR_CAPTURE_BUFFER_, PointerOffsetsArray);
    size_t ptr_bytes = 0, slack = 0, tmp = 0, total = 0;
    if (__builtin_mul_overflow((size_t)ArgumentCount, sizeof(ULONG_PTR), &ptr_bytes)) return nullptr;
    if (__builtin_mul_overflow((size_t)ArgumentCount, (size_t)4u, &slack)) return nullptr;
    if (__builtin_add_overflow(hdr, ptr_bytes, &tmp)) return nullptr;
    size_t data_off = tmp;
    if (__builtin_add_overflow(tmp, (size_t)BufferSize, &tmp)) return nullptr;
    if (__builtin_add_overflow(tmp, slack, &tmp)) return nullptr;
    /* Round total size up to 8 bytes (and ensure at least sizeof(CSR_CAPTURE_BUFFER_) so header is valid). */
    if (tmp < sizeof(CSR_CAPTURE_BUFFER_)) tmp = sizeof(CSR_CAPTURE_BUFFER_);
    if (__builtin_add_overflow(tmp, (size_t)7u, &total)) return nullptr;
    total &= ~(size_t)7u;
    if (total > (size_t)CSR_MAX_CAPTURE_BYTES + (size_t)0x1000000u || total > 0x7FFFFFFFu)
        return nullptr;

    BYTE *mem = (BYTE *)tt_heap_alloc(total, true);
    if (!mem) return nullptr;

    auto *buf = reinterpret_cast<CSR_CAPTURE_BUFFER_ *>(mem);
    buf->Size = (ULONG)total;
    buf->PreviousCaptureBuffer = nullptr;
    buf->PointerCount = 0;
    buf->BufferEnd = mem + data_off;

    {
        tt::ScopedLock l(g_csr_lock);
        if (g_csr_bufs.find(buf) == g_csr_bufs.end()) {
            size_t need = sizeof(decltype(g_csr_bufs)::value_type) + 64u;
            if (g_csr_bufs.size() + 1u >= g_csr_bufs.bucket_count()) {
                size_t nb = g_csr_bufs.bucket_count() > 16u ? g_csr_bufs.bucket_count() : 16u;
                size_t bbytes = 0;
                if (__builtin_mul_overflow(nb, 3u * sizeof(void *), &bbytes) ||
                    __builtin_add_overflow(need, bbytes, &need)) {
                    l.unlock();
                    tt_heap_free(mem);
                    return nullptr;
                }
            }
            if (!tt::try_alloc_probe(need)) {
                l.unlock();
                tt_heap_free(mem);
                return nullptr;
            }
        }
        g_csr_bufs[buf] = CsrBufMeta{ ArgumentCount, (ULONG)total, mem + data_off };
    }
    return buf;
}

static WINAPI void tt_CsrFreeCaptureBuffer(CSR_CAPTURE_BUFFER_ *CaptureBuffer)
{
    if (!CaptureBuffer) return;
    bool owned = false;
    {
        tt::ScopedLock l(g_csr_lock);
        auto it = g_csr_bufs.find(CaptureBuffer);
        if (it != g_csr_bufs.end()) {
            g_csr_bufs.erase(it);
            owned = true;
        }
    }
    if (owned) tt_heap_free(CaptureBuffer);
}

static ULONG csr_alloc_message_ptr_out(CSR_CAPTURE_BUFFER_ *CaptureBuffer, ULONG MessageLength,
                                       void **CapturedData, void **out_ptr)
{
    if (out_ptr) *out_ptr = nullptr;
    NTSTATUS pst = 0;
    if (!CaptureBuffer || !CapturedData) return 0;
    if (!tt_probe_write_range(CapturedData, sizeof(void *), &pst)) return 0;
    constexpr size_t hdr_sz = offsetof(CSR_CAPTURE_BUFFER_, PointerOffsetsArray);
    if (!tt_probe_write_range(CaptureBuffer, hdr_sz, &pst)) {
        void *nil = nullptr;
        tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
        return 0;
    }

    if (MessageLength == 0) {
        void *nil = nullptr;
        tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
        return 0;
    }

    ULONG aligned = 0;
    if (!align4_checked(MessageLength, &aligned)) {
        void *nil = nullptr;
        tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
        return 0;
    }

    CSR_CAPTURE_BUFFER_ hdr{};
    if (!tt_probe_peek_copy(&hdr, CaptureBuffer, hdr_sz)) {
        void *nil = nullptr;
        tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
        return 0;
    }

    BYTE *base = reinterpret_cast<BYTE *>(CaptureBuffer);
    ULONG total_size = hdr.Size;
    ULONG max_ptrs = 0;
    BYTE *data_start = nullptr;
    bool known = false;
    {
        tt::ScopedLock l(g_csr_lock);
        auto it = g_csr_bufs.find(CaptureBuffer);
        if (it != g_csr_bufs.end()) {
            max_ptrs = it->second.max_ptrs;
            total_size = it->second.total_size;
            data_start = it->second.data_start;
            known = true;
        }
    }

    if (total_size < hdr_sz || (uintptr_t)base + (size_t)total_size < (uintptr_t)base) {
        void *nil = nullptr;
        tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
        return 0;
    }

    BYTE *buf_limit = base + total_size;
    BYTE *free_ptr = reinterpret_cast<BYTE *>(hdr.BufferEnd);
    ULONG ptr_idx = hdr.PointerCount;

    if (known) {
        if (ptr_idx >= max_ptrs) {
            void *nil = nullptr;
            tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
            return 0;
        }
        if (free_ptr < data_start || free_ptr > buf_limit || (size_t)(buf_limit - free_ptr) < (size_t)aligned) {
            void *nil = nullptr;
            tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
            return 0;
        }
    } else {
        /* Caller-constructed CSR_CAPTURE_BUFFER: check pointer-array and data bounds safely. */
        size_t next_cnt = 0, slot_off = 0, slot_end = 0;
        if (ptr_idx == 0xFFFFFFFFu ||
            __builtin_add_overflow((size_t)ptr_idx, (size_t)1u, &next_cnt) ||
            __builtin_mul_overflow(next_cnt, sizeof(ULONG_PTR), &slot_off) ||
            __builtin_add_overflow(hdr_sz, slot_off, &slot_end) ||
            slot_end > (size_t)total_size) {
            void *nil = nullptr;
            tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
            return 0;
        }
        if (free_ptr < base + slot_end || free_ptr > buf_limit || (size_t)(buf_limit - free_ptr) < (size_t)aligned) {
            void *nil = nullptr;
            tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
            return 0;
        }
    }

    if (!tt_probe_write_range(&CaptureBuffer->PointerOffsetsArray[ptr_idx], sizeof(ULONG_PTR), &pst) ||
        !tt_probe_write_range(free_ptr, aligned, &pst)) {
        void *nil = nullptr;
        tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
        return 0;
    }

    void *assigned = free_ptr;
    void *new_end = free_ptr + aligned;
    ULONG_PTR ptr_slot = (ULONG_PTR)CapturedData;
    ULONG new_cnt = ptr_idx + 1u;
    if (!tt_mem_writable_ms(CaptureBuffer, hdr_sz) ||
        !tt_mem_writable_ms(&CaptureBuffer->PointerOffsetsArray[ptr_idx], sizeof(ptr_slot)) ||
        !tt_probe_poke_copy(CapturedData, &assigned, sizeof(assigned)))
        return 0;
    if (!tt_probe_poke_copy(&CaptureBuffer->PointerOffsetsArray[ptr_idx], &ptr_slot, sizeof(ptr_slot)) ||
        !tt_probe_poke_copy(&CaptureBuffer->BufferEnd, &new_end, sizeof(new_end)) ||
        !tt_probe_poke_copy(&CaptureBuffer->PointerCount, &new_cnt, sizeof(new_cnt))) {
        void *nil = nullptr;
        tt_probe_poke_copy(CapturedData, &nil, sizeof(nil));
        return 0;
    }
    if (out_ptr) *out_ptr = assigned;
    return aligned;
}

static WINAPI ULONG tt_CsrAllocateMessagePointer(CSR_CAPTURE_BUFFER_ *CaptureBuffer, ULONG MessageLength, void **CapturedData)
{
    return csr_alloc_message_ptr_out(CaptureBuffer, MessageLength, CapturedData, nullptr);
}

static WINAPI ULONG tt_CsrAllocateCapturePointer(CSR_CAPTURE_BUFFER_ *CaptureBuffer, ULONG Length, void **CaptureData)
{
    return csr_alloc_message_ptr_out(CaptureBuffer, Length, CaptureData, nullptr);
}

static WINAPI void tt_CsrCaptureMessageBuffer(CSR_CAPTURE_BUFFER_ *CaptureBuffer, const void *MessageString,
                                              ULONG StringLength, void **CapturedData)
{
    if (!CapturedData) return;
    void *dst = nullptr;
    ULONG cap = csr_alloc_message_ptr_out(CaptureBuffer, StringLength, CapturedData, &dst);
    if (!MessageString || !StringLength || !cap || !dst) return;

    NTSTATUS pst = 0;
    if (!tt_probe_read_range(MessageString, StringLength, &pst)) return;
    tt_poke_copy(dst, MessageString, StringLength);
}

static WINAPI void tt_CsrCaptureMessageString(CSR_CAPTURE_BUFFER_ *CaptureBuffer, const char *String,
                                              ULONG StringLength, ULONG MaximumLength, ANSI_STRING_ *CapturedString)
{
    NTSTATUS pst = 0;
    if (!CapturedString || !tt_probe_write_range(CapturedString, sizeof(*CapturedString), &pst)) return;

    if (!String) {
        USHORT zlen = 0;
        USHORT mlen = (USHORT)(MaximumLength > 0xFFFFu ? 0xFFFFu : MaximumLength);
        tt_poke_copy(&CapturedString->Length, &zlen, sizeof(zlen));
        tt_poke_copy(&CapturedString->MaximumLength, &mlen, sizeof(mlen));
        if (MaximumLength > 0) {
            void *raw = nullptr;
            ULONG cap = csr_alloc_message_ptr_out(CaptureBuffer, MaximumLength,
                                                  reinterpret_cast<void **>(&CapturedString->Buffer), &raw);
            if (raw && cap > 0) tt_poke_zero(raw, cap);
            if (!raw) tt_poke_copy(&CapturedString->MaximumLength, &zlen, sizeof(zlen));
        } else {
            char *nil = nullptr;
            tt_poke_copy(&CapturedString->Buffer, &nil, sizeof(nil));
        }
        return;
    }

    ULONG alloc_len = (MaximumLength > StringLength) ? MaximumLength : StringLength;
    USHORT slen = (USHORT)(StringLength > 0xFFFFu ? 0xFFFFu : StringLength);
    USHORT zlen = 0;
    tt_poke_copy(&CapturedString->Length, &slen, sizeof(slen));
    if (alloc_len == 0) {
        char *nil = nullptr;
        tt_poke_copy(&CapturedString->MaximumLength, &zlen, sizeof(zlen));
        tt_poke_copy(&CapturedString->Buffer, &nil, sizeof(nil));
        return;
    }

    void *raw = nullptr;
    ULONG cap = csr_alloc_message_ptr_out(CaptureBuffer, alloc_len,
                                          reinterpret_cast<void **>(&CapturedString->Buffer), &raw);
    char *buf = static_cast<char *>(raw);
    USHORT max_len = (USHORT)(cap > 0xFFFFu ? 0xFFFFu : cap);
    tt_poke_copy(&CapturedString->MaximumLength, &max_len, sizeof(max_len));
    if (!buf) {
        tt_poke_copy(&CapturedString->Length, &zlen, sizeof(zlen));
        tt_poke_copy(&CapturedString->MaximumLength, &zlen, sizeof(zlen));
        return;
    }

    if (StringLength > 0) {
        if (!tt_probe_read_range(String, StringLength, &pst) || !tt_poke_copy(buf, String, StringLength)) {
            tt_poke_copy(&CapturedString->Length, &zlen, sizeof(zlen));
        }
    }
    if (StringLength < cap) {
        char nul = '\0';
        tt_poke_copy(buf + StringLength, &nul, 1);
    }
}

static WINAPI NTSTATUS tt_CsrCaptureMessageMultiUnicodeStringsInPlace(
    CSR_CAPTURE_BUFFER_ **InOutCaptureBuffer, ULONG NumberOfStringsToCapture, UNICODE_STRING *const *StringsToCapture)
{
    NTSTATUS pst = 0;
    if (!InOutCaptureBuffer) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(InOutCaptureBuffer, sizeof(*InOutCaptureBuffer), &pst)) return pst;
    if (NumberOfStringsToCapture == 0) return ST_SUCCESS;
    if (!StringsToCapture) return ST_INVALID_PARAMETER;
    if (NumberOfStringsToCapture > CSR_MAX_CAPTURE_ARGS) return ST_INVALID_PARAMETER;

    size_t arr_bytes = 0;
    if (__builtin_mul_overflow((size_t)NumberOfStringsToCapture, sizeof(UNICODE_STRING *), &arr_bytes))
        return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(StringsToCapture, arr_bytes, &pst)) return pst;

    /* Pre-validate every non-NULL UNICODE_STRING and its source buffer before mutating anything. */
    struct SavedStr {
        UNICODE_STRING *us;
        UNICODE_STRING orig;
    };
    std::vector<SavedStr> saved;
    if (!tt::try_vec_grow(saved, (size_t)NumberOfStringsToCapture))
        return ST_NO_MEMORY;
    size_t total_data = 0;
    for (ULONG i = 0; i < NumberOfStringsToCapture; i++) {
        UNICODE_STRING *us = nullptr;
        if (!tt_probe_peek_copy(&us, &StringsToCapture[i], sizeof(us)))
            return ST_ACCESS_VIOLATION;
        if (!us) continue;
        UNICODE_STRING copy = {};
        if (!tt_probe_read_val(us, &copy, &pst) || !tt_probe_write_range(us, sizeof(*us), &pst))
            return pst;
        if (copy.Length > 0) {
            if (!copy.Buffer) return ST_INVALID_PARAMETER;
            if (!tt_probe_read_range(copy.Buffer, copy.Length, &pst)) return pst;
            ULONG need = (ULONG)copy.Length + (ULONG)sizeof(WCHAR);
            ULONG aligned = (need + 3u) & ~3u;
            if (__builtin_add_overflow(total_data, (size_t)aligned, &total_data) ||
                total_data > CSR_MAX_CAPTURE_BYTES)
                return ST_NO_MEMORY;
        }
        saved.push_back(SavedStr{ us, copy });
    }

    CSR_CAPTURE_BUFFER_ *buf = nullptr;
    if (!tt_peek_copy(&buf, InOutCaptureBuffer, sizeof(buf))) return ST_ACCESS_VIOLATION;

    bool allocated_here = false;
    if (!buf) {
        buf = tt_CsrAllocateCaptureBuffer(NumberOfStringsToCapture, (ULONG)total_data);
        if (!buf) return ST_NO_MEMORY;
        allocated_here = true;
    }

    constexpr size_t hdr_sz = offsetof(CSR_CAPTURE_BUFFER_, PointerOffsetsArray);
    CSR_CAPTURE_BUFFER_ saved_hdr{};
    bool have_saved_hdr = !allocated_here &&
                          tt_probe_read_range(buf, hdr_sz, &pst) &&
                          tt_probe_peek_copy(&saved_hdr, buf, hdr_sz);

    auto rollback = [&](size_t count_mutated, UNICODE_STRING *cur_us, const UNICODE_STRING *cur_orig) {
        if (cur_us && cur_orig) tt_probe_poke_copy(cur_us, cur_orig, sizeof(*cur_orig));
        for (size_t j = 0; j < count_mutated; j++)
            tt_probe_poke_copy(saved[j].us, &saved[j].orig, sizeof(saved[j].orig));
        if (allocated_here) {
            tt_CsrFreeCaptureBuffer(buf);
        } else if (have_saved_hdr && tt_mem_writable_ms(buf, hdr_sz)) {
            tt_probe_poke_copy(&buf->PointerCount, &saved_hdr.PointerCount, sizeof(saved_hdr.PointerCount));
            tt_probe_poke_copy(&buf->BufferEnd, &saved_hdr.BufferEnd, sizeof(saved_hdr.BufferEnd));
        }
    };

    size_t mutated = 0;
    for (size_t i = 0; i < saved.size(); i++) {
        UNICODE_STRING *us = saved[i].us;
        const UNICODE_STRING &orig = saved[i].orig;
        if (orig.Length == 0) continue;

        ULONG need = (ULONG)orig.Length + (ULONG)sizeof(WCHAR);
        void *raw = nullptr;
        ULONG cap = csr_alloc_message_ptr_out(buf, need, reinterpret_cast<void **>(&us->Buffer), &raw);
        WCHAR *dst = static_cast<WCHAR *>(raw);
        bool copy_ok = dst && cap >= orig.Length && tt_poke_copy(dst, orig.Buffer, orig.Length);
        if (copy_ok && cap >= (ULONG)orig.Length + (ULONG)sizeof(WCHAR)) {
            WCHAR nul = 0;
            copy_ok = tt_poke_copy(reinterpret_cast<BYTE *>(dst) + orig.Length, &nul, sizeof(nul));
        }
        USHORT max_len = (USHORT)(cap > 0xFFFFu ? 0xFFFFu : cap);
        if (copy_ok) copy_ok = tt_poke_copy(&us->MaximumLength, &max_len, sizeof(max_len));
        if (!copy_ok) {
            /* Restore all previously mutated entries so no caller pointer dangles on failure. */
            rollback(mutated, us, &orig);
            return (!dst || cap < orig.Length) ? ST_NO_MEMORY : ST_ACCESS_VIOLATION;
        }
        mutated = i + 1;
    }

    if (!tt_poke_copy(InOutCaptureBuffer, &buf, sizeof(buf))) {
        rollback(mutated, nullptr, nullptr);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI int64_t *tt_CsrCaptureTimeout(ULONG Milliseconds, int64_t *Timeout)
{
    if (Milliseconds == 0xFFFFFFFFu) return nullptr;
    NTSTATUS pst = 0;
    if (!Timeout || !tt_probe_write_range(Timeout, sizeof(*Timeout), &pst)) return nullptr;
    int64_t rel = -(int64_t)Milliseconds * 10000LL;
    if (!tt_probe_poke_copy(Timeout, &rel, sizeof(rel))) return nullptr;
    return Timeout;
}

static WINAPI void tt_CsrProbeForRead(const void *Address, ULONG Length, ULONG Alignment)
{
    if (Length == 0) return;
    if (Alignment > 1u && (Alignment & (Alignment - 1u)) == 0 &&
        (((uintptr_t)Address) & (uintptr_t)(Alignment - 1u)) != 0) {
        tt_RaiseException(EX_DATATYPE_MISALIGNMENT, 0, 0, nullptr);
        return;
    }
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(Address, Length, &pst)) {
        ULONG_PTR info[2] = { 0 /* read */, (ULONG_PTR)Address };
        DWORD code = pst ? (DWORD)pst : EX_ACCESS_VIOLATION;
        tt_RaiseException(code, 0, 2, info);
    }
}

static WINAPI void tt_CsrProbeForWrite(void *Address, ULONG Length, ULONG Alignment)
{
    if (Length == 0) return;
    if (Alignment > 1u && (Alignment & (Alignment - 1u)) == 0 &&
        (((uintptr_t)Address) & (uintptr_t)(Alignment - 1u)) != 0) {
        tt_RaiseException(EX_DATATYPE_MISALIGNMENT, 0, 0, nullptr);
        return;
    }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(Address, Length, &pst)) {
        ULONG_PTR info[2] = { 1 /* write */, (ULONG_PTR)Address };
        DWORD code = pst ? (DWORD)pst : EX_ACCESS_VIOLATION;
        tt_RaiseException(code, 0, 2, info);
    }
}

static WINAPI NTSTATUS tt_CsrVerifyRegion(void *BaseAddress, ULONG Length)
{
    if (Length == 0) return ST_SUCCESS;
    if (!BaseAddress) return ST_ACCESS_VIOLATION;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(BaseAddress, Length, &pst)) return pst;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_CsrClientConnectToServer(const WCHAR *ObjectDirectory, ULONG ServerId,
                                                   void *ConnectionInfo, ULONG *ConnectionInfoSize,
                                                   BOOLEAN *ServerToServerCall)
{
    (void)ServerId;
    NTSTATUS pst = 0;
    if (ServerToServerCall) {
        if (!tt_probe_write_range(ServerToServerCall, sizeof(BOOLEAN), &pst)) return pst;
        BOOLEAN f = FALSE;
        if (!tt_probe_poke_copy(ServerToServerCall, &f, sizeof(f))) return ST_ACCESS_VIOLATION;
    }
    if (!ObjectDirectory) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(ObjectDirectory, sizeof(WCHAR), &pst)) return pst;
    if (ConnectionInfoSize) {
        ULONG sz = 0;
        if (!tt_probe_read_val(ConnectionInfoSize, &sz, &pst)) return pst;
        if (!tt_probe_write_range(ConnectionInfoSize, sizeof(ULONG), &pst)) return pst;
        if (sz > 0) {
            if (!ConnectionInfo) return ST_INVALID_PARAMETER;
            if (!tt_probe_write_range(ConnectionInfo, sz, &pst)) return pst;
        }
    }
    /* No CSRSS subsystem server process exists; report honestly. */
    return ST_PORT_CONNECTION_REFUSED;
}

static WINAPI NTSTATUS tt_CsrClientCallServer(CSR_API_MSG_ *ApiMessage, CSR_CAPTURE_BUFFER_ *CaptureBuffer,
                                              ULONG ApiNumber, ULONG DataLength)
{
    (void)CaptureBuffer;
    (void)DataLength;
    NTSTATUS pst = 0;
    if (!ApiMessage) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ApiMessage, sizeof(CSR_API_MSG_), &pst)) return pst;
    NTSTATUS rv = ST_NOT_SUPPORTED;
    if (!tt_mem_writable_ms(ApiMessage, sizeof(CSR_API_MSG_)) ||
        !tt_probe_poke_copy(&ApiMessage->ApiNumber, &ApiNumber, sizeof(ApiNumber)) ||
        !tt_probe_poke_copy(&ApiMessage->ReturnValue, &rv, sizeof(rv)))
        return ST_ACCESS_VIOLATION;
    return ST_NOT_SUPPORTED;
}

static WINAPI NTSTATUS tt_CsrClientSendMessage(CSR_API_MSG_ *ApiMessage, CSR_CAPTURE_BUFFER_ *CaptureBuffer)
{
    (void)CaptureBuffer;
    NTSTATUS pst = 0;
    if (!ApiMessage) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(ApiMessage, sizeof(CSR_API_MSG_), &pst)) return pst;
    NTSTATUS rv = ST_NOT_SUPPORTED;
    if (!tt_probe_poke_copy(&ApiMessage->ReturnValue, &rv, sizeof(rv))) return ST_ACCESS_VIOLATION;
    return ST_NOT_SUPPORTED;
}

static WINAPI ULONG tt_CsrClientMaxMessage(void)
{
    return CSR_MAX_MESSAGE_SIZE;
}

static WINAPI NTSTATUS tt_CsrClientThreadConnect(void)
{
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_CsrIdentifyAlertableThread(void)
{
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_CsrNewThread(void)
{
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_CsrSetPriorityClass(HANDLE Process, ULONG *PriorityClass)
{
    NTSTATUS pst = 0;
    if (!Process) return ST_INVALID_HANDLE;
    if (!PriorityClass) return ST_INVALID_PARAMETER;
    ULONG req = 0;
    if (!tt_probe_read_val(PriorityClass, &req, &pst)) return pst;
    if (!tt_probe_write_range(PriorityClass, sizeof(ULONG), &pst)) return pst;

    tt::GuestScratch<PROCESS_PRIORITY_CLASS_> ppc;
    if (!ppc) return ST_NO_MEMORY;
    if (req == 0) {
        NTSTATUS st = 0;
        if (!::tt_ntdll_hooked_qip(Process, 18 /* ProcessPriorityClass */, ppc.get(), sizeof(*ppc.get()), nullptr, &st))
            st = tt_nt_query_info_process_internal(Process, 18 /* ProcessPriorityClass */, ppc.get(), sizeof(*ppc.get()), nullptr);
        if (st < 0) return st;
        ULONG cur = ppc->PriorityClass;
        if (!tt_probe_poke_copy(PriorityClass, &cur, sizeof(cur))) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }

    if (req > 0xFFu) return ST_INVALID_PARAMETER;
    NTSTATUS qst = 0;
    if (!::tt_ntdll_hooked_qip(Process, 18 /* ProcessPriorityClass */, ppc.get(), sizeof(*ppc.get()), nullptr, &qst))
        qst = tt_nt_query_info_process_internal(Process, 18 /* ProcessPriorityClass */, ppc.get(), sizeof(*ppc.get()), nullptr);
    if (qst < 0) {
        /* A handle granted only PROCESS_SET_INFORMATION fails query with STATUS_ACCESS_DENIED;
         * default Foreground = 0 and still apply the requested priority class. */
        if (qst != ST_ACCESS_DENIED) return qst;
        ppc->Foreground = 0;
    }
    ppc->PriorityClass = (BYTE)req;
    return tt_nt_set_info_process_internal(Process, 18 /* ProcessPriorityClass */, ppc.get(), sizeof(*ppc.get()));
}

static WINAPI NTSTATUS tt_CsrpProcessCallbackRequest(void *ApiMessage)
{
    NTSTATUS pst = 0;
    if (!ApiMessage) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(ApiMessage, sizeof(CSR_PORT_MESSAGE_), &pst)) return pst;
    return ST_NOT_SUPPORTED;
}

/* ================================================================== ApiSet / SwitchBranch / KiUserInvertedFunctionTable */

namespace tt_loader {
const char *apiset_resolve_host_dll(const char *lname);
}

namespace {

struct US_CSR_ { USHORT Length, MaximumLength; WCHAR *Buffer; };

bool apiset_lookup_host_u16(const US_CSR_ *name, std::u16string &host_out, NTSTATUS *pst)
{
    host_out.clear();
    if (!name) { if (pst) *pst = ST_INVALID_PARAMETER; return false; }
    US_CSR_ u{};
    if (!tt_probe_read_val(name, &u, pst)) return false;
    if ((u.Length & 1u) || (u.Length && !u.Buffer)) {
        if (pst) *pst = ST_INVALID_PARAMETER;
        return false;
    }
    if (!u.Length) return false;
    if (!tt_probe_read_range(u.Buffer, u.Length, pst)) return false;
    size_t nchars = u.Length / 2;
    std::u16string wbuf;
    if (!tt::try_str_reset_resize(wbuf, nchars)) {
        if (pst) *pst = ST_NO_MEMORY;
        return false;
    }
    if (!tt_probe_peek_copy(&wbuf[0], u.Buffer, u.Length)) {
        if (pst) *pst = ST_ACCESS_VIOLATION;
        return false;
    }
    std::string lname;
    if (!tt::try_str_reserve(lname, nchars)) {
        if (pst) *pst = ST_NO_MEMORY;
        return false;
    }
    for (size_t i = 0; i < nchars; i++) {
        WCHAR c = (WCHAR)wbuf[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        lname.push_back(c < 128 ? (char)c : '?');
    }
    if (lname.size() > 4 && lname.compare(lname.size() - 4, 4, ".dll") == 0)
        lname.resize(lname.size() - 4);
    const char *host = tt_loader::apiset_resolve_host_dll(lname.c_str());
    if (!host) return false;
    size_t hlen = strlen(host);
    if (!tt::try_str_reserve(host_out, hlen)) {
        if (pst) *pst = ST_NO_MEMORY;
        return false;
    }
    for (size_t i = 0; i < hlen; ++i) host_out.push_back((char16_t)(unsigned char)host[i]);
    return true;
}

struct INVERTED_FUNCTION_TABLE_DATA_ {
    ULONG CurrentSize;
    ULONG MaximumSize;
    ULONG Epoch;
    BOOLEAN Overflow;
    BYTE Pad[3];
    BYTE Entries[64];
};
static INVERTED_FUNCTION_TABLE_DATA_ g_KiUserInvertedFunctionTable = { 0, 512, 0, FALSE, {}, {} };

} // namespace

/* Win11 26100 ntdll!ApiSetQuerySchema (@8 = 2 args). */
static WINAPI NTSTATUS tt_ApiSetQuerySchema(const US_CSR_ *api_set_name, US_CSR_ *host_name)
{
    NTSTATUS pst = 0;
    if (!api_set_name) return ST_INVALID_PARAMETER;
    if (host_name && !tt_probe_write_range(host_name, sizeof(US_CSR_), &pst)) return pst;
    std::u16string host;
    bool found = apiset_lookup_host_u16(api_set_name, host, &pst);
    if (pst) return pst;
    if (host_name) {
        US_CSR_ out{};
        if (!tt_probe_peek_copy(&out, host_name, sizeof out)) return ST_ACCESS_VIOLATION;
        if (found) {
            size_t bytes = host.size() * 2;
            if (out.Buffer && out.MaximumLength >= bytes) {
                const bool add_nul = out.MaximumLength >= bytes + 2;
                const size_t wr_len = add_nul ? bytes + 2 : bytes;
                if (!tt_probe_write_range(out.Buffer, wr_len, &pst)) return pst;
                if (!tt_mem_writable_ms(out.Buffer, wr_len)) return ST_ACCESS_VIOLATION;
                if (bytes && !tt_probe_poke_copy(out.Buffer, host.data(), bytes)) return ST_ACCESS_VIOLATION;
                out.Length = (USHORT)bytes;
                if (add_nul) {
                    WCHAR z = 0;
                    if (!tt_probe_poke_copy((uint8_t *)out.Buffer + bytes, &z, 2)) return ST_ACCESS_VIOLATION;
                }
                if (!tt_probe_poke_copy(host_name, &out, sizeof out)) return ST_ACCESS_VIOLATION;
            } else {
                out.Length = 0;
                if (!tt_probe_poke_copy(host_name, &out, sizeof out)) return ST_ACCESS_VIOLATION;
            }
        } else {
            out.Length = 0;
            if (!tt_probe_poke_copy(host_name, &out, sizeof out)) return ST_ACCESS_VIOLATION;
        }
    }
    return ST_SUCCESS;
}

/* Win11 26100 ntdll!ApiSetGetImplementationHost (@12 = 3 args). */
static WINAPI NTSTATUS tt_ApiSetGetImplementationHost(const US_CSR_ *api_set_name,
                                                      const US_CSR_ *parent_name,
                                                      US_CSR_ *host_name)
{
    (void)parent_name;
    return tt_ApiSetQuerySchema(api_set_name, host_name);
}

static WINAPI void *tt_SbSelectProcedure(ULONG sb_id, ULONG flags, void *ctx, ULONG ctx_size)
{
    (void)sb_id; (void)flags; (void)ctx; (void)ctx_size;
    return nullptr;
}

static WINAPI NTSTATUS tt_SbExecuteProcedure(ULONG sig, ULONG p2, const void *table, ULONG idx, void *ctx)
{
    (void)sig; (void)p2; (void)idx; (void)ctx;
    if (!table) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", ntdll_csr,
    TT_X(CsrAllocateCaptureBuffer),
    TT_X(CsrAllocateCapturePointer),
    TT_X(CsrAllocateMessagePointer),
    TT_X(CsrCaptureMessageBuffer),
    TT_X(CsrCaptureMessageMultiUnicodeStringsInPlace),
    TT_X(CsrCaptureMessageString),
    TT_X(CsrCaptureTimeout),
    TT_X(CsrClientCallServer),
    TT_X(CsrClientConnectToServer),
    TT_X(CsrClientMaxMessage),
    TT_X(CsrClientSendMessage),
    TT_X(CsrClientThreadConnect),
    TT_X(CsrFreeCaptureBuffer),
    TT_X(CsrIdentifyAlertableThread),
    TT_X(CsrNewThread),
    TT_X(CsrProbeForRead),
    TT_X(CsrProbeForWrite),
    TT_X(CsrSetPriorityClass),
    TT_X(CsrVerifyRegion),
    TT_X(CsrpProcessCallbackRequest),
    TT_X(ApiSetGetImplementationHost),
    TT_X(ApiSetQuerySchema),
    TT_X(SbExecuteProcedure),
    TT_X(SbSelectProcedure),
    { "KiUserInvertedFunctionTable", (void *)&g_KiUserInvertedFunctionTable })
#if !TT_64
/* a 32-bit ntdll's Csr functions are these system calls */
TT_EXPORTS("ntdll", ntdll_wow64_csr,
    { "NtWow64CsrClientConnectToServer", (void *)tt_CsrClientConnectToServer },
    { "NtWow64CsrIdentifyAlertableThread", (void *)tt_CsrIdentifyAlertableThread },
    { "NtWow64CsrClientCallServer", (void *)tt_CsrClientCallServer },
    { "NtWow64CsrAllocateCaptureBuffer", (void *)tt_CsrAllocateCaptureBuffer },
    { "NtWow64CsrFreeCaptureBuffer", (void *)tt_CsrFreeCaptureBuffer },
    { "NtWow64CsrAllocateMessagePointer", (void *)tt_CsrAllocateMessagePointer },
    { "NtWow64CsrCaptureMessageBuffer", (void *)tt_CsrCaptureMessageBuffer },
    { "NtWow64CsrCaptureMessageString", (void *)tt_CsrCaptureMessageString },
    { "NtWow64CsrVerifyRegion", (void *)tt_CsrVerifyRegion })
#endif
