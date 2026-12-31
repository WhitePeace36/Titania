/*
 * Shared internal guest memory, COM pointer, string probing, and AV helpers.
 * Preserves the distinction between:
 *   - tt_probe_* (user-mode address clamped via tt_probe_read_range / tt_probe_write_range)
 *   - tt_read_guest_* / tt_probe_out_ptr / tt_probe_com_iface / tt_probe_*_array
 *     (non-clamped via tt_mem_readable / tt_mem_writable / tt_safe_strnlen, safe for
 *      host-stack internal callers on non-LAA i386).
 */
#ifndef TT_GUEST_PROBE_H
#define TT_GUEST_PROBE_H

#include "titania.h"
#include "code_ptr.h"
#include "try_alloc.h"
#include <stdint.h>
#include <string.h>
#include <string>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static inline void tt_raise_av(bool is_write = false, const void *addr = nullptr)
{
    ULONG_PTR info[2] = { is_write ? 1u : 0u, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

/* ---- user-mode range & value probes (clamped to tt_probe_user_max()) ---- */

static inline __attribute__((always_inline)) bool tt_probe_read(const void *p, size_t n)
{
    if (!n) return true;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, n, &st);
}

static inline __attribute__((always_inline)) bool tt_probe_write(void *p, size_t n)
{
    if (!n) return true;
    NTSTATUS st = 0;
    return tt_probe_write_range(p, n, &st);
}

template <typename T>
static inline __attribute__((always_inline)) bool tt_probe_read_val(const T *p, T *out)
{
    NTSTATUS st = 0;
    return tt_probe_read_val(p, out, &st);
}

template <typename T>
static inline __attribute__((always_inline)) bool tt_probe_write_val(T *p, const T &val)
{
    NTSTATUS st = 0;
    return tt_probe_write_val(p, val, &st);
}

/* ---- user-mode page-wise string probing (clamped to tt_probe_user_max()) ---- */

enum tt_probe_str_status {
    TT_PROBE_STR_OK = 0,
    TT_PROBE_STR_NULL,
    TT_PROBE_STR_FAULT,
    TT_PROBE_STR_TOO_LONG,
    TT_PROBE_STR_OOM,
};

static inline WINAPI tt_probe_str_status tt_probe_user_strnlen(const void *p, size_t unit, size_t max_units, size_t *len_out)
{
    if (!p) { tt_set_probe_fault(0); return TT_PROBE_STR_NULL; }
    if (!max_units) return TT_PROBE_STR_TOO_LONG;
    uintptr_t a = (uintptr_t)p;
    uintptr_t umax = tt_probe_user_max();
    if (a > umax) { tt_set_probe_fault(a); return TT_PROBE_STR_FAULT; }
    uintptr_t rem = umax - a;
    size_t user_units = (rem < UINTPTR_MAX) ? (size_t)((rem + 1) / unit) : (size_t)(rem / unit);
    if (!user_units) { tt_set_probe_fault(a); return TT_PROBE_STR_FAULT; }
    size_t scan = max_units < user_units ? max_units : user_units;
    size_t len = 0;
    if (!tt_safe_strnlen(p, unit, scan, &len)) return TT_PROBE_STR_FAULT;
    if (len < scan) {
        if (len_out) *len_out = len;
        return TT_PROBE_STR_OK;
    }
    if (scan < max_units) { tt_set_probe_fault(a + scan * unit); return TT_PROBE_STR_FAULT; }
    return TT_PROBE_STR_TOO_LONG;
}

/* Out-of-line WINAPI helpers (defined in src/ntdll_rtl_ext.cpp) so tt_peek_table entries stay in a single
 * non-COMDAT .text section and WINAPI callers avoid BB0 XMM6-15 spills & stack canaries. */
extern WINAPI bool tt_probe_peek_copy(void *dst, const void *src, size_t n);
extern WINAPI bool tt_probe_poke_copy(void *dst, const void *src, size_t n);
extern WINAPI bool tt_probe_out_ptr_ms(void **ppv);
extern WINAPI bool tt_probe_read_guid_ms(const void *p, void *out);
extern WINAPI bool tt_probe_com_iface_ms(const void *obj, size_t min_slots, bool check_slots_nonnull);

/* Single-pass chunked fault-safe NUL-terminated string readers (defined in src/safe_util.cpp,
 * non-COMDAT .text): zero second-pass TOCTOU, zero embedded NULs, OOM-safe growth. */
extern WINAPI tt_probe_str_status tt_peek_cstr_u8(const char *p, std::string &out, size_t max_units, bool clamp_user);
extern WINAPI tt_probe_str_status tt_peek_cstr_u16(const WCHAR *p, std::u16string &out, size_t max_units, bool clamp_user);

template <typename S>
static inline bool tt_probe_try_resize_str(S &out, size_t n)
{
    return tt::try_str_reset_resize(out, n);
}

static inline WINAPI bool tt_probe_copy_wstr(const WCHAR *p, std::u16string &out, size_t max_units = SIZE_MAX)
{
    return tt_peek_cstr_u16(p, out, max_units, true) == TT_PROBE_STR_OK;
}

static inline WINAPI bool tt_probe_copy_astr(const char *p, std::string &out, size_t max_units = SIZE_MAX)
{
    return tt_peek_cstr_u8(p, out, max_units, true) == TT_PROBE_STR_OK;
}

static inline WINAPI bool tt_probe_copy_wstr_err(const WCHAR *p, std::u16string &out, size_t max_units,
                                          DWORD *err, DWORD too_long_err = 87u /* ERROR_INVALID_PARAMETER */)
{
    switch (tt_peek_cstr_u16(p, out, max_units, true)) {
    case TT_PROBE_STR_OK:
        return true;
    case TT_PROBE_STR_NULL:
        if (err) *err = 87u; /* ERROR_INVALID_PARAMETER */
        return false;
    case TT_PROBE_STR_FAULT:
        if (err) *err = 998u; /* ERROR_NOACCESS */
        return false;
    case TT_PROBE_STR_TOO_LONG:
        if (err) *err = too_long_err;
        return false;
    case TT_PROBE_STR_OOM:
        if (err) *err = 8u; /* ERROR_NOT_ENOUGH_MEMORY */
        return false;
    }
    return false;
}

static inline WINAPI bool tt_probe_copy_astr_err(const char *p, std::string &out, size_t max_units,
                                          DWORD *err, DWORD too_long_err = 87u /* ERROR_INVALID_PARAMETER */)
{
    switch (tt_peek_cstr_u8(p, out, max_units, true)) {
    case TT_PROBE_STR_OK:
        return true;
    case TT_PROBE_STR_NULL:
        if (err) *err = 87u; /* ERROR_INVALID_PARAMETER */
        return false;
    case TT_PROBE_STR_FAULT:
        if (err) *err = 998u; /* ERROR_NOACCESS */
        return false;
    case TT_PROBE_STR_TOO_LONG:
        if (err) *err = too_long_err;
        return false;
    case TT_PROBE_STR_OOM:
        if (err) *err = 8u; /* ERROR_NOT_ENOUGH_MEMORY */
        return false;
    }
    return false;
}

/* ---- general guest/host-safe string & memory probes (non-clamped, i386 host-stack safe) ---- */

static inline WINAPI bool tt_read_guest_wstr(const WCHAR *p, std::u16string &out, size_t max_units = SIZE_MAX, bool allow_null = false)
{
    tt_probe_str_status st = tt_peek_cstr_u16(p, out, max_units, false);
    return st == TT_PROBE_STR_OK || (st == TT_PROBE_STR_NULL && allow_null);
}

static inline WINAPI bool tt_read_guest_astr(const char *p, std::string &out, size_t max_units = SIZE_MAX, bool allow_null = false)
{
    tt_probe_str_status st = tt_peek_cstr_u8(p, out, max_units, false);
    return st == TT_PROBE_STR_OK || (st == TT_PROBE_STR_NULL && allow_null);
}

static inline WINAPI bool tt_read_guest_wstr_n(const WCHAR *p, size_t n, std::u16string &out, size_t max_chars = SIZE_MAX)
{
    out.clear();
    if (n > max_chars) return false;
    if (!n) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(n, sizeof(WCHAR), &bytes) || !tt_mem_readable(p, bytes)) return false;
    if (!tt_probe_try_resize_str(out, n)) return false;
    if (!tt_probe_peek_copy(&out[0], p, bytes)) { out.clear(); return false; }
    return true;
}

/* Unbounded fault-safe guest string readers (non-COMDAT single-pass copy + OOM-safe reserve). */
static inline WINAPI bool tt_peek_guest_wstr(const WCHAR *p, std::u16string &out, bool allow_null = false, bool *oom = nullptr)
{
    if (oom) *oom = false;
    tt_probe_str_status st = tt_peek_cstr_u16(p, out, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OK) return true;
    if (st == TT_PROBE_STR_NULL) return allow_null;
    if (st == TT_PROBE_STR_OOM && oom) *oom = true;
    return false;
}

static inline WINAPI bool tt_peek_guest_astr(const char *p, std::string &out, bool allow_null = false, bool *oom = nullptr)
{
    if (oom) *oom = false;
    tt_probe_str_status st = tt_peek_cstr_u8(p, out, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OK) return true;
    if (st == TT_PROBE_STR_NULL) return allow_null;
    if (st == TT_PROBE_STR_OOM && oom) *oom = true;
    return false;
}

static inline WINAPI bool tt_peek_guest_wstr_n(const WCHAR *p, size_t n, std::u16string &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (!n) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(n, sizeof(WCHAR), &bytes) || !tt_mem_readable(p, bytes)) return false;
    if (!tt_probe_try_resize_str(out, n)) {
        if (oom) *oom = true;
        return false;
    }
    if (!tt_probe_peek_copy(&out[0], p, bytes)) { out.clear(); return false; }
    return true;
}

static inline WINAPI bool tt_probe_read_array(const void *p, size_t count, size_t elem)
{
    if (!count) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(count, elem, &bytes)) return false;
    return tt_mem_readable(p, bytes);
}

static inline WINAPI bool tt_probe_write_array(void *p, size_t count, size_t elem)
{
    if (!count) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(count, elem, &bytes)) return false;
    return tt_mem_writable(p, bytes);
}

/* ---- COM / pointer / GUID probes ---- */

static inline bool tt_probe_out_ptr(void **ppv)
{
    return tt_probe_out_ptr_ms(ppv);
}

template <typename T>
static inline bool tt_probe_read_obj(const T *p)
{
    return p && tt_mem_readable(p, sizeof(T));
}

template <typename T>
static inline bool tt_probe_write_obj(T *p)
{
    return p && tt_mem_writable(p, sizeof(T));
}

template <typename G>
static inline bool tt_probe_read_guid(const G *p, G *out = nullptr)
{
    if constexpr (sizeof(G) == 16) return tt_probe_read_guid_ms(p, out);
    if (!p || !tt_mem_readable(p, sizeof(G))) return false;
    if (out && !tt_probe_peek_copy(out, p, sizeof(G))) return false;
    return true;
}

template <typename G>
static inline bool tt_probe_guid_ref(const G &riid, G *out = nullptr)
{
    const void *p = &riid;
    __asm__("" : "+r"(p));
    if constexpr (sizeof(G) == 16) return tt_probe_read_guid_ms(p, out);
    if (!p || !tt_mem_readable(p, sizeof(G))) return false;
    if (out && !tt_probe_peek_copy(out, p, sizeof(G))) return false;
    return true;
}

static inline bool tt_probe_com_iface(const void *obj, size_t min_slots = 3, bool check_slots_nonnull = false)
{
    return tt_probe_com_iface_ms(obj, min_slots, check_slots_nonnull);
}

#endif
