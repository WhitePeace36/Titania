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

static inline bool tt_probe_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, n, &st);
}

static inline bool tt_probe_write(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_write_range(p, n, &st);
}

template <typename T>
static inline bool tt_probe_read_val(const T *p, T *out)
{
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_val(p, out, &st);
}

template <typename T>
static inline bool tt_probe_write_val(T *p, const T &val)
{
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_write_val(p, val, &st);
}

/* ---- user-mode page-wise string probing (clamped to tt_probe_user_max()) ---- */

enum tt_probe_str_status {
    TT_PROBE_STR_OK = 0,
    TT_PROBE_STR_NULL,
    TT_PROBE_STR_FAULT,
    TT_PROBE_STR_TOO_LONG,
};

static inline tt_probe_str_status tt_probe_user_strnlen(const void *p, size_t unit, size_t max_units, size_t *len_out)
{
    if (!p) return TT_PROBE_STR_NULL;
    if (!max_units) return TT_PROBE_STR_TOO_LONG;
    uintptr_t a = (uintptr_t)p;
    uintptr_t umax = tt_probe_user_max();
    if (a > umax) return TT_PROBE_STR_FAULT;
    uintptr_t rem = umax - a;
    size_t user_units = (rem < UINTPTR_MAX) ? (size_t)((rem + 1) / unit) : (size_t)(rem / unit);
    if (!user_units) return TT_PROBE_STR_FAULT;
    size_t scan = max_units < user_units ? max_units : user_units;
    size_t len = 0;
    if (!tt_safe_strnlen(p, unit, scan, &len)) return TT_PROBE_STR_FAULT;
    if (len < scan) {
        if (len_out) *len_out = len;
        return TT_PROBE_STR_OK;
    }
    return scan < max_units ? TT_PROBE_STR_FAULT : TT_PROBE_STR_TOO_LONG;
}

/* Out-of-line helpers (defined in src/ntdll_rtl_ext.cpp) so tt_peek_table entries stay in a single
 * non-COMDAT .text section even when guest_probe.h helpers are called from template/COMDAT callers. */
extern bool tt_probe_peek_copy(void *dst, const void *src, size_t n);
extern bool tt_probe_poke_copy(void *dst, const void *src, size_t n);

template <typename S>
static inline bool tt_probe_try_resize_str(S &out, size_t n)
{
    return tt::try_str_reset_resize(out, n);
}

static inline bool tt_probe_copy_wstr(const WCHAR *p, std::u16string &out, size_t max_units = 32768)
{
    out.clear();
    size_t len = 0;
    if (tt_probe_user_strnlen(p, sizeof(WCHAR), max_units, &len) != TT_PROBE_STR_OK) return false;
    if (!tt_probe_try_resize_str(out, len)) return false;
    if (len && !tt_probe_peek_copy(&out[0], p, len * sizeof(WCHAR))) { out.clear(); return false; }
    return true;
}

static inline bool tt_probe_copy_astr(const char *p, std::string &out, size_t max_units = 32768)
{
    out.clear();
    size_t len = 0;
    if (tt_probe_user_strnlen(p, 1, max_units, &len) != TT_PROBE_STR_OK) return false;
    if (!tt_probe_try_resize_str(out, len)) return false;
    if (len && !tt_probe_peek_copy(&out[0], p, len)) { out.clear(); return false; }
    return true;
}

static inline bool tt_probe_copy_wstr_err(const WCHAR *p, std::u16string &out, size_t max_units,
                                          DWORD *err, DWORD too_long_err = 87u /* ERROR_INVALID_PARAMETER */)
{
    out.clear();
    size_t len = 0;
    switch (tt_probe_user_strnlen(p, sizeof(WCHAR), max_units, &len)) {
    case TT_PROBE_STR_OK:
        if (!tt_probe_try_resize_str(out, len)) {
            if (err) *err = 8u; /* ERROR_NOT_ENOUGH_MEMORY */
            return false;
        }
        if (len && !tt_probe_peek_copy(&out[0], p, len * sizeof(WCHAR))) {
            out.clear();
            if (err) *err = 998u; /* ERROR_NOACCESS */
            return false;
        }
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
    }
    return false;
}

static inline bool tt_probe_copy_astr_err(const char *p, std::string &out, size_t max_units,
                                          DWORD *err, DWORD too_long_err = 87u /* ERROR_INVALID_PARAMETER */)
{
    out.clear();
    size_t len = 0;
    switch (tt_probe_user_strnlen(p, 1, max_units, &len)) {
    case TT_PROBE_STR_OK:
        if (!tt_probe_try_resize_str(out, len)) {
            if (err) *err = 8u; /* ERROR_NOT_ENOUGH_MEMORY */
            return false;
        }
        if (len && !tt_probe_peek_copy(&out[0], p, len)) {
            out.clear();
            if (err) *err = 998u; /* ERROR_NOACCESS */
            return false;
        }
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
    }
    return false;
}

/* ---- general guest/host-safe string & memory probes (non-clamped, i386 host-stack safe) ---- */

static inline bool tt_read_guest_wstr(const WCHAR *p, std::u16string &out, size_t max_units = 32768, bool allow_null = false)
{
    out.clear();
    if (!p) return allow_null;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(p, max_units, &len)) return false;
    if (!tt_probe_try_resize_str(out, len)) return false;
    if (len && !tt_probe_peek_copy(&out[0], p, len * sizeof(WCHAR))) { out.clear(); return false; }
    return true;
}

static inline bool tt_read_guest_astr(const char *p, std::string &out, size_t max_units = 32768, bool allow_null = false)
{
    out.clear();
    if (!p) return allow_null;
    size_t len = 0;
    if (!tt_safe_cstrnlen(p, max_units, &len)) return false;
    if (!tt_probe_try_resize_str(out, len)) return false;
    if (len && !tt_probe_peek_copy(&out[0], p, len)) { out.clear(); return false; }
    return true;
}

static inline bool tt_read_guest_wstr_n(const WCHAR *p, size_t n, std::u16string &out, size_t max_chars = 32768)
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

/* Unbounded fault-safe guest string readers (non-COMDAT length + copy + OOM-safe resize). */
static inline bool tt_peek_guest_wstr(const WCHAR *p, std::u16string &out, bool allow_null = false, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (!p) return allow_null;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(p, SIZE_MAX / sizeof(WCHAR), &len)) return false;
    if (!len) return true;
    size_t bytes = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes) || !tt_probe_try_resize_str(out, len)) {
        if (oom) *oom = true;
        return false;
    }
    if (!tt_probe_peek_copy(&out[0], p, bytes)) { out.clear(); return false; }
    return true;
}

static inline bool tt_peek_guest_astr(const char *p, std::string &out, bool allow_null = false, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (!p) return allow_null;
    size_t len = 0;
    if (!tt_safe_cstrnlen(p, SIZE_MAX, &len)) return false;
    if (!len) return true;
    if (!tt_probe_try_resize_str(out, len)) {
        if (oom) *oom = true;
        return false;
    }
    if (!tt_probe_peek_copy(&out[0], p, len)) { out.clear(); return false; }
    return true;
}

static inline bool tt_peek_guest_wstr_n(const WCHAR *p, size_t n, std::u16string &out, bool *oom = nullptr)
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

static inline bool tt_probe_read_array(const void *p, size_t count, size_t elem)
{
    if (!count) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(count, elem, &bytes)) return false;
    return tt_mem_readable(p, bytes);
}

static inline bool tt_probe_write_array(void *p, size_t count, size_t elem)
{
    if (!count) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(count, elem, &bytes)) return false;
    return tt_mem_writable(p, bytes);
}

/* ---- COM / pointer / GUID probes ---- */

static inline bool tt_probe_out_ptr(void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return false;
    void *z = nullptr;
    return tt_probe_poke_copy(ppv, &z, sizeof(void *));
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
    if (!p || !tt_mem_readable(p, sizeof(G))) return false;
    if (out && !tt_probe_peek_copy(out, p, sizeof(G))) return false;
    return true;
}

template <typename G>
static inline bool tt_probe_guid_ref(const G &riid, G *out = nullptr)
{
    const void *p = &riid;
    __asm__("" : "+r"(p));
    if (!p || !tt_mem_readable(p, sizeof(G))) return false;
    if (out && !tt_probe_peek_copy(out, p, sizeof(G))) return false;
    return true;
}

static inline bool tt_probe_com_iface(const void *obj, size_t min_slots = 3, bool check_slots_nonnull = false)
{
    if (!obj || !tt_mem_readable(obj, sizeof(void *))) return false;
    const void *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, obj, sizeof(void *))) return false;
    size_t vbytes = 0;
    if (!vtbl || !tt::checked_mul(min_slots, sizeof(void *), &vbytes)) return false;
    if (!tt_mem_readable(vtbl, vbytes)) return false;
    if (check_slots_nonnull) {
        const uint8_t *base = static_cast<const uint8_t *>(vtbl);
        for (size_t i = 0; i < min_slots; i++) {
            const void *fn = nullptr;
            if (!tt_probe_peek_copy(&fn, base + i * sizeof(void *), sizeof(void *))) return false;
            if (!tt_code_callable(fn)) return false;
        }
    }
    return true;
}

#endif
