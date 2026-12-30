/* Direct oleaut32 BSTR / VARIANT entry points (defined in src/oleaut32.cpp). */
#pragma once
#include "titania.h"

struct VARIANT;

extern "C" {
WINAPI WCHAR *tt_SysAllocString(const WCHAR *s);
WINAPI WCHAR *tt_SysAllocStringLen(const WCHAR *s, UINT n);
WINAPI WCHAR *tt_SysAllocStringByteLen(const char *s, UINT bytes);
WINAPI void tt_SysFreeString(WCHAR *s);
WINAPI UINT tt_SysStringLen(WCHAR *s);
WINAPI UINT tt_SysStringByteLen(WCHAR *s);
WINAPI void tt_VariantInit(VARIANT *v);
WINAPI LONG tt_VariantClear(VARIANT *v);
WINAPI LONG tt_VariantCopy(VARIANT *dst, const VARIANT *src);
WINAPI LONG tt_VariantCopyInd(VARIANT *dst, const VARIANT *src);
}

#ifdef __cplusplus
#include <limits.h>
#include <stdint.h>
#include <string>

static inline WCHAR *tt_alloc_bstr(const WCHAR *s, size_t n)
{
    if (n > (size_t)0x7FFFFFFFu) return nullptr;
    return tt_SysAllocStringLen(s, (UINT)n);
}

static inline WCHAR *tt_alloc_bstr(const std::u16string &w)
{
    return tt_alloc_bstr(reinterpret_cast<const WCHAR *>(w.data()), w.size());
}

static inline WCHAR *tt_alloc_bstr_utf8_len(const char *s, size_t n)
{
    if (!n) return tt_SysAllocStringLen(nullptr, 0);
    if (!s || n > (size_t)INT_MAX) return nullptr;
    int need = tt_utf8_to_utf16(s, (int)n, nullptr, 0);
    if (need < 0) return nullptr;
    WCHAR *b = tt_SysAllocStringLen(nullptr, (UINT)need);
    if (!b) return nullptr;
    if (need > 0 && tt_utf8_to_utf16(s, (int)n, b, need) < 0) {
        tt_SysFreeString(b);
        return nullptr;
    }
    return b;
}
#endif
