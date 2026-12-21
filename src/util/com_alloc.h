/* Direct ole32 CoTaskMem* allocator entry points (defined in src/misc.cpp) and PropVariantClear/Copy
 * (defined in src/ole32_propset.cpp). */
#pragma once
#include "titania.h"
#include <string.h>

struct PROPVARIANT;

extern "C" {
WINAPI void *tt_CoTaskMemAlloc(SIZE_T n);
WINAPI void *tt_CoTaskMemRealloc(void *p, SIZE_T n);
WINAPI void tt_CoTaskMemFree(void *p);
SIZE_T tt_CoTaskMemGetSize(void *p);
int tt_CoTaskMemDidAlloc(void *p);
void tt_CoTaskMemHeapMinimize(void);
WINAPI LONG tt_PropVariantClear(PROPVARIANT *p);
WINAPI LONG tt_PropVariantCopy(PROPVARIANT *d, const PROPVARIANT *s);
}

static inline WCHAR *tt_co_wcsdup_alloc(const WCHAR *s)
{
    const WCHAR *src = s ? s : (const WCHAR *)u"";
    size_t len = tt_wcslen(src);
    if (len >= SIZE_MAX / sizeof(WCHAR)) return nullptr;
    size_t n = (len + 1) * sizeof(WCHAR);
    WCHAR *r = (WCHAR *)tt_CoTaskMemAlloc(n);
    if (r) memcpy(r, src, n);
    return r;
}
