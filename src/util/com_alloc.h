/* Direct ole32 CoTaskMem* allocator entry points (defined in src/misc.cpp) and PropVariantClear/Copy
 * (defined in src/ole32_propset.cpp). */
#pragma once
#include "titania.h"

struct PROPVARIANT;

extern "C" {
WINAPI void *tt_CoTaskMemAlloc(SIZE_T n);
WINAPI void *tt_CoTaskMemRealloc(void *p, SIZE_T n);
WINAPI void tt_CoTaskMemFree(void *p);
WINAPI LONG tt_PropVariantClear(PROPVARIANT *p);
WINAPI LONG tt_PropVariantCopy(PROPVARIANT *d, const PROPVARIANT *s);
}
