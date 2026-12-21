/* Direct ole32 CoTaskMem* allocator entry points (defined in src/misc.cpp). */
#pragma once
#include "titania.h"

extern "C" {
WINAPI void *tt_CoTaskMemAlloc(SIZE_T n);
WINAPI void *tt_CoTaskMemRealloc(void *p, SIZE_T n);
WINAPI void tt_CoTaskMemFree(void *p);
}
