/* Direct kernel32 Global* / Local* allocator entry points (defined in src/kernel32_heap.cpp). */
#pragma once
#include "titania.h"

extern "C" {
WINAPI void *tt_GlobalAlloc(UINT flags, SIZE_T n);
WINAPI void *tt_GlobalFree(void *h);
WINAPI void *tt_GlobalReAlloc(void *h, SIZE_T n, UINT flags);
WINAPI SIZE_T tt_GlobalSize(void *h);
WINAPI void *tt_GlobalLock(void *h);
WINAPI BOOL tt_GlobalUnlock(void *h);
WINAPI void *tt_LocalAlloc(UINT flags, SIZE_T n);
WINAPI void *tt_LocalFree(void *h);
WINAPI void *tt_LocalReAlloc(void *h, SIZE_T n, UINT flags);
WINAPI SIZE_T tt_LocalSize(void *h);
WINAPI void *tt_LocalLock(void *h);
WINAPI BOOL tt_LocalUnlock(void *h);
}
