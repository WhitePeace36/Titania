/* Unclamped internal file I/O helpers for trusted host buffers (heap, stack, .rodata):
 * shares ReadFile/WriteFile core semantics without the non-LAA i386 < 2 GiB user-address clamp. */
#pragma once
#include "titania.h"

BOOL tt_file_read_host(HANDLE h, void *buf, DWORD n, DWORD *out_n, void *ov = nullptr);
BOOL tt_file_write_host(HANDLE h, const void *buf, DWORD n, DWORD *out_n, void *ov = nullptr);
