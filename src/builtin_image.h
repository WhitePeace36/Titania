/*
 * The DOS part of every PE image Titania generates itself (builtin DLL images in memory and in system32/SysWOW64,
 * loader.cpp; builtin program and DLL stubs, builtin_programs.cpp): as Microsoft's link writes it for a system DLL.
 *   0x00  IMAGE_DOS_HEADER (e_cblp 0x90, e_cp 3, e_cparhdr 4, e_maxalloc 0xFFFF, e_sp 0xB8, e_lfarlc 0x40)
 *   0x40  the MS-DOS stub program ("This program cannot be run in DOS mode."), zero padded to 0x80
 *   0x80  zeros, where link writes its Rich header (tool ids and counts of a real build: Titania has none to tell)
 *   0xF8  the NT headers; Windows 10 system DLLs have them at 0xD8-0x128, 8-aligned, 0xF8 is the most common
 * Bug (Topic 578): the NT headers lay at 0x40 behind a DOS header of zeros. Programs use a system DLL's DOS stub as
 * scratch space (Black Desert Online: a 20-byte jump stub at ntdll+0x40), which there overwrote the PE signature and
 * file header.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

enum : uint32_t { TT_BUILTIN_NT_OFF = 0xF8, TT_BUILTIN_NT_OFF_OLD = 0x40 /* images of before, still in prefixes */ };

/* the DOS header, stub and padding into the zeroed b[0, TT_BUILTIN_NT_OFF) */
void tt_builtin_dos_header(uint8_t *b);
/* the offset of the NT headers when b (the first n bytes of a file or view) is a builtin's image as
 * tt_builtin_image_file writes or wrote it (TT_BUILTIN_NT_OFF, TT_BUILTIN_NT_OFF_OLD), 0: it is none */
uint32_t tt_builtin_image_nt_off(const uint8_t *b, size_t n);
