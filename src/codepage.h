/*
 * Windows code pages (src/codepage.cpp): the single- and double-byte tables of Microsoft's
 * best-fit data, the process's ANSI and OEM code page, and the conversions MultiByteToWideChar /
 * WideCharToMultiByte do with them. UTF-8 stays in kernel32.cpp.
 */
#pragma once
#include "titania.h"

struct cp_run { uint16_t wc, mb, n; };
struct cp_table {
    uint16_t cp;
    uint8_t maxchar;          /* 1 or 2 (DBCS) */
    uint8_t ascii;            /* 0x00-0x7F map to themselves both ways */
    uint16_t defmb;           /* CPINFO.DefaultChar */
    uint16_t defwc;           /* CPINFOEX.UnicodeDefaultChar: what an undefined sequence decodes to */
    uint16_t trans_defwc;     /* the code defwc encodes to: decoding it is a real mapping */
    uint8_t lead[12];         /* CPINFO.LeadByte ranges */
    uint32_t leadbits[8];
    const uint16_t *mb;       /* [256] */
    const uint16_t *glyph;    /* [256], MB_USEGLYPHCHARS */
    const uint16_t *dbcs_idx; /* [lead << 2 | trail >> 6] -> 64-entry block of the DBCS pool */
    const cp_run *over;       /* Unicode -> code page on top of the inverted tables */
    uint16_t nover;
    const char *name;         /* CPINFOEX.CodePageName */
};

/* a locale's OEM code page (LOCALE_IDEFAULTCODEPAGE), lowercase names */
struct cp_locale { const char *name; uint16_t oemcp; };

static inline bool tt_cp_lead(const cp_table *t, unsigned char b) { return (t->leadbits[b >> 5] >> (b & 31)) & 1; }

/* Everything here is ms_abi: kernel32's exports call it on their hot paths, and an ms_abi function
 * that calls a SysV one spills xmm6-15 in its prologue (docs/ARCHITECTURE.md §2). */
/* the table of a code page (no CP_ACP etc., no UTF-8): NULL if Titania has none */
WINAPI const cp_table *tt_cp_find(unsigned cp);
/* CP_ACP, CP_OEMCP, CP_MACCP, CP_THREAD_ACP -> the code page they stand for */
static inline unsigned tt_cp_resolve(unsigned cp)
{
    switch (cp) {
    case 0: case 3: return tt_acp;   /* CP_ACP, CP_THREAD_ACP */
    case 1: return tt_oemcp;          /* CP_OEMCP */
    case 2: return 10000;             /* CP_MACCP */
    }
    return cp;
}

/* MultiByteToWideChar on a table code page: the length, -1 for a too-small buffer (what fits is
 * written), -2 for an invalid sequence under MB_ERR_INVALID_CHARS */
WINAPI int tt_cp_mbstowcs(const cp_table *t, DWORD flags, const char *src, int srclen, WCHAR *dst, int dstlen);
/* WideCharToMultiByte on a table code page: the length or -1 (too small) */
/* UTF-7 (65000) as Windows converts it: -1 when dst (dstlen > 0) is too small, after writing what fits */
int tt_utf7_mbstowcs(const char *src, int srclen, WCHAR *dst, int dstlen);
int tt_utf7_wcstombs(const WCHAR *src, int srclen, char *dst, int dstlen);
WINAPI int tt_cp_wcstombs(const cp_table *t, DWORD flags, const WCHAR *src, int srclen, char *dst, int dstlen,
                   const char *defchar, BOOL *used);
