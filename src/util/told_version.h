/* The Windows version told to a program without a manifest for Windows 10, kept beside the PEB, which holds the real one */
#pragma once
#include <stdint.h>

struct tt_version3 { uint32_t major, minor, build; };
extern tt_version3 tt_told_version;   /* actctx.cpp, set before the program's first code; major 0: the PEB's version is told */
extern bool tt_peb_version_told;      /* the PEB itself holds an older version (a manifest that names only older Windows) */
bool tt_code_is_titania(const void *p);   /* loader.cpp */

/* the version to tell the caller with the return address ra, nullptr: the real one, as for Titania's own questions */
static inline const tt_version3 *tt_version_told_to(const void *ra)
{
    return __builtin_expect(tt_told_version.major != 0, 0) && !tt_code_is_titania(ra) ? &tt_told_version : nullptr;
}
