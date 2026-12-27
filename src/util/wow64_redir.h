#pragma once

#include "titania.h"

namespace tt {

/* Temporarily disable 32-bit WOW64 System32 -> SysWOW64 filesystem redirection
 * when resolving canonical Windows paths (symlink/reparse targets, ReOpenFile links). */
struct Wow64NoRedir {
    DWORD saved;
    Wow64NoRedir() : saved(tt_wow64_fsredir_off) { tt_wow64_fsredir_off = 1; }
    ~Wow64NoRedir() { tt_wow64_fsredir_off = saved; }
};

} // namespace tt
