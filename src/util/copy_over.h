#pragma once
#include "../../include/titania.h"
/* CopyFileW for Titania's own installers and classes: goes over a HIDDEN or SYSTEM target too, which CopyFile refuses with 5 when the source has not
 * the same attributes (Win11 26100, run26 p57_sweep410 q1440.over.*). Recorded so for SetupDecompressOrCopyFile (run21 p38_sweep327) */
WINAPI BOOL tt_copy_file_over(const WCHAR *from, const WCHAR *to, BOOL fail_if_exists);   /* file_path.cpp */
