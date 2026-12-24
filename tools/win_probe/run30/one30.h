/* one30.h - run27/one.h for the programs of run30 (folders x30_64 and x30_32) */
#include "../run27/one.h"
static __inline WCHAR *beside30(WCHAR *o, const WCHAR *f) { WCHAR *s; GetModuleFileNameW(NULL, o, MAX_PATH); s = wcsrchr(o, L'\\'); _snwprintf(s + 1, 80, L"%ls\\%ls", sizeof(void *) == 8 ? L"x30_64" : L"x30_32", f); return o; }
