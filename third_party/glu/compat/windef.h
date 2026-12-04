/* Titania: what Wine's glu32 sources (third_party/glu/wine) take from windef.h and winbase.h. The GLU
 * entry points and the application's callbacks use the Windows calling convention (glu_build.h);
 * internal memory comes from the C library. */
#ifndef TT_GLU_WINDEF_H
#define TT_GLU_WINDEF_H
#include <stdlib.h>
#include <string.h>

typedef unsigned short WCHAR;
typedef int BOOL;
#define TRUE 1
#define FALSE 0
typedef const char *LPCSTR;
typedef const WCHAR *LPCWSTR;

/* the sources only use the process heap, without flags; HeapReAlloc, like realloc, keeps the block on failure */
#define GetProcessHeap() 0
#define HeapAlloc(heap, flags, size) malloc(size)
#define HeapReAlloc(heap, flags, ptr, size) realloc((ptr), (size))
#define HeapFree(heap, flags, ptr) (free(ptr), 1)
#endif
