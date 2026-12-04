/* Titania: included first in every third_party/glu source (Makefile: -include). The GLU API and the
 * application's callbacks are Windows functions (ms_abi on x86-64, stdcall on i386); GL calls go to the
 * host driver through opengl32's pointers (glu_gl.h). */
#ifndef TT_GLU_BUILD_H
#define TT_GLU_BUILD_H
#include <GL/gl.h>
#include <GL/glext.h>
#ifdef __x86_64__
#define WINAPI __attribute__((ms_abi))
#else
#define WINAPI __attribute__((stdcall))
#endif
#define CALLBACK WINAPI
/* after GL/gl.h: its host prototypes keep the host convention; GLU's (GL/glu.h, wine/glu.h) take this one */
#undef GLAPIENTRY
#undef APIENTRY
#define GLAPIENTRY WINAPI
#define APIENTRY WINAPI
#define LIBRARYBUILD 1   /* libnurbs: the library configuration (setjmp error recovery, no debug output) */
#include "glu_gl.h"
#ifdef __cplusplus
extern "C"
#endif
void *tt_gl_current_context(void);   /* src/opengl.cpp */
#define wglGetCurrentContext tt_gl_current_context
#endif
