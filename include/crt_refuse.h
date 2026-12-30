/* crt_refuse.h: a forbidden argument of a C runtime function (Win11 26100: sweep324 p3.* and bare.*, sweep341,
 * sweep368 and sweep369).
 * msvcrt.dll has no invalid parameter handler: errno, and the call goes on. ucrtbase.dll calls the program's handler and goes
 * on, and without one ends the program with C0000409. */
#pragma once
#include <errno.h>

#ifndef TT_CRT_WINAPI
#ifdef __x86_64__
#define TT_CRT_WINAPI __attribute__((ms_abi))
#else
#define TT_CRT_WINAPI __attribute__((stdcall))
#endif
#endif

extern "C" TT_CRT_WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));   /* msvcrt.cpp: the handler, if there is one */
extern "C" TT_CRT_WINAPI void tt_crt_invalid_or_end(void) __attribute__((cold));      /* msvcrt.cpp: the handler, or the end */
extern "C" TT_CRT_WINAPI [[noreturn]] void tt_crt_end(void) __attribute__((cold));    /* msvcrt.cpp: the end, whatever handler there is */

/* the DLL a body answers for. SHARED: one body for both, or a call without a recording: the handler, never the end */
enum crt_dll { CRT_SHARED, CRT_MSVCRT, CRT_UCRT };
template <crt_dll D> static inline void crt_invalid(void)
{
    if constexpr (D == CRT_UCRT) tt_crt_invalid_or_end();
    else if constexpr (D == CRT_SHARED) tt_crt_invalid_parameter();
}
template <crt_dll D> static TT_CRT_WINAPI __attribute__((noinline, cold)) int crt_refuse(int e = EINVAL) { errno = e; crt_invalid<D>(); errno = e; return e; }   /* the handler sees it too */
/* TT_X for a function of both DLLs that knows for which one it answers */
static inline void crt_invalid(crt_dll d) { if (d == CRT_UCRT) tt_crt_invalid_or_end(); else if (d == CRT_SHARED) tt_crt_invalid_parameter(); }
#define TT_MSVCRT(name) { #name, (void *)tt_##name<CRT_MSVCRT> }
#define TT_UCRT(name) { #name, (void *)tt_##name<CRT_UCRT> }
/* the "_o_" names of ucrtbase.dll have a handler and an errno of their own (sweep394 against sweep368 none.ucrtbase._o_strcat_s(NULL,10,a),
 * which goes on): the stub of crt_o.cpp gives them both, so SHARED means theirs here */
#define TT_O(name) { "_o_" #name, (void *)tt_##name<CRT_SHARED> }
