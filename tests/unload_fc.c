/* tests/unload.c: a cycle whose first member has a missing import. unload_fc_a.dll imports b and x (never built),
 * unload_fc_b.dll imports a and c, unload_fc_c.dll imports b (built from this file with SELF, IMP1 and IMP2). */
#include <windows.h>

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)

__declspec(dllimport) int CAT(fc_, IMP1)(void);
#ifdef IMP2
__declspec(dllimport) int CAT(fc_, IMP2)(void);
#endif
__declspec(dllexport) int CAT(fc_, SELF)(void) { return 1; }
__declspec(dllexport) int fc_call(void)
{
#ifdef IMP2
    return CAT(fc_, IMP1)() + CAT(fc_, IMP2)();
#else
    return CAT(fc_, IMP1)();
#endif
}
