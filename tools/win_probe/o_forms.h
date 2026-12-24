/* o_forms.h - before a sweep that calls the C runtime by name: every call goes to the "_o_" form of ucrtbase.dll instead, and only calls whose function has such a form get a row (CRU-1). */
#include "q20.h"
static int o_was;   /* the last function asked for has a form with _o_ */
static void *o_get(HMODULE m, const char *n) { char b[100]; void *p; snprintf(b, sizeof b, "_o_%s", n); p = (void *)GetProcAddress(m, b); o_was = p != NULL; return p ? p : (void *)GetProcAddress(m, n); }
#undef GET
#define GET(m, n) o_get((m), (n))
#define CASE(...) (o_was && CASE(__VA_ARGS__))
