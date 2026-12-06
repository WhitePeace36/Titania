/*
 * DLLs whose features Titania does not offer, present so the programs importing them load and
 * take their fallback paths: every function reports failure the way its API does when the
 * feature is unavailable (no ESE databases).
 */
#include "titania.h"
#include "com.h"

#define JET_errFeatureNotAvailable (-1001)

/* esent: no Extensible Storage Engine databases */
static WINAPI LONG tt_JetCreateInstanceW(void *inst, const WCHAR *name) { (void)inst; (void)name; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetSetSystemParameterW(void *inst, ULONG_PTR s, ULONG p, ULONG_PTR l, const WCHAR *v) { (void)inst; (void)s; (void)p; (void)l; (void)v; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetInit(void *inst) { (void)inst; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetTerm(ULONG_PTR inst) { (void)inst; return 0; }
static WINAPI LONG tt_JetBeginSessionW(ULONG_PTR inst, void *s, const WCHAR *u, const WCHAR *p) { (void)inst; (void)s; (void)u; (void)p; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetAttachDatabase2W(ULONG_PTR s, const WCHAR *f, ULONG m, ULONG g) { (void)s; (void)f; (void)m; (void)g; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetOpenDatabaseW(ULONG_PTR s, const WCHAR *f, const WCHAR *c, void *d, ULONG g) { (void)s; (void)f; (void)c; (void)d; (void)g; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetOpenTableW(ULONG_PTR s, ULONG d, const WCHAR *n, const void *p, ULONG l, ULONG g, void *t) { (void)s; (void)d; (void)n; (void)p; (void)l; (void)g; (void)t; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetCloseTable(ULONG_PTR s, ULONG_PTR t) { (void)s; (void)t; return 0; }
static WINAPI LONG tt_JetMove(ULONG_PTR s, ULONG_PTR t, LONG r, ULONG g) { (void)s; (void)t; (void)r; (void)g; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetRetrieveColumn(ULONG_PTR s, ULONG_PTR t, ULONG c, void *d, ULONG n, ULONG *a, ULONG g, void *r) { (void)s; (void)t; (void)c; (void)d; (void)n; (void)a; (void)g; (void)r; return JET_errFeatureNotAvailable; }
static WINAPI LONG tt_JetGetTableColumnInfoW(ULONG_PTR s, ULONG_PTR t, const WCHAR *c, void *r, ULONG n, ULONG l) { (void)s; (void)t; (void)c; (void)r; (void)n; (void)l; return JET_errFeatureNotAvailable; }

TT_EXPORTS("kernel32", optional_dlls,
    TT_X(JetCreateInstanceW), TT_X(JetSetSystemParameterW), TT_X(JetInit), TT_X(JetTerm), TT_X(JetBeginSessionW), TT_X(JetAttachDatabase2W),
    TT_X(JetOpenDatabaseW), TT_X(JetOpenTableW), TT_X(JetCloseTable), TT_X(JetMove), TT_X(JetRetrieveColumn), TT_X(JetGetTableColumnInfoW))
