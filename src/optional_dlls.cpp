/*
 * DLLs whose features Titania does not offer, present so the programs importing them load and
 * take their fallback paths: every function reports failure the way its API does when the
 * feature is unavailable (no credential UI, no certificate dialogs, no DHCP options, no ESE
 * databases, no event log queries, no DXVA2 video acceleration).
 */
#include "titania.h"
#include "com.h"

#define E_NOTIMPL_ ((HRESULT)0x80004001)
#define ERROR_CANCELLED_ 1223
#define ERROR_NOT_SUPPORTED_ 50
#define JET_errFeatureNotAvailable (-1001)

/* credui */
static WINAPI DWORD tt_CredUIPromptForWindowsCredentialsW(void *ui, DWORD err, ULONG *pkg, void *in, ULONG inlen, void **out, ULONG *outlen, BOOL *save, DWORD flags)
{ (void)ui; (void)err; (void)pkg; (void)in; (void)inlen; (void)flags; if (out) *out = nullptr; if (outlen) *outlen = 0; if (save) *save = FALSE; return ERROR_CANCELLED_; }
static WINAPI DWORD tt_CredUIPromptForCredentialsW(void *ui, const WCHAR *t, void *r, DWORD e, WCHAR *u, ULONG ul, WCHAR *p, ULONG pl, BOOL *s, DWORD f)
{ (void)ui; (void)t; (void)r; (void)e; (void)u; (void)ul; (void)p; (void)pl; (void)f; if (s) *s = FALSE; return ERROR_CANCELLED_; }
/* cryptui */
static WINAPI BOOL tt_CryptUIDlgCertMgr(void *info) { (void)info; tt_set_last_error(ERROR_CANCELLED_); return FALSE; }
static WINAPI BOOL tt_CryptUIDlgViewCertificateW(void *info, BOOL *changed) { (void)info; if (changed) *changed = FALSE; tt_set_last_error(ERROR_CANCELLED_); return FALSE; }
static WINAPI BOOL tt_CryptUIDlgViewContext(DWORD t, const void *c, HWND w, const WCHAR *title, DWORD f, void *r) { (void)t; (void)c; (void)w; (void)title; (void)f; (void)r; tt_set_last_error(ERROR_CANCELLED_); return FALSE; }
/* dhcpcsvc: the API initialises, DHCP options are not available */
static WINAPI DWORD tt_DhcpCApiInitialize(DWORD *version) { if (version) *version = 2; return 0; }
static WINAPI void tt_DhcpCApiCleanup(void) {}
struct dhcp_params_array { ULONG count; void *params; };   /* DHCPCAPI_PARAMS_ARRAY, passed by value (x86: 8 bytes on the stack) */
static WINAPI DWORD tt_DhcpRequestParams(DWORD f, void *r, const WCHAR *a, void *c, dhcp_params_array s, dhcp_params_array rq, BYTE *b, DWORD *n, const WCHAR *t)
{ (void)f; (void)r; (void)a; (void)c; (void)s; (void)rq; (void)b; (void)n; (void)t; return ERROR_NOT_SUPPORTED_; }
/* dxva2: video acceleration goes through DXVK/VKD3D-Proton's own paths, not DXVA2 */
static WINAPI HRESULT tt_DXVA2CreateDirect3DDeviceManager9(UINT *token, void **mgr) { if (token) *token = 0; if (mgr) *mgr = nullptr; return E_NOTIMPL_; }
static WINAPI HRESULT tt_DXVA2CreateVideoService(void *dev, const GUID *iid, void **out) { (void)dev; (void)iid; if (out) *out = nullptr; return E_NOTIMPL_; }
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
/* wevtapi: no event log to query */
static WINAPI HANDLE tt_EvtQuery(HANDLE s, const WCHAR *p, const WCHAR *q, DWORD f) { (void)s; (void)p; (void)q; (void)f; tt_set_last_error(15007 /* ERROR_EVT_CHANNEL_NOT_FOUND */); return nullptr; }
static WINAPI HANDLE tt_EvtCreateRenderContext(DWORD n, const WCHAR **p, DWORD f) { (void)n; (void)p; (void)f; tt_set_last_error(ERROR_NOT_SUPPORTED_); return nullptr; }
static WINAPI BOOL tt_EvtNext(HANDLE rs, DWORD n, HANDLE *e, DWORD t, DWORD f, DWORD *r) { (void)rs; (void)n; (void)e; (void)t; (void)f; if (r) *r = 0; tt_set_last_error(259 /* ERROR_NO_MORE_ITEMS */); return FALSE; }
static WINAPI BOOL tt_EvtRender(HANDLE c, HANDLE f, DWORD fl, DWORD n, void *b, DWORD *u, DWORD *p) { (void)c; (void)f; (void)fl; (void)n; (void)b; if (u) *u = 0; if (p) *p = 0; tt_set_last_error(6); return FALSE; }
static WINAPI BOOL tt_EvtClose(HANDLE h) { (void)h; return TRUE; }
/* EvtSubscribe: no channel to subscribe to (as EvtQuery). Flags are EvtSubscribeToFutureEvents (1),
 * EvtSubscribeStartAtOldestRecord (2) or EvtSubscribeStartAfterBookmark (3, with a bookmark), plus
 * EvtSubscribeTolerateQueryErrors (0x1000) and EvtSubscribeStrict (0x10000); exactly one of a signal event or a
 * callback is required: else ERROR_INVALID_PARAMETER */
static WINAPI HANDLE tt_EvtSubscribe(HANDLE s, HANDLE ev, const WCHAR *path, const WCHAR *q, HANDLE bm, void *ctx, void *cb, DWORD f)
{
    (void)s; (void)path; (void)q; (void)ctx;
    DWORD how = f & 3;
    if (!how || (f & ~0x11003u) || (!ev == !cb) || (how == 3 && !bm)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt_set_last_error(15007 /* ERROR_EVT_CHANNEL_NOT_FOUND */);
    return nullptr;
}

TT_EXPORTS("kernel32", optional_dlls,
    TT_X(CredUIPromptForWindowsCredentialsW), TT_X(CredUIPromptForCredentialsW), TT_X(CryptUIDlgCertMgr), TT_X(CryptUIDlgViewCertificateW),
    TT_X(CryptUIDlgViewContext), TT_X(DhcpCApiInitialize), TT_X(DhcpCApiCleanup), TT_X(DhcpRequestParams),
    TT_X(DXVA2CreateDirect3DDeviceManager9), TT_X(DXVA2CreateVideoService),
    TT_X(JetCreateInstanceW), TT_X(JetSetSystemParameterW), TT_X(JetInit), TT_X(JetTerm), TT_X(JetBeginSessionW), TT_X(JetAttachDatabase2W),
    TT_X(JetOpenDatabaseW), TT_X(JetOpenTableW), TT_X(JetCloseTable), TT_X(JetMove), TT_X(JetRetrieveColumn), TT_X(JetGetTableColumnInfoW),
    TT_X(EvtQuery), TT_X(EvtCreateRenderContext), TT_X(EvtNext), TT_X(EvtRender), TT_X(EvtClose), TT_X(EvtSubscribe))
