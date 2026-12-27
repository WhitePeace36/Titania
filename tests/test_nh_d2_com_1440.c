/*
 * Non-Graphical Handoffs Domain 2 (COM / OLE / RPC / Out-of-Proc / 32<->64) regression & contract tests:
 *   NH-07 (P0): Ole32PSFactoryBuffer IOleWindow::GetWindow fixed-width HWND wire ABI across 32<->64 (+ IPersist, ITypeLib)
 *   NH-08 (P1): Cross-process + cross-apartment ORPC REF_SENDER leak on owner bounce-back
 *   NH-09 (P1): orpc::import_itf pre-M_CLAIM publish race + stale MSHLFLAGS_NORMAL vs valid TABLESTRONG
 *   NH-10 (P1): Cross-process re-marshal of InprocProxyManager preserving src_apt & MSHLFLAGS_TABLEWEAK
 *   NH-11 (P1): Same-process cross-apt CoGetClassObject reg_apt affinity, IClassFactory & IClassFactory2 proxying, teardown disconnect
 *   NH-12 (P1): Cross-apt ROT GetObject/GetActiveObject proxying + CleanROTForApartment(0) preserving MTA ROT entries
 *   NH-13 (P1): CompositeMoniker::ReleaseMarshalData releasing sub-moniker refs & advancing stream cursor (+ GIT)
 *   NH-14 (P1): usrmarshal.cpp iface_size_e alignment padding on SAFEARRAY of non-4-aligned custom IMarshal objects
 *   NH-15 (P1): usrmarshal.cpp wdtp_marshal_w post-marshal failure calling CoReleaseMarshalData (zero ref leak)
 *   NH-16 (P2): Cross-process ROT NoteChangeTime / GetTimeOfLastChange / EnumRunning
 *   NH-17 (P2): Unified combase!InternalIrot* / InternalIrot*2/3 <-> ole32 ROT (in-process & cross-process PID filter)
 *   NH-18 (P2): orpc.cpp ask_running honoring CLSCTX_ACTIVATE_32_BIT_SERVER / CLSCTX_ACTIVATE_64_BIT_SERVER
 *   NH-19 (P2): ole32_storage.cpp StgOpenStorageOnILockBytes acquire_lock() & pstgPriority handoff
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <ocidl.h>
#include <objidl.h>
#include <rpc.h>
#include <rpcndr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s — ", __FILE__, __LINE__, #cond); \
        fprintf(stderr, "" __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_veh_expect = 0;
static volatile DWORD g_veh_code = 0;
static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (!InterlockedCompareExchange(&g_veh_expect, 1, 1)) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#define EXPECT_RAISE(want_code, stmt) do { \
    g_veh_code = 0; \
    InterlockedExchange(&g_veh_expect, 1); \
    stmt; \
    InterlockedExchange(&g_veh_expect, 0); \
    CHECK(g_veh_code == (DWORD)(want_code), "expected exception 0x%08lx got 0x%08lx", \
          (unsigned long)(want_code), (unsigned long)g_veh_code); \
} while (0)

/* Custom CLSIDs / IIDs for this test (unique 1440 NH-D2 namespace) */
static const GUID CLSID_NhD2Worker    = { 0x1440d201, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
static const GUID CLSID_NhD2Arch18    = { 0x1440d202, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 } };
static const GUID CLSID_NhD2Fac11     = { 0x1440d203, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03 } };
static const GUID CLSID_NhD2Fac11b    = { 0x1440d204, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x04 } };
static const GUID CLSID_NhD2CustMar   = { 0x1440d205, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x05 } };
static const GUID CLSID_NhD2Active12  = { 0x1440d206, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x06 } };
static const GUID CLSID_NhD2PersistId = { 0x1440d207, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07 } };
static const GUID CLSID_NhD2FailPS    = { 0x1440d208, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x08 } };
static const GUID IID_NhD2FailIface   = { 0x1440d209, 0x2026, 0x4d02, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09 } };
static const GUID CLSID_PSFactoryBuf  = { 0x00000320, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IClassFactory2_ = { 0xB196B28F, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
static const GUID IID_IExternalConn_  = { 0x00000019, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* ================================================================== Registry helpers */
static void guid_to_a(const GUID *g, char out[40])
{
    WCHAR w[40];
    StringFromGUID2(g, w, 40);
    WideCharToMultiByte(CP_ACP, 0, w, -1, out, 40, NULL, NULL);
}

static void reg_set_view(REGSAM view, const char *subkey, const char *val)
{
    HKEY k = NULL;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS | view, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)strlen(val) + 1);
        RegCloseKey(k);
    }
}

static void reg_del_guid(const char *parent, const GUID *g)
{
    static const REGSAM views[2] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    char gs[40];
    guid_to_a(g, gs);
    for (int i = 0; i < 2; i++) {
        HKEY pk = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, parent, 0, KEY_ALL_ACCESS | views[i], &pk) == ERROR_SUCCESS) {
            RegDeleteTreeA(pk, gs);
            RegCloseKey(pk);
        }
    }
}

static void pump_until_event(HANDLE ev, DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    for (;;) {
        DWORD elapsed = GetTickCount() - start;
        DWORD rem = elapsed >= timeout_ms ? 0 : (timeout_ms - elapsed);
        DWORD r = MsgWaitForMultipleObjects(1, &ev, FALSE, rem, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT || r == WAIT_FAILED) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/* ================================================================== Stream <-> File helpers */
static BOOL write_stream_to_file(IStream *st, const char *path)
{
    LARGE_INTEGER z = { { 0, 0 } };
    ULARGE_INTEGER end = { { 0, 0 } };
    if (FAILED(IStream_Seek(st, z, STREAM_SEEK_END, &end))) return FALSE;
    if (FAILED(IStream_Seek(st, z, STREAM_SEEK_SET, NULL))) return FALSE;
    DWORD n = (DWORD)end.LowPart;
    BYTE *buf = n ? (BYTE *)malloc(n) : NULL;
    ULONG got = 0;
    if (n && (!buf || FAILED(IStream_Read(st, buf, n, &got)) || got != n)) { free(buf); return FALSE; }
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wr = 0;
    BOOL ok = (!n || (WriteFile(hf, buf, n, &wr, NULL) && wr == n));
    CloseHandle(hf);
    free(buf);
    return ok;
}

static IStream *read_file_to_stream(const char *path)
{
    HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(hf, NULL);
    BYTE *buf = sz ? (BYTE *)malloc(sz) : NULL;
    DWORD got = 0;
    BOOL ok = (!sz || (buf && ReadFile(hf, buf, sz, &got, NULL) && got == sz));
    CloseHandle(hf);
    if (!ok) { free(buf); return NULL; }
    IStream *st = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &st)) || !st) { free(buf); return NULL; }
    ULONG wr = 0;
    if (sz && (FAILED(IStream_Write(st, buf, sz, &wr)) || wr != sz)) {
        IStream_Release(st);
        free(buf);
        return NULL;
    }
    free(buf);
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
    return st;
}

/* ================================================================== Generic Tracked IDispatch + IExternalConnection */
typedef struct TrackedDisp {
    IDispatch disp;
    IExternalConnection ext;
    LONG refs;
    LONG ext_strong;
    LONG ext_weak;
    DWORD last_tid;
    LONG call_count;
    HANDLE destroy_ev;
    LONG *destroyed_flag;
} TrackedDisp;

static TrackedDisp *td_from_ext(IExternalConnection *p)
{
    return (TrackedDisp *)((BYTE *)p - offsetof(TrackedDisp, ext));
}

static HRESULT WINAPI td_qi(IDispatch *This, REFIID riid, void **ppv)
{
    TrackedDisp *t = (TrackedDisp *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = &t->disp;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IExternalConn_)) {
        *ppv = &t->ext;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDispatch *This)
{
    return (ULONG)InterlockedIncrement(&((TrackedDisp *)This)->refs);
}
static ULONG WINAPI td_release(IDispatch *This)
{
    TrackedDisp *t = (TrackedDisp *)This;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) {
        if (t->destroyed_flag) InterlockedExchange(t->destroyed_flag, 1);
        if (t->destroy_ev) SetEvent(t->destroy_ev);
        free(t);
    }
    return (ULONG)r;
}
static HRESULT WINAPI td_gtic(IDispatch *This, UINT *pct) { (void)This; if (pct) *pct = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *This, UINT i, LCID l, ITypeInfo **pp) { (void)This; (void)i; (void)l; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_giofn(IDispatch *This, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)This; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI td_invoke(IDispatch *This, DISPID dispid, REFIID riid, LCID lcid, WORD flags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    TrackedDisp *t = (TrackedDisp *)This;
    (void)riid; (void)lcid; (void)flags; (void)dp; (void)ei; (void)argerr;
    DWORD tid = GetCurrentThreadId();
    InterlockedExchange((volatile LONG *)&t->last_tid, (LONG)tid);
    InterlockedIncrement(&t->call_count);
    if (res) {
        VariantInit(res);
        if (dispid == 1) { /* return current TID */
            res->vt = VT_I4;
            res->lVal = (LONG)tid;
        } else if (dispid == 2) { /* return current PID */
            res->vt = VT_I4;
            res->lVal = (LONG)GetCurrentProcessId();
        } else if (dispid == 3) { /* return pointer bitness (32 or 64) */
            res->vt = VT_I4;
            res->lVal = (LONG)(sizeof(void *) * 8);
        } else {
            res->vt = VT_I4;
            res->lVal = (LONG)t->refs;
        }
    }
    return S_OK;
}
static HRESULT WINAPI tde_qi(IExternalConnection *This, REFIID riid, void **ppv) { return td_qi(&td_from_ext(This)->disp, riid, ppv); }
static ULONG WINAPI tde_addref(IExternalConnection *This) { return td_addref(&td_from_ext(This)->disp); }
static ULONG WINAPI tde_release(IExternalConnection *This) { return td_release(&td_from_ext(This)->disp); }
static DWORD WINAPI tde_addconn(IExternalConnection *This, DWORD extconn, DWORD reserved)
{
    TrackedDisp *t = td_from_ext(This);
    (void)reserved;
    if (extconn & EXTCONN_STRONG) return (DWORD)InterlockedIncrement(&t->ext_strong);
    return (DWORD)InterlockedIncrement(&t->ext_weak);
}
static DWORD WINAPI tde_relconn(IExternalConnection *This, DWORD extconn, DWORD reserved, BOOL last_closes)
{
    TrackedDisp *t = td_from_ext(This);
    (void)reserved; (void)last_closes;
    if (extconn & EXTCONN_STRONG) return (DWORD)InterlockedDecrement(&t->ext_strong);
    return (DWORD)InterlockedDecrement(&t->ext_weak);
}
static IDispatchVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_gtic, td_gti, td_giofn, td_invoke };
static IExternalConnectionVtbl g_tde_vtbl = { tde_qi, tde_addref, tde_release, tde_addconn, tde_relconn };

static TrackedDisp *td_create(HANDLE destroy_ev, LONG *destroyed_flag)
{
    TrackedDisp *t = (TrackedDisp *)calloc(1, sizeof(*t));
    t->disp.lpVtbl = &g_td_vtbl;
    t->ext.lpVtbl = &g_tde_vtbl;
    t->refs = 1;
    t->destroy_ev = destroy_ev;
    t->destroyed_flag = destroyed_flag;
    return t;
}

static HRESULT disp_call_i4(IDispatch *d, DISPID id, LONG *out_val)
{
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT res;
    VariantInit(&res);
    HRESULT hr = IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    if (SUCCEEDED(hr) && out_val) *out_val = (res.vt == VT_I4) ? res.lVal : -1;
    VariantClear(&res);
    return hr;
}

/* NH-07: Worker-side capture channel & Client-side bridge channel for cross-arch Ole32PSFactoryBuffer */
typedef struct CapChan {
    IRpcChannelBuffer ch;
    BYTE buf[64];
    ULONG len;
} CapChan;
static HRESULT WINAPI cap_qi(IRpcChannelBuffer *T, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcChannelBuffer)) { *p = T; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cap_ar(IRpcChannelBuffer *T) { (void)T; return 2; }
static ULONG WINAPI cap_rl(IRpcChannelBuffer *T) { (void)T; return 1; }
static HRESULT WINAPI cap_gb(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, REFIID r)
{ CapChan *c = (CapChan *)T; (void)r; if (m->cbBuffer > sizeof(c->buf)) return E_OUTOFMEMORY; m->Buffer = c->buf; c->len = m->cbBuffer; return S_OK; }
static HRESULT WINAPI cap_sr(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, ULONG *s) { (void)T; (void)m; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI cap_fb(IRpcChannelBuffer *T, RPCOLEMESSAGE *m) { (void)T; (void)m; return S_OK; }
static HRESULT WINAPI cap_gdc(IRpcChannelBuffer *T, DWORD *d, void **p) { (void)T; if (d) *d = MSHCTX_LOCAL; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI cap_ic(IRpcChannelBuffer *T) { (void)T; return S_OK; }
static IRpcChannelBufferVtbl g_cap_vtbl = { cap_qi, cap_ar, cap_rl, cap_gb, cap_sr, cap_fb, cap_gdc, cap_ic };

typedef struct BridgeChan {
    IRpcChannelBuffer ch;
    LONG refs;
    IDispatch *worker;
    LONG iid_idx;
    BYTE reply[64];
} BridgeChan;
static HRESULT WINAPI br_qi(IRpcChannelBuffer *T, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcChannelBuffer)) { *p = T; InterlockedIncrement(&((BridgeChan *)T)->refs); return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI br_ar(IRpcChannelBuffer *T) { return (ULONG)InterlockedIncrement(&((BridgeChan *)T)->refs); }
static ULONG WINAPI br_rl(IRpcChannelBuffer *T) { return (ULONG)InterlockedDecrement(&((BridgeChan *)T)->refs); }
static HRESULT WINAPI br_gb(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, REFIID r)
{ BridgeChan *b = (BridgeChan *)T; (void)r; m->Buffer = b->reply; return S_OK; }
static HRESULT WINAPI br_sr(IRpcChannelBuffer *T, RPCOLEMESSAGE *m, ULONG *s)
{
    BridgeChan *b = (BridgeChan *)T;
    if (s) *s = 0;
    VARIANT arg, res;
    VariantInit(&arg); VariantInit(&res);
    arg.vt = VT_I4; arg.lVal = b->iid_idx;
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    HRESULT hr = IDispatch_Invoke(b->worker, 11, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    if (FAILED(hr)) return hr;
    if (res.vt != (VT_ARRAY | VT_UI1) || !res.parray) { VariantClear(&res); return E_FAIL; }
    BYTE *src = NULL;
    LONG lb = 0, ub = -1;
    SafeArrayGetLBound(res.parray, 1, &lb);
    SafeArrayGetUBound(res.parray, 1, &ub);
    ULONG n = (ub >= lb) ? (ULONG)(ub - lb + 1) : 0;
    if (n > sizeof(b->reply)) { VariantClear(&res); return E_OUTOFMEMORY; }
    if (n && SUCCEEDED(SafeArrayAccessData(res.parray, (void **)&src))) {
        memcpy(b->reply, src, n);
        SafeArrayUnaccessData(res.parray);
    }
    m->Buffer = b->reply;
    m->cbBuffer = n;
    VariantClear(&res);
    return S_OK;
}
static HRESULT WINAPI br_fb(IRpcChannelBuffer *T, RPCOLEMESSAGE *m) { (void)T; (void)m; return S_OK; }
static HRESULT WINAPI br_gdc(IRpcChannelBuffer *T, DWORD *d, void **p) { (void)T; if (d) *d = MSHCTX_LOCAL; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI br_ic(IRpcChannelBuffer *T) { (void)T; return S_OK; }
static IRpcChannelBufferVtbl g_br_vtbl = { br_qi, br_ar, br_rl, br_gb, br_sr, br_fb, br_gdc, br_ic };

typedef struct NoteThreadArg {
    IRunningObjectTable *rot;
    DWORD cookie;
    DWORD base;
} NoteThreadArg;
static DWORD WINAPI note_hammer_thread(void *arg)
{
    NoteThreadArg *a = (NoteThreadArg *)arg;
    for (DWORD i = 0; i < 30; i++) {
        FILETIME ft = { a->base + i, a->base + 100u + i };
        IRunningObjectTable_NoteChangeTime(a->rot, a->cookie, &ft);
    }
    return 0;
}
/* Implements IDispatch (control), IOleWindow (NH-07), IPersist (NH-07), ITypeLib (NH-07) */
typedef struct WorkerObj {
    IDispatch disp;
    IOleWindow win;
    IPersist per;
    ITypeLib tlb;
    LONG refs;
    int win_err_mode;
    HWND win_hwnd;
    IUnknown *bounced;
    HANDLE stop_ev;
    TrackedDisp *nh09_obj;
    LONG nh09_destroyed;
    DWORD rot_cookie;
    IMoniker *rot_mk;
} WorkerObj;

static WorkerObj *wo_from_win(IOleWindow *p) { return (WorkerObj *)((BYTE *)p - offsetof(WorkerObj, win)); }
static WorkerObj *wo_from_per(IPersist *p)   { return (WorkerObj *)((BYTE *)p - offsetof(WorkerObj, per)); }
static WorkerObj *wo_from_tlb(ITypeLib *p)   { return (WorkerObj *)((BYTE *)p - offsetof(WorkerObj, tlb)); }

static HRESULT WINAPI wo_qi(IDispatch *This, REFIID riid, void **ppv)
{
    WorkerObj *w = (WorkerObj *)This;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) { *ppv = &w->disp; InterlockedIncrement(&w->refs); return S_OK; }
    if (IsEqualIID(riid, &IID_IOleWindow)) { *ppv = &w->win; InterlockedIncrement(&w->refs); return S_OK; }
    if (IsEqualIID(riid, &IID_IPersist))   { *ppv = &w->per; InterlockedIncrement(&w->refs); return S_OK; }
    if (IsEqualIID(riid, &IID_ITypeLib))   { *ppv = &w->tlb; InterlockedIncrement(&w->refs); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI wo_addref(IDispatch *This) { return (ULONG)InterlockedIncrement(&((WorkerObj *)This)->refs); }
static ULONG WINAPI wo_release(IDispatch *This)
{
    WorkerObj *w = (WorkerObj *)This;
    LONG r = InterlockedDecrement(&w->refs);
    if (r == 0) {
        if (w->bounced) { IUnknown_Release(w->bounced); w->bounced = NULL; }
        if (w->rot_mk)  { IMoniker_Release(w->rot_mk); w->rot_mk = NULL; }
        free(w);
    }
    return (ULONG)r;
}
static HRESULT WINAPI wo_gtic(IDispatch *This, UINT *pct) { (void)This; if (pct) *pct = 0; return S_OK; }
static HRESULT WINAPI wo_gti(IDispatch *This, UINT i, LCID l, ITypeInfo **pp) { (void)This; (void)i; (void)l; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wo_giofn(IDispatch *This, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)This; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI wo_invoke(IDispatch *This, DISPID dispid, REFIID riid, LCID lcid, WORD flags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    WorkerObj *w = (WorkerObj *)This;
    (void)riid; (void)lcid; (void)flags; (void)ei; (void)argerr;
    if (res) VariantInit(res);
    switch (dispid) {
    case 1: /* info: bits */
        if (res) { res->vt = VT_I4; res->lVal = (LONG)(sizeof(void *) * 8); }
        return S_OK;
    case 2: /* info: pid */
        if (res) { res->vt = VT_I4; res->lVal = (LONG)GetCurrentProcessId(); }
        return S_OK;
    case 10: /* NH-07: set IOleWindow mode (arg0 = mode: 0=ok 0x12345678, 1=E_FAIL+NULL, 2=ok -42) */
        if (dp && dp->cArgs >= 1 && dp->rgvarg[0].vt == VT_I4) {
            LONG m = dp->rgvarg[0].lVal;
            w->win_err_mode = (m == 1);
            w->win_hwnd = (m == 2) ? (HWND)(intptr_t)(int32_t)-42 : (HWND)(intptr_t)0x12345678;
        }
        return S_OK;
    case 11: { /* NH-07: run Ole32StubBuffer::Invoke(iid_idx) locally in worker and return raw RPCOLEMESSAGE reply bytes */
        if (!dp || dp->cArgs < 1 || dp->rgvarg[0].vt != VT_I4 || !res) return E_INVALIDARG;
        LONG idx = dp->rgvarg[0].lVal;
        const GUID *tiid = (idx == 0) ? &IID_IOleWindow : (idx == 1) ? &IID_IPersist : &IID_ITypeLib;
        IPSFactoryBuffer *psf = NULL;
        HRESULT hr = CoGetClassObject(&CLSID_PSFactoryBuf, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf);
        if (FAILED(hr) || !psf) return FAILED(hr) ? hr : E_FAIL;
        IRpcStubBuffer *sb = NULL;
        hr = IPSFactoryBuffer_CreateStub(psf, tiid, (IUnknown *)&w->disp, &sb);
        IPSFactoryBuffer_Release(psf);
        if (FAILED(hr) || !sb) return FAILED(hr) ? hr : E_FAIL;
        CapChan cc;
        memset(&cc, 0, sizeof(cc));
        cc.ch.lpVtbl = &g_cap_vtbl;
        RPCOLEMESSAGE msg;
        memset(&msg, 0, sizeof(msg));
        msg.iMethod = 3;
        msg.dataRepresentation = 0x10;
        hr = IRpcStubBuffer_Invoke(sb, &msg, &cc.ch);
        IRpcStubBuffer_Disconnect(sb);
        IRpcStubBuffer_Release(sb);
        if (FAILED(hr)) return hr;
        SAFEARRAYBOUND b = { cc.len, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &b);
        if (!sa) return E_OUTOFMEMORY;
        BYTE *dst = NULL;
        if (cc.len && SUCCEEDED(SafeArrayAccessData(sa, (void **)&dst))) {
            memcpy(dst, cc.buf, cc.len);
            SafeArrayUnaccessData(sa);
        }
        res->vt = VT_ARRAY | VT_UI1;
        res->parray = sa;
        return S_OK;
    }
    case 20: /* NH-08: store passed IUnknown* */
        if (w->bounced) { IUnknown_Release(w->bounced); w->bounced = NULL; }
        if (dp && dp->cArgs >= 1 && (dp->rgvarg[0].vt == VT_UNKNOWN || dp->rgvarg[0].vt == VT_DISPATCH) && dp->rgvarg[0].punkVal) {
            w->bounced = dp->rgvarg[0].punkVal;
            IUnknown_AddRef(w->bounced);
        }
        return S_OK;
    case 21: /* NH-08: bounce stored IUnknown* back to caller */
        if (res && w->bounced) {
            res->vt = VT_UNKNOWN;
            res->punkVal = w->bounced;
            IUnknown_AddRef(w->bounced);
        }
        return S_OK;
    case 22: /* NH-08: drop stored IUnknown* */
        if (w->bounced) { IUnknown_Release(w->bounced); w->bounced = NULL; }
        return S_OK;
    case 30: { /* NH-09: create tracked obj and marshal 3 NORMAL (0..2) + 1 TABLESTRONG (3) streams to path prefix (BSTR arg0) */
        if (!dp || dp->cArgs < 1 || dp->rgvarg[0].vt != VT_BSTR || !dp->rgvarg[0].bstrVal) return E_INVALIDARG;
        char prefix[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, dp->rgvarg[0].bstrVal, -1, prefix, sizeof(prefix), NULL, NULL);
        w->nh09_destroyed = 0;
        TrackedDisp *obj = td_create(NULL, &w->nh09_destroyed);
        for (int i = 0; i < 4; i++) {
            IStream *st = NULL;
            if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &st))) { IDispatch_Release(&obj->disp); return E_OUTOFMEMORY; }
            DWORD mf = (i == 3) ? MSHLFLAGS_TABLESTRONG : MSHLFLAGS_NORMAL;
            HRESULT hr = CoMarshalInterface(st, &IID_IDispatch, (IUnknown *)&obj->disp, MSHCTX_LOCAL, NULL, mf);
            char p[MAX_PATH + 32];
            snprintf(p, sizeof(p), "%s_%d.bin", prefix, i);
            if (SUCCEEDED(hr)) write_stream_to_file(st, p);
            IStream_Release(st);
            if (FAILED(hr)) { IDispatch_Release(&obj->disp); return hr; }
        }
        /* Release our own initial ref: only the marshal streams keep obj alive now! */
        IDispatch_Release(&obj->disp);
        return S_OK;
    }
    case 31: /* NH-09: query nh09_destroyed flag */
        if (res) { res->vt = VT_I4; res->lVal = InterlockedCompareExchange(&w->nh09_destroyed, 0, 0); }
        return S_OK;
    case 40: { /* NH-10: unmarshal stream from BSTR path, invoke DISPID 1, return TID (or HRESULT on error) */
        if (!dp || dp->cArgs < 1 || dp->rgvarg[0].vt != VT_BSTR || !dp->rgvarg[0].bstrVal) return E_INVALIDARG;
        char path[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, dp->rgvarg[0].bstrVal, -1, path, sizeof(path), NULL, NULL);
        IStream *st = read_file_to_stream(path);
        if (!st) return E_FAIL;
        IDispatch *d = NULL;
        HRESULT hr = CoUnmarshalInterface(st, &IID_IDispatch, (void **)&d);
        IStream_Release(st);
        if (FAILED(hr) || !d) return FAILED(hr) ? hr : E_FAIL;
        LONG tid = 0;
        hr = disp_call_i4(d, 1, &tid);
        /* Keep or drop: drop after returning; caller tests disconnect via separate DISPID 41 if needed */
        if (w->bounced) { IUnknown_Release(w->bounced); w->bounced = NULL; }
        w->bounced = (IUnknown *)d; /* hold for disconnect check in DISPID 41 */
        if (res) { res->vt = VT_I4; res->lVal = tid; }
        return hr;
    }
    case 41: { /* NH-10: invoke DISPID 1 on held proxy, return HRESULT as VT_I4 */
        if (!w->bounced) return E_UNEXPECTED;
        IDispatch *d = NULL;
        HRESULT hr = IUnknown_QueryInterface(w->bounced, &IID_IDispatch, (void **)&d);
        if (SUCCEEDED(hr) && d) {
            LONG tid = 0;
            hr = disp_call_i4(d, 1, &tid);
            IDispatch_Release(d);
        }
        IUnknown_Release(w->bounced);
        w->bounced = NULL;
        if (res) { res->vt = VT_I4; res->lVal = (LONG)hr; }
        return S_OK;
    }
    case 50: { /* NH-16/17: register item moniker in ROT with initial time ft1={1111,2222} */
        if (!dp || dp->cArgs < 1 || dp->rgvarg[0].vt != VT_BSTR || !dp->rgvarg[0].bstrVal) return E_INVALIDARG;
        IRunningObjectTable *rot = NULL;
        HRESULT hr = GetRunningObjectTable(0, &rot);
        if (FAILED(hr)) return hr;
        IMoniker *mk = NULL;
        hr = CreateItemMoniker(L"!", dp->rgvarg[0].bstrVal, &mk);
        if (SUCCEEDED(hr)) {
            DWORD ck = 0;
            hr = IRunningObjectTable_Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, (IUnknown *)&w->disp, mk, &ck);
            if (SUCCEEDED(hr)) {
                FILETIME ft1 = { 1111u, 2222u };
                IRunningObjectTable_NoteChangeTime(rot, ck, &ft1);
                w->rot_cookie = ck;
                w->rot_mk = mk;
            } else {
                IMoniker_Release(mk);
            }
        }
        IRunningObjectTable_Release(rot);
        if (res) { res->vt = VT_I4; res->lVal = (LONG)w->rot_cookie; }
        return hr;
    }
    case 51: { /* NH-16/17 + Review #3: concurrent multi-threaded NoteChangeTime race then final ft2={5555,6666} */
        IRunningObjectTable *rot = NULL;
        HRESULT hr = GetRunningObjectTable(0, &rot);
        if (SUCCEEDED(hr)) {
            NoteThreadArg a1 = { rot, w->rot_cookie, 3000u };
            NoteThreadArg a2 = { rot, w->rot_cookie, 4000u };
            HANDLE t1 = CreateThread(NULL, 0, note_hammer_thread, &a1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, note_hammer_thread, &a2, 0, NULL);
            if (t1) { WaitForSingleObject(t1, 3000); CloseHandle(t1); }
            if (t2) { WaitForSingleObject(t2, 3000); CloseHandle(t2); }
            FILETIME ft2 = { 5555u, 6666u };
            hr = IRunningObjectTable_NoteChangeTime(rot, w->rot_cookie, &ft2);
            IRunningObjectTable_Release(rot);
        }
        return hr;
    }
    case 52: { /* NH-16/17: Revoke ROT entry */
        IRunningObjectTable *rot = NULL;
        HRESULT hr = GetRunningObjectTable(0, &rot);
        if (SUCCEEDED(hr)) {
            hr = IRunningObjectTable_Revoke(rot, w->rot_cookie);
            w->rot_cookie = 0;
            IRunningObjectTable_Release(rot);
        }
        if (w->rot_mk) { IMoniker_Release(w->rot_mk); w->rot_mk = NULL; }
        return hr;
    }
    case 99: /* Shutdown worker */
        if (w->stop_ev) SetEvent(w->stop_ev);
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}

static HRESULT WINAPI wow_qi(IOleWindow *This, REFIID r, void **p) { return wo_qi(&wo_from_win(This)->disp, r, p); }
static ULONG WINAPI wow_addref(IOleWindow *This) { return wo_addref(&wo_from_win(This)->disp); }
static ULONG WINAPI wow_release(IOleWindow *This) { return wo_release(&wo_from_win(This)->disp); }
static HRESULT WINAPI wow_getwin(IOleWindow *This, HWND *phwnd)
{
    WorkerObj *w = wo_from_win(This);
    if (!phwnd) return E_POINTER;
    if (w->win_err_mode) { *phwnd = NULL; return E_FAIL; }
    *phwnd = w->win_hwnd;
    return S_OK;
}
static HRESULT WINAPI wow_csh(IOleWindow *This, BOOL f) { (void)This; (void)f; return S_OK; }

static HRESULT WINAPI wop_qi(IPersist *This, REFIID r, void **p) { return wo_qi(&wo_from_per(This)->disp, r, p); }
static ULONG WINAPI wop_addref(IPersist *This) { return wo_addref(&wo_from_per(This)->disp); }
static ULONG WINAPI wop_release(IPersist *This) { return wo_release(&wo_from_per(This)->disp); }
static HRESULT WINAPI wop_getclsid(IPersist *This, CLSID *clsid)
{
    (void)This;
    if (!clsid) return E_POINTER;
    *clsid = CLSID_NhD2PersistId;
    return S_OK;
}

static HRESULT WINAPI wot_qi(ITypeLib *This, REFIID r, void **p) { return wo_qi(&wo_from_tlb(This)->disp, r, p); }
static ULONG WINAPI wot_addref(ITypeLib *This) { return wo_addref(&wo_from_tlb(This)->disp); }
static ULONG WINAPI wot_release(ITypeLib *This) { return wo_release(&wo_from_tlb(This)->disp); }
static UINT WINAPI wot_gtic(ITypeLib *This) { (void)This; return 77u; }
static HRESULT WINAPI wot_gti(ITypeLib *This, UINT i, ITypeInfo **p) { (void)This; (void)i; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wot_gtit(ITypeLib *This, UINT i, TYPEKIND *k) { (void)This; (void)i; (void)k; return E_NOTIMPL; }
static HRESULT WINAPI wot_gtig(ITypeLib *This, REFGUID g, ITypeInfo **p) { (void)This; (void)g; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wot_gla(ITypeLib *This, TLIBATTR **p) { (void)This; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wot_gtc(ITypeLib *This, ITypeComp **p) { (void)This; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wot_gd(ITypeLib *This, INT i, BSTR *a, BSTR *b, DWORD *c, BSTR *d)
{ (void)This; (void)i; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI wot_in(ITypeLib *This, LPOLESTR n, ULONG h, BOOL *f) { (void)This; (void)n; (void)h; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI wot_fn(ITypeLib *This, LPOLESTR n, ULONG h, ITypeInfo **t, MEMBERID *m, USHORT *c)
{ (void)This; (void)n; (void)h; (void)t; (void)m; (void)c; return E_NOTIMPL; }
static void WINAPI wot_rla(ITypeLib *This, TLIBATTR *p) { (void)This; (void)p; }

static IDispatchVtbl g_wo_vtbl = { wo_qi, wo_addref, wo_release, wo_gtic, wo_gti, wo_giofn, wo_invoke };
static IOleWindowVtbl g_wow_vtbl = { wow_qi, wow_addref, wow_release, wow_getwin, wow_csh };
static IPersistVtbl g_wop_vtbl = { wop_qi, wop_addref, wop_release, wop_getclsid };
static ITypeLibVtbl g_wot_vtbl = { wot_qi, wot_addref, wot_release, wot_gtic, wot_gti, wot_gtit, wot_gtig, wot_gla, wot_gtc, wot_gd, wot_in, wot_fn, wot_rla };

typedef struct WorkerFactory {
    IClassFactory cf;
    LONG refs;
    WorkerObj *singleton;
} WorkerFactory;

static HRESULT WINAPI wf_qi(IClassFactory *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = This;
        InterlockedIncrement(&((WorkerFactory *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wf_addref(IClassFactory *This) { return (ULONG)InterlockedIncrement(&((WorkerFactory *)This)->refs); }
static ULONG WINAPI wf_release(IClassFactory *This)
{
    WorkerFactory *f = (WorkerFactory *)This;
    LONG r = InterlockedDecrement(&f->refs);
    if (r == 0) {
        if (f->singleton) IDispatch_Release(&f->singleton->disp);
        free(f);
    }
    return (ULONG)r;
}
static HRESULT WINAPI wf_ci(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    WorkerFactory *f = (WorkerFactory *)This;
    if (outer) return CLASS_E_NOAGGREGATION;
    return IDispatch_QueryInterface(&f->singleton->disp, riid, ppv);
}
static HRESULT WINAPI wf_ls(IClassFactory *This, BOOL lock) { (void)This; (void)lock; return S_OK; }
static IClassFactoryVtbl g_wf_vtbl = { wf_qi, wf_addref, wf_release, wf_ci, wf_ls };

static int run_worker_server(const GUID *clsid)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return 10;
    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    WorkerObj *wo = (WorkerObj *)calloc(1, sizeof(*wo));
    wo->disp.lpVtbl = &g_wo_vtbl;
    wo->win.lpVtbl = &g_wow_vtbl;
    wo->per.lpVtbl = &g_wop_vtbl;
    wo->tlb.lpVtbl = &g_wot_vtbl;
    wo->refs = 1;
    wo->win_hwnd = (HWND)(intptr_t)0x12345678;
    wo->stop_ev = stop_ev;

    WorkerFactory *wf = (WorkerFactory *)calloc(1, sizeof(*wf));
    wf->cf.lpVtbl = &g_wf_vtbl;
    wf->refs = 1;
    wf->singleton = wo;
    IDispatch_AddRef(&wo->disp);

    DWORD ck = 0;
    HRESULT hr = CoRegisterClassObject(clsid, (IUnknown *)&wf->cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &ck);
    if (SUCCEEDED(hr)) {
        pump_until_event(stop_ev, 15000);
        CoRevokeClassObject(ck);
    }
    IClassFactory_Release(&wf->cf);
    IDispatch_Release(&wo->disp);
    CloseHandle(stop_ev);
    CoUninitialize();
    return SUCCEEDED(hr) ? 0 : 11;
}

static HRESULT disp_call_bstr_i4(IDispatch *d, DISPID id, const char *s, LONG *out_val)
{
    WCHAR ws[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, s, -1, ws, MAX_PATH);
    VARIANT arg;
    VariantInit(&arg);
    arg.vt = VT_BSTR;
    arg.bstrVal = SysAllocString(ws);
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    VARIANT res;
    VariantInit(&res);
    HRESULT hr = IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    if (SUCCEEDED(hr) && out_val) *out_val = (res.vt == VT_I4) ? res.lVal : -1;
    VariantClear(&res);
    VariantClear(&arg);
    return hr;
}

static HRESULT disp_call_i4_arg(IDispatch *d, DISPID id, LONG v)
{
    VARIANT arg;
    VariantInit(&arg);
    arg.vt = VT_I4;
    arg.lVal = v;
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    return IDispatch_Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
}

/* ================================================================== NH-11: Dual IClassFactory + IClassFactory2 on STA1 */
typedef struct DualFactory {
    IClassFactory2 cf2;
    LONG refs;
    DWORD last_ci_tid;
    DWORD last_ls_tid;
    DWORD last_gli_tid;
    DWORD last_rlk_tid;
    DWORD last_cil_tid;
} DualFactory;

static HRESULT WINAPI df_qi(IClassFactory2 *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory) || IsEqualIID(riid, &IID_IClassFactory2_)) {
        *ppv = This;
        InterlockedIncrement(&((DualFactory *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI df_addref(IClassFactory2 *This) { return (ULONG)InterlockedIncrement(&((DualFactory *)This)->refs); }
static ULONG WINAPI df_release(IClassFactory2 *This)
{
    DualFactory *f = (DualFactory *)This;
    LONG r = InterlockedDecrement(&f->refs);
    if (r == 0) free(f);
    return (ULONG)r;
}
static HRESULT WINAPI df_ci(IClassFactory2 *This, IUnknown *outer, REFIID riid, void **ppv)
{
    DualFactory *f = (DualFactory *)This;
    if (outer) return CLASS_E_NOAGGREGATION;
    InterlockedExchange((volatile LONG *)&f->last_ci_tid, (LONG)GetCurrentThreadId());
    TrackedDisp *t = td_create(NULL, NULL);
    HRESULT hr = IDispatch_QueryInterface(&t->disp, riid, ppv);
    IDispatch_Release(&t->disp);
    return hr;
}
static HRESULT WINAPI df_ls(IClassFactory2 *This, BOOL lock)
{
    (void)lock;
    InterlockedExchange((volatile LONG *)&((DualFactory *)This)->last_ls_tid, (LONG)GetCurrentThreadId());
    return S_OK;
}
static HRESULT WINAPI df_gli(IClassFactory2 *This, LICINFO *pli)
{
    InterlockedExchange((volatile LONG *)&((DualFactory *)This)->last_gli_tid, (LONG)GetCurrentThreadId());
    if (!pli) return E_POINTER;
    pli->cbLicInfo = sizeof(LICINFO);
    pli->fRuntimeKeyAvail = TRUE;
    pli->fLicVerified = TRUE;
    return S_OK;
}
static HRESULT WINAPI df_rlk(IClassFactory2 *This, DWORD reserved, BSTR *pbstr)
{
    (void)reserved;
    InterlockedExchange((volatile LONG *)&((DualFactory *)This)->last_rlk_tid, (LONG)GetCurrentThreadId());
    if (!pbstr) return E_POINTER;
    *pbstr = SysAllocString(L"NH11_LIC_KEY");
    return *pbstr ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI df_cil(IClassFactory2 *This, IUnknown *outer, IUnknown *res, REFIID riid, BSTR key, void **ppv)
{
    (void)res;
    if (outer) return CLASS_E_NOAGGREGATION;
    InterlockedExchange((volatile LONG *)&((DualFactory *)This)->last_cil_tid, (LONG)GetCurrentThreadId());
    if (!key || wcscmp(key, L"NH11_LIC_KEY") != 0) return CLASS_E_NOTLICENSED;
    TrackedDisp *t = td_create(NULL, NULL);
    HRESULT hr = IDispatch_QueryInterface(&t->disp, riid, ppv);
    IDispatch_Release(&t->disp);
    return hr;
}
static IClassFactory2Vtbl g_df_vtbl = { df_qi, df_addref, df_release, df_ci, df_ls, df_gli, df_rlk, df_cil };

typedef struct Sta11Ctx {
    HANDLE ready_ev;
    HANDLE revoke_ev;
    HANDLE revoked_ev;
    HANDLE stop_ev;
    DWORD sta_tid;
    DualFactory *fac1;
    DualFactory *fac2;
    int same_apt_ok;
} Sta11Ctx;

static DWORD WINAPI sta11_thread(void *arg)
{
    Sta11Ctx *c = (Sta11Ctx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->sta_tid = GetCurrentThreadId();
    c->fac1 = (DualFactory *)calloc(1, sizeof(DualFactory));
    c->fac1->cf2.lpVtbl = &g_df_vtbl;
    c->fac1->refs = 1;
    c->fac2 = (DualFactory *)calloc(1, sizeof(DualFactory));
    c->fac2->cf2.lpVtbl = &g_df_vtbl;
    c->fac2->refs = 1;

    DWORD ck1 = 0, ck2 = 0;
    CoRegisterClassObject(&CLSID_NhD2Fac11, (IUnknown *)&c->fac1->cf2, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &ck1);
    CoRegisterClassObject(&CLSID_NhD2Fac11b, (IUnknown *)&c->fac2->cf2, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &ck2);

    /* Same-apartment CoGetClassObject must return the direct pointer */
    IClassFactory *same_cf = NULL;
    if (SUCCEEDED(CoGetClassObject(&CLSID_NhD2Fac11, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&same_cf)) && same_cf) {
        c->same_apt_ok = ((void *)same_cf == (void *)&c->fac1->cf2);
        IClassFactory_Release(same_cf);
    }
    SetEvent(c->ready_ev);
    pump_until_event(c->revoke_ev, 5000);
    CoRevokeClassObject(ck1);
    SetEvent(c->revoked_ev);
    pump_until_event(c->stop_ev, 5000);
    /* Intentionally do NOT revoke ck2 before CoUninitialize to test STA teardown disconnect */
    IClassFactory2_Release(&c->fac1->cf2);
    IClassFactory2_Release(&c->fac2->cf2);
    CoUninitialize();
    return 0;
}

typedef struct Sta2CheckCtx {
    DWORD sta1_tid;
    void *raw_fac1;
    int ok;
} Sta2CheckCtx;

static DWORD WINAPI sta2_check_nh11(void *arg)
{
    Sta2CheckCtx *s = (Sta2CheckCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IClassFactory *cf = NULL;
    IClassFactory2 *cf2 = NULL;
    int ok = 1;
    if (FAILED(CoGetClassObject(&CLSID_NhD2Fac11, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf)) || !cf) ok = 0;
    if (cf && (void *)cf == s->raw_fac1) ok = 0;
    if (cf) {
        if (FAILED(IClassFactory_LockServer(cf, TRUE))) ok = 0;
        IClassFactory_Release(cf);
    }
    if (FAILED(CoGetClassObject(&CLSID_NhD2Fac11, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory2_, (void **)&cf2)) || !cf2) ok = 0;
    if (cf2 && (void *)cf2 == s->raw_fac1) ok = 0;
    if (cf2) {
        LICINFO li = { sizeof(li), 0, 0 };
        if (FAILED(IClassFactory2_GetLicInfo(cf2, &li)) || !li.fRuntimeKeyAvail) ok = 0;
        IClassFactory2_Release(cf2);
    }
    s->ok = ok;
    CoUninitialize();
    return 0;
}

static void test_nh11_class_object(void)
{
    Sta11Ctx c;
    memset(&c, 0, sizeof(c));
    c.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.revoke_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.revoked_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sta11_thread, &c, 0, NULL);
    CHECK(WaitForSingleObject(c.ready_ev, 4000) == WAIT_OBJECT_0, "NH-11 STA1 ready");
    CHECK(c.same_apt_ok, "NH-11 same-apt CoGetClassObject returns direct pointer");

    /* From MTA: IClassFactory must be proxied and run on STA1 TID */
    IClassFactory *cf = NULL;
    HRESULT hr = CoGetClassObject(&CLSID_NhD2Fac11, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf && (void *)cf != (void *)&c.fac1->cf2, "NH-11 MTA IClassFactory is proxy (hr=%#lx)", (unsigned long)hr);
    if (cf) {
        CHECK(IClassFactory_LockServer(cf, TRUE) == S_OK, "NH-11 LockServer");
        CHECK(c.fac1->last_ls_tid == c.sta_tid, "NH-11 LockServer ran on STA1 (%lu vs %lu)",
              (unsigned long)c.fac1->last_ls_tid, (unsigned long)c.sta_tid);
        IUnknown *inst = NULL;
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&inst) == S_OK && inst, "NH-11 CreateInstance");
        CHECK(c.fac1->last_ci_tid == c.sta_tid, "NH-11 CreateInstance ran on STA1 (%lu vs %lu)",
              (unsigned long)c.fac1->last_ci_tid, (unsigned long)c.sta_tid);
        if (inst) IUnknown_Release(inst);
    }

    /* From MTA: IClassFactory2 must also be proxied and run on STA1 TID */
    IClassFactory2 *cf2 = NULL;
    hr = CoGetClassObject(&CLSID_NhD2Fac11, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory2_, (void **)&cf2);
    CHECK(hr == S_OK && cf2 && (void *)cf2 != (void *)&c.fac1->cf2, "NH-11 MTA IClassFactory2 is proxy (hr=%#lx)", (unsigned long)hr);
    if (cf2) {
        LICINFO li = { sizeof(li), 0, 0 };
        CHECK(IClassFactory2_GetLicInfo(cf2, &li) == S_OK && li.fRuntimeKeyAvail && li.fLicVerified, "NH-11 GetLicInfo");
        CHECK(c.fac1->last_gli_tid == c.sta_tid, "NH-11 GetLicInfo ran on STA1 (%lu vs %lu)",
              (unsigned long)c.fac1->last_gli_tid, (unsigned long)c.sta_tid);
        BSTR bkey = NULL;
        CHECK(IClassFactory2_RequestLicKey(cf2, 0, &bkey) == S_OK && bkey && wcscmp(bkey, L"NH11_LIC_KEY") == 0, "NH-11 RequestLicKey");
        CHECK(c.fac1->last_rlk_tid == c.sta_tid, "NH-11 RequestLicKey ran on STA1");
        IUnknown *inst2 = NULL;
        CHECK(IClassFactory2_CreateInstanceLic(cf2, NULL, NULL, &IID_IUnknown, bkey, (void **)&inst2) == S_OK && inst2, "NH-11 CreateInstanceLic");
        CHECK(c.fac1->last_cil_tid == c.sta_tid, "NH-11 CreateInstanceLic ran on STA1");
        if (inst2) IUnknown_Release(inst2);
        if (bkey) SysFreeString(bkey);
    }

    /* From STA2: also proxied to STA1 */
    Sta2CheckCtx s2 = { c.sta_tid, (void *)&c.fac1->cf2, 0 };
    c.fac1->last_ls_tid = 0;
    c.fac1->last_gli_tid = 0;
    HANDLE th2 = CreateThread(NULL, 0, sta2_check_nh11, &s2, 0, NULL);
    WaitForSingleObject(th2, 4000);
    CloseHandle(th2);
    CHECK(s2.ok && c.fac1->last_ls_tid == c.sta_tid && c.fac1->last_gli_tid == c.sta_tid, "NH-11 STA2->STA1 proxying");

    /* Grab proxy to fac2 before STA1 CoUninitialize */
    IClassFactory *cf_uninit = NULL;
    CHECK(CoGetClassObject(&CLSID_NhD2Fac11b, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf_uninit) == S_OK && cf_uninit,
          "NH-11 get fac2 proxy");

    /* CoRevokeClassObject disconnects cf & cf2 proxies */
    SetEvent(c.revoke_ev);
    WaitForSingleObject(c.revoked_ev, 4000);
    if (cf) {
        HRESULT dhr = IClassFactory_LockServer(cf, FALSE);
        CHECK(FAILED(dhr), "NH-11 revoked IClassFactory disconnected (hr=%#lx)", (unsigned long)dhr);
        IClassFactory_Release(cf);
    }
    if (cf2) {
        LICINFO li = { sizeof(li), 0, 0 };
        HRESULT dhr = IClassFactory2_GetLicInfo(cf2, &li);
        CHECK(FAILED(dhr), "NH-11 revoked IClassFactory2 disconnected (hr=%#lx)", (unsigned long)dhr);
        IClassFactory2_Release(cf2);
    }

    /* STA1 CoUninitialize disconnects cf_uninit proxy */
    SetEvent(c.stop_ev);
    WaitForSingleObject(th, 4000);
    CloseHandle(th);
    if (cf_uninit) {
        HRESULT dhr = IClassFactory_LockServer(cf_uninit, TRUE);
        CHECK(FAILED(dhr), "NH-11 STA1 CoUninitialize disconnected proxy (hr=%#lx)", (unsigned long)dhr);
        IClassFactory_Release(cf_uninit);
    }
    /* Clean up */
    CloseHandle(c.ready_ev);
    CloseHandle(c.revoke_ev);
    CloseHandle(c.revoked_ev);
    CloseHandle(c.stop_ev);
}

/* Review #1 regression test: failing custom IPSFactoryBuffer::CreateProxy must NOT double-release
 * StubMgr strong ref and prematurely disconnect a live sibling proxy! */
typedef struct DummyStubBuf {
    IRpcStubBuffer sb;
    LONG refs;
    IUnknown *srv;
} DummyStubBuf;
static HRESULT WINAPI dsb_qi(IRpcStubBuffer *T, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcStubBuffer)) { *p = T; InterlockedIncrement(&((DummyStubBuf *)T)->refs); return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dsb_ar(IRpcStubBuffer *T) { return (ULONG)InterlockedIncrement(&((DummyStubBuf *)T)->refs); }
static ULONG WINAPI dsb_rl(IRpcStubBuffer *T)
{ DummyStubBuf *s = (DummyStubBuf *)T; LONG r = InterlockedDecrement(&s->refs); if (r == 0) { if (s->srv) IUnknown_Release(s->srv); free(s); } return (ULONG)r; }
static HRESULT WINAPI dsb_conn(IRpcStubBuffer *T, IUnknown *u) { DummyStubBuf *s = (DummyStubBuf *)T; s->srv = u; if (u) IUnknown_AddRef(u); return S_OK; }
static void WINAPI dsb_disc(IRpcStubBuffer *T) { DummyStubBuf *s = (DummyStubBuf *)T; if (s->srv) { IUnknown_Release(s->srv); s->srv = NULL; } }
static HRESULT WINAPI dsb_inv(IRpcStubBuffer *T, RPCOLEMESSAGE *m, IRpcChannelBuffer *c) { (void)T; (void)m; (void)c; return E_NOTIMPL; }
static IRpcStubBuffer *WINAPI dsb_sup(IRpcStubBuffer *T, REFIID r) { (void)r; dsb_ar(T); return T; }
static ULONG WINAPI dsb_cnt(IRpcStubBuffer *T) { return ((DummyStubBuf *)T)->srv ? 1u : 0u; }
static HRESULT WINAPI dsb_dqi(IRpcStubBuffer *T, void **p) { (void)T; if (p) *p = NULL; return E_NOTIMPL; }
static void WINAPI dsb_drel(IRpcStubBuffer *T, void *p) { (void)T; (void)p; }
static IRpcStubBufferVtbl g_dsb_vtbl = { dsb_qi, dsb_ar, dsb_rl, dsb_conn, dsb_disc, dsb_inv, dsb_sup, dsb_cnt, dsb_dqi, dsb_drel };

static HRESULT WINAPI fps_qi(IPSFactoryBuffer *T, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPSFactoryBuffer)) { *p = T; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fps_ar(IPSFactoryBuffer *T) { (void)T; return 2; }
static ULONG WINAPI fps_rl(IPSFactoryBuffer *T) { (void)T; return 1; }
static HRESULT WINAPI fps_cp(IPSFactoryBuffer *T, IUnknown *o, REFIID r, IRpcProxyBuffer **pb, void **pv)
{ (void)T; (void)o; (void)r; if (pb) *pb = NULL; if (pv) *pv = NULL; return E_FAIL; }
static HRESULT WINAPI fps_cs(IPSFactoryBuffer *T, REFIID r, IUnknown *srv, IRpcStubBuffer **sb)
{
    (void)T; (void)r;
    DummyStubBuf *s = (DummyStubBuf *)calloc(1, sizeof(*s));
    s->sb.lpVtbl = &g_dsb_vtbl; s->refs = 1;
    if (srv) { s->srv = srv; IUnknown_AddRef(srv); }
    *sb = &s->sb;
    return S_OK;
}
static IPSFactoryBufferVtbl g_fps_vtbl = { fps_qi, fps_ar, fps_rl, fps_cp, fps_cs };
static IPSFactoryBuffer g_fail_ps = { &g_fps_vtbl };

typedef struct FailPsTarget {
    IClassFactory cf;
    LONG refs;
} FailPsTarget;
static HRESULT WINAPI fpt_qi(IClassFactory *T, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory) || IsEqualIID(r, &IID_NhD2FailIface)) {
        *p = T; InterlockedIncrement(&((FailPsTarget *)T)->refs); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fpt_ar(IClassFactory *T) { return (ULONG)InterlockedIncrement(&((FailPsTarget *)T)->refs); }
static ULONG WINAPI fpt_rl(IClassFactory *T) { LONG r = InterlockedDecrement(&((FailPsTarget *)T)->refs); if (r == 0) free(T); return (ULONG)r; }
static HRESULT WINAPI fpt_ci(IClassFactory *T, IUnknown *o, REFIID r, void **p) { (void)T; (void)o; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fpt_ls(IClassFactory *T, BOOL l) { (void)T; (void)l; return S_OK; }
static IClassFactoryVtbl g_fpt_vtbl = { fpt_qi, fpt_ar, fpt_rl, fpt_ci, fpt_ls };

typedef struct Rev1StaCtx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    IStream *st_live;
    IStream *st_fail;
} Rev1StaCtx;

static DWORD WINAPI rev1_sta_thread(void *arg)
{
    Rev1StaCtx *c = (Rev1StaCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    FailPsTarget *obj = (FailPsTarget *)calloc(1, sizeof(*obj));
    obj->cf.lpVtbl = &g_fpt_vtbl;
    obj->refs = 1;
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&obj->cf, &c->st_live);
    CoMarshalInterThreadInterfaceInStream(&IID_NhD2FailIface, (IUnknown *)&obj->cf, &c->st_fail);
    SetEvent(c->ready_ev);
    pump_until_event(c->stop_ev, 4000);
    IClassFactory_Release(&obj->cf);
    CoUninitialize();
    return 0;
}

static void test_rev1_no_double_strong_release(void)
{
    char gi[40], gp[40], key[200];
    guid_to_a(&IID_NhD2FailIface, gi);
    guid_to_a(&CLSID_NhD2FailPS, gp);
    snprintf(key, sizeof(key), "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", gi);
    reg_set_view(KEY_WOW64_64KEY, key, gp);
    reg_set_view(KEY_WOW64_32KEY, key, gp);

    DWORD ps_ck = 0;
    CHECK(CoRegisterClassObject(&CLSID_NhD2FailPS, (IUnknown *)&g_fail_ps, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ps_ck) == S_OK,
          "Rev#1 register failing IPSFactoryBuffer");

    Rev1StaCtx c = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, NULL };
    HANDLE th = CreateThread(NULL, 0, rev1_sta_thread, &c, 0, NULL);
    CHECK(WaitForSingleObject(c.ready_ev, 4000) == WAIT_OBJECT_0, "Rev#1 STA1 ready");

    IClassFactory *cf_live = NULL;
    CHECK(CoGetInterfaceAndReleaseStream(c.st_live, &IID_IClassFactory, (void **)&cf_live) == S_OK && cf_live,
          "Rev#1 unmarshal sibling live proxy");

    /* Unmarshal failing PS interface: CreateProxy returns E_FAIL -> must NOT double-release StubMgr strong ref! */
    IUnknown *fail_u = NULL;
    HRESULT fhr = CoGetInterfaceAndReleaseStream(c.st_fail, &IID_NhD2FailIface, (void **)&fail_u);
    CHECK(fhr == E_FAIL && fail_u == NULL, "Rev#1 failing CreateProxy returned E_FAIL (hr=%#lx)", (unsigned long)fhr);

    /* Sibling live proxy MUST STILL BE CONNECTED! */
    if (cf_live) {
        CHECK(IClassFactory_LockServer(cf_live, TRUE) == S_OK,
              "Rev#1 sibling proxy stayed connected (no double stub_release_strong)");
        IClassFactory_Release(cf_live);
    }

    SetEvent(c.stop_ev);
    WaitForSingleObject(th, 4000);
    CloseHandle(th);
    CloseHandle(c.ready_ev);
    CloseHandle(c.stop_ev);
    CoRevokeClassObject(ps_ck);
    reg_del_guid("Software\\Classes\\Interface", &IID_NhD2FailIface);
}

/* ================================================================== NH-12: Cross-apt ROT & MTA CleanROTForApartment */
typedef HRESULT (WINAPI *pfn_CleanROTForApartment)(DWORD);

typedef struct Sta12Ctx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    DWORD sta_tid;
    TrackedDisp *rot_obj;
    TrackedDisp *act_obj;
    int same_apt_ok;
} Sta12Ctx;

static DWORD WINAPI sta12_thread(void *arg)
{
    Sta12Ctx *c = (Sta12Ctx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->sta_tid = GetCurrentThreadId();
    c->rot_obj = td_create(NULL, NULL);
    c->act_obj = td_create(NULL, NULL);
    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    DWORD rck = 0, ack = 0;
    GetRunningObjectTable(0, &rot);
    CreateItemMoniker(L"!", L"nh12_sta_item", &mk);
    IRunningObjectTable_Register(rot, 0, (IUnknown *)&c->rot_obj->disp, mk, &rck);
    RegisterActiveObject((IUnknown *)&c->act_obj->disp, &CLSID_NhD2Active12, ACTIVEOBJECT_STRONG, &ack);

    /* Same-apartment lookups return direct pointers */
    IUnknown *u1 = NULL, *u2 = NULL;
    if (SUCCEEDED(IRunningObjectTable_GetObject(rot, mk, &u1)) && SUCCEEDED(GetActiveObject(&CLSID_NhD2Active12, NULL, &u2))) {
        c->same_apt_ok = ((void *)u1 == (void *)&c->rot_obj->disp && (void *)u2 == (void *)&c->act_obj->disp);
    }
    if (u1) IUnknown_Release(u1);
    if (u2) IUnknown_Release(u2);

    SetEvent(c->ready_ev);
    pump_until_event(c->stop_ev, 5000);
    IRunningObjectTable_Revoke(rot, rck);
    RevokeActiveObject(ack, NULL);
    IMoniker_Release(mk);
    IRunningObjectTable_Release(rot);
    IDispatch_Release(&c->rot_obj->disp);
    IDispatch_Release(&c->act_obj->disp);
    CoUninitialize();
    return 0;
}

typedef struct Mta12WorkerCtx {
    DWORD cookie;
    pfn_CleanROTForApartment clean_rot;
} Mta12WorkerCtx;

static DWORD WINAPI mta12_worker(void *arg)
{
    Mta12WorkerCtx *w = (Mta12WorkerCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    TrackedDisp *obj = td_create(NULL, NULL);
    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    GetRunningObjectTable(0, &rot);
    CreateItemMoniker(L"!", L"nh12_mta_item", &mk);
    IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj->disp, mk, &w->cookie);
    /* Exiting MTA worker calling CleanROTForApartment(0) MUST NOT revoke MTA ROT entries */
    if (w->clean_rot) w->clean_rot(0);
    IMoniker_Release(mk);
    IRunningObjectTable_Release(rot);
    IDispatch_Release(&obj->disp);
    CoUninitialize();
    return 0;
}

static DWORD WINAPI sta12_clean_worker(void *arg)
{
    pfn_CleanROTForApartment clean_rot = (pfn_CleanROTForApartment)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    TrackedDisp *obj = td_create(NULL, NULL);
    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    DWORD ck = 0;
    GetRunningObjectTable(0, &rot);
    CreateItemMoniker(L"!", L"nh12_sta_clean_item", &mk);
    IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj->disp, mk, &ck);
    if (clean_rot) clean_rot(GetCurrentThreadId());
    IMoniker_Release(mk);
    IRunningObjectTable_Release(rot);
    IDispatch_Release(&obj->disp);
    CoUninitialize();
    return 0;
}

static void test_nh12_rot_apt(void)
{
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    pfn_CleanROTForApartment clean_rot = (pfn_CleanROTForApartment)(void *)GetProcAddress(ole, "CleanROTForApartment");
    Sta12Ctx c;
    memset(&c, 0, sizeof(c));
    c.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    c.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sta12_thread, &c, 0, NULL);
    CHECK(WaitForSingleObject(c.ready_ev, 4000) == WAIT_OBJECT_0, "NH-12 STA1 ready");
    CHECK(c.same_apt_ok, "NH-12 same-apt ROT/ActiveObject return direct pointers");

    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot, "NH-12 GetROT");
    CHECK(CreateItemMoniker(L"!", L"nh12_sta_item", &mk) == S_OK && mk, "NH-12 ItemMoniker");
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(IRunningObjectTable_GetObject(rot, mk, &u1) == S_OK && u1, "NH-12 MTA GetObject");
    CHECK((void *)u1 != (void *)&c.rot_obj->disp, "NH-12 MTA GetObject returns proxy, not raw STA ptr");
    if (u1) {
        IDispatch *d = NULL;
        CHECK(IUnknown_QueryInterface(u1, &IID_IDispatch, (void **)&d) == S_OK && d, "NH-12 QI IDispatch");
        if (d) {
            LONG tid = 0;
            CHECK(disp_call_i4(d, 1, &tid) == S_OK && (DWORD)tid == c.sta_tid,
                  "NH-12 ROT proxy executed on STA1 (%ld vs %lu)", (long)tid, (unsigned long)c.sta_tid);
            IDispatch_Release(d);
        }
        IUnknown_Release(u1);
    }

    CHECK(GetActiveObject(&CLSID_NhD2Active12, NULL, &u2) == S_OK && u2, "NH-12 MTA GetActiveObject");
    CHECK((void *)u2 != (void *)&c.act_obj->disp, "NH-12 MTA GetActiveObject returns proxy");
    if (u2) {
        IDispatch *d = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(u2, &IID_IDispatch, (void **)&d)) && d) {
            LONG tid = 0;
            CHECK(disp_call_i4(d, 1, &tid) == S_OK && (DWORD)tid == c.sta_tid,
                  "NH-12 ActiveObject proxy executed on STA1 (%ld vs %lu)", (long)tid, (unsigned long)c.sta_tid);
            IDispatch_Release(d);
        }
        IUnknown_Release(u2);
    }
    /* Review #2: InternalIrotGetObject on STA1 ROT entry from MTA must preserve STA1 reg_apt */
    {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        typedef HRESULT (WINAPI *iget_t)(const void *, void **, DWORD *, DWORD, DWORD);
        iget_t pGet = (iget_t)(void *)GetProcAddress(cb, "InternalIrotGetObject");
        IROTData *rd = NULL;
        if (pGet && SUCCEEDED(IMoniker_QueryInterface(mk, &IID_IROTData, (void **)&rd)) && rd) {
            struct { ULONG ulCntData; BYTE abData[256]; } cmp;
            ULONG clen = 0;
            if (SUCCEEDED(IROTData_GetComparisonData(rd, cmp.abData, sizeof(cmp.abData), &clen))) {
                cmp.ulCntData = clen;
                struct { ULONG ulCntData; BYTE abData[1]; } *ob = NULL;
                DWORD ck = 0;
                CHECK(pGet(&cmp, (void **)&ob, &ck, 0, 0) == S_OK && ob && ob->ulCntData > 0, "Rev#2 InternalIrotGetObject STA1");
                if (ob) {
                    IStream *ms = NULL;
                    CreateStreamOnHGlobal(NULL, TRUE, &ms);
                    ULONG wr = 0;
                    IStream_Write(ms, ob->abData, ob->ulCntData, &wr);
                    LARGE_INTEGER z = { { 0, 0 } };
                    IStream_Seek(ms, z, STREAM_SEEK_SET, NULL);
                    IDispatch *d = NULL;
                    CHECK(CoUnmarshalInterface(ms, &IID_IDispatch, (void **)&d) == S_OK && d, "Rev#2 unmarshal STA1 OBJREF");
                    if (d) {
                        LONG tid = 0;
                        CHECK(disp_call_i4(d, 1, &tid) == S_OK && (DWORD)tid == c.sta_tid,
                              "Rev#2 InternalIrotGetObject unmarshaled proxy ran on STA1 (%ld vs %lu)",
                              (long)tid, (unsigned long)c.sta_tid);
                        IDispatch_Release(d);
                    }
                    IStream_Release(ms);
                    CoTaskMemFree(ob);
                }
            }
            IROTData_Release(rd);
        }
    }
    IMoniker_Release(mk);

    SetEvent(c.stop_ev);
    WaitForSingleObject(th, 4000);
    CloseHandle(th);
    CloseHandle(c.ready_ev);
    CloseHandle(c.stop_ev);

    /* MTA worker exit + CleanROTForApartment(0) preserves MTA ROT entry */
    Mta12WorkerCtx mw = { 0, clean_rot };
    HANDLE thm = CreateThread(NULL, 0, mta12_worker, &mw, 0, NULL);
    WaitForSingleObject(thm, 4000);
    CloseHandle(thm);
    IMoniker *mk_mta = NULL;
    CreateItemMoniker(L"!", L"nh12_mta_item", &mk_mta);
    CHECK(IRunningObjectTable_IsRunning(rot, mk_mta) == S_OK, "NH-12 MTA ROT entry survived MTA worker exit");
    IUnknown *u_mta = NULL;
    CHECK(IRunningObjectTable_GetObject(rot, mk_mta, &u_mta) == S_OK && u_mta, "NH-12 MTA ROT GetObject alive");
    if (u_mta) IUnknown_Release(u_mta);
    CHECK(IRunningObjectTable_Revoke(rot, mw.cookie) == S_OK, "NH-12 Revoke MTA ROT entry");
    IMoniker_Release(mk_mta);

    /* STA CleanROTForApartment(0) DOES clean STA entries */
    if (clean_rot) {
        HANDLE ths = CreateThread(NULL, 0, sta12_clean_worker, (void *)clean_rot, 0, NULL);
        WaitForSingleObject(ths, 4000);
        CloseHandle(ths);
        IMoniker *mk_sc = NULL;
        CreateItemMoniker(L"!", L"nh12_sta_clean_item", &mk_sc);
        CHECK(IRunningObjectTable_IsRunning(rot, mk_sc) == S_FALSE, "NH-12 STA CleanROTForApartment cleaned STA entry");
        IMoniker_Release(mk_sc);
    }
    IRunningObjectTable_Release(rot);
}

/* ================================================================== NH-13: CompositeMoniker::ReleaseMarshalData */
static void test_nh13_composite_release(void)
{
    LONG destroyed = 0;
    TrackedDisp *obj = td_create(NULL, &destroyed);
    IMoniker *m1 = NULL, *m2 = NULL, *pm = NULL, *c12 = NULL, *comp = NULL;
    CHECK(CreateItemMoniker(L"!", L"nh13_a", &m1) == S_OK, "NH-13 m1");
    CHECK(CreateItemMoniker(L"!", L"nh13_b", &m2) == S_OK, "NH-13 m2");
    CHECK(CreatePointerMoniker((IUnknown *)&obj->disp, &pm) == S_OK, "NH-13 pm");
    CHECK(CreateGenericComposite(m1, m2, &c12) == S_OK, "NH-13 c12");
    CHECK(CreateGenericComposite(c12, pm, &comp) == S_OK, "NH-13 comp(m1,m2,pm)");
    IMoniker_Release(m1);
    IMoniker_Release(m2);
    IMoniker_Release(c12);
    IMoniker_Release(pm);

    /* 1. Happy-path CoMarshalInterface + trailing sentinel -> CoUnmarshalInterface */
    IStream *st = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK, "NH-13 stream1");
    CHECK(CoMarshalInterface(st, &IID_IMoniker, (IUnknown *)comp, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "NH-13 marshal1");
    DWORD sentinel = 0xCAFEBABEu, got_sent = 0;
    ULONG rw = 0;
    IStream_Write(st, &sentinel, sizeof(sentinel), &rw);
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
    IMoniker *unm = NULL;
    CHECK(CoUnmarshalInterface(st, &IID_IMoniker, (void **)&unm) == S_OK && unm, "NH-13 unmarshal1");
    CHECK(IStream_Read(st, &got_sent, sizeof(got_sent), &rw) == S_OK && got_sent == sentinel, "NH-13 unmarshal cursor");
    if (unm) IMoniker_Release(unm);
    IStream_Release(st);

    /* 2. CoReleaseMarshalData drops sub-moniker strong ref AND advances cursor past trailing sentinel */
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK, "NH-13 stream2");
    CHECK(CoMarshalInterface(st, &IID_IMoniker, (IUnknown *)comp, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK, "NH-13 marshal2");
    sentinel = 0xDEADBEEFu;
    IStream_Write(st, &sentinel, sizeof(sentinel), &rw);

    /* 3. GIT Register + Revoke before dropping comp */
    IGlobalInterfaceTable *git = NULL;
    DWORD gck = 0;
    CHECK(CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER, &IID_IGlobalInterfaceTable, (void **)&git) == S_OK && git, "NH-13 GIT");
    if (git) {
        CHECK(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)comp, &IID_IMoniker, &gck) == S_OK, "NH-13 GIT register");
        CHECK(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, gck) == S_OK, "NH-13 GIT revoke");
        IGlobalInterfaceTable_Release(git);
    }

    /* Drop our own refs to comp & obj: ONLY st holds obj's marshal ref now */
    IMoniker_Release(comp);
    IDispatch_Release(&obj->disp);
    CHECK(InterlockedCompareExchange(&destroyed, 0, 0) == 0, "NH-13 obj still held by marshal stream");

    IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
    CHECK(CoReleaseMarshalData(st) == S_OK, "NH-13 CoReleaseMarshalData");
    CHECK(InterlockedCompareExchange(&destroyed, 0, 0) == 1, "NH-13 CoReleaseMarshalData released PointerMoniker target ref");
    got_sent = 0;
    CHECK(IStream_Read(st, &got_sent, sizeof(got_sent), &rw) == S_OK && rw == sizeof(got_sent) && got_sent == sentinel,
          "NH-13 CoReleaseMarshalData advanced stream cursor (got=0x%08lx)", (unsigned long)got_sent);
    IStream_Release(st);
}

/* ================================================================== NH-14 & NH-15: usrmarshal.cpp */
typedef struct CustMarObj {
    IUnknown unk;
    IMarshal mar;
    LONG refs;
    BYTE payload_len;
    BYTE payload[16];
    int fail_qi_once;
    int raise_on_marshal;
    volatile LONG *destroyed;
} CustMarObj;

static CustMarObj *cm_from_mar(IMarshal *p) { return (CustMarObj *)((BYTE *)p - offsetof(CustMarObj, mar)); }

static HRESULT WINAPI cm_qi(IUnknown *This, REFIID riid, void **ppv)
{
    CustMarObj *c = (CustMarObj *)This;
    if (!ppv) return E_POINTER;
    if (c->fail_qi_once && IsEqualIID(riid, &IID_IUnknown)) {
        c->fail_qi_once = 0;
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = &c->unk; InterlockedIncrement(&c->refs); return S_OK; }
    if (IsEqualIID(riid, &IID_IMarshal)) { *ppv = &c->mar; InterlockedIncrement(&c->refs); return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cm_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((CustMarObj *)This)->refs); }
static ULONG WINAPI cm_release(IUnknown *This)
{
    CustMarObj *c = (CustMarObj *)This;
    LONG r = InterlockedDecrement(&c->refs);
    if (r == 0) {
        if (c->destroyed) InterlockedIncrement(c->destroyed);
        free(c);
    }
    return (ULONG)r;
}
static HRESULT WINAPI cmm_qi(IMarshal *This, REFIID r, void **p) { return cm_qi(&cm_from_mar(This)->unk, r, p); }
static ULONG WINAPI cmm_addref(IMarshal *This) { return cm_addref(&cm_from_mar(This)->unk); }
static ULONG WINAPI cmm_release(IMarshal *This) { return cm_release(&cm_from_mar(This)->unk); }
static HRESULT WINAPI cmm_guc(IMarshal *This, REFIID r, void *pv, DWORD ctx, void *pvc, DWORD fl, CLSID *cid)
{ (void)This; (void)r; (void)pv; (void)ctx; (void)pvc; (void)fl; *cid = CLSID_NhD2CustMar; return S_OK; }
static HRESULT WINAPI cmm_gmsm(IMarshal *This, REFIID r, void *pv, DWORD ctx, void *pvc, DWORD fl, DWORD *sz)
{ (void)r; (void)pv; (void)ctx; (void)pvc; (void)fl; *sz = 1u + cm_from_mar(This)->payload_len; return S_OK; }
static HRESULT WINAPI cmm_mi(IMarshal *This, IStream *st, REFIID r, void *pv, DWORD ctx, void *pvc, DWORD fl)
{
    CustMarObj *c = cm_from_mar(This);
    (void)r; (void)pv; (void)ctx; (void)pvc; (void)fl;
    if (c->raise_on_marshal) RaiseException(0xE0001440u, 0, 0, NULL);
    ULONG wr = 0;
    HRESULT hr = IStream_Write(st, &c->payload_len, 1, &wr);
    if (SUCCEEDED(hr) && c->payload_len) hr = IStream_Write(st, c->payload, c->payload_len, &wr);
    return hr;
}
static HRESULT WINAPI cmm_ui(IMarshal *This, IStream *st, REFIID r, void **ppv)
{
    CustMarObj *c = cm_from_mar(This);
    ULONG rd = 0;
    BYTE len = 0;
    HRESULT hr = IStream_Read(st, &len, 1, &rd);
    if (FAILED(hr) || rd != 1 || len > sizeof(c->payload)) return E_FAIL;
    c->payload_len = len;
    if (len && (FAILED(IStream_Read(st, c->payload, len, &rd)) || rd != len)) return E_FAIL;
    return cm_qi(&c->unk, r, ppv);
}
static HRESULT WINAPI cmm_rmd(IMarshal *This, IStream *st) { (void)This; (void)st; return S_OK; }
static HRESULT WINAPI cmm_do(IMarshal *This, DWORD r) { (void)This; (void)r; return S_OK; }

static IUnknownVtbl g_cm_vtbl = { cm_qi, cm_addref, cm_release };
static IMarshalVtbl g_cmm_vtbl = { cmm_qi, cmm_addref, cmm_release, cmm_guc, cmm_gmsm, cmm_mi, cmm_ui, cmm_rmd, cmm_do };

static CustMarObj *cm_create(BYTE len, BYTE seed)
{
    CustMarObj *c = (CustMarObj *)calloc(1, sizeof(*c));
    c->unk.lpVtbl = &g_cm_vtbl;
    c->mar.lpVtbl = &g_cmm_vtbl;
    c->refs = 1;
    c->payload_len = len;
    for (BYTE i = 0; i < len; i++) c->payload[i] = (BYTE)(seed + i);
    return c;
}

static HRESULT WINAPI cmf_qi(IClassFactory *This, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *p = This; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cmf_ar(IClassFactory *This) { (void)This; return 2; }
static ULONG WINAPI cmf_rl(IClassFactory *This) { (void)This; return 1; }
static HRESULT WINAPI cmf_ci(IClassFactory *This, IUnknown *o, REFIID r, void **p)
{
    if (o) return CLASS_E_NOAGGREGATION;
    CustMarObj *c = cm_create(0, 0);
    HRESULT hr = cm_qi(&c->unk, r, p);
    cm_release(&c->unk);
    return hr;
}
static HRESULT WINAPI cmf_ls(IClassFactory *This, BOOL l) { (void)This; (void)l; return S_OK; }
static IClassFactoryVtbl g_cmf_vtbl = { cmf_qi, cmf_ar, cmf_rl, cmf_ci, cmf_ls };
static IClassFactory g_cmf = { &g_cmf_vtbl };

/* Dual-arch SEH try/except helper for Review #2 UnwindUndo pin cleanup test */
typedef struct SehCatch { volatile DWORD code; } SehCatch;
#ifdef __x86_64__
int rev2_seh_call(void (*fn)(void *), void *arg, SehCatch *sc);
extern char rev2_seh_land[];
__asm__(
    ".text\n.globl rev2_seh_call\n.def rev2_seh_call; .scl 2; .type 32; .endef\n.seh_proc rev2_seh_call\nrev2_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler rev2_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl rev2_seh_land\nrev2_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION rev2_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    SehCatch *sc = *(SehCatch **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    sc->code = r->ExceptionCode;
    RtlUnwindEx(frame, rev2_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct rev2_seh_frame { struct rev2_seh_frame *prev; void *handler; SehCatch *sc; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl rev2_seh_handler(EXCEPTION_RECORD *r, struct rev2_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->sc->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int rev2_seh_call(void (*fn)(void *), void *arg, SehCatch *sc)
{
    volatile int caught = 0;
    volatile struct rev2_seh_frame f;
    f.prev = (struct rev2_seh_frame *)__readfsdword(0); f.handler = rev2_seh_handler; f.sc = sc;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

typedef struct Rev2IrotArg {
    HRESULT (WINAPI *pGet)(const void *, void **, DWORD *, DWORD, DWORD);
    const void *cmp;
} Rev2IrotArg;
static void rev2_irot_call_fn(void *arg)
{
    Rev2IrotArg *a = (Rev2IrotArg *)arg;
    void *ob = NULL;
    DWORD ck = 0;
    a->pGet(a->cmp, &ob, &ck, 0, 0);
    if (ob) CoTaskMemFree(ob);
}

static void test_rev2_irot_seh_unwind(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    HRESULT (WINAPI *pGet)(const void *, void **, DWORD *, DWORD, DWORD) =
        (HRESULT (WINAPI *)(const void *, void **, DWORD *, DWORD, DWORD))(void *)GetProcAddress(cb, "InternalIrotGetObject");
    if (!pGet) return;

    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    IROTData *rd = NULL;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot, "Rev#2 SEH GetROT");
    CHECK(CreateItemMoniker(L"!", L"nh12_rev2_seh_unwind", &mk) == S_OK && mk, "Rev#2 SEH ItemMoniker");
    CHECK(IMoniker_QueryInterface(mk, &IID_IROTData, (void **)&rd) == S_OK && rd, "Rev#2 SEH IROTData");
    if (!rot || !mk || !rd) return;

    struct { ULONG ulCntData; BYTE abData[256]; } cmp;
    ULONG clen = 0;
    CHECK(IROTData_GetComparisonData(rd, cmp.abData, sizeof(cmp.abData), &clen) == S_OK && clen > 0, "Rev#2 SEH cmp");
    cmp.ulCntData = clen;

    volatile LONG destroyed = 0;
    CustMarObj *obj = cm_create(3, 0x20);
    obj->fail_qi_once = 1;      /* makes rot_publish's orpc::export_itf fail -> e.exported == false */
    obj->raise_on_marshal = 1;  /* raises SEH exception inside tt_rot_irot_get_object's rot_marshal_to_bytes */
    obj->destroyed = &destroyed;

    DWORD ck = 0;
    CHECK(IRunningObjectTable_Register(rot, 0, &obj->unk, mk, &ck) == S_OK && ck != 0, "Rev#2 SEH ROT::Register");
    Rev2IrotArg a = { pGet, &cmp };
    SehCatch sc = { 0 };
    int caught = rev2_seh_call(rev2_irot_call_fn, &a, &sc);
    CHECK(caught == 1 && sc.code == 0xE0001440u,
          "Rev#2 SEH unwind caught 0xE0001440 (caught=%d code=0x%08lx)", caught, (unsigned long)sc.code);

    /* Revoke + release our ref: if tt::UnwindUndo unpinned pinned_e on SEH unwind, obj MUST be destroyed */
    CHECK(IRunningObjectTable_Revoke(rot, ck) == S_OK, "Rev#2 SEH ROT::Revoke");
    cm_release(&obj->unk);
    CHECK(InterlockedCompareExchange(&destroyed, 0, 0) == 1,
          "Rev#2 SEH unwind unpinned ROT entry (destroyed=%ld)", (long)InterlockedCompareExchange(&destroyed, 0, 0));

    IROTData_Release(rd);
    IMoniker_Release(mk);
    IRunningObjectTable_Release(rot);
}

typedef ULONG (WINAPI *pfn_wdtp_size)(ULONG *, ULONG, ULONG, IUnknown *, const GUID *);
typedef unsigned char *(WINAPI *pfn_wdtp_marshal)(ULONG *, ULONG, unsigned char *, IUnknown *, const GUID *);
typedef unsigned char *(WINAPI *pfn_wdtp_unmarshal)(ULONG *, unsigned char *, IUnknown **, const GUID *);

static void test_nh14_nh15_usrmarshal(void)
{
    DWORD cm_ck = 0;
    CHECK(CoRegisterClassObject(&CLSID_NhD2CustMar, (IUnknown *)&g_cmf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cm_ck) == S_OK,
          "NH-14 register custom marshaler");

    /* NH-14: SAFEARRAY(VT_UNKNOWN) with non-4-aligned custom IMarshal payloads (1, 5, 7 bytes), NULL, and standard obj */
    SAFEARRAYBOUND b = { 5, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_UNKNOWN, 1, &b);
    CHECK(sa != NULL, "NH-14 SafeArrayCreate");
    CustMarObj *c1 = cm_create(1, 0x11); /* payload_len=1 -> 2 bytes total (mod 4 == 2) */
    CustMarObj *c5 = cm_create(4, 0x33); /* payload_len=4 -> 5 bytes total (mod 4 == 1) */
    CustMarObj *c7 = cm_create(6, 0x55); /* payload_len=6 -> 7 bytes total (mod 4 == 3) */
    TrackedDisp *std_o = td_create(NULL, NULL);
    IUnknown *els[5] = { &c1->unk, NULL, &c5->unk, (IUnknown *)&std_o->disp, &c7->unk };
    for (LONG i = 0; i < 5; i++) SafeArrayPutElement(sa, &i, els[i]);

    MIDL_STUB_MESSAGE sm;
    USER_MARSHAL_CB cb;
    memset(&sm, 0, sizeof(sm));
    memset(&cb, 0, sizeof(cb));
    cb.Flags = MSHCTX_INPROC;
    cb.pStubMsg = &sm;
    cb.Signature = 0x55535243u; /* USER_MARSHAL_CB_SIGNATURE */

    ULONG sz = LPSAFEARRAY_UserSize(&cb.Flags, 0, &sa);
    CHECK(sz > 64, "NH-14 LPSAFEARRAY_UserSize=%lu", (unsigned long)sz);
    unsigned char *buf = (unsigned char *)calloc(1, sz);
    sm.Buffer = buf;
    sm.BufferStart = buf;
    sm.BufferEnd = buf + sz; /* exact bound: any 1-byte underflow raises RPC_X_BAD_STUB_DATA! */

    g_veh_code = 0;
    unsigned char *end_m = LPSAFEARRAY_UserMarshal(&cb.Flags, buf, &sa);
    CHECK(g_veh_code == 0 && end_m <= buf + sz, "NH-14 exact-buffer LPSAFEARRAY_UserMarshal (used=%lu cap=%lu)",
          (unsigned long)(end_m - buf), (unsigned long)sz);

    SAFEARRAY *sa_out = NULL;
    unsigned char *end_u = LPSAFEARRAY_UserUnmarshal(&cb.Flags, buf, &sa_out);
    CHECK(g_veh_code == 0 && end_u == end_m && sa_out != NULL, "NH-14 LPSAFEARRAY_UserUnmarshal");
    if (sa_out) {
        IUnknown *got[5] = { 0 };
        for (LONG i = 0; i < 5; i++) SafeArrayGetElement(sa_out, &i, &got[i]);
        CHECK(got[0] != NULL && got[1] == NULL && got[2] != NULL && got[3] != NULL && got[4] != NULL, "NH-14 elements present");
        if (got[0]) { CustMarObj *x = (CustMarObj *)got[0]; CHECK(x->payload_len == 1 && x->payload[0] == 0x11, "NH-14 el0"); }
        if (got[2]) { CustMarObj *x = (CustMarObj *)got[2]; CHECK(x->payload_len == 4 && x->payload[3] == 0x36, "NH-14 el2"); }
        if (got[4]) { CustMarObj *x = (CustMarObj *)got[4]; CHECK(x->payload_len == 6 && x->payload[5] == 0x5A, "NH-14 el4"); }
        for (int i = 0; i < 5; i++) if (got[i]) IUnknown_Release(got[i]);
        LPSAFEARRAY_UserFree(&cb.Flags, &sa_out);
    }
    free(buf);
    SafeArrayDestroy(sa);
    cm_release(&c1->unk);
    cm_release(&c5->unk);
    cm_release(&c7->unk);
    IDispatch_Release(&std_o->disp);
    CoRevokeClassObject(cm_ck);

    /* NH-15: WdtpInterfacePointer_UserMarshal & VARIANT_UserMarshal(VT_UNKNOWN) truncated buffer -> zero ref leak */
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    pfn_wdtp_size wsize = (pfn_wdtp_size)(void *)GetProcAddress(ole, "WdtpInterfacePointer_UserSize");
    pfn_wdtp_marshal wmar = (pfn_wdtp_marshal)(void *)GetProcAddress(ole, "WdtpInterfacePointer_UserMarshal");
    pfn_wdtp_unmarshal wunm = (pfn_wdtp_unmarshal)(void *)GetProcAddress(ole, "WdtpInterfacePointer_UserUnmarshal");
    CHECK(wsize && wmar && wunm, "NH-15 WdtpInterfacePointer_* exports");
    if (wsize && wmar && wunm) {
        LONG d15 = 0;
        TrackedDisp *u1 = td_create(NULL, &d15);
        ULONG wsz = wsize(&cb.Flags, MSHCTX_INPROC, 0, (IUnknown *)&u1->disp, &IID_IUnknown);
        unsigned char *wbuf = (unsigned char *)calloc(1, wsz);
        sm.Buffer = wbuf; sm.BufferStart = wbuf; sm.BufferEnd = wbuf + wsz;
        unsigned char *we = wmar(&cb.Flags, MSHCTX_INPROC, wbuf, (IUnknown *)&u1->disp, &IID_IUnknown);
        CHECK(we <= wbuf + wsz, "NH-15 Wdtp happy marshal");
        IUnknown *gotu = NULL;
        wunm(&cb.Flags, wbuf, &gotu, &IID_IUnknown);
        CHECK(gotu != NULL, "NH-15 Wdtp happy unmarshal");
        if (gotu) IUnknown_Release(gotu);
        CHECK(u1->refs == 1, "NH-15 happy path refcount=%ld", (long)u1->refs);

        /* Truncated buffer (8 bytes): must raise RPC_X_BAD_STUB_DATA AND NOT leak strong marshal ref */
        sm.Buffer = wbuf; sm.BufferStart = wbuf; sm.BufferEnd = wbuf + 8;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, wmar(&cb.Flags, MSHCTX_INPROC, wbuf, (IUnknown *)&u1->disp, &IID_IUnknown));
        CHECK(u1->refs == 1, "NH-15 Wdtp truncated buffer leaked ref (refs=%ld)", (long)u1->refs);

        /* VARIANT_UserMarshal(VT_UNKNOWN) truncated buffer */
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&u1->disp;
        IUnknown_AddRef(v.punkVal);
        sm.Buffer = wbuf; sm.BufferStart = wbuf; sm.BufferEnd = wbuf + 32;
        EXPECT_RAISE(RPC_X_BAD_STUB_DATA, VARIANT_UserMarshal(&cb.Flags, wbuf, &v));
        VariantClear(&v);
        CHECK(u1->refs == 1, "NH-15 VARIANT truncated buffer leaked ref (refs=%ld)", (long)u1->refs);

        IDispatch_Release(&u1->disp);
        CHECK(InterlockedCompareExchange(&d15, 0, 0) == 1, "NH-15 u1 destroyed cleanly");
        free(wbuf);
    }
}

/* ================================================================== NH-19: StgOpenStorageOnILockBytes lock & pstgPriority */
typedef struct LockMemBytes {
    ILockBytes lb;
    LONG refs;
    BYTE *data;
    size_t len;
    size_t cap;
    int locked;
    int lock_calls;
    int unlock_calls;
} LockMemBytes;

static HRESULT WINAPI lmb_qi(ILockBytes *This, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ILockBytes)) {
        *p = This; InterlockedIncrement(&((LockMemBytes *)This)->refs); return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI lmb_addref(ILockBytes *This) { return (ULONG)InterlockedIncrement(&((LockMemBytes *)This)->refs); }
static ULONG WINAPI lmb_release(ILockBytes *This)
{
    LockMemBytes *b = (LockMemBytes *)This;
    LONG r = InterlockedDecrement(&b->refs);
    if (r == 0) { free(b->data); free(b); }
    return (ULONG)r;
}
static HRESULT WINAPI lmb_read(ILockBytes *This, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    LockMemBytes *b = (LockMemBytes *)This;
    size_t o = (size_t)off.QuadPart;
    ULONG n = (o < b->len) ? (ULONG)((b->len - o < cb) ? (b->len - o) : cb) : 0;
    if (n) memcpy(pv, b->data + o, n);
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI lmb_write(ILockBytes *This, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    LockMemBytes *b = (LockMemBytes *)This;
    size_t end = (size_t)off.QuadPart + cb;
    if (end > b->cap) {
        size_t nc = end < 4096 ? 4096 : end * 2;
        BYTE *nd = (BYTE *)realloc(b->data, nc);
        if (!nd) return STG_E_INSUFFICIENTMEMORY;
        memset(nd + b->cap, 0, nc - b->cap);
        b->data = nd;
        b->cap = nc;
    }
    if (cb) memcpy(b->data + (size_t)off.QuadPart, pv, cb);
    if (end > b->len) b->len = end;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI lmb_flush(ILockBytes *This) { (void)This; return S_OK; }
static HRESULT WINAPI lmb_setsize(ILockBytes *This, ULARGE_INTEGER sz)
{
    LockMemBytes *b = (LockMemBytes *)This;
    size_t n = (size_t)sz.QuadPart;
    if (n > b->cap) {
        BYTE *nd = (BYTE *)realloc(b->data, n);
        if (!nd) return STG_E_INSUFFICIENTMEMORY;
        memset(nd + b->cap, 0, n - b->cap);
        b->data = nd; b->cap = n;
    }
    b->len = n;
    return S_OK;
}
static HRESULT WINAPI lmb_lock(ILockBytes *This, ULARGE_INTEGER off, ULARGE_INTEGER cb, DWORD lt)
{
    LockMemBytes *b = (LockMemBytes *)This;
    (void)off; (void)cb; (void)lt;
    b->lock_calls++;
    if (b->locked) return STG_E_LOCKVIOLATION;
    b->locked = 1;
    return S_OK;
}
static HRESULT WINAPI lmb_unlock(ILockBytes *This, ULARGE_INTEGER off, ULARGE_INTEGER cb, DWORD lt)
{
    LockMemBytes *b = (LockMemBytes *)This;
    (void)off; (void)cb; (void)lt;
    b->unlock_calls++;
    if (!b->locked) return STG_E_LOCKVIOLATION;
    b->locked = 0;
    return S_OK;
}
static HRESULT WINAPI lmb_stat(ILockBytes *This, STATSTG *ps, DWORD fl)
{
    LockMemBytes *b = (LockMemBytes *)This;
    (void)fl;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = b->len;
    ps->grfLocksSupported = LOCK_EXCLUSIVE;
    return S_OK;
}
static ILockBytesVtbl g_lmb_vtbl = { lmb_qi, lmb_addref, lmb_release, lmb_read, lmb_write, lmb_flush, lmb_setsize, lmb_lock, lmb_unlock, lmb_stat };

static void test_nh19_storage_ilockbytes(void)
{
    LockMemBytes *b = (LockMemBytes *)calloc(1, sizeof(*b));
    b->lb.lpVtbl = &g_lmb_vtbl;
    b->refs = 1;

    IStorage *s1 = NULL, *s2 = NULL, *sp = NULL;
    CHECK(StgCreateDocfileOnILockBytes(&b->lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s1) == S_OK && s1,
          "NH-19 StgCreateDocfileOnILockBytes");
    CHECK(b->locked == 1, "NH-19 create acquired lock");
    IStream *stm = NULL;
    CHECK(IStorage_CreateStream(s1, L"hello", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm,
          "NH-19 CreateStream");
    if (stm) {
        ULONG wr = 0;
        IStream_Write(stm, "NH19OK", 6, &wr);
        IStream_Release(stm);
    }
    CHECK(IStorage_Commit(s1, STGC_DEFAULT) == S_OK, "NH-19 Commit");

    /* While s1 holds lock, exclusive open MUST fail with STG_E_LOCKVIOLATION */
    CHECK(StgOpenStorageOnILockBytes(&b->lb, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &s2) == STG_E_LOCKVIOLATION,
          "NH-19 exclusive open while locked -> STG_E_LOCKVIOLATION");
    CHECK(StgOpenStorageOnILockBytes(&b->lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &s2) == STG_E_LOCKVIOLATION,
          "NH-19 read-exclusive open while locked -> STG_E_LOCKVIOLATION");
    IStorage_Release(s1);
    CHECK(b->locked == 0, "NH-19 s1 release unlocked");

    /* STGM_PRIORITY open acquires lock, blocks non-priority exclusive open, and hands off via pstgPriority */
    CHECK(StgOpenStorageOnILockBytes(&b->lb, NULL, STGM_READ | STGM_PRIORITY | STGM_SHARE_DENY_NONE, NULL, 0, &sp) == S_OK && sp,
          "NH-19 STGM_PRIORITY open");
    CHECK(b->locked == 1, "NH-19 STGM_PRIORITY holds lock");
    CHECK(StgOpenStorageOnILockBytes(&b->lb, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &s2) == STG_E_LOCKVIOLATION,
          "NH-19 open without pstgPriority blocked");
    CHECK(StgOpenStorageOnILockBytes(&b->lb, sp, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &s2) == S_OK && s2,
          "NH-19 pstgPriority handoff succeeded");
    CHECK(b->locked == 1, "NH-19 s2 now holds lock");
    stm = NULL;
    CHECK(IStorage_OpenStream(s2, L"hello", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm) == S_OK && stm, "NH-19 OpenStream");
    if (stm) {
        char buf[16] = { 0 };
        ULONG rd = 0;
        CHECK(IStream_Read(stm, buf, 6, &rd) == S_OK && rd == 6 && memcmp(buf, "NH19OK", 6) == 0, "NH-19 read data");
        IStream_Release(stm);
    }
    IStorage_Release(s2);
    CHECK(b->locked == 0, "NH-19 s2 release unlocked");

    /* Concurrent shared STGM_READ | STGM_SHARE_DENY_WRITE succeeds */
    IStorage *r1 = NULL, *r2 = NULL;
    CHECK(StgOpenStorageOnILockBytes(&b->lb, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &r1) == S_OK && r1, "NH-19 shared r1");
    CHECK(StgOpenStorageOnILockBytes(&b->lb, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &r2) == S_OK && r2, "NH-19 shared r2");
    if (r1) IStorage_Release(r1);
    if (r2) IStorage_Release(r2);

    /* Invalid pstgPriority pointer rejected */
    CHECK(StgOpenStorageOnILockBytes(&b->lb, (IStorage *)(uintptr_t)0x1000, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &s2) == STG_E_INVALIDPOINTER,
          "NH-19 bad pstgPriority -> STG_E_INVALIDPOINTER");
    ILockBytes_Release(&b->lb);
}

/* ================================================================== NH-08, NH-09, NH-10, NH-16, NH-17 helpers */
typedef struct Nh08StaCtx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    HANDLE destroy_ev;
    DWORD sta_tid;
    IStream *worker_st;
    int passed_to_worker;
} Nh08StaCtx;

static DWORD WINAPI nh08_sta_thread(void *arg)
{
    Nh08StaCtx *c = (Nh08StaCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->sta_tid = GetCurrentThreadId();
    IDispatch *wd = NULL;
    if (SUCCEEDED(CoGetInterfaceAndReleaseStream(c->worker_st, &IID_IDispatch, (void **)&wd)) && wd) {
        TrackedDisp *obj = td_create(c->destroy_ev, NULL);
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_UNKNOWN;
        v.punkVal = (IUnknown *)&obj->disp;
        IUnknown_AddRef(v.punkVal);
        DISPPARAMS dp = { &v, NULL, 1, 0 };
        if (SUCCEEDED(IDispatch_Invoke(wd, 20, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL)))
            c->passed_to_worker = 1;
        VariantClear(&v);
        /* Drop our STA1 local ref right away: only Process B's proxy holds obj now */
        IDispatch_Release(&obj->disp);
        IDispatch_Release(wd);
    }
    SetEvent(c->ready_ev);
    pump_until_event(c->stop_ev, 5000);
    CoUninitialize();
    return 0;
}

typedef struct Nh09RaceArg {
    HANDLE go_ev;
    const char *path;
    int expect_ok;
    HRESULT hr;
    LONG call_ok;
} Nh09RaceArg;

static DWORD WINAPI nh09_race_thread(void *arg)
{
    Nh09RaceArg *a = (Nh09RaceArg *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStream *st = read_file_to_stream(a->path);
    WaitForSingleObject(a->go_ev, 4000);
    IDispatch *d = NULL;
    a->hr = st ? CoUnmarshalInterface(st, &IID_IDispatch, (void **)&d) : E_FAIL;
    if (st) IStream_Release(st);
    if (SUCCEEDED(a->hr) && d) {
        LONG pid = 0;
        if (SUCCEEDED(disp_call_i4(d, 2, &pid)) && pid > 0) a->call_ok = 1;
        IDispatch_Release(d);
    }
    CoUninitialize();
    return 0;
}

typedef struct Nh10StaCtx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    DWORD sta_tid;
    IStream *inproc_st;
    IStream *weak_inproc_st;
    TrackedDisp *strong_obj;
    TrackedDisp *weak_obj;
} Nh10StaCtx;

static DWORD WINAPI nh10_sta_thread(void *arg)
{
    Nh10StaCtx *c = (Nh10StaCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->sta_tid = GetCurrentThreadId();
    c->strong_obj = td_create(NULL, NULL);
    c->weak_obj = td_create(NULL, NULL);
    CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&c->strong_obj->disp, &c->inproc_st);
    CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&c->weak_obj->disp, &c->weak_inproc_st);
    SetEvent(c->ready_ev);
    pump_until_event(c->stop_ev, 5000);
    CoUninitialize(); /* intentionally disconnects STA1 exports */
    IDispatch_Release(&c->strong_obj->disp);
    IDispatch_Release(&c->weak_obj->disp);
    return 0;
}

/* InternalIrot* types */
typedef struct { ULONG ulCntData; BYTE abData[512]; } IrotBlob512;
typedef struct { ULONG ulCntData; BYTE abData[1]; } IrotBlob;
typedef struct { ULONG size; IrotBlob *interfaces[1]; } IrotList;
typedef HRESULT (WINAPI *pfn_IReg)(const void *, const void *, const void *, const FILETIME *, DWORD, DWORD *, void **);
typedef HRESULT (WINAPI *pfn_IRev)(DWORD, void **, void **, void **);
typedef HRESULT (WINAPI *pfn_IIsRun)(const void *);
typedef HRESULT (WINAPI *pfn_IGetObj)(const void *, void **, DWORD *, DWORD, DWORD);
typedef HRESULT (WINAPI *pfn_INote)(DWORD, const FILETIME *);
typedef HRESULT (WINAPI *pfn_IGetTime)(const void *, FILETIME *);
typedef HRESULT (WINAPI *pfn_IEnum)(void **);
typedef HRESULT (WINAPI *pfn_IIsRun2)(DWORD, const void *);
typedef HRESULT (WINAPI *pfn_IGetObj2)(DWORD, const void *, void **, DWORD *, DWORD, DWORD);
typedef HRESULT (WINAPI *pfn_IGetObj3)(DWORD, DWORD, const void *, void **, DWORD *, DWORD, DWORD);
typedef HRESULT (WINAPI *pfn_IGetTime2)(DWORD, const void *, FILETIME *);
typedef HRESULT (WINAPI *pfn_IEnum2)(DWORD, void **);

static BOOL get_moniker_cmp(IMoniker *mk, IrotBlob512 *out)
{
    IROTData *rd = NULL;
    if (FAILED(IMoniker_QueryInterface(mk, &IID_IROTData, (void **)&rd)) || !rd) return FALSE;
    ULONG cb = 0;
    HRESULT hr = IROTData_GetComparisonData(rd, out->abData, sizeof(out->abData), &cb);
    IROTData_Release(rd);
    if (FAILED(hr)) return FALSE;
    out->ulCntData = cb;
    return TRUE;
}

static void test_cross_process_suite(const char *peer_exe, BOOL cross)
{
    char g_wo[40], g_ps[40], key[200], cmd[MAX_PATH * 2];
    guid_to_a(&CLSID_NhD2Worker, g_wo);
    guid_to_a(&CLSID_PSFactoryBuf, g_ps);
    snprintf(key, sizeof(key), "Software\\Classes\\CLSID\\%s\\LocalServer32", g_wo);
    snprintf(cmd, sizeof(cmd), "\"%s\" --worker", peer_exe);
    reg_set_view(KEY_WOW64_64KEY, key, cmd);
    reg_set_view(KEY_WOW64_32KEY, key, cmd);

    /* Ensure Ole32PSFactoryBuffer is registered for IOleWindow, IPersist, ITypeLib */
    const GUID *ps_iids[3] = { &IID_IOleWindow, &IID_IPersist, &IID_ITypeLib };
    for (int i = 0; i < 3; i++) {
        char gi[40];
        guid_to_a(ps_iids[i], gi);
        snprintf(key, sizeof(key), "Software\\Classes\\Interface\\%s\\ProxyStubClsid32", gi);
        reg_set_view(KEY_WOW64_64KEY, key, g_ps);
        reg_set_view(KEY_WOW64_32KEY, key, g_ps);
    }

    IDispatch *wd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NhD2Worker, NULL, CLSCTX_LOCAL_SERVER, &IID_IDispatch, (void **)&wd);
    CHECK(hr == S_OK && wd, "Worker CoCreateInstance (cross=%d hr=%#lx)", (int)cross, (unsigned long)hr);
    if (!wd) goto cleanup;

    LONG worker_bits = 0, worker_pid = 0;
    CHECK(disp_call_i4(wd, 1, &worker_bits) == S_OK, "Worker bits");
    CHECK(disp_call_i4(wd, 2, &worker_pid) == S_OK && worker_pid != (LONG)GetCurrentProcessId(),
          "Worker pid=%ld self=%lu", (long)worker_pid, (unsigned long)GetCurrentProcessId());
    if (cross) CHECK(worker_bits == (sizeof(void *) == 8 ? 32 : 64), "Cross-arch worker bits=%ld", (long)worker_bits);

    /* ---- NH-07 (P0): Ole32PSFactoryBuffer IOleWindow::GetWindow + IPersist + ITypeLib across 32<->64 ---- */
    {
        /* 1. Direct Ole32PSFactoryBuffer wire round-trip (Client Ole32ProxyBuffer <-> Worker Ole32StubBuffer) */
        IPSFactoryBuffer *psf = NULL;
        CHECK(CoGetClassObject(&CLSID_PSFactoryBuf, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf) == S_OK && psf,
              "NH-07 CoGetClassObject(CLSID_PSFactoryBuffer)");
        if (psf) {
            IRpcProxyBuffer *pb = NULL;
            IOleWindow *ow_ps = NULL;
            CHECK(IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IOleWindow, &pb, (void **)&ow_ps) == S_OK && pb && ow_ps,
                  "NH-07 CreateProxy(IID_IOleWindow)");
            if (pb && ow_ps) {
                BridgeChan bc;
                memset(&bc, 0, sizeof(bc));
                bc.ch.lpVtbl = &g_br_vtbl;
                bc.refs = 1;
                bc.worker = wd;
                bc.iid_idx = 0; /* IOleWindow */
                CHECK(IRpcProxyBuffer_Connect(pb, &bc.ch) == S_OK, "NH-07 Connect IOleWindow");

                /* Success positive HWND (was RPC_X_BAD_STUB_DATA on 64->32!) */
                CHECK(disp_call_i4_arg(wd, 10, 0) == S_OK, "NH-07 ps mode 0");
                HWND hw = NULL;
                hr = IOleWindow_GetWindow(ow_ps, &hw);
                CHECK(hr == S_OK && hw == (HWND)(intptr_t)0x12345678,
                      "NH-07 Ole32PSFactoryBuffer GetWindow ok (hr=%#lx hw=%p)", (unsigned long)hr, (void *)hw);

                /* Success sign-extended 32-bit HWND */
                CHECK(disp_call_i4_arg(wd, 10, 2) == S_OK, "NH-07 ps mode 2");
                hw = NULL;
                hr = IOleWindow_GetWindow(ow_ps, &hw);
                CHECK(hr == S_OK && hw == (HWND)(intptr_t)(int32_t)-42,
                      "NH-07 Ole32PSFactoryBuffer GetWindow sign-ext (hr=%#lx hw=%p)", (unsigned long)hr, (void *)hw);

                /* Error propagation (was silently turned into S_OK on 32->64!) */
                CHECK(disp_call_i4_arg(wd, 10, 1) == S_OK, "NH-07 ps mode 1");
                hw = (HWND)(intptr_t)0x1111;
                hr = IOleWindow_GetWindow(ow_ps, &hw);
                CHECK(hr == E_FAIL && hw == NULL,
                      "NH-07 Ole32PSFactoryBuffer GetWindow E_FAIL (hr=%#lx hw=%p)", (unsigned long)hr, (void *)hw);

                CHECK(IOleWindow_ContextSensitiveHelp(ow_ps, TRUE) == E_NOTIMPL, "NH-07 Ole32PSFactoryBuffer CSH connected");
                IRpcProxyBuffer_Disconnect(pb);
                IOleWindow_Release(ow_ps);
                IRpcProxyBuffer_Release(pb);
            }

            /* IPersist::GetClassID via Ole32PSFactoryBuffer across 32<->64 */
            pb = NULL;
            IPersist *per_ps = NULL;
            if (SUCCEEDED(IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_IPersist, &pb, (void **)&per_ps)) && pb && per_ps) {
                BridgeChan bc;
                memset(&bc, 0, sizeof(bc));
                bc.ch.lpVtbl = &g_br_vtbl; bc.refs = 1; bc.worker = wd; bc.iid_idx = 1;
                CHECK(IRpcProxyBuffer_Connect(pb, &bc.ch) == S_OK, "NH-07 Connect IPersist");
                CLSID cid = { 0 };
                CHECK(IPersist_GetClassID(per_ps, &cid) == S_OK && IsEqualCLSID(&cid, &CLSID_NhD2PersistId),
                      "NH-07 Ole32PSFactoryBuffer IPersist::GetClassID");
                IRpcProxyBuffer_Disconnect(pb);
                IPersist_Release(per_ps);
                IRpcProxyBuffer_Release(pb);
            }

            /* ITypeLib::GetTypeInfoCount wire reply from Worker Ole32StubBuffer across 32<->64 */
            {
                BridgeChan bc;
                memset(&bc, 0, sizeof(bc));
                bc.ch.lpVtbl = &g_br_vtbl; bc.refs = 1; bc.worker = wd; bc.iid_idx = 2;
                RPCOLEMESSAGE msg;
                memset(&msg, 0, sizeof(msg));
                ULONG st = 0;
                CHECK(br_sr(&bc.ch, &msg, &st) == S_OK && msg.cbBuffer == 8, "NH-07 Ole32StubBuffer ITypeLib reply len=%lu", (unsigned long)msg.cbBuffer);
                if (msg.cbBuffer == 8) {
                    DWORD cnt = 0; HRESULT mhr = E_FAIL;
                    memcpy(&cnt, bc.reply, 4);
                    memcpy(&mhr, bc.reply + 4, 4);
                    CHECK(cnt == 77u && mhr == S_OK, "NH-07 Ole32StubBuffer ITypeLib count=%lu mhr=%#lx", (unsigned long)cnt, (unsigned long)mhr);
                }
            }
            IPSFactoryBuffer_Release(psf);
        }

        /* 2. End-to-end ORPC IOleWindow + IPersist round-trip across 32<->64 */
        IOleWindow *ow = NULL;
        CHECK(IDispatch_QueryInterface(wd, &IID_IOleWindow, (void **)&ow) == S_OK && ow, "NH-07 ORPC QI IOleWindow");
        if (ow) {
            CHECK(disp_call_i4_arg(wd, 10, 0) == S_OK, "NH-07 orpc mode 0");
            HWND hw = NULL;
            hr = IOleWindow_GetWindow(ow, &hw);
            CHECK(hr == S_OK && hw == (HWND)(intptr_t)0x12345678, "NH-07 ORPC GetWindow ok (hr=%#lx hw=%p)", (unsigned long)hr, (void *)hw);
            CHECK(disp_call_i4_arg(wd, 10, 1) == S_OK, "NH-07 orpc mode 1");
            hw = (HWND)(intptr_t)0x1111;
            hr = IOleWindow_GetWindow(ow, &hw);
            CHECK(hr == E_FAIL && hw == NULL, "NH-07 ORPC GetWindow E_FAIL (hr=%#lx hw=%p)", (unsigned long)hr, (void *)hw);
            CHECK(IOleWindow_ContextSensitiveHelp(ow, TRUE) == S_OK, "NH-07 ORPC ContextSensitiveHelp");
            IOleWindow_Release(ow);
        }
        IPersist *per = NULL;
        CHECK(IDispatch_QueryInterface(wd, &IID_IPersist, (void **)&per) == S_OK && per, "NH-07 ORPC QI IPersist");
        if (per) {
            CLSID cid = { 0 };
            CHECK(IPersist_GetClassID(per, &cid) == S_OK && IsEqualCLSID(&cid, &CLSID_NhD2PersistId), "NH-07 ORPC IPersist::GetClassID");
            IPersist_Release(per);
        }
    }

    /* ---- NH-08: Cross-process + cross-apt REF_SENDER bounce-back leak ---- */
    {
        Nh08StaCtx c;
        memset(&c, 0, sizeof(c));
        c.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.destroy_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)wd, &c.worker_st) == S_OK, "NH-08 marshal wd");
        HANDLE th = CreateThread(NULL, 0, nh08_sta_thread, &c, 0, NULL);
        CHECK(WaitForSingleObject(c.ready_ev, 4000) == WAIT_OBJECT_0 && c.passed_to_worker, "NH-08 STA1 sent obj to worker");

        /* Bounce back into Process A's MTA TWICE (1st = fresh ProxyMgr, 2nd = existing ProxyMgr) */
        IUnknown *b1 = NULL, *b2 = NULL;
        for (int pass = 0; pass < 2; pass++) {
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(wd, 21, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_UNKNOWN && res.punkVal, "NH-08 bounce pass %d (hr=%#lx)", pass, (unsigned long)hr);
            if (pass == 0) { b1 = res.punkVal; res.punkVal = NULL; }
            else           { b2 = res.punkVal; res.punkVal = NULL; }
            VariantClear(&res);
        }
        if (b1) {
            IDispatch *bd = NULL;
            CHECK(IUnknown_QueryInterface(b1, &IID_IDispatch, (void **)&bd) == S_OK && bd, "NH-08 bounced QI IDispatch");
            if (bd) {
                LONG tid = 0;
                CHECK(disp_call_i4(bd, 1, &tid) == S_OK && (DWORD)tid == c.sta_tid,
                      "NH-08 bounced proxy ran on STA1 (%ld vs %lu)", (long)tid, (unsigned long)c.sta_tid);
                IDispatch_Release(bd);
            }
        }
        if (b1) IUnknown_Release(b1);
        if (b2) IUnknown_Release(b2);
        /* Tell worker B to drop its proxy — worker B stays ALIVE! */
        CHECK(disp_call_i4(wd, 22, NULL) == S_OK, "NH-08 worker drops proxy");
        /* Object in STA1 MUST destroy immediately while worker B is still alive! */
        CHECK(WaitForSingleObject(c.destroy_ev, 2500) == WAIT_OBJECT_0,
              "NH-08 STA1 object destroyed immediately while Process B alive (no REF_SENDER leak)");
        SetEvent(c.stop_ev);
        WaitForSingleObject(th, 4000);
        CloseHandle(th);
        CloseHandle(c.ready_ev);
        CloseHandle(c.stop_ev);
        CloseHandle(c.destroy_ev);
    }

    /* ---- NH-09: Concurrent ProxyMgr publish race (stale NORMAL vs valid NORMAL & TABLESTRONG) ---- */
    if (!cross) {
        char tmpdir[MAX_PATH], pfx[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(pfx, sizeof(pfx), "%snh09_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        CHECK(disp_call_bstr_i4(wd, 30, pfx, NULL) == S_OK, "NH-09 worker exported 4 streams (3 NORMAL + 1 TABLESTRONG)");

        char p[4][MAX_PATH + 48];
        for (int i = 0; i < 4; i++) snprintf(p[i], sizeof(p[i]), "%s_%d.bin", pfx, i);

        /* Phase A: Race 4 threads on the 2 fresh NORMAL streams (p[0],p[1]) + 2 duplicate NORMAL + 2 TABLESTRONG (p[3]):
         * Pre-consume p[0], p[1], p[2] in a 6-thread race? Better:
         * First consume p[0] so 2 unclaimed NORMAL refs remain (p[1], p[2]), while p[3] is TABLESTRONG (isolated in TABLE_BUCKET!). */
        {
            IStream *st0 = read_file_to_stream(p[0]);
            IDispatch *d0 = NULL;
            CHECK(st0 && CoUnmarshalInterface(st0, &IID_IDispatch, (void **)&d0) == S_OK && d0, "NH-09 consume stream 0");
            if (st0) IStream_Release(st0);
            if (d0) IDispatch_Release(d0);
        }

        /* Race 6 MTA threads on empty proxies map: 4 racing on NORMAL (only 2 unclaimed refs exist!) + 2 on TABLESTRONG */
        HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        Nh09RaceArg args[6] = {
            { go_ev, p[0], 0, E_FAIL, 0 },
            { go_ev, p[0], 0, E_FAIL, 0 },
            { go_ev, p[1], 0, E_FAIL, 0 },
            { go_ev, p[2], 0, E_FAIL, 0 },
            { go_ev, p[3], 1, E_FAIL, 0 },
            { go_ev, p[3], 1, E_FAIL, 0 },
        };
        HANDLE ths[6];
        for (int i = 0; i < 6; i++) ths[i] = CreateThread(NULL, 0, nh09_race_thread, &args[i], 0, NULL);
        Sleep(20);
        SetEvent(go_ev);
        WaitForMultipleObjects(6, ths, TRUE, 4000);
        for (int i = 0; i < 6; i++) CloseHandle(ths[i]);
        CloseHandle(go_ev);

        /* Exactly 2 of the 4 NORMAL threads must succeed and 2 must fail CO_E_OBJNOTCONNECTED; BOTH TABLESTRONG must succeed! */
        int norm_ok = 0, norm_stale = 0;
        for (int i = 0; i < 4; i++) {
            if (args[i].hr == S_OK && args[i].call_ok == 1) norm_ok++;
            else if (args[i].hr == CO_E_OBJNOTCONNECTED) norm_stale++;
        }
        CHECK(norm_ok == 2 && norm_stale == 2, "NH-09 NORMAL race: ok=%d stale=%d (want 2/2)", norm_ok, norm_stale);
        CHECK(args[4].hr == S_OK && args[4].call_ok == 1, "NH-09 TABLESTRONG thread 4 (hr=%#lx)", (unsigned long)args[4].hr);
        CHECK(args[5].hr == S_OK && args[5].call_ok == 1, "NH-09 TABLESTRONG thread 5 (hr=%#lx)", (unsigned long)args[5].hr);

        /* Phase B: Now bucket 0 is 0 while TABLESTRONG (TABLE_BUCKET) is STILL live!
         * Unmarshaling stale p[0] MUST fail CO_E_OBJNOTCONNECTED and MUST NOT steal TABLESTRONG's ref! */
        {
            IStream *st_stale = read_file_to_stream(p[0]);
            IDispatch *d_stale = NULL;
            HRESULT shr = st_stale ? CoUnmarshalInterface(st_stale, &IID_IDispatch, (void **)&d_stale) : E_FAIL;
            if (st_stale) IStream_Release(st_stale);
            if (d_stale) IDispatch_Release(d_stale);
            CHECK(shr == CO_E_OBJNOTCONNECTED, "NH-09 stale NORMAL does not steal TABLESTRONG (hr=%#lx)", (unsigned long)shr);

            IStream *st_ts = read_file_to_stream(p[3]);
            IDispatch *d_ts = NULL;
            CHECK(st_ts && CoUnmarshalInterface(st_ts, &IID_IDispatch, (void **)&d_ts) == S_OK && d_ts, "NH-09 TABLESTRONG still alive");
            if (st_ts) IStream_Release(st_ts);
            if (d_ts) IDispatch_Release(d_ts);
        }

        /* Release TABLESTRONG stream p[3] and verify server refcount reaches 0 cleanly */
        {
            IStream *st3 = read_file_to_stream(p[3]);
            if (st3) { CoReleaseMarshalData(st3); IStream_Release(st3); }
        }
        LONG dest = 0;
        for (int t = 0; t < 40 && !dest; t++) {
            disp_call_i4(wd, 31, &dest);
            if (!dest) Sleep(15);
        }
        CHECK(dest == 1, "NH-09 server object refcount reached 0 cleanly");
        for (int i = 0; i < 4; i++) DeleteFileA(p[i]);
    }

    /* ---- NH-10: Cross-process re-marshal of InprocProxyManager preserves src_apt & TABLEWEAK ---- */
    {
        Nh10StaCtx c;
        memset(&c, 0, sizeof(c));
        c.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        c.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, nh10_sta_thread, &c, 0, NULL);
        CHECK(WaitForSingleObject(c.ready_ev, 4000) == WAIT_OBJECT_0, "NH-10 STA1 ready");

        IDispatch *inproc_px = NULL, *weak_px = NULL;
        CHECK(CoGetInterfaceAndReleaseStream(c.inproc_st, &IID_IDispatch, (void **)&inproc_px) == S_OK && inproc_px, "NH-10 MTA unmarshal strong");
        CHECK(CoGetInterfaceAndReleaseStream(c.weak_inproc_st, &IID_IDispatch, (void **)&weak_px) == S_OK && weak_px, "NH-10 MTA unmarshal weak");

        /* Re-marshal weak_px cross-process with MSHLFLAGS_TABLEWEAK: must NOT call strong IExternalConnection::AddConnection */
        if (weak_px) {
            LONG before_strong = c.weak_obj->ext_strong;
            IStream *wst = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &wst) == S_OK, "NH-10 weak stream");
            CHECK(CoMarshalInterface(wst, &IID_IDispatch, (IUnknown *)weak_px, MSHCTX_LOCAL, NULL, MSHLFLAGS_TABLEWEAK) == S_OK,
                  "NH-10 TABLEWEAK re-marshal");
            CHECK(c.weak_obj->ext_strong == before_strong, "NH-10 TABLEWEAK did not add strong extconn (%ld vs %ld)",
                  (long)c.weak_obj->ext_strong, (long)before_strong);
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(wst, z, STREAM_SEEK_SET, NULL);
            CoReleaseMarshalData(wst);
            IStream_Release(wst);
            IDispatch_Release(weak_px);
        }

        /* Re-marshal inproc_px cross-process (MSHCTX_LOCAL, NORMAL) from MTA and send to Process B */
        char tmpdir[MAX_PATH], path10[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(path10, sizeof(path10), "%snh10_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        if (inproc_px) {
            IStream *st10 = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st10) == S_OK, "NH-10 stream");
            CHECK(CoMarshalInterface(st10, &IID_IDispatch, (IUnknown *)inproc_px, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL) == S_OK,
                  "NH-10 MTA re-marshal MSHCTX_LOCAL");
            CHECK(write_stream_to_file(st10, path10), "NH-10 write file");
            IStream_Release(st10);

            LONG call_tid = 0;
            hr = disp_call_bstr_i4(wd, 40, path10, &call_tid);
            CHECK(hr == S_OK && (DWORD)call_tid == c.sta_tid,
                  "NH-10 Process B call executed on STA1 TID (%ld vs %lu hr=%#lx)",
                  (long)call_tid, (unsigned long)c.sta_tid, (unsigned long)hr);

            /* Shut down STA1 -> Process B's proxy MUST disconnect! */
            SetEvent(c.stop_ev);
            WaitForSingleObject(th, 4000);
            CloseHandle(th);

            LONG disc_hr = 0;
            CHECK(disp_call_i4(wd, 41, &disc_hr) == S_OK && FAILED((HRESULT)disc_hr),
                  "NH-10 STA1 CoUninitialize disconnected Process B proxy (hr=%#lx)", (unsigned long)(HRESULT)disc_hr);
            IDispatch_Release(inproc_px);
            DeleteFileA(path10);
        } else {
            SetEvent(c.stop_ev);
            WaitForSingleObject(th, 4000);
            CloseHandle(th);
        }
        CloseHandle(c.ready_ev);
        CloseHandle(c.stop_ev);
    }

    /* ---- NH-16 & NH-17: Cross-process ROT metadata/enum + Unified combase!InternalIrot* and *2/3 ---- */
    {
        HMODULE cb = LoadLibraryW(L"combase.dll");
        pfn_IReg pReg = (pfn_IReg)(void *)GetProcAddress(cb, "InternalIrotRegister");
        pfn_IRev pRev = (pfn_IRev)(void *)GetProcAddress(cb, "InternalIrotRevoke");
        pfn_IIsRun pRun = (pfn_IIsRun)(void *)GetProcAddress(cb, "InternalIrotIsRunning");
        pfn_IGetObj pGet = (pfn_IGetObj)(void *)GetProcAddress(cb, "InternalIrotGetObject");
        pfn_INote pNote = (pfn_INote)(void *)GetProcAddress(cb, "InternalIrotNoteChangeTime");
        pfn_IGetTime pTime = (pfn_IGetTime)(void *)GetProcAddress(cb, "InternalIrotGetTimeOfLastChange");
        pfn_IEnum pEnum = (pfn_IEnum)(void *)GetProcAddress(cb, "InternalIrotEnumRunning");
        pfn_IIsRun2 pRun2 = (pfn_IIsRun2)(void *)GetProcAddress(cb, "InternalIrotIsRunning2");
        pfn_IGetObj2 pGet2 = (pfn_IGetObj2)(void *)GetProcAddress(cb, "InternalIrotGetObject2");
        pfn_IGetObj3 pGet3 = (pfn_IGetObj3)(void *)GetProcAddress(cb, "InternalIrotGetObject3");
        pfn_IGetTime2 pTime2 = (pfn_IGetTime2)(void *)GetProcAddress(cb, "InternalIrotGetTimeOfLastChange2");
        pfn_IEnum2 pEnum2 = (pfn_IEnum2)(void *)GetProcAddress(cb, "InternalIrotEnumRunning2");
        CHECK(pReg && pRev && pRun && pGet && pNote && pTime && pEnum && pRun2 && pGet2 && pGet3 && pTime2 && pEnum2,
              "NH-17 InternalIrot* exports");

        char item_a[64];
        snprintf(item_a, sizeof(item_a), "nh16_xproc_%lu", (unsigned long)GetCurrentProcessId());
        WCHAR item_w[64];
        MultiByteToWideChar(CP_ACP, 0, item_a, -1, item_w, 64);

        CHECK(disp_call_bstr_i4(wd, 50, item_a, NULL) == S_OK, "NH-16 worker ROT Register");

        IRunningObjectTable *rot = NULL;
        IMoniker *mk = NULL;
        CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot, "NH-16 GetROT");
        CHECK(CreateItemMoniker(L"!", item_w, &mk) == S_OK && mk, "NH-16 CreateItemMoniker");
        CHECK(IRunningObjectTable_IsRunning(rot, mk) == S_OK, "NH-16 xproc IsRunning");

        FILETIME ft = { 0, 0 };
        CHECK(IRunningObjectTable_GetTimeOfLastChange(rot, mk, &ft) == S_OK && ft.dwLowDateTime == 1111u && ft.dwHighDateTime == 2222u,
              "NH-16 xproc GetTimeOfLastChange ft1 (%lu,%lu)", (unsigned long)ft.dwLowDateTime, (unsigned long)ft.dwHighDateTime);

        CHECK(disp_call_i4(wd, 51, NULL) == S_OK, "NH-16 worker NoteChangeTime ft2");
        CHECK(IRunningObjectTable_GetTimeOfLastChange(rot, mk, &ft) == S_OK && ft.dwLowDateTime == 5555u && ft.dwHighDateTime == 6666u,
              "NH-16 xproc GetTimeOfLastChange ft2 (%lu,%lu)", (unsigned long)ft.dwLowDateTime, (unsigned long)ft.dwHighDateTime);

        /* NH-16: EnumRunning sees remote process's moniker */
        IEnumMoniker *em = NULL;
        int saw_remote = 0;
        CHECK(IRunningObjectTable_EnumRunning(rot, &em) == S_OK && em, "NH-16 EnumRunning");
        if (em) {
            IMoniker *cur = NULL;
            while (IEnumMoniker_Next(em, 1, &cur, NULL) == S_OK && cur) {
                if (IMoniker_IsEqual(cur, mk) == S_OK) saw_remote = 1;
                IMoniker_Release(cur);
            }
            IEnumMoniker_Release(em);
        }
        CHECK(saw_remote == 1, "NH-16 EnumRunning includes remote process moniker");

        /* NH-17: InternalIrot*2/3 with remote worker_pid sees worker's ROT entry! */
        IrotBlob512 cmp = { 0 };
        CHECK(get_moniker_cmp(mk, &cmp), "NH-17 get comparison data");
        CHECK(pRun(&cmp) == S_OK, "NH-17 InternalIrotIsRunning sees xproc ROT entry");
        CHECK(pRun2((DWORD)worker_pid, &cmp) == S_OK, "NH-17 InternalIrotIsRunning2(worker_pid)");
        CHECK(pRun2(GetCurrentProcessId(), &cmp) == S_FALSE, "NH-17 InternalIrotIsRunning2(self_pid) == S_FALSE for remote entry");
        FILETIME ft_ir = { 0, 0 };
        CHECK(pTime2((DWORD)worker_pid, &cmp, &ft_ir) == S_OK && ft_ir.dwLowDateTime == 5555u && ft_ir.dwHighDateTime == 6666u,
              "NH-17 InternalIrotGetTimeOfLastChange2(worker_pid)");
        IrotBlob *obj_blob = NULL;
        DWORD got_ck = 0;
        CHECK(pGet2((DWORD)worker_pid, &cmp, (void **)&obj_blob, &got_ck, 0, 0) == S_OK && obj_blob && obj_blob->ulCntData > 0,
              "NH-17 InternalIrotGetObject2(worker_pid)");
        if (obj_blob) {
            IStream *ms = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &ms);
            ULONG wr = 0;
            IStream_Write(ms, obj_blob->abData, obj_blob->ulCntData, &wr);
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(ms, z, STREAM_SEEK_SET, NULL);
            IDispatch *rd = NULL;
            CHECK(CoUnmarshalInterface(ms, &IID_IDispatch, (void **)&rd) == S_OK && rd, "NH-17 unmarshal InternalIrotGetObject2 OBJREF");
            if (rd) {
                LONG rpid = 0;
                CHECK(disp_call_i4(rd, 2, &rpid) == S_OK && rpid == worker_pid, "NH-17 invoke unmarshaled xproc obj");
                IDispatch_Release(rd);
            }
            IStream_Release(ms);
            CoTaskMemFree(obj_blob);
        }
        IrotList *ilst = NULL;
        CHECK(pEnum2(0, (void **)&ilst) == S_OK && ilst && ilst->size >= 1, "NH-17 InternalIrotEnumRunning2");
        if (ilst) {
            for (ULONG i = 0; i < ilst->size; i++) CoTaskMemFree(ilst->interfaces[i]);
            CoTaskMemFree(ilst);
        }

        /* Worker revokes -> gone from both ROT and InternalIrot */
        CHECK(disp_call_i4(wd, 52, NULL) == S_OK, "NH-16 worker ROT Revoke");
        CHECK(IRunningObjectTable_IsRunning(rot, mk) == S_FALSE, "NH-16 gone after revoke");
        CHECK(pRun2((DWORD)worker_pid, &cmp) == S_FALSE, "NH-17 InternalIrotIsRunning2 gone after revoke");
        IMoniker_Release(mk);

        /* NH-17 in-process cross-API unification: ROT::Register -> InternalIrot*, and InternalIrotRegister -> ROT */
        if (!cross) {
            TrackedDisp *loc = td_create(NULL, NULL);
            IMoniker *lmk = NULL;
            CreateItemMoniker(L"!", L"nh17_local_rot", &lmk);
            DWORD lck = 0;
            CHECK(IRunningObjectTable_Register(rot, 0, (IUnknown *)&loc->disp, lmk, &lck) == S_OK, "NH-17 local ROT::Register");
            IrotBlob512 lcmp = { 0 };
            get_moniker_cmp(lmk, &lcmp);
            CHECK(pRun(&lcmp) == S_OK, "NH-17 InternalIrotIsRunning sees local ROT::Register");
            FILETIME ft3 = { 7777u, 8888u }, ft3_out = { 0, 0 };
            CHECK(pNote(lck, &ft3) == S_OK, "NH-17 InternalIrotNoteChangeTime updates local ROT::Register");
            CHECK(IRunningObjectTable_GetTimeOfLastChange(rot, lmk, &ft3_out) == S_OK &&
                  ft3_out.dwLowDateTime == 7777u && ft3_out.dwHighDateTime == 8888u,
                  "NH-17 ROT::GetTimeOfLastChange sees InternalIrotNoteChangeTime");
            /* Review #4: InternalIrotRevoke on ROT::Register entry returns valid non-empty OBJREF & moniker bytes */
            IrotBlob *rev_o = NULL, *rev_m = NULL;
            CHECK(pRev(lck, NULL, (void **)&rev_o, (void **)&rev_m) == S_OK && rev_o && rev_o->ulCntData > 0 && rev_m && rev_m->ulCntData > 0,
                  "Rev#4 InternalIrotRevoke on ROT::Register entry returned obj/mk bytes");
            if (rev_o) CoTaskMemFree(rev_o);
            if (rev_m) CoTaskMemFree(rev_m);
            CHECK(pRun(&lcmp) == S_FALSE, "NH-17 InternalIrotIsRunning S_FALSE after InternalIrotRevoke");

            /* Reverse direction: InternalIrotRegister -> ROT::IsRunning/GetObject/GetTimeOfLastChange/EnumRunning */
            IMoniker *rmk = NULL;
            CreateItemMoniker(L"!", L"nh17_from_irot", &rmk);
            IrotBlob512 rcmp = { 0 };
            get_moniker_cmp(rmk, &rcmp);
            IStream *so = NULL, *sm2 = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &so);
            CreateStreamOnHGlobal(NULL, TRUE, &sm2);
            CoMarshalInterface(so, &IID_IUnknown, (IUnknown *)&loc->disp, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
            CoMarshalInterface(sm2, &IID_IMoniker, (IUnknown *)rmk, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
            LARGE_INTEGER z = { { 0, 0 } };
            ULARGE_INTEGER sz_o = { { 0, 0 } }, sz_m = { { 0, 0 } };
            IStream_Seek(so, z, STREAM_SEEK_END, &sz_o); IStream_Seek(so, z, STREAM_SEEK_SET, NULL);
            IStream_Seek(sm2, z, STREAM_SEEK_END, &sz_m); IStream_Seek(sm2, z, STREAM_SEEK_SET, NULL);
            IrotBlob *ob = (IrotBlob *)calloc(1, sizeof(ULONG) + sz_o.LowPart);
            IrotBlob *mb = (IrotBlob *)calloc(1, sizeof(ULONG) + sz_m.LowPart);
            ULONG rd = 0;
            ob->ulCntData = sz_o.LowPart; IStream_Read(so, ob->abData, sz_o.LowPart, &rd);
            mb->ulCntData = sz_m.LowPart; IStream_Read(sm2, mb->abData, sz_m.LowPart, &rd);

            DWORD ick = 0; void *ictx = NULL;
            FILETIME ft4 = { 9001u, 9002u }, ft4_out = { 0, 0 };
            CHECK(pReg(&rcmp, ob, mb, &ft4, 0, &ick, &ictx) == S_OK && ick != 0, "NH-17 InternalIrotRegister");
            CHECK(IRunningObjectTable_IsRunning(rot, rmk) == S_OK, "NH-17 ROT::IsRunning sees InternalIrotRegister");
            CHECK(IRunningObjectTable_GetTimeOfLastChange(rot, rmk, &ft4_out) == S_OK &&
                  ft4_out.dwLowDateTime == 9001u && ft4_out.dwHighDateTime == 9002u,
                  "NH-17 ROT::GetTimeOfLastChange sees InternalIrotRegister");
            IUnknown *got_u = NULL;
            CHECK(IRunningObjectTable_GetObject(rot, rmk, &got_u) == S_OK && got_u, "NH-17 ROT::GetObject unmarshals InternalIrotRegister");
            if (got_u) IUnknown_Release(got_u);
            CHECK(pRev(ick, &ictx, NULL, NULL) == S_OK, "NH-17 InternalIrotRevoke");
            CHECK(IRunningObjectTable_IsRunning(rot, rmk) == S_FALSE, "NH-17 ROT::IsRunning S_FALSE after InternalIrotRevoke");

            IStream_Seek(so, z, STREAM_SEEK_SET, NULL); CoReleaseMarshalData(so); IStream_Release(so);
            IStream_Seek(sm2, z, STREAM_SEEK_SET, NULL); CoReleaseMarshalData(sm2); IStream_Release(sm2);
            free(ob); free(mb);
            IMoniker_Release(rmk);
            IMoniker_Release(lmk);
            IDispatch_Release(&loc->disp);
        }
        IRunningObjectTable_Release(rot);
    }

    /* Shut down worker cleanly */
    disp_call_i4(wd, 99, NULL);
    IDispatch_Release(wd);

cleanup:
    reg_del_guid("Software\\Classes\\CLSID", &CLSID_NhD2Worker);
    for (int i = 0; i < 3; i++) reg_del_guid("Software\\Classes\\Interface", ps_iids[i]);
}

/* ================================================================== NH-18: CLSCTX_ACTIVATE_32/64_BIT_SERVER */
static void test_nh18_arch_activation(const char *exe32, const char *exe64)
{
    char g[40], key[200], cmd32[MAX_PATH * 2], cmd64[MAX_PATH * 2];
    guid_to_a(&CLSID_NhD2Arch18, g);
    snprintf(key, sizeof(key), "Software\\Classes\\CLSID\\%s\\LocalServer32", g);
    snprintf(cmd32, sizeof(cmd32), "\"%s\" --arch18", exe32);
    snprintf(cmd64, sizeof(cmd64), "\"%s\" --arch18", exe64);
    reg_set_view(KEY_WOW64_32KEY, key, cmd32);
    reg_set_view(KEY_WOW64_64KEY, key, cmd64);

    IDispatch *d32 = NULL, *d64 = NULL, *d32b = NULL, *d64b = NULL;
    HRESULT hr32 = CoCreateInstance(&CLSID_NhD2Arch18, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_ACTIVATE_32_BIT_SERVER,
                                    &IID_IDispatch, (void **)&d32);
    CHECK(hr32 == S_OK && d32, "NH-18 activate 32-bit server (hr=%#lx)", (unsigned long)hr32);
    LONG b32 = 0, p32 = 0;
    if (d32) {
        CHECK(disp_call_i4(d32, 1, &b32) == S_OK && b32 == 32, "NH-18 first server bits=%ld (want 32)", (long)b32);
        CHECK(disp_call_i4(d32, 2, &p32) == S_OK && p32 > 0, "NH-18 first server pid=%ld", (long)p32);
    }

    /* While 32-bit server is ALREADY running & published, request 64-bit server! */
    HRESULT hr64 = CoCreateInstance(&CLSID_NhD2Arch18, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_ACTIVATE_64_BIT_SERVER,
                                    &IID_IDispatch, (void **)&d64);
    CHECK(hr64 == S_OK && d64, "NH-18 activate 64-bit server while 32-bit running (hr=%#lx)", (unsigned long)hr64);
    LONG b64 = 0, p64 = 0;
    if (d64) {
        CHECK(disp_call_i4(d64, 1, &b64) == S_OK && b64 == 64, "NH-18 second server bits=%ld (want 64)", (long)b64);
        CHECK(disp_call_i4(d64, 2, &p64) == S_OK && p64 > 0 && p64 != p32, "NH-18 distinct 64-bit pid (%ld vs %ld)", (long)p64, (long)p32);
    }

    /* While BOTH servers are running, verify ask_running picks the exact matching bitness for each flag */
    if (SUCCEEDED(CoCreateInstance(&CLSID_NhD2Arch18, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_ACTIVATE_32_BIT_SERVER,
                                   &IID_IDispatch, (void **)&d32b)) && d32b) {
        LONG p = 0;
        CHECK(disp_call_i4(d32b, 2, &p) == S_OK && p == p32, "NH-18 re-activate 32-bit bound to pid32 (%ld vs %ld)", (long)p, (long)p32);
        IDispatch_Release(d32b);
    }
    if (SUCCEEDED(CoCreateInstance(&CLSID_NhD2Arch18, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_ACTIVATE_64_BIT_SERVER,
                                   &IID_IDispatch, (void **)&d64b)) && d64b) {
        LONG p = 0;
        CHECK(disp_call_i4(d64b, 2, &p) == S_OK && p == p64, "NH-18 re-activate 64-bit bound to pid64 (%ld vs %ld)", (long)p, (long)p64);
        IDispatch_Release(d64b);
    }

    if (d32) { disp_call_i4(d32, 99, NULL); IDispatch_Release(d32); }
    if (d64) { disp_call_i4(d64, 99, NULL); IDispatch_Release(d64); }
    reg_del_guid("Software\\Classes\\CLSID", &CLSID_NhD2Arch18);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--worker") == 0) return run_worker_server(&CLSID_NhD2Worker);
        if (strcmp(argv[i], "--arch18") == 0) return run_worker_server(&CLSID_NhD2Arch18);
    }
    BOOL cross = (argc > 1 && strcmp(argv[1], "--cross") == 0);

    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx(MTA)");

    char self_exe[MAX_PATH], dir[MAX_PATH], other_exe[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self_exe, MAX_PATH);
    strcpy(dir, self_exe);
    char *sl = strrchr(dir, '\\');
    if (sl) *sl = 0;
    BOOL is64 = (sizeof(void *) == 8);
    snprintf(other_exe, sizeof(other_exe), "%s\\..\\..\\%s\\tests\\test_nh_d2_com_1440.exe", dir, is64 ? "build32" : "build");
    BOOL have_other = (GetFileAttributesA(other_exe) != INVALID_FILE_ATTRIBUTES);

    if (!cross) {
        test_nh11_class_object();
        test_rev1_no_double_strong_release();
        test_nh12_rot_apt();
        test_rev2_irot_seh_unwind();
        test_nh13_composite_release();
        test_nh14_nh15_usrmarshal();
        test_nh19_storage_ilockbytes();
        test_cross_process_suite(self_exe, FALSE);
        if (have_other)
            test_nh18_arch_activation(is64 ? other_exe : self_exe, is64 ? self_exe : other_exe);
    } else {
        CHECK(have_other, "other-arch test_nh_d2_com_1440.exe must exist for --cross");
        if (have_other) {
            test_cross_process_suite(other_exe, TRUE);
            test_nh18_arch_activation(is64 ? other_exe : self_exe, is64 ? self_exe : other_exe);
        }
    }

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_NH_D2_COM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_NH_D2_COM_1440 OK\n");
    return 0;
}
