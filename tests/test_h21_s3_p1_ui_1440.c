/* Bug Hunt 21 Slice 3 P1 UI Unwind, O(N^2), TOCTOU & Shell regression tests (wave 1440). */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <dde.h>
#include <ddeml.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define H21_SEH_CODE 0xE0001440u

/* Dual-arch SEH helper without compiler __try/__except (matches callback_exceptions_1440.c) */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int h21_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h21_seh_land[];
__asm__(
    ".text\n.globl h21_seh_call\n.def h21_seh_call; .scl 2; .type 32; .endef\n.seh_proc h21_seh_call\nh21_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h21_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h21_seh_land\nh21_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h21_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != H21_SEH_CODE) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, h21_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h21_frame { struct h21_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl h21_seh_handler(
    EXCEPTION_RECORD *r, struct h21_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (r->ExceptionCode != H21_SEH_CODE) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h21_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h21_frame f;
    f.prev = (struct h21_frame *)__readfsdword(0);
    f.handler = h21_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ============================================================================
 * Sec 9: richedit.cpp — ts_TxSetText ENM_CHANGE restore & EM_REPLACESEL SEH
 * ============================================================================ */
#ifdef __x86_64__
#define RE_TC WINAPI
#else
#define RE_TC __thiscall
#endif

typedef struct H21TextHost H21TextHost;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H21TextHost *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H21TextHost *);
    ULONG (WINAPI *Release)(H21TextHost *);
    HDC (RE_TC *TxGetDC)(H21TextHost *);
    INT (RE_TC *TxReleaseDC)(H21TextHost *, HDC);
    BOOL (RE_TC *TxShowScrollBar)(H21TextHost *, INT, BOOL);
    BOOL (RE_TC *TxEnableScrollBar)(H21TextHost *, INT, INT);
    BOOL (RE_TC *TxSetScrollRange)(H21TextHost *, INT, LONG, INT, BOOL);
    BOOL (RE_TC *TxSetScrollPos)(H21TextHost *, INT, INT, BOOL);
    void (RE_TC *TxInvalidateRect)(H21TextHost *, LPCRECT, BOOL);
    void (RE_TC *TxViewChange)(H21TextHost *, BOOL);
    BOOL (RE_TC *TxCreateCaret)(H21TextHost *, HBITMAP, INT, INT);
    BOOL (RE_TC *TxShowCaret)(H21TextHost *, BOOL);
    BOOL (RE_TC *TxSetCaretPos)(H21TextHost *, INT, INT);
    BOOL (RE_TC *TxSetTimer)(H21TextHost *, UINT, UINT);
    void (RE_TC *TxKillTimer)(H21TextHost *, UINT);
    void (RE_TC *TxScrollWindowEx)(H21TextHost *, INT, INT, LPCRECT, LPCRECT, HRGN, LPRECT, UINT);
    void (RE_TC *TxSetCapture)(H21TextHost *, BOOL);
    void (RE_TC *TxSetFocus)(H21TextHost *);
    void (RE_TC *TxSetCursor)(H21TextHost *, HCURSOR, BOOL);
    BOOL (RE_TC *TxScreenToClient)(H21TextHost *, LPPOINT);
    BOOL (RE_TC *TxClientToScreen)(H21TextHost *, LPPOINT);
    HRESULT (RE_TC *TxActivate)(H21TextHost *, LONG *);
    HRESULT (RE_TC *TxDeactivate)(H21TextHost *, LONG);
    HRESULT (RE_TC *TxGetClientRect)(H21TextHost *, LPRECT);
    HRESULT (RE_TC *TxGetViewInset)(H21TextHost *, LPRECT);
    HRESULT (RE_TC *TxGetCharFormat)(H21TextHost *, const void **);
    HRESULT (RE_TC *TxGetParaFormat)(H21TextHost *, const void **);
    COLORREF (RE_TC *TxGetSysColor)(H21TextHost *, int);
    HRESULT (RE_TC *TxGetBackStyle)(H21TextHost *, DWORD *);
    HRESULT (RE_TC *TxGetMaxLength)(H21TextHost *, DWORD *);
    HRESULT (RE_TC *TxGetScrollBars)(H21TextHost *, DWORD *);
    HRESULT (RE_TC *TxGetPasswordChar)(H21TextHost *, WCHAR *);
    HRESULT (RE_TC *TxGetAcceleratorPos)(H21TextHost *, LONG *);
    HRESULT (RE_TC *TxGetExtent)(H21TextHost *, SIZEL *);
    HRESULT (RE_TC *OnTxCharFormatChange)(H21TextHost *, const void *);
    HRESULT (RE_TC *OnTxParaFormatChange)(H21TextHost *, const void *);
    HRESULT (RE_TC *TxGetPropertyBits)(H21TextHost *, DWORD, DWORD *);
    HRESULT (RE_TC *TxNotify)(H21TextHost *, DWORD, void *);
    void *(RE_TC *TxImmGetContext)(H21TextHost *);
    void (RE_TC *TxImmReleaseContext)(H21TextHost *, void *);
    HRESULT (RE_TC *TxGetSelectionBarWidth)(H21TextHost *, LONG *);
} H21TextHostVtbl;

struct H21TextHost {
    const H21TextHostVtbl *lpVtbl;
    LONG refs;
    int throw_on_notify;
    int throw_on_view;
    int notify_count;
    RECT rc;
};

static HRESULT WINAPI th_qi(H21TextHost *s, const IID *iid, void **out) { (void)iid; *out = s; s->refs++; return S_OK; }
static ULONG WINAPI th_addref(H21TextHost *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI th_rel(H21TextHost *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HDC RE_TC th_dc(H21TextHost *s) { (void)s; return NULL; }
static INT RE_TC th_reldc(H21TextHost *s, HDC dc) { (void)s; (void)dc; return 1; }
static BOOL RE_TC th_ssb(H21TextHost *s, INT a, BOOL b) { (void)s; (void)a; (void)b; return TRUE; }
static BOOL RE_TC th_esb(H21TextHost *s, INT a, INT b) { (void)s; (void)a; (void)b; return TRUE; }
static BOOL RE_TC th_ssr(H21TextHost *s, INT a, LONG b, INT c, BOOL d) { (void)s; (void)a; (void)b; (void)c; (void)d; return TRUE; }
static BOOL RE_TC th_ssp(H21TextHost *s, INT a, INT b, BOOL c) { (void)s; (void)a; (void)b; (void)c; return TRUE; }
static void RE_TC th_inv(H21TextHost *s, LPCRECT r, BOOL b) { (void)s; (void)r; (void)b; }
static void RE_TC th_vc(H21TextHost *s, BOOL b) { (void)b; if (s->throw_on_view) RaiseException(H21_SEH_CODE, 0, 0, NULL); }
static BOOL RE_TC th_cc(H21TextHost *s, HBITMAP h, INT a, INT b) { (void)s; (void)h; (void)a; (void)b; return TRUE; }
static BOOL RE_TC th_sc(H21TextHost *s, BOOL b) { (void)s; (void)b; return TRUE; }
static BOOL RE_TC th_scp(H21TextHost *s, INT a, INT b) { (void)s; (void)a; (void)b; return TRUE; }
static BOOL RE_TC th_st(H21TextHost *s, UINT a, UINT b) { (void)s; (void)a; (void)b; return TRUE; }
static void RE_TC th_kt(H21TextHost *s, UINT a) { (void)s; (void)a; }
static void RE_TC th_sw(H21TextHost *s, INT a, INT b, LPCRECT c, LPCRECT d, HRGN e, LPRECT f, UINT g) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; }
static void RE_TC th_cap(H21TextHost *s, BOOL b) { (void)s; (void)b; }
static void RE_TC th_foc(H21TextHost *s) { (void)s; }
static void RE_TC th_cur(H21TextHost *s, HCURSOR h, BOOL b) { (void)s; (void)h; (void)b; }
static BOOL RE_TC th_s2c(H21TextHost *s, LPPOINT p) { (void)s; (void)p; return TRUE; }
static BOOL RE_TC th_c2s(H21TextHost *s, LPPOINT p) { (void)s; (void)p; return TRUE; }
static HRESULT RE_TC th_act(H21TextHost *s, LONG *l) { (void)s; (void)l; return S_OK; }
static HRESULT RE_TC th_deact(H21TextHost *s, LONG l) { (void)s; (void)l; return S_OK; }
static HRESULT RE_TC th_gcr(H21TextHost *s, LPRECT r) { *r = s->rc; return S_OK; }
static HRESULT RE_TC th_gvi(H21TextHost *s, LPRECT r) { memset(r, 0, sizeof *r); return S_OK; }
static HRESULT RE_TC th_gcf(H21TextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT RE_TC th_gpf(H21TextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF RE_TC th_gsc(H21TextHost *s, int i) { (void)s; (void)i; return 0; }
static HRESULT RE_TC th_gbs(H21TextHost *s, DWORD *d) { (void)s; *d = 0; return S_OK; }
static HRESULT RE_TC th_gml(H21TextHost *s, DWORD *d) { (void)s; *d = 0x7FFFFFFEu; return S_OK; }
static HRESULT RE_TC th_gsb(H21TextHost *s, DWORD *d) { (void)s; *d = 0; return S_OK; }
static HRESULT RE_TC th_gpc(H21TextHost *s, WCHAR *c) { (void)s; *c = 0; return S_FALSE; }
static HRESULT RE_TC th_gap(H21TextHost *s, LONG *l) { (void)s; *l = -1; return S_OK; }
static HRESULT RE_TC th_ge(H21TextHost *s, SIZEL *sz) { (void)s; sz->cx = 5000; sz->cy = 2000; return S_OK; }
static HRESULT RE_TC th_ocf(H21TextHost *s, const void *p) { (void)s; (void)p; return S_OK; }
static HRESULT RE_TC th_opf(H21TextHost *s, const void *p) { (void)s; (void)p; return S_OK; }
static HRESULT RE_TC th_gpb(H21TextHost *s, DWORD mask, DWORD *bits) { (void)s; *bits = mask & 0x0002u; return S_OK; }
static HRESULT RE_TC th_notify(H21TextHost *s, DWORD n, void *pv)
{
    (void)pv;
    if (n == 0x0300 /* EN_CHANGE */) {
        s->notify_count++;
        if (s->throw_on_notify) RaiseException(H21_SEH_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static void *RE_TC th_igc(H21TextHost *s) { (void)s; return NULL; }
static void RE_TC th_irc(H21TextHost *s, void *c) { (void)s; (void)c; }
static HRESULT RE_TC th_gsbw(H21TextHost *s, LONG *l) { (void)s; *l = 0; return S_OK; }

static const H21TextHostVtbl g_th_vtbl = {
    th_qi, th_addref, th_rel, th_dc, th_reldc, th_ssb, th_esb, th_ssr, th_ssp,
    th_inv, th_vc, th_cc, th_sc, th_scp, th_st, th_kt, th_sw, th_cap, th_foc,
    th_cur, th_s2c, th_c2s, th_act, th_deact, th_gcr, th_gvi, th_gcf, th_gpf,
    th_gsc, th_gbs, th_gml, th_gsb, th_gpc, th_gap, th_ge, th_ocf, th_opf,
    th_gpb, th_notify, th_igc, th_irc, th_gsbw
};

typedef struct H21TS H21TS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H21TS *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H21TS *);
    ULONG (WINAPI *Release)(H21TS *);
    HRESULT (RE_TC *TxSendMessage)(H21TS *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_TC *TxDraw)(H21TS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_TC *TxGetHScroll)(H21TS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *TxGetVScroll)(H21TS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *OnTxSetCursor)(H21TS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_TC *TxQueryHitPoint)(H21TS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_TC *OnTxInPlaceActivate)(H21TS *, const RECT *);
    HRESULT (RE_TC *OnTxInPlaceDeactivate)(H21TS *);
    HRESULT (RE_TC *OnTxUIActivate)(H21TS *);
    HRESULT (RE_TC *OnTxUIDeactivate)(H21TS *);
    HRESULT (RE_TC *TxGetText)(H21TS *, BSTR *);
    HRESULT (RE_TC *TxSetText)(H21TS *, LPCWSTR);
} H21TSVtbl;
struct H21TS { const H21TSVtbl *lpVtbl; };

struct ts_call_ctx { H21TS *ts; const WCHAR *text; };
static void call_tx_settext(void *p) { struct ts_call_ctx *c = (struct ts_call_ctx *)p; c->ts->lpVtbl->TxSetText(c->ts, c->text); }
static void call_tx_replacesel(void *p)
{
    struct ts_call_ctx *c = (struct ts_call_ctx *)p;
    LRESULT lr = 0;
    c->ts->lpVtbl->TxSendMessage(c->ts, 0x00C2 /* EM_REPLACESEL */, 0, (LPARAM)c->text, &lr);
}

static void test_sec9_richedit(void)
{
    HMODULE m = LoadLibraryW(L"msftedit.dll");
    CHECK(m != NULL, "LoadLibrary msftedit.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *cts_t)(IUnknown *, void *, IUnknown **);
    cts_t pCTS = (cts_t)GetProcAddress(m, "CreateTextServices");
    const IID *pTS = (const IID *)GetProcAddress(m, "IID_ITextServices");
    CHECK(pCTS && pTS, "msftedit exports");
    if (!pCTS || !pTS) return;

    H21TextHost host = { &g_th_vtbl, 1, 0, 0, 0, { 0, 0, 200, 80 } };
    IUnknown *unk = NULL;
    HRESULT hr = pCTS(NULL, &host, &unk);
    CHECK(hr == S_OK && unk != NULL, "CreateTextServices hr=0x%lx", (unsigned long)hr);
    if (!unk) return;
    H21TS *ts = NULL;
    hr = IUnknown_QueryInterface(unk, pTS, (void **)&ts);
    CHECK(hr == S_OK && ts != NULL, "QI ITextServices");
    if (!ts) { IUnknown_Release(unk); return; }

    LRESULT lr = 0;
    ts->lpVtbl->TxSendMessage(ts, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 1 /* ENM_CHANGE */, &lr);
    host.throw_on_notify = 1;
    struct seh_node sn = { 0 };
    struct ts_call_ctx ctx = { ts, L"trigger-seh" };
    int caught = h21_seh_call(call_tx_settext, &ctx, &sn);
    CHECK(caught == 1 && sn.code == H21_SEH_CODE, "TxSetText SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    LRESULT mask = 0;
    ts->lpVtbl->TxSendMessage(ts, WM_USER + 59 /* EM_GETEVENTMASK */, 0, 0, &mask);
    CHECK((mask & 1) != 0, "Sec9: ENM_CHANGE permanently dropped after TxSetText SEH unwind (mask=0x%lx)", (unsigned long)mask);

    host.throw_on_notify = 0;
    int before = host.notify_count;
    CHECK(ts->lpVtbl->TxSetText(ts, L"after-unwind") == S_OK, "TxSetText after unwind");
    CHECK(host.notify_count == before + 1, "Sec9: EN_CHANGE not delivered after SEH restore (%d vs %d)", host.notify_count, before + 1);

    /* EM_REPLACESEL SEH unwind */
    host.throw_on_view = 1;
    WCHAR *big = (WCHAR *)malloc(65536 * sizeof(WCHAR));
    CHECK(big != NULL, "malloc big");
    if (big) {
        for (int i = 0; i < 65535; i++) big[i] = L'A';
        big[65535] = 0;
        ctx.text = big;
        sn.code = 0;
        caught = h21_seh_call(call_tx_replacesel, &ctx, &sn);
        CHECK(caught == 1 && sn.code == H21_SEH_CODE, "EM_REPLACESEL SEH caught=%d", caught);
        free(big);
    }
    host.throw_on_view = 0;
    /* WM_SETTEXT bad pointer should not crash */
    lr = 99;
    ts->lpVtbl->TxSendMessage(ts, WM_SETTEXT, 0, (LPARAM)(uintptr_t)0x1000, &lr);

    ts->lpVtbl->Release(ts);
    IUnknown_Release(unk);
}

/* ============================================================================
 * Sec 10: uiautomation.cpp — UiaAddEvent / dispatch_event / UiaFind SEH leaks
 * ============================================================================ */
typedef struct H21Prov H21Prov;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H21Prov *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H21Prov *);
    ULONG (WINAPI *Release)(H21Prov *);
    HRESULT (WINAPI *get_ProviderOptions)(H21Prov *, int *);
    HRESULT (WINAPI *GetPatternProvider)(H21Prov *, int, IUnknown **);
    HRESULT (WINAPI *GetPropertyValue)(H21Prov *, int, VARIANT *);
    HRESULT (WINAPI *get_HostRawElementProvider)(H21Prov *, H21Prov **);
} H21ProvVtbl;

typedef struct H21Frag H21Frag;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H21Frag *, const IID *, void **);
    ULONG (WINAPI *AddRef)(H21Frag *);
    ULONG (WINAPI *Release)(H21Frag *);
    HRESULT (WINAPI *Navigate)(H21Frag *, int, H21Frag **);
    HRESULT (WINAPI *GetRuntimeId)(H21Frag *, SAFEARRAY **);
    HRESULT (WINAPI *get_BoundingRectangle)(H21Frag *, double *);
    HRESULT (WINAPI *GetEmbeddedFragmentRoots)(H21Frag *, SAFEARRAY **);
    HRESULT (WINAPI *SetFocus)(H21Frag *);
    HRESULT (WINAPI *get_FragmentRoot)(H21Frag *, void **);
} H21FragVtbl;

struct H21Prov {
    const H21ProvVtbl *lpVtbl;
    const H21FragVtbl *fragVtbl;
    LONG refs;
    int throw_on_rtid;
    int throw_on_nav;
    int throw_on_prop;
    int throw_on_rel;
    H21Prov *host_prov;
    H21Prov *child_prov;
};

static const IID IID_H21_Simple = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const IID IID_H21_Frag   = { 0xf7063da8, 0x8359, 0x439c, { 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87 } };

static H21Prov *frag_to_prov(H21Frag *f) { return (H21Prov *)((char *)f - offsetof(H21Prov, fragVtbl)); }

static HRESULT WINAPI prov_qi(H21Prov *s, const IID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_H21_Simple)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    if (IsEqualIID(iid, &IID_H21_Frag)) {
        InterlockedIncrement(&s->refs); *out = &s->fragVtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI prov_addref(H21Prov *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI prov_rel(H21Prov *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_rel) {
        s->throw_on_rel = 0;
        RaiseException(H21_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI prov_opts(H21Prov *s, int *o) { (void)s; *o = 1; return S_OK; }
static HRESULT WINAPI prov_pat(H21Prov *s, int id, IUnknown **o) { (void)s; (void)id; *o = NULL; return S_OK; }
static HRESULT WINAPI prov_prop(H21Prov *s, int id, VARIANT *v)
{
    (void)id;
    if (s->throw_on_prop) RaiseException(H21_SEH_CODE, 0, 0, NULL);
    VariantInit(v);
    return S_OK;
}
static HRESULT WINAPI prov_host(H21Prov *s, H21Prov **out)
{
    if (s->host_prov) {
        InterlockedIncrement(&s->host_prov->refs);
        *out = s->host_prov;
        return S_OK;
    }
    *out = NULL;
    return S_OK;
}

static HRESULT WINAPI frag_qi(H21Frag *f, const IID *iid, void **out) { return prov_qi(frag_to_prov(f), iid, out); }
static ULONG WINAPI frag_addref(H21Frag *f) { return prov_addref(frag_to_prov(f)); }
static ULONG WINAPI frag_rel(H21Frag *f) { return prov_rel(frag_to_prov(f)); }
static HRESULT WINAPI frag_nav(H21Frag *f, int dir, H21Frag **out)
{
    H21Prov *p = frag_to_prov(f);
    *out = NULL;
    if (p->throw_on_nav) RaiseException(H21_SEH_CODE, 0, 0, NULL);
    if (dir == 3 /* FirstChild */ && p->child_prov) {
        InterlockedIncrement(&p->child_prov->refs);
        *out = (H21Frag *)&p->child_prov->fragVtbl;
    }
    return S_OK;
}
static HRESULT WINAPI frag_rtid(H21Frag *f, SAFEARRAY **sa)
{
    *sa = NULL;
    if (frag_to_prov(f)->throw_on_rtid) RaiseException(H21_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI frag_rect(H21Frag *f, double *r) { (void)f; memset(r, 0, 4 * sizeof(double)); return S_OK; }
static HRESULT WINAPI frag_roots(H21Frag *f, SAFEARRAY **sa) { (void)f; *sa = NULL; return S_OK; }
static HRESULT WINAPI frag_focus(H21Frag *f) { (void)f; return S_OK; }
static HRESULT WINAPI frag_root(H21Frag *f, void **r) { (void)f; *r = NULL; return S_OK; }

static const H21ProvVtbl g_prov_vtbl = { prov_qi, prov_addref, prov_rel, prov_opts, prov_pat, prov_prop, prov_host };
static const H21FragVtbl g_frag_vtbl = { frag_qi, frag_addref, frag_rel, frag_nav, frag_rtid, frag_rect, frag_roots, frag_focus, frag_root };

typedef struct { int Type; int Scope; int AutomationElementMode; void *pViewCondition; int *pProperties; int cProperties; int *pPatterns; int cPatterns; } H21CacheReq;
typedef struct { int MaxDepth; BOOL FindFirst; BOOL ExcludeRoot; void *pFindCondition; } H21FindParams;

typedef HRESULT (WINAPI *uia_nfp_t)(void *, void **);
typedef BOOL (WINAPI *uia_rel_t)(void *);
typedef HRESULT (WINAPI *uia_addevent_t)(void *, int, void *, int, int *, int, H21CacheReq *, void **);
typedef HRESULT (WINAPI *uia_remevent_t)(void *);
typedef HRESULT (WINAPI *uia_raise_t)(void *, int);
typedef HRESULT (WINAPI *uia_find_t)(void *, H21FindParams *, H21CacheReq *, SAFEARRAY **, SAFEARRAY **, SAFEARRAY **);

static void WINAPI dummy_uia_cb(void *a, SAFEARRAY *b, BSTR c) { (void)a; (void)b; (void)c; }

struct uia_add_ctx { uia_addevent_t fn; void *node; void *ev; };
static void call_uia_add(void *p)
{
    struct uia_add_ctx *c = (struct uia_add_ctx *)p;
    H21CacheReq cr = { 0 };
    c->fn(c->node, 20000, (void *)dummy_uia_cb, 1, NULL, 0, &cr, &c->ev);
}
struct uia_find_ctx { uia_find_t fn; void *node; };
static void call_uia_find(void *p)
{
    struct uia_find_ctx *c = (struct uia_find_ctx *)p;
    H21FindParams fp = { 2, FALSE, FALSE, NULL };
    H21CacheReq cr = { 0 };
    SAFEARRAY *r = NULL, *o = NULL, *t = NULL;
    c->fn(c->node, &fp, &cr, &r, &o, &t);
}
struct uia_raise_ctx { uia_raise_t fn; void *prov; };
static void call_uia_raise(void *p)
{
    struct uia_raise_ctx *c = (struct uia_raise_ctx *)p;
    c->fn(c->prov, 20000);
}

static void test_sec10_uia(void)
{
    HMODULE m = LoadLibraryW(L"uiautomationcore.dll");
    CHECK(m != NULL, "LoadLibrary uiautomationcore.dll");
    if (!m) return;
    uia_nfp_t pNfp = (uia_nfp_t)GetProcAddress(m, "UiaNodeFromProvider");
    uia_rel_t pRel = (uia_rel_t)GetProcAddress(m, "UiaNodeRelease");
    uia_addevent_t pAdd = (uia_addevent_t)GetProcAddress(m, "UiaAddEvent");
    uia_remevent_t pRem = (uia_remevent_t)GetProcAddress(m, "UiaRemoveEvent");
    uia_raise_t pRaise = (uia_raise_t)GetProcAddress(m, "UiaRaiseAutomationEvent");
    uia_find_t pFind = (uia_find_t)GetProcAddress(m, "UiaFind");
    CHECK(pNfp && pRel && pAdd && pRem && pRaise && pFind, "UIA exports");
    if (!pNfp || !pRel || !pAdd || !pRem || !pRaise || !pFind) return;

    /* 1. UiaAddEvent SEH unwind leak */
    H21Prov prov = { &g_prov_vtbl, &g_frag_vtbl, 1, 1, 0, 0, 0, NULL, NULL };
    void *node = NULL;
    CHECK(pNfp(&prov, &node) == S_OK && node != NULL, "UiaNodeFromProvider");
    if (node) {
        LONG refs_before = prov.refs;
        struct seh_node sn = { 0 };
        struct uia_add_ctx ac = { pAdd, node, NULL };
        int caught = h21_seh_call(call_uia_add, &ac, &sn);
        CHECK(caught == 1, "UiaAddEvent SEH caught=%d", caught);
        CHECK(prov.refs == refs_before, "Sec10: UiaAddEvent leaked provider/node refs (%ld vs %ld)", prov.refs, refs_before);

        /* 2. UiaFind SEH unwind leak (matches root, then throws on Navigate) */
        prov.throw_on_rtid = 0;
        prov.throw_on_nav = 1;
        sn.code = 0;
        struct uia_find_ctx fc = { pFind, node };
        caught = h21_seh_call(call_uia_find, &fc, &sn);
        CHECK(caught == 1, "UiaFind SEH caught=%d", caught);
        CHECK(prov.refs == refs_before, "Sec10: UiaFind leaked node/provider refs (%ld vs %ld)", prov.refs, refs_before);

        /* 3. dispatch_event SEH unwind leak of host provider */
        prov.throw_on_nav = 0;
        void *ev = NULL;
        H21CacheReq cr = { 0 };
        CHECK(pAdd(node, 20000, (void *)dummy_uia_cb, 1, NULL, 0, &cr, &ev) == S_OK && ev != NULL, "UiaAddEvent normal");
        H21Prov host_p = { &g_prov_vtbl, &g_frag_vtbl, 1, 0, 0, 1, 0, NULL, NULL };
        H21Prov raiser = { &g_prov_vtbl, &g_frag_vtbl, 1, 0, 0, 0, 0, &host_p, NULL };
        sn.code = 0;
        struct uia_raise_ctx rc = { pRaise, &raiser };
        caught = h21_seh_call(call_uia_raise, &rc, &sn);
        CHECK(caught == 1, "UiaRaiseAutomationEvent host SEH caught=%d", caught);
        CHECK(host_p.refs == 1, "Sec10: dispatch_event leaked host provider ref (%ld)", host_p.refs);

        /* 4. Review F2 pin: try_frag_nav out_node must not leak if next_simple->Release() throws SEH */
        LONG refs_before4 = prov.refs;
        H21Prov child = { &g_prov_vtbl, &g_frag_vtbl, 1, 0, 0, 0, 1, NULL, NULL };
        prov.child_prov = &child;
        sn.code = 0;
        caught = h21_seh_call(call_uia_find, &fc, &sn);
        CHECK(caught == 1, "Sec10 F2: try_frag_nav Release SEH caught=%d", caught);
        CHECK(child.refs == 1, "Sec10 F2: out_node leaked child provider ref (%ld)", child.refs);
        CHECK(prov.refs == refs_before4, "Sec10 F2: parent prov refs after Release SEH (%ld vs %ld)", prov.refs, refs_before4);
        prov.child_prov = NULL;

        if (ev) pRem(ev);
        pRel(node);
        CHECK(prov.refs == 1, "Sec10: final prov refcount=%ld", prov.refs);
    }
}

/* ============================================================================
 * Sec 11: comctl32.cpp — TaskDialogIndirect >1024 buttons, ComboBoxEx, MRU, IML
 * ============================================================================ */
static WNDPROC g_orig_cbe_proc = NULL;
static LRESULT CALLBACK cbe_swallow_ncdestroy(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCDESTROY) return 0; /* swallow WM_NCDESTROY intentionally */
    return CallWindowProcW(g_orig_cbe_proc, h, m, wp, lp);
}

static HRESULT CALLBACK td_auto_close(HWND h, UINT msg, WPARAM wp, LPARAM lp, LONG_PTR ref)
{
    (void)wp; (void)lp; (void)ref;
    if (msg == TDN_CREATED) {
        SendMessageW(h, TDM_CLICK_BUTTON, 2024, 0);
    }
    return S_OK;
}

static int g_mru_throw = 0;
static int WINAPI mru_cmp_w(LPCWSTR a, LPCWSTR b)
{
    if (g_mru_throw) RaiseException(H21_SEH_CODE, 0, 0, NULL);
    return lstrcmpiW(a, b);
}
typedef HANDLE (WINAPI *cmruw_t)(const void *);
typedef int (WINAPI *amruw_t)(HANDLE, LPCWSTR);
typedef int (WINAPI *fmruw_t)(HANDLE, LPCWSTR, int *);
typedef void (WINAPI *freemru_t)(HANDLE);
struct mru_call_ctx { amruw_t add; fmruw_t find; HANDLE h; };
static void call_mru_add(void *p) { struct mru_call_ctx *c = (struct mru_call_ctx *)p; c->add(c->h, L"second-item"); }
static void call_mru_find(void *p) { struct mru_call_ctx *c = (struct mru_call_ctx *)p; int reg = -1; c->find(c->h, L"second-item", &reg); }

static void test_sec11_comctl32(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_USEREX_CLASSES | ICC_WIN95_CLASSES };
    InitCommonControlsEx(&icc);

    /* 1. TaskDialogIndirect > 1024 buttons */
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    typedef HRESULT (WINAPI *tdi_t)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
    tdi_t pTDI = cc ? (tdi_t)GetProcAddress(cc, "TaskDialogIndirect") : NULL;
    if (pTDI) {
        const UINT nbtns = 1025;
        TASKDIALOG_BUTTON *btns = (TASKDIALOG_BUTTON *)calloc(nbtns, sizeof(TASKDIALOG_BUTTON));
        CHECK(btns != NULL, "calloc 1025 buttons");
        if (btns) {
            for (UINT i = 0; i < nbtns; i++) {
                btns[i].nButtonID = (int)(1000 + i);
                btns[i].pszButtonText = L"B";
            }
            TASKDIALOGCONFIG cfg = { 0 };
            cfg.cbSize = sizeof(cfg);
            cfg.cButtons = nbtns;
            cfg.pButtons = btns;
            cfg.pfCallback = td_auto_close;
            int chosen = 0;
            HRESULT hr = pTDI(&cfg, &chosen, NULL, NULL);
            CHECK(hr == S_OK && chosen == 2024, "Sec11: TaskDialogIndirect 1025 buttons hr=0x%lx chosen=%d", (unsigned long)hr, chosen);
            free(btns);
        }
        /* Review F4 pin: > 0xFFFF total dialog items must fail cleanly with E_INVALIDARG (DLGTEMPLATE::cdit wire limit) */
        const UINT nover = 0x10000u;
        TASKDIALOG_BUTTON *over = (TASKDIALOG_BUTTON *)calloc(nover, sizeof(TASKDIALOG_BUTTON));
        if (over) {
            TASKDIALOGCONFIG cfg2 = { 0 };
            cfg2.cbSize = sizeof(cfg2);
            cfg2.cButtons = nover;
            cfg2.pButtons = over;
            cfg2.pfCallback = td_auto_close;
            HRESULT hr2 = pTDI(&cfg2, NULL, NULL, NULL);
            CHECK(hr2 == E_INVALIDARG, "Sec11 F4: TaskDialogIndirect >0xFFFF items hr=0x%lx", (unsigned long)hr2);
            free(over);
        }
    }

    /* 2. ComboBoxEx32 swallowed WM_NCDESTROY */
    HWND par = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND cbe = CreateWindowExW(0, WC_COMBOBOXEXW, L"", WS_CHILD | CBS_DROPDOWN, 0, 0, 150, 80, par, NULL, NULL, NULL);
    CHECK(cbe != NULL, "CreateWindowEx ComboBoxEx32");
    if (cbe) {
        COMBOBOXEXITEMW it = { 0 };
        it.mask = CBEIF_TEXT;
        it.iItem = 0;
        it.pszText = L"alpha";
        CHECK(SendMessageW(cbe, CBEM_INSERTITEMW, 0, (LPARAM)&it) == 0, "CBEM_INSERTITEMW");
        g_orig_cbe_proc = (WNDPROC)SetWindowLongPtrW(cbe, GWLP_WNDPROC, (LONG_PTR)cbe_swallow_ncdestroy);
        DestroyWindow(cbe);
        /* Recreate ComboBoxEx32 and verify clean state */
        HWND cbe2 = CreateWindowExW(0, WC_COMBOBOXEXW, L"", WS_CHILD | CBS_DROPDOWN, 0, 0, 150, 80, par, NULL, NULL, NULL);
        CHECK(cbe2 != NULL, "recreate ComboBoxEx32");
        if (cbe2) {
            CHECK(SendMessageW(cbe2, CB_GETCOUNT, 0, 0) == 0, "ComboBoxEx32 fresh count=0");
            DestroyWindow(cbe2);
        }
    }
    if (par) DestroyWindow(par);

    /* 3. ImageList_DrawIndirect cbSize validation */
    HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32, 1, 1);
    CHECK(himl != NULL, "ImageList_Create");
    if (himl) {
        IMAGELISTDRAWPARAMS dp = { 0 };
        dp.cbSize = 4; /* < kV5Size */
        dp.himl = himl;
        CHECK(!ImageList_DrawIndirect(&dp), "ImageList_DrawIndirect rejects small cbSize");
        ImageList_Destroy(himl);
    }

    /* 4. MRU cmp_fn SEH unwind */
    if (cc) {
        cmruw_t pCreate = (cmruw_t)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)400);
        amruw_t pAdd = (amruw_t)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)401);
        fmruw_t pFind = (fmruw_t)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)402);
        freemru_t pFree = (freemru_t)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)152);
        if (pCreate && pAdd && pFind && pFree) {
            struct { DWORD cbSize; UINT uMax; UINT fFlags; HKEY hKey; LPCWSTR lpszSubKey; void *lpfnCompare; } mi = {
                0, 8, 0, HKEY_CURRENT_USER, L"Software\\TitaniaH21MruTest", (void *)mru_cmp_w
            };
            mi.cbSize = sizeof(mi);
            HANDLE hmru = pCreate(&mi);
            CHECK(hmru != NULL, "CreateMRUListW");
            if (hmru) {
                g_mru_throw = 0;
                CHECK(pAdd(hmru, L"first-item") >= 0, "AddMRUStringW first");
                g_mru_throw = 1;
                struct seh_node sn = { 0 };
                struct mru_call_ctx mc = { pAdd, pFind, hmru };
                CHECK(h21_seh_call(call_mru_add, &mc, &sn) == 1, "AddMRUStringW SEH caught");
                sn.code = 0;
                CHECK(h21_seh_call(call_mru_find, &mc, &sn) == 1, "FindMRUStringW SEH caught");
                g_mru_throw = 0;
                CHECK(pAdd(hmru, L"second-item") >= 0, "AddMRUStringW after SEH");
                pFree(hmru);
            }
        }
    }
}

/* ============================================================================
 * Sec 12, 13, 14: user32_mag_desk_ime_ext, user32_pointer, user32_more
 * ============================================================================ */
static void test_sec12_13_14_user32(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *sgc_t)(HWND, DWORD, UINT, PGESTURECONFIG, UINT);
    typedef BOOL (WINAPI *ggc_t)(HWND, DWORD, DWORD, PUINT, PGESTURECONFIG, UINT);
    typedef BOOL (WINAPI *sbrc_t)(HWND, LPCWSTR);
    typedef BOOL (WINAPI *sbrq_t)(HWND, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *sbrd_t)(HWND);
    typedef BOOL (WINAPI *psm_t)(HDC, int, int, LPCWSTR, int, DWORD);
    typedef BOOL (WINAPI *swda_t)(HWND, DWORD);
    sgc_t pSGC = (sgc_t)GetProcAddress(u32, "SetGestureConfig");
    ggc_t pGGC = (ggc_t)GetProcAddress(u32, "GetGestureConfig");
    sbrc_t pSBRC = (sbrc_t)GetProcAddress(u32, "ShutdownBlockReasonCreate");
    sbrq_t pSBRQ = (sbrq_t)GetProcAddress(u32, "ShutdownBlockReasonQuery");
    sbrd_t pSBRD = (sbrd_t)GetProcAddress(u32, "ShutdownBlockReasonDestroy");
    psm_t pPSM = (psm_t)GetProcAddress(u32, "PSMTextOut");
    swda_t pSWDA = (swda_t)GetProcAddress(u32, "SetWindowDisplayAffinity");

    /* 80 windows for watermarked prunes & SBR */
    HWND ws[80];
    for (int i = 0; i < 80; i++) {
        ws[i] = CreateWindowExW(0, L"STATIC", L"w", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (ws[i]) {
            if (pSWDA) pSWDA(ws[i], 0);
            if (pSBRC) CHECK(pSBRC(ws[i], L"busy"), "ShutdownBlockReasonCreate %d", i);
        }
    }
    if (pSBRC && ws[0]) {
        SetLastError(0);
        CHECK(!pSBRC(ws[0], (LPCWSTR)(uintptr_t)0x1000) && GetLastError() == ERROR_NOACCESS,
              "Sec14: ShutdownBlockReasonCreate bad ptr gle=%lu", GetLastError());
    }
    if (pSBRQ && ws[79]) {
        WCHAR buf[32] = { 0 };
        DWORD len = 32;
        CHECK(pSBRQ(ws[79], buf, &len) && lstrcmpW(buf, L"busy") == 0, "ShutdownBlockReasonQuery");
    }

    /* Sec 13: SetGestureConfig with 512 entries + duplicates (last wins) */
    if (pSGC && pGGC && ws[0]) {
        const UINT N = 512;
        GESTURECONFIG *cfgs = (GESTURECONFIG *)calloc(N, sizeof(GESTURECONFIG));
        CHECK(cfgs != NULL, "calloc gesture configs");
        if (cfgs) {
            for (UINT i = 0; i < N - 2; i++) {
                cfgs[i].dwID = i + 1;
                cfgs[i].dwWant = 1;
                cfgs[i].dwBlock = 0;
            }
            /* Duplicate dwID = 5: last entry must win (dwWant=0, dwBlock=2) */
            cfgs[N - 2].dwID = 5; cfgs[N - 2].dwWant = 4; cfgs[N - 2].dwBlock = 0;
            cfgs[N - 1].dwID = 5; cfgs[N - 1].dwWant = 0; cfgs[N - 1].dwBlock = 2;
            CHECK(pSGC(ws[0], 0, N, cfgs, sizeof(GESTURECONFIG)), "Sec13: SetGestureConfig 512");
            GESTURECONFIG q[2] = { { 5, 0, 0 }, { 500, 0, 0 } };
            UINT qc = 2;
            CHECK(pGGC(ws[0], 0, 0, &qc, q, sizeof(GESTURECONFIG)), "Sec13: GetGestureConfig");
            CHECK(q[0].dwWant == 0 && q[0].dwBlock == 2, "Sec13: duplicate dwID last-wins want=%lu block=%lu", q[0].dwWant, q[0].dwBlock);
            CHECK(q[1].dwWant == 1 && q[1].dwBlock == 0, "Sec13: dwID 500 want=%lu", q[1].dwWant);
            free(cfgs);
        }
    }

    /* Sec 12: PSMTextOut mnemonic & bad pointer */
    if (pPSM) {
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            CHECK(pPSM(dc, 0, 0, L"&File && Edit", -1, 0), "PSMTextOut valid");
            CHECK(!pPSM(dc, 0, 0, (LPCWSTR)(uintptr_t)0x1000, 10, 0), "PSMTextOut bad ptr");
            DeleteDC(dc);
        }
    }

    for (int i = 0; i < 80; i++) {
        if (ws[i]) {
            if (pSBRD && (i & 1)) pSBRD(ws[i]);
            DestroyWindow(ws[i]);
        }
    }
}

/* ============================================================================
 * Sec 15: dde.cpp — raw_client_transaction SEH unwind across disp()
 * ============================================================================ */
static int g_dde_throw = 0;
static LRESULT CALLBACK raw_dde_srv_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x03E0 /* WM_DDE_INITIATE */) {
        ATOM aApp = GlobalAddAtomW(L"H21RawSrv");
        ATOM aTop = GlobalAddAtomW(L"H21Top");
        SendMessageW((HWND)wp, 0x03E4 /* WM_DDE_ACK */, (WPARAM)h, MAKELPARAM(aApp, aTop));
        return 0;
    }
    if (m == 0x03E8 /* WM_DDE_EXECUTE */) {
        if (g_dde_throw) RaiseException(H21_SEH_CODE, 0, 0, NULL);
        PostMessageW((HWND)wp, 0x03E4 /* WM_DDE_ACK */, (WPARAM)h, PackDDElParam(0x03E4, 0x8000, (UINT_PTR)lp));
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static HDDEDATA CALLBACK dde_cli_cb(UINT t, UINT f, HCONV c, HSZ s1, HSZ s2, HDDEDATA d, ULONG_PTR p1, ULONG_PTR p2)
{
    (void)t; (void)f; (void)c; (void)s1; (void)s2; (void)d; (void)p1; (void)p2;
    return NULL;
}
struct dde_tx_ctx { HCONV conv; const char *cmd; DWORD len; };
static void call_dde_tx(void *p)
{
    struct dde_tx_ctx *c = (struct dde_tx_ctx *)p;
    DWORD res = 0;
    DdeClientTransaction((LPBYTE)c->cmd, c->len, c->conv, NULL, 0, XTYP_EXECUTE, 1000, &res);
}

static void test_sec15_dde(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = raw_dde_srv_proc;
    wc.lpszClassName = L"H21RawDdeSrv";
    RegisterClassW(&wc);
    HWND srv = CreateWindowExW(0, L"H21RawDdeSrv", L"", 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
    CHECK(srv != NULL, "raw DDE server hwnd");
    DWORD inst = 0;
    if (srv && DdeInitializeW(&inst, dde_cli_cb, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR) {
        HSZ hApp = DdeCreateStringHandleW(inst, L"H21RawSrv", CP_WINUNICODE);
        HSZ hTop = DdeCreateStringHandleW(inst, L"H21Top", CP_WINUNICODE);
        HCONV conv = DdeConnect(inst, hApp, hTop, NULL);
        CHECK(conv != NULL, "DdeConnect raw server");
        if (conv) {
            const char cmd[] = "[test-dde-payload-unwind]";
            g_dde_throw = 1;
            struct seh_node sn = { 0 };
            struct dde_tx_ctx dc = { conv, cmd, (DWORD)sizeof(cmd) };
            int caught = h21_seh_call(call_dde_tx, &dc, &sn);
            CHECK(caught == 1, "Sec15: raw DDE SEH caught=%d", caught);
            g_dde_throw = 0;
            DWORD res = 0;
            HDDEDATA hd = DdeClientTransaction((LPBYTE)cmd, (DWORD)sizeof(cmd), conv, NULL, 0, XTYP_EXECUTE, 1000, &res);
            CHECK(hd != NULL, "Sec15: raw DDE recovery after SEH");
            DdeDisconnect(conv);
        }
        DdeFreeStringHandle(inst, hApp);
        DdeFreeStringHandle(inst, hTop);
        DdeUninitialize(inst);
    }
    if (srv) DestroyWindow(srv);
}

/* ============================================================================
 * Sec 17, 18, 19, 20: shell32_ns, shell32_fs, shlwapi, shlwapi_ui
 * ============================================================================ */
static void test_sec17_18_19_20_shell(void)
{
    /* Sec 17: shell32_ns.h Place::set / abs / loc via SHCreateItemFromParsingName + IPersistIDList */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE sh32 = LoadLibraryW(L"shell32.dll");
    typedef HRESULT (WINAPI *scipn_t)(PCWSTR, void *, REFIID, void **);
    scipn_t pSCIPN = sh32 ? (scipn_t)GetProcAddress(sh32, "SHCreateItemFromParsingName") : NULL;
    if (pSCIPN) {
        WCHAR tmpdir[MAX_PATH] = { 0 };
        GetTempPathW(MAX_PATH, tmpdir);
        IPersistIDList *pidl_if = NULL;
        HRESULT hr = pSCIPN(tmpdir, NULL, &IID_IPersistIDList, (void **)&pidl_if);
        CHECK(hr == S_OK && pidl_if != NULL, "Sec17: SHCreateItemFromParsingName hr=0x%lx", (unsigned long)hr);
        if (pidl_if) {
            PIDLIST_ABSOLUTE pidl = NULL;
            CHECK(IPersistIDList_GetIDList(pidl_if, &pidl) == S_OK && pidl != NULL, "Sec17: GetIDList");
            if (pidl) {
                CHECK(IPersistIDList_SetIDList(pidl_if, pidl) == S_OK, "Sec17: SetIDList (Place::set)");
                CoTaskMemFree(pidl);
            }
            IPersistIDList_Release(pidl_if);
        }
    }

    /* Sec 18: shell32_fs.cpp — StrRStrA/W > 64 KiB, DoEnvironmentSubstA/W > 64 KiB, PathIsTemporaryW long path */
    typedef LPCSTR (WINAPI *strrstra_t)(LPCSTR, LPCSTR, LPCSTR);
    typedef LPCWSTR (WINAPI *strrstrw_t)(LPCWSTR, LPCWSTR, LPCWSTR);
    strrstra_t pRStrA = (strrstra_t)GetProcAddress(GetModuleHandleW(L"shlwapi.dll"), "StrRStrA");
    if (!pRStrA && sh32) pRStrA = (strrstra_t)GetProcAddress(sh32, "StrRStrA");
    strrstrw_t pRStrW = (strrstrw_t)GetProcAddress(GetModuleHandleW(L"shlwapi.dll"), "StrRStrW");
    if (!pRStrW && sh32) pRStrW = (strrstrw_t)GetProcAddress(sh32, "StrRStrW");
    if (sh32) {
        /* Test shell32's StrRStrA/W directly too (exported by shell32 or shlwapi) */
        strrstra_t sRStrA = (strrstra_t)GetProcAddress(sh32, "StrRStrA");
        strrstrw_t sRStrW = (strrstrw_t)GetProcAddress(sh32, "StrRStrW");
        if (sRStrA) pRStrA = sRStrA;
        if (sRStrW) pRStrW = sRStrW;
    }
    if (pRStrA) {
        const size_t N = 90000;
        char *buf = (char *)malloc(N + 1);
        CHECK(buf != NULL, "malloc 90K A");
        if (buf) {
            memset(buf, 'a', N);
            memcpy(buf + 80000, "NEEDLE", 6);
            buf[N] = 0;
            LPCSTR hit = pRStrA(buf, NULL, "NEEDLE");
            CHECK(hit == buf + 80000, "Sec18: StrRStrA >64KiB hit=%p want=%p", (const void *)hit, (const void *)(buf + 80000));
            LPCSTR hit2 = pRStrA(buf, buf + 80001, "NEEDLE");
            CHECK(hit2 == buf + 80000, "Sec18: StrRStrA lpLast >64KiB hit=%p", (const void *)hit2);
            LPCSTR miss = pRStrA(buf, buf + 80000, "NEEDLE");
            CHECK(miss == NULL, "Sec18: StrRStrA before lpLast should be NULL");
            free(buf);
        }
    }
    if (pRStrW) {
        const size_t N = 90000;
        WCHAR *buf = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
        CHECK(buf != NULL, "malloc 90K W");
        if (buf) {
            for (size_t i = 0; i < N; i++) buf[i] = L'a';
            memcpy(buf + 80000, L"NEEDLE", 6 * sizeof(WCHAR));
            buf[N] = 0;
            LPCWSTR hit = pRStrW(buf, NULL, L"NEEDLE");
            CHECK(hit == buf + 80000, "Sec18: StrRStrW >64KiB hit=%p want=%p", (const void *)hit, (const void *)(buf + 80000));
            LPCWSTR hit2 = pRStrW(buf, buf + 80001, L"NEEDLE");
            CHECK(hit2 == buf + 80000, "Sec18: StrRStrW lpLast >64KiB hit=%p", (const void *)hit2);
            free(buf);
        }
    }

    /* DoEnvironmentSubstW/A > 64 KiB */
    typedef DWORD (WINAPI *desw_t)(LPWSTR, UINT);
    typedef DWORD (WINAPI *desa_t)(LPSTR, UINT);
    desw_t pDESW = sh32 ? (desw_t)GetProcAddress(sh32, "DoEnvironmentSubstW") : NULL;
    desa_t pDESA = sh32 ? (desa_t)GetProcAddress(sh32, "DoEnvironmentSubstA") : NULL;
    SetEnvironmentVariableW(L"TT_H21_ENV", L"EXPANDED");
    SetEnvironmentVariableW(L"TT_H21_EMPTY", L"");
    if (pDESW) {
        const UINT cap = 72000;
        WCHAR *b = (WCHAR *)malloc(cap * sizeof(WCHAR));
        if (b) {
            for (int i = 0; i < 66000; i++) b[i] = L'x';
            lstrcpyW(b + 66000, L"%TT_H21_EMPTY%%TT_H21_ENV%");
            DWORD r = pDESW(b, cap);
            CHECK(HIWORD(r) == 1 && lstrcmpW(b + 66000, L"EXPANDED") == 0,
                  "Sec18: DoEnvironmentSubstW >64KiB + empty var r=0x%lx tail=%.20ls", (unsigned long)r, b + 66000);
            free(b);
        }
    }
    if (pDESA) {
        const UINT cap = 72000;
        char *b = (char *)malloc(cap);
        if (b) {
            memset(b, 'x', 66000);
            strcpy(b + 66000, "%TT_H21_ENV%");
            DWORD r = pDESA(b, cap);
            CHECK(HIWORD(r) == 1 && strcmp(b + 66000, "EXPANDED") == 0,
                  "Sec18: DoEnvironmentSubstA >64KiB r=0x%lx tail=%.12s", (unsigned long)r, b + 66000);
            free(b);
        }
    }

    /* PathIsTemporaryW (#714) with > 1040-char path under %TEMP% */
    typedef BOOL (WINAPI *pitw_t)(LPCWSTR);
    pitw_t pPITW = sh32 ? (pitw_t)GetProcAddress(sh32, "PathIsTemporaryW") : NULL;
    if (!pPITW && sh32) pPITW = (pitw_t)GetProcAddress(sh32, (LPCSTR)(ULONG_PTR)714);
    CHECK(pPITW != NULL, "Sec18: PathIsTemporaryW export");
    if (pPITW) {
        WCHAR tdir[MAX_PATH] = { 0 };
        DWORD tn = GetTempPathW(MAX_PATH, tdir);
        if (tn > 0) {
            WCHAR longp[1400];
            lstrcpyW(longp, tdir);
            size_t pos = (size_t)lstrlenW(longp);
            while (pos < 1200) {
                memcpy(longp + pos, L"sub0123456789\\", 14 * sizeof(WCHAR));
                pos += 14;
            }
            lstrcpyW(longp + pos, L"f.tmp");
            CHECK(pPITW(longp) == TRUE, "Sec18: PathIsTemporaryW >1040 chars returned FALSE");
        }
    }

    /* Sec 19: shlwapi.cpp — wnsprintfW / wnsprintfA with %C, %f, %*f, long format */
    HMODULE shlw = LoadLibraryW(L"shlwapi.dll");
    typedef int (__cdecl *wnsw_t)(PWSTR, int, PCWSTR, ...);
    typedef int (__cdecl *wnsa_t)(PSTR, int, PCSTR, ...);
    wnsw_t pWnsW = shlw ? (wnsw_t)GetProcAddress(shlw, "wnsprintfW") : NULL;
    wnsa_t pWnsA = shlw ? (wnsa_t)GetProcAddress(shlw, "wnsprintfA") : NULL;
    if (pWnsW) {
        WCHAR out[64] = { 0 };
        int r = pWnsW(out, 64, L"%C-%hc-%f-%*f-%d", 'X', 'Y', 7, 42);
        CHECK(r > 0 && lstrcmpW(out, L"X-Y-f-f-42") == 0, "Sec19: wnsprintfW got '%ls' r=%d", out, r);
        /* Long format with %C expansion */
        const size_t flen = 8192;
        WCHAR *lfmt = (WCHAR *)malloc((flen + 1) * sizeof(WCHAR));
        WCHAR *lout = (WCHAR *)malloc(128 * sizeof(WCHAR));
        if (lfmt && lout) {
            for (size_t i = 0; i < flen - 2; i++) lfmt[i] = L'z';
            lfmt[flen - 2] = L'%'; lfmt[flen - 1] = L'C'; lfmt[flen] = 0;
            int r2 = pWnsW(lout, 16, lfmt, 'Q');
            CHECK(r2 == -1 && lout[15] == 0 && lout[0] == L'z', "Sec19: wnsprintfW long fmt r=%d", r2);
        }
        free(lfmt);
        free(lout);
    }
    if (pWnsA) {
        char out[64] = { 0 };
        int r = pWnsA(out, 64, "%lls-%f-%*f-%d", "hi", 5, 99);
        CHECK(r > 0 && strcmp(out, "hi-f-f-99") == 0, "Sec19: wnsprintfA got '%s' r=%d", out, r);
    }

    /* Sec 20: shlwapi_ui.cpp — SHMessageBoxCheckW/ExW invalid args */
    typedef int (WINAPI *smbcw_t)(HWND, LPCWSTR, LPCWSTR, UINT, int, LPCWSTR);
    smbcw_t pSMBCW = shlw ? (smbcw_t)GetProcAddress(shlw, "SHMessageBoxCheckW") : NULL;
    if (pSMBCW) {
        void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (noacc) {
            CHECK(pSMBCW(NULL, (LPCWSTR)noacc, L"c", MB_OK, 77, L"id") == -1, "Sec20: SHMessageBoxCheckW bad text");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    CoUninitialize();
}

int main(void)
{
    test_sec9_richedit();
    test_sec10_uia();
    test_sec11_comctl32();
    test_sec12_13_14_user32();
    test_sec15_dde();
    test_sec17_18_19_20_shell();
    if (g_fail) {
        fprintf(stderr, "TEST_H21_S3_P1_UI_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H21_S3_P1_UI_1440 OK\n");
    return 0;
}
