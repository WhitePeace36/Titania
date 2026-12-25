/*
 * Regression test for the P4 follow-ups of wave 1440 (opus-p4-unify):
 *   H11O-W3A-P4    SnapEnum::Next/Clone probe out/got (E_POINTER, no reference taken, position kept; only the items
 *                  written are probed) and Clone's allocation (src/snap_enum.h, via IFont's IEnumConnectionPoints).
 *   CN14-SIB-UNIFY RtlMakeSelfRelativeSD / MakeSelfRelativeSD / MakeAbsoluteSD size queries through the shared
 *                  tt_sec::sd_measure_headers.
 *   H11W-1I-P4c    DeleteFiber of the fiber that holds the mshtml thread window, from another fiber of the same thread,
 *                  keeps the window; the thread's end still destroys it with WM_DESTROY.
 *   H11W-1I-P4b    a click() / dispatchEvent / fireEvent whose handler raises leaves no reference on the nodes of the event's
 *                  path (click: the element too, its event is held the same way).
 *   H11U-14-P4     SetWindowsHook records of hooks UnhookWindowsHookEx removed never push a live one out at the cap.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <initguid.h>
#include <mshtml.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, fmt, ...) do { g_checks++; if (!(cond)) { g_fails++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } } while (0)

static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IEventTarget = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDocumentEvent = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

/* ------------------------------------------------------------------ an exception caught around fn (both architectures) */
struct seh_node { volatile DWORD code; };
#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
extern char seh_run_land[];
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ------------------------------------------------------------------ H11O-W3A-P4: SnapEnum */
struct enum_call { IEnumConnectionPoints *en; ULONG n; IConnectionPoint **out; ULONG *got; IEnumConnectionPoints **clone; HRESULT hr; };
static void call_next(void *p) { struct enum_call *c = p; c->hr = IEnumConnectionPoints_Next(c->en, c->n, c->out, c->got); }
static void call_clone(void *p) { struct enum_call *c = p; c->hr = IEnumConnectionPoints_Clone(c->en, c->clone); }
static HRESULT guarded(void (*fn)(void *), struct enum_call *c, DWORD *code)
{
    struct seh_node sn = { 0 };
    c->hr = 0x7fffffff;
    seh_run(fn, c, &sn);
    *code = sn.code;
    return c->hr;
}
static ULONG refs_of(IUnknown *u) { IUnknown_AddRef(u); return IUnknown_Release(u); }

static void test_snap_enum(void)
{
    FONTDESC fd = { sizeof(FONTDESC), (LPOLESTR)L"Arial", { 120000, 0 }, FW_NORMAL, ANSI_CHARSET, FALSE, FALSE, FALSE };
    IFont *font = NULL;
    IConnectionPointContainer *cpc = NULL;
    IEnumConnectionPoints *en = NULL;
    CHECK(OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font) == S_OK && font, "OleCreateFontIndirect");
    if (font) IFont_QueryInterface(font, &IID_IConnectionPointContainer, (void **)&cpc);
    if (cpc) IConnectionPointContainer_EnumConnectionPoints(cpc, &en);
    CHECK(en != NULL, "EnumConnectionPoints");
    BYTE *pg = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &old);
    void *bad = pg + 0x1000;
    if (en && pg) {
        ULONG r0 = refs_of((IUnknown *)font), got = 77;
        DWORD code;
        IConnectionPoint *cp = NULL, *two[2] = { NULL, NULL };
        struct enum_call c = { en, 1, (IConnectionPoint **)bad, NULL, NULL, 0 };
        HRESULT hr = guarded(call_next, &c, &code);
        CHECK(hr == E_POINTER && !code, "Next(bad out) -> E_POINTER (hr=0x%lx code=0x%lx)", (unsigned long)hr, (unsigned long)code);
        c.out = &cp; c.got = (ULONG *)bad;
        hr = guarded(call_next, &c, &code);
        CHECK(hr == E_POINTER && !code && !cp, "Next(bad got) -> E_POINTER, nothing written (hr=0x%lx code=0x%lx cp=%p)",
              (unsigned long)hr, (unsigned long)code, (void *)cp);
        CHECK(refs_of((IUnknown *)font) == r0, "no reference taken by refused Next (%lu, want %lu)", refs_of((IUnknown *)font), r0);
        hr = IEnumConnectionPoints_Next(en, 2, two, &got);
        CHECK(hr == S_OK && got == 2 && two[0] && two[1], "refused calls kept the position: Next(2) hr=0x%lx got=%lu", (unsigned long)hr, got);
        for (int i = 0; i < 2; i++) if (two[i]) IConnectionPoint_Release(two[i]);
        /* room for exactly the one item that is left: only what is written is probed */
        IEnumConnectionPoints_Reset(en);
        IEnumConnectionPoints_Skip(en, 1);
        IConnectionPoint **last = (IConnectionPoint **)((BYTE *)bad - sizeof(void *));
        *last = NULL; got = 77;
        c.n = 5; c.out = last; c.got = &got;
        hr = guarded(call_next, &c, &code);
        CHECK(hr == S_FALSE && got == 1 && *last && !code, "Next(5) with room for the last one: hr=0x%lx got=%lu code=0x%lx",
              (unsigned long)hr, got, (unsigned long)code);
        if (*last) IConnectionPoint_Release(*last);
        c.clone = (IEnumConnectionPoints **)bad;
        hr = guarded(call_clone, &c, &code);
        CHECK(hr == E_POINTER && !code, "Clone(bad) -> E_POINTER (hr=0x%lx code=0x%lx)", (unsigned long)hr, (unsigned long)code);
        IEnumConnectionPoints *cl = NULL;
        CHECK(IEnumConnectionPoints_Clone(en, &cl) == S_OK && cl, "Clone");
        if (cl) IEnumConnectionPoints_Release(cl);
        CHECK(refs_of((IUnknown *)font) == r0, "font references balanced (%lu, want %lu)", refs_of((IUnknown *)font), r0);
    }
    if (pg) VirtualFree(pg, 0, MEM_RELEASE);
    if (en) IEnumConnectionPoints_Release(en);
    if (cpc) IConnectionPointContainer_Release(cpc);
    if (font) IFont_Release(font);
}

/* ------------------------------------------------------------------ CN14-SIB-UNIFY: size queries */
static void test_sd_sizes(void)
{
    SECURITY_DESCRIPTOR abs;
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD sl = sizeof sid;
    CHECK(InitializeSecurityDescriptor(&abs, SECURITY_DESCRIPTOR_REVISION) && CreateWellKnownSid(WinWorldSid, NULL, sid, &sl) &&
          SetSecurityDescriptorOwner(&abs, sid, FALSE), "absolute descriptor with an owner");
    DWORD len = 0;
    SetLastError(0);
    CHECK(!MakeSelfRelativeSD(&abs, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 32,
          "MakeSelfRelativeSD size query: err=%lu len=%lu", GetLastError(), len);
    typedef LONG (WINAPI *mk_t)(void *, void *, ULONG *);
    mk_t mk = (mk_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlMakeSelfRelativeSD");
    ULONG nlen = 0;
    LONG st = mk ? mk(&abs, NULL, &nlen) : 0;
    CHECK(st == (LONG)0xC0000023 && nlen == 32, "RtlMakeSelfRelativeSD size query: st=0x%lx len=%lu", (unsigned long)st, nlen);
    BYTE rel[64];
    len = sizeof rel;
    CHECK(MakeSelfRelativeSD(&abs, rel, &len), "MakeSelfRelativeSD");
    DWORD al = 0, dl = 0, sacl = 0, ol = 0, gl = 0;
    SetLastError(0);
    CHECK(!MakeAbsoluteSD(rel, NULL, &al, NULL, &dl, NULL, &sacl, NULL, &ol, NULL, &gl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          al == sizeof(SECURITY_DESCRIPTOR) && ol == 12 && !dl && !sacl && !gl,
          "MakeAbsoluteSD size query: err=%lu abs=%lu owner=%lu", GetLastError(), al, ol);
}

/* ------------------------------------------------------------------ mshtml */
static void pump(void)
{
    MSG m;
    for (int i = 0; i < 64 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); i++) DispatchMessageW(&m);
}
static IHTMLDocument2 *load_doc(const char *html)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    IStream *stm = NULL;
    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc)) || !doc) return NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi))) {
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(html));
        memcpy(GlobalLock(hg), html, strlen(html));
        GlobalUnlock(hg);
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm))) { IPersistStreamInit_Load(psi, stm); IStream_Release(stm); }
        IPersistStreamInit_Release(psi);
    }
    pump();
    return doc;
}
static HWND thread_async_window(void)
{
    for (HWND w = NULL; (w = FindWindowExW(HWND_MESSAGE, w, L"TTMSHTMLASYNC", NULL)); )
        if (GetWindowThreadProcessId(w, NULL) == GetCurrentThreadId()) return w;
    return NULL;
}

/* H11W-1I-P4c */
static void *g_first_fiber;
static HWND g_w;
static volatile LONG g_destroys, g_destroys_at_delete, g_alive_at_delete;
static LRESULT CALLBACK cwp(int code, WPARAM wp, LPARAM lp)
{
    const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
    if (code >= 0 && c->message == WM_DESTROY && c->hwnd == g_w) InterlockedIncrement(&g_destroys);
    return CallNextHookEx(NULL, code, wp, lp);
}
static void WINAPI second_fiber(void *p)
{
    (void)p;
    DeleteFiber(g_first_fiber);
    g_destroys_at_delete = g_destroys;
    g_alive_at_delete = IsWindow(g_w);
    ExitThread(0);   /* on this fiber: its FLS values are the ones the thread's end goes through */
}
static DWORD WINAPI fiber_thread(void *p)
{
    (void)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_first_fiber = ConvertThreadToFiber(NULL);
    SetWindowsHookExW(WH_CALLWNDPROC, cwp, NULL, GetCurrentThreadId());
    IHTMLDocument2 *doc = load_doc("<html><body>fiber</body></html>");
    g_w = thread_async_window();
    if (doc) IHTMLDocument2_Release(doc);
    void *f2 = CreateFiber(0, second_fiber, NULL);
    if (g_first_fiber && g_w && f2) SwitchToFiber(f2);
    return 1;
}
static void test_fiber_window(void)
{
    HANDLE t = CreateThread(NULL, 0, fiber_thread, NULL, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 4000) == WAIT_OBJECT_0, "fiber thread ended");
    CHECK(g_w != NULL, "the thread had its TTMSHTMLASYNC window");
    CHECK(g_alive_at_delete && g_destroys_at_delete == 0, "DeleteFiber of the first fiber kept the window (alive=%ld destroys=%ld)",
          g_alive_at_delete, g_destroys_at_delete);
    CHECK(g_destroys == 1, "the thread's end destroyed it with WM_DESTROY (%ld)", g_destroys);
    if (t) CloseHandle(t);
}

/* H11W-1I-P4b */
typedef struct { IDispatchEx dex; LONG refs; } Thrower;
static HRESULT WINAPI th_qi(IDispatchEx *p, REFIID r, void **v)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IDispatchEx)) { IDispatchEx_AddRef(p); *v = p; return S_OK; }
    *v = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI th_ar(IDispatchEx *p) { return (ULONG)InterlockedIncrement(&((Thrower *)p)->refs); }
static ULONG WINAPI th_rl(IDispatchEx *p) { return (ULONG)InterlockedDecrement(&((Thrower *)p)->refs); }
static HRESULT WINAPI th_tic(IDispatchEx *p, UINT *n) { (void)p; *n = 0; return S_OK; }
static HRESULT WINAPI th_ti(IDispatchEx *p, UINT i, LCID l, ITypeInfo **t) { (void)p; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI th_ids(IDispatchEx *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)p; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI th_inv(IDispatchEx *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)p; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)vr; (void)ei; (void)ae;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI th_gdi(IDispatchEx *p, BSTR b, DWORD f, DISPID *id) { (void)p; (void)b; (void)f; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI th_iex(IDispatchEx *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)sp;
    return th_inv(p, id, &IID_NULL, l, f, dp, vr, ei, NULL);
}
static HRESULT WINAPI th_dn(IDispatchEx *p, BSTR b, DWORD f) { (void)p; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI th_di(IDispatchEx *p, DISPID id) { (void)p; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI th_mp(IDispatchEx *p, DISPID id, DWORD f, DWORD *o) { (void)p; (void)id; (void)f; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI th_mn(IDispatchEx *p, DISPID id, BSTR *o) { (void)p; (void)id; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI th_nx(IDispatchEx *p, DWORD f, DISPID id, DISPID *o) { (void)p; (void)f; (void)id; (void)o; return S_FALSE; }
static HRESULT WINAPI th_ns(IDispatchEx *p, IUnknown **o) { (void)p; (void)o; return E_NOTIMPL; }
static IDispatchExVtbl g_th_vtbl = { th_qi, th_ar, th_rl, th_tic, th_ti, th_ids, th_inv, th_gdi, th_iex, th_dn, th_di, th_mp, th_mn, th_nx, th_ns };

struct ev_call { IEventTarget *et; IDOMEvent *ev; IHTMLElement3 *e3; BSTR name; IHTMLElement *el; };
static void call_click(void *p) { struct ev_call *c = p; IHTMLElement_click(c->el); }
static void call_dispatch(void *p) { struct ev_call *c = p; VARIANT_BOOL r; IEventTarget_dispatchEvent(c->et, c->ev, &r); }
static void call_fire(void *p) { struct ev_call *c = p; VARIANT_BOOL r; IHTMLElement3_fireEvent(c->e3, c->name, NULL, &r); }

static void test_event_unwind(void)
{
    IHTMLDocument2 *doc = load_doc("<!DOCTYPE html><html><body><div id=\"p\"><div id=\"b\">x</div></div></body></html>");
    CHECK(doc != NULL, "mshtml document");
    if (!doc) return;
    IHTMLDocument3 *d3 = NULL;
    IDocumentEvent *de = NULL;
    IHTMLElement *el = NULL, *par = NULL;
    IEventTarget *et = NULL;
    IHTMLElement2 *e2 = NULL;
    IHTMLElement3 *e3 = NULL;
    IDOMEvent *ev = NULL;
    BSTR pid = SysAllocString(L"p"), id = SysAllocString(L"b"), click = SysAllocString(L"click"), onclick = SysAllocString(L"onclick"), cls = SysAllocString(L"Event");
    IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&d3);
    IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentEvent, (void **)&de);
    if (d3) { IHTMLDocument3_getElementById(d3, id, &el); IHTMLDocument3_getElementById(d3, pid, &par); }
    if (el) {
        IHTMLElement_QueryInterface(el, &kIID_IEventTarget, (void **)&et);
        IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2);
        IHTMLElement_QueryInterface(el, &IID_IHTMLElement3, (void **)&e3);
    }
    if (de && IDocumentEvent_createEvent(de, cls, &ev) == S_OK && ev) IDOMEvent_initEvent(ev, click, VARIANT_TRUE, VARIANT_TRUE);
    CHECK(et && e2 && e3 && ev && par, "element interfaces and event");
    if (et && e2 && e3 && ev && par) {
        Thrower th = { { &g_th_vtbl }, 1 };
        struct ev_call c = { et, ev, e3, onclick, el };
        struct seh_node sn = { 0 };
        ULONG r0 = refs_of((IUnknown *)el), p0 = refs_of((IUnknown *)par);
        IEventTarget_addEventListener(et, click, (IDispatch *)&th.dex, VARIANT_FALSE);
        seh_run(call_click, &c, &sn);
        CHECK(sn.code == 0xE0001440u, "click: the handler's exception came out (0x%lx)", (unsigned long)sn.code);
        CHECK(refs_of((IUnknown *)el) == r0 && refs_of((IUnknown *)par) == p0, "click unwind left no reference (element %lu/%lu, parent %lu/%lu)",
              refs_of((IUnknown *)el), r0, refs_of((IUnknown *)par), p0);
        sn.code = 0;
        seh_run(call_dispatch, &c, &sn);
        CHECK(sn.code == 0xE0001440u, "dispatchEvent: the handler's exception came out (0x%lx)", (unsigned long)sn.code);
        IEventTarget_removeEventListener(et, click, (IDispatch *)&th.dex, VARIANT_FALSE);
        /* (the event keeps its target, the element: the parent is on the path only) */
        CHECK(refs_of((IUnknown *)par) == p0, "dispatchEvent unwind left no reference on the path (%lu, want %lu)", refs_of((IUnknown *)par), p0);
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IHTMLElement2_attachEvent(e2, onclick, (IDispatch *)&th.dex, &ok) == S_OK && ok, "attachEvent");
        sn.code = 0;
        seh_run(call_fire, &c, &sn);
        CHECK(sn.code == 0xE0001440u, "fireEvent: the handler's exception came out (0x%lx)", (unsigned long)sn.code);
        IHTMLElement2_detachEvent(e2, onclick, (IDispatch *)&th.dex);
        CHECK(refs_of((IUnknown *)par) == p0, "fireEvent unwind left no reference on the path (%lu, want %lu)", refs_of((IUnknown *)par), p0);
    }
    if (ev) IDOMEvent_Release(ev);
    if (e3) IHTMLElement3_Release(e3);
    if (e2) IHTMLElement2_Release(e2);
    if (et) IEventTarget_Release(et);
    if (el) IHTMLElement_Release(el);
    if (par) IHTMLElement_Release(par);
    if (de) IDocumentEvent_Release(de);
    if (d3) IHTMLDocument3_Release(d3);
    IHTMLDocument2_Release(doc);
    SysFreeString(pid); SysFreeString(id); SysFreeString(click); SysFreeString(onclick); SysFreeString(cls);
}

/* ------------------------------------------------------------------ H11U-14-P4 */
static LRESULT CALLBACK cbt_live(int c, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, c, w, l); }
static LRESULT CALLBACK cbt_other(int c, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, c, w, l); }
static void test_hook_records(void)
{
    CHECK(SetWindowsHookW(WH_CBT, (HOOKPROC)cbt_live) != NULL, "SetWindowsHookW (live)");
    int bad = 0;
    for (int i = 0; i < 4100; i++) {
        HHOOK h = (HHOOK)SetWindowsHookW(WH_CBT, (HOOKPROC)cbt_other);
        if (!h || !UnhookWindowsHookEx(h)) bad++;
    }
    CHECK(!bad, "4100 SetWindowsHookW + UnhookWindowsHookEx (%d failed)", bad);
    CHECK(UnhookWindowsHook(WH_CBT, (HOOKPROC)cbt_live), "UnhookWindowsHook still finds the live hook");
    CHECK(!UnhookWindowsHook(WH_CBT, (HOOKPROC)cbt_other), "no record of a removed hook is left");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_snap_enum();
    test_sd_sizes();
    test_hook_records();
    test_event_unwind();
    test_fiber_window();
    CoUninitialize();
    if (g_fails) { fprintf(stderr, "TEST_OPUS_P4_UNIFY_1440 FAILED (%d/%d)\n", g_fails, g_checks); return 1; }
    printf("TEST_OPUS_P4_UNIFY_1440 OK (%d checks)\n", g_checks);
    return 0;
}
