/*
 * Wave B3 UnwindUndo(at_end=true) + CallRefs TerminateThread & SEH regression test
 * (test_h24_unwind_b3_1440), dual-arch:
 *   1. src/util/call_refs.h:52       urlmon!CopyBindInfo CallRefs TerminateThread + SEH unwind
 *   2. src/comctl32.cpp:2754,2948    SetWindowSubclass / DefSubclassProc TerminateThread + SEH unwind
 *   3. src/iphlpapi.cpp:1340,1703    NotifyIpInterfaceChange initial cb TerminateThread + SEH + NotifyAddrChange
 *   4. src/msxml_http.cpp:687,1232   ServerXMLHTTP60 sink_pin_undo & send_end_undo TerminateThread + SEH unwind
 *   5. src/p2_security_ext.cpp:456,584 AuthzInitializeContextFromSid/Token ComputeDynamicGroups TerminateThread + SEH
 */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE00024B3u
static void raise_it(void) { RaiseException(EXC_CODE, 0, 0, NULL); }

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

static HANDLE g_never_ev = NULL;

/* ================================================================== 1. CallRefs (urlmon!CopyBindInfo) */
typedef struct {
    ULONG cbSize;
    LPWSTR szExtraInfo;
    STGMEDIUM stgmedData;
    DWORD grfBindInfoF;
    DWORD dwBindVerb;
    LPWSTR szCustomVerb;
    DWORD cbstgmedData;
    DWORD dwOptions;
    DWORD dwOptionsFlags;
    DWORD dwCodePage;
    SECURITY_ATTRIBUTES securityAttributes;
    IID iid;
    IUnknown *pUnk;
    DWORD dwReserved;
} BINDINFO_T;

typedef HRESULT (WINAPI *pfn_CopyBindInfo)(const BINDINFO_T *, BINDINFO_T *);
typedef void (WINAPI *pfn_ReleaseBindInfo)(BINDINFO_T *);

typedef struct {
    void **vt;
    volatile LONG refs;
    int mode; /* 0 = normal, 1 = block for TerminateThread, 2 = raise SEH */
    HANDLE ready_ev;
} BindUnk;

static HRESULT WINAPI bu_qi(BindUnk *o, REFIID r, void **p) { (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI bu_ar(BindUnk *o)
{
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->mode == 1) {
        SetEvent(o->ready_ev);
        WaitForSingleObject(g_never_ev, INFINITE);
    } else if (o->mode == 2) {
        raise_it();
    }
    return r;
}
static ULONG WINAPI bu_rel(BindUnk *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static void *g_bu_vt[3] = { (void *)bu_qi, (void *)bu_ar, (void *)bu_rel };

typedef struct { pfn_CopyBindInfo pCopy; BindUnk *unk; } BindWork;
static DWORD WINAPI bind_term_worker(void *arg)
{
    BindWork *w = (BindWork *)arg;
    BINDINFO_T src, dst;
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.cbSize = sizeof(src);
    src.szExtraInfo = (LPWSTR)L"extra_pin_for_callrefs";
    src.pUnk = (IUnknown *)w->unk;
    dst.cbSize = sizeof(dst);
    w->pCopy(&src, &dst);
    return 0;
}
static void bind_seh_call(void *arg) { bind_term_worker(arg); }

static void test_1_call_refs(void)
{
    HMODULE urlmon = LoadLibraryA("urlmon.dll");
    CHECK(urlmon != NULL, "LoadLibrary urlmon.dll");
    if (!urlmon) return;
    pfn_CopyBindInfo pCopy = (pfn_CopyBindInfo)GetProcAddress(urlmon, "CopyBindInfo");
    pfn_ReleaseBindInfo pRel = (pfn_ReleaseBindInfo)GetProcAddress(urlmon, "ReleaseBindInfo");
    CHECK(pCopy && pRel, "urlmon CopyBindInfo/ReleaseBindInfo exports");
    if (!pCopy || !pRel) return;

    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    BindUnk unk = { g_bu_vt, 1, 1, ready };
    BindWork w = { pCopy, &unk };

    for (int i = 0; i < 8; i++) {
        ResetEvent(ready);
        HANDLE th = CreateThread(NULL, 0, bind_term_worker, &w, 0, NULL);
        CHECK(th != NULL, "CreateThread bind_term_worker %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(ready, 2000) == WAIT_OBJECT_0, "CopyBindInfo AddRef entered %d", i);
        CHECK(TerminateThread(th, 0), "TerminateThread mid-CopyBindInfo %d", i);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "bind_term_worker exited %d", i);
        CloseHandle(th);
    }

    /* SEH unwind out of CopyBindInfo still works cleanly */
    unk.mode = 2;
    CHECK(unwinds(bind_seh_call, &w), "CopyBindInfo SEH unwind");

    /* Normal CopyBindInfo still works after TerminateThread + SEH */
    unk.mode = 0;
    unk.refs = 1;
    BINDINFO_T src, dst;
    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.cbSize = sizeof(src);
    src.szExtraInfo = (LPWSTR)L"ok";
    src.pUnk = (IUnknown *)&unk;
    dst.cbSize = sizeof(dst);
    CHECK(pCopy(&src, &dst) == S_OK && dst.pUnk == (IUnknown *)&unk && unk.refs == 2, "CopyBindInfo normal post-term");
    pRel(&dst);
    CHECK(unk.refs == 1, "ReleaseBindInfo post-term refs=%ld", (long)unk.refs);
    CloseHandle(ready);
}

/* ================================================================== 2. comctl32 subclassing */
typedef LRESULT (CALLBACK *SUBCLASSPROC_T)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *pfn_SetWindowSubclass)(HWND, SUBCLASSPROC_T, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *pfn_GetWindowSubclass)(HWND, SUBCLASSPROC_T, UINT_PTR, DWORD_PTR *);
typedef BOOL (WINAPI *pfn_RemoveWindowSubclass)(HWND, SUBCLASSPROC_T, UINT_PTR);
typedef LRESULT (WINAPI *pfn_DefSubclassProc)(HWND, UINT, WPARAM, LPARAM);

static pfn_SetWindowSubclass g_SetSub;
static pfn_GetWindowSubclass g_GetSub;
static pfn_RemoveWindowSubclass g_RemSub;
static pfn_DefSubclassProc g_DefSub;

static HANDLE g_sub_ready;
static volatile LONG g_sub_mode; /* 0 = passthrough, 1 = block, 2 = SEH raise */

static LRESULT CALLBACK inner_subproc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_APP + 1) {
        LONG mode = InterlockedCompareExchange(&g_sub_mode, 0, 0);
        if (mode == 1) {
            SetEvent(g_sub_ready);
            WaitForSingleObject(g_never_ev, INFINITE);
        } else if (mode == 2) {
            raise_it();
        }
        return 42;
    }
    return g_DefSub(h, m, w, l);
}

static LRESULT CALLBACK outer_subproc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    return g_DefSub(h, m, w, l);
}

static DWORD WINAPI sub_send_worker(void *arg)
{
    HWND *out_h = (HWND *)arg;
    HWND hw = CreateWindowExW(0, L"STATIC", L"b3w", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    if (!hw) return 1;
    *out_h = hw;
    g_SetSub(hw, inner_subproc, 1, 0xAA);
    g_SetSub(hw, outer_subproc, 2, 0xBB);
    SendMessageW(hw, WM_APP + 1, 0, 0);
    return 0;
}

static void sub_seh_send(void *arg) { SendMessageW((HWND)arg, WM_APP + 1, 0, 0); }

static DWORD WINAPI sub_churn_worker(void *arg)
{
    HWND h = (HWND)arg;
    SetEvent(g_sub_ready);
    for (;;) {
        g_SetSub(h, outer_subproc, 99, 0x1234);
        g_RemSub(h, outer_subproc, 99);
    }
    return 0;
}

static void test_2_comctl32(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary comctl32.dll");
    if (!cc) return;
    g_SetSub = (pfn_SetWindowSubclass)GetProcAddress(cc, "SetWindowSubclass");
    if (!g_SetSub) g_SetSub = (pfn_SetWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(410));
    g_GetSub = (pfn_GetWindowSubclass)GetProcAddress(cc, "GetWindowSubclass");
    if (!g_GetSub) g_GetSub = (pfn_GetWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(411));
    g_RemSub = (pfn_RemoveWindowSubclass)GetProcAddress(cc, "RemoveWindowSubclass");
    if (!g_RemSub) g_RemSub = (pfn_RemoveWindowSubclass)GetProcAddress(cc, MAKEINTRESOURCEA(412));
    g_DefSub = (pfn_DefSubclassProc)GetProcAddress(cc, "DefSubclassProc");
    if (!g_DefSub) g_DefSub = (pfn_DefSubclassProc)GetProcAddress(cc, MAKEINTRESOURCEA(413));
    CHECK(g_SetSub && g_GetSub && g_RemSub && g_DefSub, "comctl32 subclass exports");
    if (!g_SetSub || !g_GetSub || !g_RemSub || !g_DefSub) return;

    g_sub_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    HWND h = CreateWindowExW(0, L"STATIC", L"b3", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExW message window");
    if (!h) { CloseHandle(g_sub_ready); return; }

    /* 2a. DefSubclassProc ref_undo (at_end=false) under TerminateThread (worker owns its own HWND) */
    for (int i = 0; i < 6; i++) {
        HWND hw = NULL;
        InterlockedExchange(&g_sub_mode, 1);
        ResetEvent(g_sub_ready);
        HANDLE th = CreateThread(NULL, 0, sub_send_worker, &hw, 0, NULL);
        CHECK(th != NULL, "CreateThread sub_send_worker %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(g_sub_ready, 2000) == WAIT_OBJECT_0, "DefSubclassProc inner entered %d", i);
        CHECK(TerminateThread(th, 0), "TerminateThread mid-DefSubclassProc %d", i);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "sub_send_worker exited %d", i);
        CloseHandle(th);
        if (hw) {
            DWORD_PTR rv = 0;
            CHECK(g_GetSub(hw, inner_subproc, 1, &rv) && rv == 0xAA, "GetWindowSubclass post-term %d", i);
        }
    }

    /* 2b. SEH unwind through outer_subproc -> DefSubclassProc -> inner_subproc on main thread HWND */
    CHECK(g_SetSub(h, inner_subproc, 1, 0xAA), "SetWindowSubclass inner");
    CHECK(g_SetSub(h, outer_subproc, 2, 0xBB), "SetWindowSubclass outer");
    InterlockedExchange(&g_sub_mode, 2);
    CHECK(unwinds(sub_seh_send, (void *)h), "DefSubclassProc SEH unwind");

    InterlockedExchange(&g_sub_mode, 0);
    CHECK(SendMessageW(h, WM_APP + 1, 0, 0) == 42, "Subclass dispatch still works post-SEH");
    DWORD_PTR ref_val = 0;
    CHECK(g_GetSub(h, inner_subproc, 1, &ref_val) && ref_val == 0xAA, "GetWindowSubclass inner");
    CHECK(g_RemSub(h, outer_subproc, 2), "RemoveWindowSubclass outer");
    CHECK(g_RemSub(h, inner_subproc, 1), "RemoveWindowSubclass inner");

    /* 2c. SetWindowSubclass install_undo + RemoveWindowSubclass race under TerminateThread (exercises CHAIN_DEAD + reap) */
    for (int i = 0; i < 6; i++) {
        ResetEvent(g_sub_ready);
        HANDLE th = CreateThread(NULL, 0, sub_churn_worker, (void *)h, 0, NULL);
        if (!th) break;
        WaitForSingleObject(g_sub_ready, 1000);
        Sleep(5);
        CHECK(TerminateThread(th, 0), "TerminateThread sub_churn_worker %d", i);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "sub_churn_worker exited %d", i);
        CloseHandle(th);
        /* Clean state check: Set/Get/Send/Remove must recover GWLP_WNDPROC and never hang or wedge */
        CHECK(g_SetSub(h, inner_subproc, 7, 0x77), "SetWindowSubclass post-churn %d", i);
        ref_val = 0;
        CHECK(g_GetSub(h, inner_subproc, 7, &ref_val) && ref_val == 0x77, "GetWindowSubclass post-churn %d", i);
        CHECK(SendMessageW(h, WM_APP + 1, 0, 0) == 42, "SendMessageW post-churn %d", i);
        CHECK(g_RemSub(h, inner_subproc, 7), "RemoveWindowSubclass post-churn %d", i);
        g_RemSub(h, outer_subproc, 99);
    }

    DestroyWindow(h);
    CloseHandle(g_sub_ready);
}

/* ================================================================== 3. iphlpapi NotifyIpInterfaceChange / NotifyAddrChange */
typedef void (WINAPI *MIB_CB_T)(void *, void *, DWORD);
typedef DWORD (WINAPI *pfn_NotifyIpIf)(USHORT, MIB_CB_T, void *, BOOLEAN, HANDLE *);
typedef DWORD (WINAPI *pfn_CancelMib)(HANDLE);
typedef DWORD (WINAPI *pfn_NotifyAddr)(HANDLE *, LPOVERLAPPED);
typedef BOOL (WINAPI *pfn_CancelIp)(LPOVERLAPPED);

typedef struct {
    HANDLE ready_ev;
    int mode; /* 0 = normal, 1 = block for TerminateThread, 2 = SEH raise */
    volatile LONG calls;
} IpCtx;

static void WINAPI ip_cb(void *ctx, void *row, DWORD type)
{
    (void)row; (void)type;
    IpCtx *c = (IpCtx *)ctx;
    InterlockedIncrement(&c->calls);
    if (c->mode == 1) {
        SetEvent(c->ready_ev);
        WaitForSingleObject(g_never_ev, INFINITE);
    } else if (c->mode == 2) {
        raise_it();
    }
}

typedef struct { pfn_NotifyIpIf pNotify; IpCtx *ctx; HANDLE h; } IpWork;
static DWORD WINAPI ip_term_worker(void *arg)
{
    IpWork *w = (IpWork *)arg;
    w->pNotify(AF_UNSPEC, ip_cb, w->ctx, TRUE, &w->h);
    return 0;
}
static void ip_seh_call(void *arg) { ip_term_worker(arg); }

static void test_3_iphlpapi(void)
{
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibrary iphlpapi.dll");
    if (!iph) return;
    pfn_NotifyIpIf pNotify = (pfn_NotifyIpIf)GetProcAddress(iph, "NotifyIpInterfaceChange");
    pfn_CancelMib pCancel = (pfn_CancelMib)GetProcAddress(iph, "CancelMibChangeNotify2");
    pfn_NotifyAddr pAddr = (pfn_NotifyAddr)GetProcAddress(iph, "NotifyAddrChange");
    pfn_CancelIp pCancelIp = (pfn_CancelIp)GetProcAddress(iph, "CancelIPChangeNotify");
    CHECK(pNotify && pCancel && pAddr && pCancelIp, "iphlpapi notify exports");
    if (!pNotify || !pCancel || !pAddr || !pCancelIp) return;

    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    IpCtx ctx = { ready, 1, 0 };

    /* 3a. TerminateThread inside initial notification callback -> on_unwind retires mib_sub safely */
    for (int i = 0; i < 6; i++) {
        ResetEvent(ready);
        IpWork w = { pNotify, &ctx, NULL };
        HANDLE th = CreateThread(NULL, 0, ip_term_worker, &w, 0, NULL);
        CHECK(th != NULL, "CreateThread ip_term_worker %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(ready, 2000) == WAIT_OBJECT_0, "NotifyIpInterfaceChange initial cb entered %d", i);
        CHECK(TerminateThread(th, 0), "TerminateThread mid-NotifyIpInterfaceChange %d", i);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "ip_term_worker exited %d", i);
        CloseHandle(th);
        CHECK(w.h != NULL, "NotifyIpInterfaceChange wrote handle before cb %d", i);
        if (w.h) CHECK(pCancel(w.h) == NO_ERROR, "CancelMibChangeNotify2 post-term %d", i);
    }

    /* 3b. SEH unwind inside initial notification callback */
    ctx.mode = 2;
    IpWork sw = { pNotify, &ctx, NULL };
    CHECK(unwinds(ip_seh_call, &sw), "NotifyIpInterfaceChange SEH unwind");
    if (sw.h) CHECK(pCancel(sw.h) == NO_ERROR, "CancelMibChangeNotify2 post-SEH");

    /* 3c. Normal subscribe + NotifyAddrChange/CancelIPChangeNotify still work & drain retired_subs */
    ctx.mode = 0;
    ctx.calls = 0;
    HANDLE hsub = NULL;
    CHECK(pNotify(AF_UNSPEC, ip_cb, &ctx, TRUE, &hsub) == NO_ERROR && hsub && ctx.calls >= 1,
          "NotifyIpInterfaceChange normal post-term");
    if (hsub) CHECK(pCancel(hsub) == NO_ERROR, "CancelMibChangeNotify2 normal");

    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE nh = NULL;
    DWORD rc = pAddr(&nh, &ov);
    CHECK(rc == ERROR_IO_PENDING && nh != NULL, "NotifyAddrChange async rc=%lu", (unsigned long)rc);
    CHECK(pCancelIp(&ov), "CancelIPChangeNotify");
    CloseHandle(ov.hEvent);
    CloseHandle(ready);
}

/* ================================================================== 4. msxml_http sink_pin_undo & send_end_undo */
static const GUID CLSID_SXH60 = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID IID_SXH2    = { 0x2e01311b, 0xc322, 0x4b0a, { 0xbd, 0x77, 0xb9, 0x0c, 0xfd, 0xc8, 0xdc, 0xe7 } };

typedef HRESULT (WINAPI *sxh_open_t)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
typedef HRESULT (WINAPI *sxh_send_t)(void *, VARIANT);
typedef HRESULT (WINAPI *sxh_abort_t)(void *);
typedef HRESULT (WINAPI *sxh_state_t)(void *, LONG *);
typedef HRESULT (WINAPI *sxh_putsink_t)(void *, IDispatch *);
typedef ULONG   (WINAPI *com_rel_t)(void *);

typedef struct {
    void **vt;
    volatile LONG refs;
    int mode; /* 0 = normal, 1 = block on AddRef, 2 = SEH raise on AddRef */
    HANDLE ready_ev;
} BlockingSink;

static HRESULT WINAPI bs_qi(BlockingSink *o, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&o->refs);
        *p = o;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bs_ar(BlockingSink *o)
{
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->mode == 1) {
        SetEvent(o->ready_ev);
        WaitForSingleObject(g_never_ev, INFINITE);
    } else if (o->mode == 2) {
        raise_it();
    }
    return r;
}
static ULONG WINAPI bs_rel(BlockingSink *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI bs_tic(BlockingSink *o, UINT *n) { (void)o; *n = 0; return S_OK; }
static HRESULT WINAPI bs_ti(BlockingSink *o, UINT i, LCID l, ITypeInfo **t) { (void)o; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI bs_ids(BlockingSink *o, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)o; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI bs_inv(BlockingSink *o, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae)
{ (void)o; (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)ae; return S_OK; }
static void *g_bs_vt[7] = { (void *)bs_qi, (void *)bs_ar, (void *)bs_rel, (void *)bs_tic, (void *)bs_ti, (void *)bs_ids, (void *)bs_inv };

static DWORD WINAPI sxh_open_worker(void *arg)
{
    void *sxh = arg;
    void **vt = *(void ***)sxh;
    BSTR m = SysAllocString(L"GET");
    BSTR u = SysAllocString(L"http://127.0.0.1:1/");
    VARIANT va, ve;
    VariantInit(&va); va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
    VariantInit(&ve);
    ((sxh_open_t)vt[7])(sxh, m, u, va, ve, ve);
    SysFreeString(m);
    SysFreeString(u);
    return 0;
}
static void sxh_open_seh(void *arg) { sxh_open_worker(arg); }

/* Blocking IStream to trigger streaming send() -> send_end_undo */
typedef struct {
    void **vt;
    volatile LONG refs;
    int mode; /* 1 = block on stream_body Read, 2 = SEH raise on stream_body Read */
    volatile LONG reads;
    HANDLE ready_ev;
} BlockingStream;

static HRESULT WINAPI stm_qi(BlockingStream *o, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ISequentialStream) || IsEqualGUID(r, &IID_IStream)) {
        InterlockedIncrement(&o->refs);
        *p = o;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stm_ar(BlockingStream *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI stm_rel(BlockingStream *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI stm_read(BlockingStream *o, void *pv, ULONG cb, ULONG *pcbRead)
{
    LONG n = InterlockedIncrement(&o->reads);
    if (n <= 2) {
        /* First two reads fill >64 KiB in prepare_body so send() switches to streaming BodySource::STREAM */
        memset(pv, 'A', cb);
        if (pcbRead) *pcbRead = cb;
        return S_OK;
    }
    if (o->mode == 1) {
        SetEvent(o->ready_ev);
        WaitForSingleObject(g_never_ev, INFINITE);
    } else if (o->mode == 2) {
        raise_it();
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI stm_write(BlockingStream *o, const void *pv, ULONG cb, ULONG *pcb)
{ (void)o; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI stm_seek(BlockingStream *o, LARGE_INTEGER mv, DWORD orig, ULARGE_INTEGER *np)
{ (void)o; (void)mv; (void)orig; (void)np; return E_NOTIMPL; }
static void *g_stm_vt[6] = { (void *)stm_qi, (void *)stm_ar, (void *)stm_rel, (void *)stm_read, (void *)stm_write, (void *)stm_seek };

typedef struct { void *sxh; BlockingStream *stm; } SendWork;
static DWORD WINAPI sxh_send_worker(void *arg)
{
    SendWork *w = (SendWork *)arg;
    void **vt = *(void ***)w->sxh;
    VARIANT vb;
    VariantInit(&vb);
    vb.vt = VT_UNKNOWN;
    vb.punkVal = (IUnknown *)w->stm;
    ((sxh_send_t)vt[11])(w->sxh, vb);
    return 0;
}
static void sxh_send_seh(void *arg) { sxh_send_worker(arg); }

static DWORD WINAPI accept_sink_thread(void *arg)
{
    SOCKET ls = (SOCKET)(uintptr_t)arg;
    for (;;) {
        SOCKET c = accept(ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char buf[4096];
        while (recv(c, buf, sizeof(buf), 0) > 0) {}
        closesocket(c);
    }
    return 0;
}

static void test_4_msxml_http(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int uninit = SUCCEEDED(hr);
    void *sxh = NULL;
    hr = CoCreateInstance(&CLSID_SXH60, NULL, CLSCTX_INPROC_SERVER, &IID_SXH2, &sxh);
    CHECK(SUCCEEDED(hr) && sxh != NULL, "CoCreateInstance ServerXMLHTTP60 hr=0x%08lx", (unsigned long)hr);
    if (!sxh) { if (uninit) CoUninitialize(); return; }
    void **vt = *(void ***)sxh;
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, NULL);

    /* 4a. sink_pin_undo under TerminateThread + SEH unwind */
    BlockingSink sink = { g_bs_vt, 1, 0, ready };
    CHECK(((sxh_putsink_t)vt[20])(sxh, (IDispatch *)&sink) == S_OK, "put_onreadystatechange(sink)");

    for (int i = 0; i < 4; i++) {
        sink.mode = 1;
        ResetEvent(ready);
        HANDLE th = CreateThread(NULL, 0, sxh_open_worker, sxh, 0, NULL);
        CHECK(th != NULL, "CreateThread sxh_open_worker %d", i);
        if (!th) break;
        CHECK(WaitForSingleObject(ready, 2000) == WAIT_OBJECT_0, "sink AddRef entered %d", i);
        CHECK(TerminateThread(th, 0), "TerminateThread mid-set_state %d", i);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "sxh_open_worker exited %d", i);
        CloseHandle(th);
    }
    /* Replacing sink waits on sink_cv for all sink_pinners to drain: must not deadlock! */
    sink.mode = 0;
    CHECK(((sxh_putsink_t)vt[20])(sxh, NULL) == S_OK, "put_onreadystatechange(NULL) post-term did not hang");

    CHECK(((sxh_putsink_t)vt[20])(sxh, (IDispatch *)&sink) == S_OK, "put_onreadystatechange(sink) for SEH");
    sink.mode = 2;
    CHECK(unwinds(sxh_open_seh, sxh), "open() sink AddRef SEH unwind");
    sink.mode = 0;
    CHECK(((sxh_putsink_t)vt[20])(sxh, NULL) == S_OK, "put_onreadystatechange(NULL) post-SEH");

    /* 4b. send_end_undo under TerminateThread + SEH unwind (streaming upload to local loopback socket) */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            int slen = sizeof(sa);
            if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                listen(ls, 8) == 0 &&
                getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
                HANDLE ath = CreateThread(NULL, 0, accept_sink_thread, (void *)(uintptr_t)ls, 0, NULL);
                WCHAR url_buf[64];
                swprintf(url_buf, 64, L"http://127.0.0.1:%u/", (unsigned)ntohs(sa.sin_port));
                BSTR m = SysAllocString(L"POST");
                BSTR u = SysAllocString(url_buf);
                VARIANT va, ve;
                VariantInit(&va); va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
                VariantInit(&ve);

                for (int i = 0; i < 2; i++) {
                    CHECK(((sxh_open_t)vt[7])(sxh, m, u, va, ve, ve) == S_OK, "open POST for send_end_undo term %d", i);
                    BlockingStream stm = { g_stm_vt, 1, 1, 0, ready };
                    SendWork sw = { sxh, &stm };
                    ResetEvent(ready);
                    HANDLE th = CreateThread(NULL, 0, sxh_send_worker, &sw, 0, NULL);
                    CHECK(th != NULL, "CreateThread sxh_send_worker %d", i);
                    if (!th) break;
                    CHECK(WaitForSingleObject(ready, 3000) == WAIT_OBJECT_0, "stream_body IStream::Read entered %d", i);
                    CHECK(TerminateThread(th, 0), "TerminateThread mid-send %d", i);
                    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "sxh_send_worker exited %d", i);
                    CloseHandle(th);
                    LONG rs = -1;
                    CHECK(((sxh_state_t)vt[19])(sxh, &rs) == S_OK && rs == 0,
                          "send_end_undo reset readyState=0 post-term (got %ld)", (long)rs);
                }

                /* SEH unwind mid-stream_body */
                CHECK(((sxh_open_t)vt[7])(sxh, m, u, va, ve, ve) == S_OK, "open POST for send SEH");
                BlockingStream sstm = { g_stm_vt, 1, 2, 0, ready };
                SendWork ssw = { sxh, &sstm };
                CHECK(unwinds(sxh_send_seh, &ssw), "send() stream_body SEH unwind");
                LONG rs = -1;
                CHECK(((sxh_state_t)vt[19])(sxh, &rs) == S_OK && rs == 0, "send_stop_undo reset readyState=0 post-SEH");

                SysFreeString(m);
                SysFreeString(u);
                closesocket(ls);
                if (ath) { WaitForSingleObject(ath, 2000); CloseHandle(ath); }
            } else {
                closesocket(ls);
            }
        }
        WSACleanup();
    }

    ((com_rel_t)vt[2])(sxh);
    CloseHandle(ready);
    if (uninit) CoUninitialize();
}

/* ================================================================== 5. p2_security_ext Authz ctx_undo */
typedef BOOL (WINAPI *PFN_COMPUTE_DYN)(HANDLE, void *, SID_AND_ATTRIBUTES **, DWORD *, SID_AND_ATTRIBUTES **, DWORD *);
typedef BOOL (WINAPI *pfn_AuthzInitRM)(DWORD, void *, PFN_COMPUTE_DYN, void *, const WCHAR *, HANDLE *);
typedef BOOL (WINAPI *pfn_AuthzFreeRM)(HANDLE);
typedef BOOL (WINAPI *pfn_AuthzInitSid)(DWORD, PSID, HANDLE, void *, LUID, void *, HANDLE *);
typedef BOOL (WINAPI *pfn_AuthzInitTok)(DWORD, HANDLE, HANDLE, void *, LUID, void *, HANDLE *);
typedef BOOL (WINAPI *pfn_AuthzFreeCtx)(HANDLE);

typedef struct {
    int mode; /* 0 = normal, 1 = block for TerminateThread, 2 = SEH raise */
    HANDLE ready_ev;
} AuthzCbArg;

static BOOL WINAPI authz_dyn_cb(HANDLE hctx, void *arg, SID_AND_ATTRIBUTES **gsa, DWORD *gcnt,
                                SID_AND_ATTRIBUTES **rsa, DWORD *rcnt)
{
    (void)hctx;
    AuthzCbArg *a = (AuthzCbArg *)arg;
    *gsa = NULL; *gcnt = 0;
    *rsa = NULL; *rcnt = 0;
    if (a->mode == 1) {
        SetEvent(a->ready_ev);
        WaitForSingleObject(g_never_ev, INFINITE);
    } else if (a->mode == 2) {
        raise_it();
    }
    return TRUE;
}

typedef struct {
    pfn_AuthzInitSid pSid;
    pfn_AuthzInitTok pTok;
    HANDLE rm;
    HANDLE tok;
    void *sid;
    AuthzCbArg *cb_arg;
    int use_tok;
} AuthzWork;

static DWORD WINAPI authz_worker(void *arg)
{
    AuthzWork *w = (AuthzWork *)arg;
    LUID id = { 1, 0 };
    HANDLE hctx = NULL;
    if (w->use_tok) w->pTok(0, w->tok, w->rm, NULL, id, w->cb_arg, &hctx);
    else            w->pSid(0, w->sid, w->rm, NULL, id, w->cb_arg, &hctx);
    return 0;
}
static void authz_seh_call(void *arg) { authz_worker(arg); }

static void test_5_authz(void)
{
    HMODULE authz = LoadLibraryA("authz.dll");
    CHECK(authz != NULL, "LoadLibrary authz.dll");
    if (!authz) return;
    pfn_AuthzInitRM pInitRM = (pfn_AuthzInitRM)GetProcAddress(authz, "AuthzInitializeResourceManager");
    pfn_AuthzFreeRM pFreeRM = (pfn_AuthzFreeRM)GetProcAddress(authz, "AuthzFreeResourceManager");
    pfn_AuthzInitSid pInitSid = (pfn_AuthzInitSid)GetProcAddress(authz, "AuthzInitializeContextFromSid");
    pfn_AuthzInitTok pInitTok = (pfn_AuthzInitTok)GetProcAddress(authz, "AuthzInitializeContextFromToken");
    pfn_AuthzFreeCtx pFreeCtx = (pfn_AuthzFreeCtx)GetProcAddress(authz, "AuthzFreeContext");
    CHECK(pInitRM && pFreeRM && pInitSid && pInitTok && pFreeCtx, "authz exports");
    if (!pInitRM || !pFreeRM || !pInitSid || !pInitTok || !pFreeCtx) return;

    HANDLE rm = NULL;
    CHECK(pInitRM(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, authz_dyn_cb, NULL, L"b3_rm", &rm) && rm,
          "AuthzInitializeResourceManager");
    if (!rm) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok, "OpenProcessToken");
    static const BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    AuthzCbArg cba = { 1, ready };
    AuthzWork w = { pInitSid, pInitTok, rm, tok, (void *)sid, &cba, 0 };

    /* 5a. TerminateThread in FromSid & FromToken ComputeDynamicGroups */
    for (int use_tok = 0; use_tok <= 1; use_tok++) {
        if (use_tok && !tok) continue;
        w.use_tok = use_tok;
        cba.mode = 1;
        for (int i = 0; i < 4; i++) {
            ResetEvent(ready);
            HANDLE th = CreateThread(NULL, 0, authz_worker, &w, 0, NULL);
            CHECK(th != NULL, "CreateThread authz_worker tok=%d iter=%d", use_tok, i);
            if (!th) break;
            CHECK(WaitForSingleObject(ready, 2000) == WAIT_OBJECT_0, "authz cb entered tok=%d iter=%d", use_tok, i);
            CHECK(TerminateThread(th, 0), "TerminateThread mid-authz tok=%d iter=%d", use_tok, i);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "authz_worker exited tok=%d iter=%d", use_tok, i);
            CloseHandle(th);
        }
        /* 5b. SEH unwind in FromSid & FromToken still erases ctx cleanly */
        cba.mode = 2;
        CHECK(unwinds(authz_seh_call, &w), "authz SEH unwind tok=%d", use_tok);
    }

    /* 5c. Post-termination normal Authz calls must succeed without deadlock */
    cba.mode = 0;
    LUID id = { 2, 0 };
    HANDLE hc1 = NULL, hc2 = NULL;
    CHECK(pInitSid(0, (PSID)sid, rm, NULL, id, &cba, &hc1) && hc1, "AuthzInitializeContextFromSid post-term");
    if (hc1) CHECK(pFreeCtx(hc1), "AuthzFreeContext FromSid");
    if (tok) {
        CHECK(pInitTok(0, tok, rm, NULL, id, &cba, &hc2) && hc2, "AuthzInitializeContextFromToken post-term");
        if (hc2) CHECK(pFreeCtx(hc2), "AuthzFreeContext FromToken");
        CloseHandle(tok);
    }
    CHECK(pFreeRM(rm), "AuthzFreeResourceManager");
    CloseHandle(ready);
}

int main(void)
{
    g_never_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    test_1_call_refs();
    test_2_comctl32();
    test_3_iphlpapi();
    test_4_msxml_http();
    test_5_authz();
    CloseHandle(g_never_ev);
    if (g_fails) {
        fprintf(stderr, "TEST_H24_UNWIND_B3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H24_UNWIND_B3_1440 OK\n");
    return 0;
}
