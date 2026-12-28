/*
 * Bug Hunt 23 Slice 4 (COM / OLE / Shell / UIA / Propsys) P0 & P1 regression test.
 *   1. shell_ext: ThreadUndoManager::do_stack SEH & TerminateThread state_ reset,
 *      DiscardFrom SEH unwind, UndoUnitsEnum::Next SEH unwind
 *   2. shell_ext: TaskMalloc::QueryInterface unmapped out/riid; PifMgr_SetProperties > 1 MiB
 *   3. uiautomation: UiaProviderIAccessible::accSelect & accDoDefaultAction self-release pin
 *   4. combase_winrt_co_ext: AggStdMarshalInner::QueryInterface self-release pin
 *   5. oleaut32_typelib / ole32_ext: PSOAProxyBuffer::Connect self-release pin;
 *      StdProgressIndicatorObj ctor SEH & probed Release
 *   6. propsys / oleaut32_ext / comdlg: PropVariantToStringVector i386 mul-overflow,
 *      MemoryPropertyStore > 64 MiB VT_BLOB, ctl_deliver_all_cust & ApplyProperties SEH unwinds
 *   7. com_runtime / combase_internal_ext: CoFreeUnusedLibrariesEx TerminateThread recovery,
 *      InternalCoUnregisterDisconnectCallback probed Release
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <olectl.h>
#include <oleacc.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propsys.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static void *g_noaccess = NULL;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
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

static FARPROC gp(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, name) : NULL;
}

/* ================================================================== 1. ThreadUndoManager */
typedef struct IUndoUnit_t IUndoUnit_t;
typedef struct IEnumUndo_t IEnumUndo_t;
typedef struct IUndoMgr_t IUndoMgr_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUndoUnit_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUndoUnit_t *);
    ULONG   (WINAPI *Release)(IUndoUnit_t *);
    HRESULT (WINAPI *Do)(IUndoUnit_t *, IUndoMgr_t *);
    HRESULT (WINAPI *GetDescription)(IUndoUnit_t *, BSTR *);
    HRESULT (WINAPI *GetUnitType)(IUndoUnit_t *, CLSID *, LONG *);
    HRESULT (WINAPI *OnNextAdd)(IUndoUnit_t *);
} IUndoUnitVtbl_t;
struct IUndoUnit_t { const IUndoUnitVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumUndo_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumUndo_t *);
    ULONG   (WINAPI *Release)(IEnumUndo_t *);
    HRESULT (WINAPI *Next)(IEnumUndo_t *, ULONG, IUndoUnit_t **, ULONG *);
    HRESULT (WINAPI *Skip)(IEnumUndo_t *, ULONG);
    HRESULT (WINAPI *Reset)(IEnumUndo_t *);
    HRESULT (WINAPI *Clone)(IEnumUndo_t *, IEnumUndo_t **);
} IEnumUndoVtbl_t;
struct IEnumUndo_t { const IEnumUndoVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUndoMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUndoMgr_t *);
    ULONG   (WINAPI *Release)(IUndoMgr_t *);
    HRESULT (WINAPI *Open)(IUndoMgr_t *, void *);
    HRESULT (WINAPI *Close)(IUndoMgr_t *, void *, BOOL);
    HRESULT (WINAPI *Add)(IUndoMgr_t *, IUndoUnit_t *);
    HRESULT (WINAPI *GetOpenParentState)(IUndoMgr_t *, DWORD *);
    HRESULT (WINAPI *DiscardFrom)(IUndoMgr_t *, IUndoUnit_t *);
    HRESULT (WINAPI *UndoTo)(IUndoMgr_t *, IUndoUnit_t *);
    HRESULT (WINAPI *RedoTo)(IUndoMgr_t *, IUndoUnit_t *);
    HRESULT (WINAPI *EnumUndoable)(IUndoMgr_t *, IEnumUndo_t **);
    HRESULT (WINAPI *EnumRedoable)(IUndoMgr_t *, IEnumUndo_t **);
    HRESULT (WINAPI *GetLastUndoDescription)(IUndoMgr_t *, BSTR *);
    HRESULT (WINAPI *GetLastRedoDescription)(IUndoMgr_t *, BSTR *);
    HRESULT (WINAPI *Enable)(IUndoMgr_t *, BOOL);
} IUndoMgrVtbl_t;
struct IUndoMgr_t { const IUndoMgrVtbl_t *lpVtbl; };

typedef struct {
    IUndoUnit_t iface;
    volatile LONG refs;
    volatile LONG do_calls;
    volatile LONG rel_calls;
    int raise_in_do;
    int raise_in_addref_after;
    int raise_in_rel;
    HANDLE block_ready;
    IUndoUnit_t *add_on_do;
} TestUndoUnit;

static HRESULT WINAPI tu_qi(IUndoUnit_t *p, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = p;
    p->lpVtbl->AddRef(p);
    return S_OK;
}
static ULONG WINAPI tu_ar(IUndoUnit_t *p)
{
    TestUndoUnit *u = (TestUndoUnit *)p;
    LONG r = InterlockedIncrement(&u->refs);
    if (u->raise_in_addref_after && r > u->raise_in_addref_after)
        RaiseException(0xE0001441u, 0, 0, NULL);
    return (ULONG)r;
}
static ULONG WINAPI tu_rl(IUndoUnit_t *p)
{
    TestUndoUnit *u = (TestUndoUnit *)p;
    InterlockedIncrement(&u->rel_calls);
    LONG r = InterlockedDecrement(&u->refs);
    if (u->raise_in_rel) RaiseException(0xE0001442u, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI tu_do(IUndoUnit_t *p, IUndoMgr_t *mgr)
{
    TestUndoUnit *u = (TestUndoUnit *)p;
    InterlockedIncrement(&u->do_calls);
    if (u->add_on_do && mgr) mgr->lpVtbl->Add(mgr, u->add_on_do);
    if (u->raise_in_do) RaiseException(0xE0001440u, 0, 0, NULL);
    if (u->block_ready) {
        SetEvent(u->block_ready);
        Sleep(10000);
    }
    return S_OK;
}
static HRESULT WINAPI tu_desc(IUndoUnit_t *p, BSTR *b) { (void)p; if (b) *b = NULL; return S_OK; }
static HRESULT WINAPI tu_type(IUndoUnit_t *p, CLSID *c, LONG *id) { (void)p; (void)c; (void)id; return S_OK; }
static HRESULT WINAPI tu_next(IUndoUnit_t *p) { (void)p; return S_OK; }
static const IUndoUnitVtbl_t g_tu_vt = { tu_qi, tu_ar, tu_rl, tu_do, tu_desc, tu_type, tu_next };

static void call_undo_to(void *arg)
{
    IUndoMgr_t *um = (IUndoMgr_t *)arg;
    um->lpVtbl->UndoTo(um, NULL);
}
static void call_discard_all(void *arg)
{
    IUndoMgr_t *um = (IUndoMgr_t *)arg;
    um->lpVtbl->DiscardFrom(um, NULL);
}
static void call_enum_next2(void *arg)
{
    IEnumUndo_t *en = (IEnumUndo_t *)arg;
    IUndoUnit_t *out[2] = { NULL, NULL };
    ULONG got = 0;
    en->lpVtbl->Next(en, 2, out, &got);
}
static DWORD WINAPI undo_term_worker(void *arg)
{
    IUndoMgr_t *um = (IUndoMgr_t *)arg;
    um->lpVtbl->UndoTo(um, NULL);
    return 0;
}

static void test_undo_manager(void)
{
    typedef HRESULT (WINAPI *pSHGetThreadUndoManager)(void **, BOOL);
    pSHGetThreadUndoManager pGet = (pSHGetThreadUndoManager)gp("shell32.dll", "SHELL32_SHGetThreadUndoManager");
    CHECK(pGet != NULL, "SHELL32_SHGetThreadUndoManager export missing");
    if (!pGet) return;

    IUndoMgr_t *um = NULL;
    HRESULT hr = pGet((void **)&um, TRUE);
    CHECK(hr == S_OK && um != NULL, "SHGetThreadUndoManager hr=0x%08lx", (unsigned long)hr);
    if (!um) return;

    /* 1a: SEH unwind in UndoTo resets state_ and releases unit */
    TestUndoUnit u_seh = { { &g_tu_vt }, 1, 0, 0, 1, 0, 0, NULL, NULL };
    CHECK(um->lpVtbl->Add(um, &u_seh.iface) == S_OK, "Add u_seh");
    struct seh_node sn = { 0, 0 };
    CHECK(seh_call(call_undo_to, um, &sn) == 1 && sn.code == 0xE0001440u, "UndoTo SEH caught");
    CHECK(u_seh.refs == 1, "u_seh released on UndoTo SEH unwind (refs=%ld)", (long)u_seh.refs);

    TestUndoUnit u_ok = { { &g_tu_vt }, 1, 0, 0, 0, 0, 0, NULL, NULL };
    hr = um->lpVtbl->Add(um, &u_ok.iface);
    CHECK(hr == S_OK, "Add after UndoTo SEH hr=0x%08lx", (unsigned long)hr);
    hr = um->lpVtbl->UndoTo(um, NULL);
    CHECK(hr == S_OK && u_ok.do_calls == 1 && u_ok.refs == 1, "UndoTo works after SEH");

    /* 1b: TerminateThread during UndoTo resets state_ via at_end=true */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    TestUndoUnit u_blk = { { &g_tu_vt }, 1, 0, 0, 0, 0, 0, ev, NULL };
    CHECK(um->lpVtbl->Add(um, &u_blk.iface) == S_OK, "Add u_blk");
    HANDLE th = CreateThread(NULL, 0, undo_term_worker, um, 0, NULL);
    CHECK(th != NULL, "CreateThread undo_term_worker");
    if (th) {
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "worker entered Do()");
        CHECK(TerminateThread(th, 1) != 0, "TerminateThread undo_term_worker");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "worker exited");
        CloseHandle(th);
    }
    CloseHandle(ev);

    TestUndoUnit u_after = { { &g_tu_vt }, 1, 0, 0, 0, 0, 0, NULL, NULL };
    hr = um->lpVtbl->Add(um, &u_after.iface);
    CHECK(hr == S_OK, "Add after TerminateThread hr=0x%08lx (not wedged E_UNEXPECTED)", (unsigned long)hr);
    hr = um->lpVtbl->UndoTo(um, NULL);
    CHECK(hr == S_OK && u_after.do_calls == 1, "UndoTo works after TerminateThread hr=0x%08lx", (unsigned long)hr);

    /* 1c: DiscardFrom SEH unwind releases drop2 too */
    TestUndoUnit u_redo = { { &g_tu_vt }, 1, 0, 0, 0, 0, 0, NULL, NULL };
    TestUndoUnit u_push_redo = { { &g_tu_vt }, 1, 0, 0, 0, 0, 0, NULL, &u_redo.iface };
    CHECK(um->lpVtbl->Add(um, &u_push_redo.iface) == S_OK, "Add u_push_redo");
    CHECK(um->lpVtbl->UndoTo(um, NULL) == S_OK && u_redo.refs == 2, "u_redo now on redo stack");
    TestUndoUnit u_rel_seh = { { &g_tu_vt }, 1, 0, 0, 0, 0, 1, NULL, NULL };
    CHECK(um->lpVtbl->Add(um, &u_rel_seh.iface) == S_OK, "Add u_rel_seh");
    memset(&sn, 0, sizeof(sn));
    CHECK(seh_call(call_discard_all, um, &sn) == 1 && sn.code == 0xE0001442u, "DiscardFrom SEH caught");
    CHECK(u_redo.refs == 1, "DiscardFrom SEH unwind still released redo unit (refs=%ld)", (long)u_redo.refs);

    /* 1d: UndoUnitsEnum::Next SEH unwind */
    TestUndoUnit u_e1 = { { &g_tu_vt }, 1, 0, 0, 0, 0, 0, NULL, NULL };
    TestUndoUnit u_e2 = { { &g_tu_vt }, 1, 0, 0, 0, 2, 0, NULL, NULL };
    CHECK(um->lpVtbl->Add(um, &u_e2.iface) == S_OK, "Add u_e2");
    CHECK(um->lpVtbl->Add(um, &u_e1.iface) == S_OK, "Add u_e1");
    IEnumUndo_t *en = NULL;
    CHECK(um->lpVtbl->EnumUndoable(um, &en) == S_OK && en != NULL, "EnumUndoable");
    if (en) {
        memset(&sn, 0, sizeof(sn));
        CHECK(seh_call(call_enum_next2, en, &sn) == 1 && sn.code == 0xE0001441u, "Enum Next SEH caught");
        en->lpVtbl->Release(en);
    }
    um->lpVtbl->DiscardFrom(um, NULL);
    um->lpVtbl->Release(um);
}

/* ================================================================== 2. TaskMalloc & PifMgr */
static void test_task_malloc_and_pifmgr(void)
{
    IMalloc *pm = NULL;
    CHECK(SHGetMalloc(&pm) == S_OK && pm != NULL, "SHGetMalloc");
    if (pm) {
        void *out = (void *)(uintptr_t)0x1234;
        HRESULT hr = IMalloc_QueryInterface(pm, &IID_IUnknown, (void **)g_noaccess);
        CHECK(hr == E_POINTER, "TaskMalloc::QI unmapped out hr=0x%08lx", (unsigned long)hr);
        hr = IMalloc_QueryInterface(pm, (REFIID)g_noaccess, &out);
        CHECK(hr == E_POINTER && out == NULL, "TaskMalloc::QI unmapped riid hr=0x%08lx", (unsigned long)hr);
        IMalloc_Release(pm);
    }
    CHECK(SHGetMalloc((IMalloc **)g_noaccess) == E_POINTER, "SHGetMalloc unmapped out");

    typedef HANDLE (WINAPI *pOpen)(LPCWSTR, LPCWSTR, UINT, UINT);
    typedef int (WINAPI *pSet)(HANDLE, LPCSTR, const void *, int, UINT);
    typedef int (WINAPI *pGet)(HANDLE, LPCSTR, void *, int, UINT);
    typedef HANDLE (WINAPI *pClose)(HANDLE, UINT);
    pOpen fn_open = (pOpen)gp("shell32.dll", "PifMgr_OpenProperties");
    pSet fn_set = (pSet)gp("shell32.dll", "PifMgr_SetProperties");
    pGet fn_get = (pGet)gp("shell32.dll", "PifMgr_GetProperties");
    pClose fn_close = (pClose)gp("shell32.dll", "PifMgr_CloseProperties");
    CHECK(fn_open && fn_set && fn_get && fn_close, "PifMgr_* exports present");
    if (fn_open && fn_set && fn_get && fn_close) {
        HANDLE hp = fn_open(L"test.exe", NULL, 0, 0);
        CHECK(hp != NULL, "PifMgr_OpenProperties");
        int big = (1 << 20) + 4096;
        unsigned char *buf = (unsigned char *)malloc((size_t)big);
        unsigned char *rb = (unsigned char *)malloc((size_t)big);
        CHECK(buf && rb, "malloc 1 MiB + 4 KiB");
        if (hp && buf && rb) {
            memset(buf, 0x5A, (size_t)big);
            buf[0] = 0x11;
            buf[big - 1] = 0x99;
            int w = fn_set(hp, "BIGGRP", buf, big, 0);
            CHECK(w == big, "PifMgr_SetProperties > 1 MiB returned %d (expected %d)", w, big);
            int sz = fn_get(hp, "BIGGRP", NULL, 0, 0);
            CHECK(sz == big, "PifMgr_GetProperties size=%d", sz);
            int r = fn_get(hp, "BIGGRP", rb, big, 0);
            CHECK(r == big && rb[0] == 0x11 && rb[big - 1] == 0x99, "PifMgr_GetProperties data match");
        }
        free(buf);
        free(rb);
        if (hp) fn_close(hp, 0);
    }
}

/* ================================================================== 3. UiaProviderIAccessible self-release */
typedef struct IRawProv_t IRawProv_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRawProv_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRawProv_t *);
    ULONG   (WINAPI *Release)(IRawProv_t *);
    HRESULT (WINAPI *get_ProviderOptions)(IRawProv_t *, int *);
    HRESULT (WINAPI *GetPatternProvider)(IRawProv_t *, int, IUnknown **);
    HRESULT (WINAPI *GetPropertyValue)(IRawProv_t *, int, VARIANT *);
    HRESULT (WINAPI *get_HostRawElementProvider)(IRawProv_t *, IRawProv_t **);
} IRawProvVtbl_t;
struct IRawProv_t { const IRawProvVtbl_t *lpVtbl; };

typedef struct {
    IRawProv_t iface;
    volatile LONG refs;
    IAccessible *acc_to_drop;
    int drop_on_qi;
    int drop_on_pat;
    volatile LONG pat_calls;
} DropProv;

static const GUID kIID_Frag = { 0xf7063da8, 0x8359, 0x439c, { 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87 } };

static HRESULT WINAPI dp_qi(IRawProv_t *p, REFIID riid, void **out)
{
    DropProv *d = (DropProv *)p;
    if (!out) return E_POINTER;
    *out = NULL;
    if (d->drop_on_qi && IsEqualIID(riid, &kIID_Frag) && d->acc_to_drop) {
        IAccessible *a = d->acc_to_drop;
        d->acc_to_drop = NULL;
        IAccessible_Release(a);
        return E_NOINTERFACE;
    }
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = p; p->lpVtbl->AddRef(p); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp_ar(IRawProv_t *p) { return (ULONG)InterlockedIncrement(&((DropProv *)p)->refs); }
static ULONG WINAPI dp_rl(IRawProv_t *p) { return (ULONG)InterlockedDecrement(&((DropProv *)p)->refs); }
static HRESULT WINAPI dp_opts(IRawProv_t *p, int *o) { (void)p; if (o) *o = 1; return S_OK; }
static HRESULT WINAPI dp_pat(IRawProv_t *p, int pid, IUnknown **out)
{
    DropProv *d = (DropProv *)p;
    InterlockedIncrement(&d->pat_calls);
    if (out) *out = NULL;
    if (d->drop_on_pat && pid == 10000 && d->acc_to_drop) {
        IAccessible *a = d->acc_to_drop;
        d->acc_to_drop = NULL;
        IAccessible_Release(a);
    }
    return S_OK;
}
static HRESULT WINAPI dp_prop(IRawProv_t *p, int pid, VARIANT *v) { (void)p; (void)pid; if (v) VariantInit(v); return S_OK; }
static HRESULT WINAPI dp_host(IRawProv_t *p, IRawProv_t **out)
{
    if (out) { *out = p; p->lpVtbl->AddRef(p); }
    return S_OK;
}
static const IRawProvVtbl_t g_dp_vt = { dp_qi, dp_ar, dp_rl, dp_opts, dp_pat, dp_prop, dp_host };

static void test_uia_acc_proxy(void)
{
    typedef HRESULT (WINAPI *pUiaIAccFromProv)(IRawProv_t *, DWORD, IAccessible **, VARIANT *);
    pUiaIAccFromProv fn = (pUiaIAccFromProv)gp("uiautomationcore.dll", "UiaIAccessibleFromProvider");
    CHECK(fn != NULL, "UiaIAccessibleFromProvider export present");
    if (!fn) return;

    VARIANT self_v;
    VariantInit(&self_v);
    self_v.vt = VT_I4;
    self_v.lVal = 0;

    /* 3a: accSelect self-release during first QI */
    DropProv p1 = { { &g_dp_vt }, 1, NULL, 1, 0, 0 };
    IAccessible *acc1 = NULL;
    VARIANT cv1;
    VariantInit(&cv1);
    HRESULT hr = fn(&p1.iface, 0, &acc1, &cv1);
    CHECK(hr == S_OK && acc1 != NULL, "UiaIAccessibleFromProvider #1 hr=0x%08lx", (unsigned long)hr);
    if (acc1) {
        p1.acc_to_drop = acc1;
        hr = IAccessible_accSelect(acc1, 1 /* SELFLAG_TAKEFOCUS */, self_v);
        CHECK(hr == S_FALSE && p1.acc_to_drop == NULL && p1.pat_calls >= 1,
              "accSelect survived self-release (hr=0x%08lx, pat_calls=%ld)", (unsigned long)hr, (long)p1.pat_calls);
        CHECK(p1.refs == 1, "p1 released cleanly after acc1 destroyed (refs=%ld)", (long)p1.refs);
    }

    /* 3b: accDoDefaultAction self-release during first GetPatternProvider(10000) */
    DropProv p2 = { { &g_dp_vt }, 1, NULL, 0, 1, 0 };
    IAccessible *acc2 = NULL;
    VARIANT cv2;
    VariantInit(&cv2);
    hr = fn(&p2.iface, 0, &acc2, &cv2);
    CHECK(hr == S_OK && acc2 != NULL, "UiaIAccessibleFromProvider #2 hr=0x%08lx", (unsigned long)hr);
    if (acc2) {
        p2.acc_to_drop = acc2;
        hr = IAccessible_accDoDefaultAction(acc2, self_v);
        CHECK(hr == S_FALSE && p2.acc_to_drop == NULL && p2.pat_calls >= 2,
              "accDoDefaultAction survived self-release (hr=0x%08lx, pat_calls=%ld)", (unsigned long)hr, (long)p2.pat_calls);
        CHECK(p2.refs == 1, "p2 released cleanly after acc2 destroyed (refs=%ld)", (long)p2.refs);
    }
}

/* ================================================================== 4. AggStdMarshalInner self-release */
typedef struct {
    IUnknown iface;
    volatile LONG refs;
    IUnknown *inner_to_drop;
} AggOuter;

static HRESULT WINAPI ao_qi(IUnknown *p, REFIID riid, void **out) { (void)p; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ao_ar(IUnknown *p)
{
    AggOuter *o = (AggOuter *)p;
    LONG r = InterlockedIncrement(&o->refs);
    if (o->inner_to_drop) {
        IUnknown *in = o->inner_to_drop;
        o->inner_to_drop = NULL;
        IUnknown_Release(in);
    }
    return (ULONG)r;
}
static ULONG WINAPI ao_rl(IUnknown *p) { return (ULONG)InterlockedDecrement(&((AggOuter *)p)->refs); }
static const IUnknownVtbl g_ao_vt = { ao_qi, ao_ar, ao_rl };

static void test_agg_std_marshal(void)
{
    typedef HRESULT (WINAPI *pCoGetStdMarshalEx)(IUnknown *, DWORD, IUnknown **);
    pCoGetStdMarshalEx fn = (pCoGetStdMarshalEx)gp("combase.dll", "CoGetStdMarshalEx");
    CHECK(fn != NULL, "CoGetStdMarshalEx export present");
    if (!fn) return;

    AggOuter outer = { { (IUnknownVtbl *)&g_ao_vt }, 1, NULL };
    IUnknown *inner = NULL;
    HRESULT hr = fn(&outer.iface, 1 /* SMEXF_SERVER */, &inner);
    CHECK(hr == S_OK && inner != NULL, "CoGetStdMarshalEx hr=0x%08lx", (unsigned long)hr);
    if (inner) {
        outer.inner_to_drop = inner;
        void *pm = NULL;
        hr = IUnknown_QueryInterface(inner, &IID_IMarshal, &pm);
        CHECK(hr == S_OK && pm != NULL && outer.inner_to_drop == NULL,
              "AggStdMarshalInner::QI survived outer self-release hr=0x%08lx", (unsigned long)hr);
        /* Do not dereference pm since outer dropped inner's sole ref; outer ref was bumped by AddRef */
        CHECK(outer.refs == 2, "outer refcount=%ld", (long)outer.refs);
    }
}

/* ================================================================== 5. PSOAProxyBuffer::Connect & StdProgressIndicatorObj */
typedef struct {
    IUnknown iface;
    volatile LONG refs;
    IRpcProxyBuffer *proxy_to_drop;
    IUnknown *itf_to_drop;
} DropChan;

static HRESULT WINAPI dc_qi(IUnknown *p, REFIID riid, void **out)
{
    DropChan *c = (DropChan *)p;
    (void)riid;
    if (out) *out = NULL;
    if (c->itf_to_drop) {
        IUnknown *u = c->itf_to_drop;
        c->itf_to_drop = NULL;
        IUnknown_Release(u);
    }
    if (c->proxy_to_drop) {
        IRpcProxyBuffer *pb = c->proxy_to_drop;
        c->proxy_to_drop = NULL;
        pb->lpVtbl->Release(pb);
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dc_ar(IUnknown *p) { return (ULONG)InterlockedIncrement(&((DropChan *)p)->refs); }
static ULONG WINAPI dc_rl(IUnknown *p) { return (ULONG)InterlockedDecrement(&((DropChan *)p)->refs); }
static const IUnknownVtbl g_dc_vt = { dc_qi, dc_ar, dc_rl };

typedef struct {
    IUnknown iface;
    volatile LONG refs;
    int raise_ar;
} ProgCaller;
static HRESULT WINAPI pc_qi(IUnknown *p, REFIID riid, void **out) { (void)p; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pc_ar(IUnknown *p)
{
    ProgCaller *c = (ProgCaller *)p;
    if (c->raise_ar) RaiseException(0xE0001443u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI pc_rl(IUnknown *p) { return (ULONG)InterlockedDecrement(&((ProgCaller *)p)->refs); }
static const IUnknownVtbl g_pc_vt = { pc_qi, pc_ar, pc_rl };

struct prog_arg {
    HRESULT (WINAPI *fn)(HWND, LPCWSTR, IUnknown *, IUnknown **);
    IUnknown *caller;
    IUnknown *out;
};
static void call_create_prog(void *a)
{
    struct prog_arg *pa = (struct prog_arg *)a;
    pa->fn(NULL, NULL, pa->caller, &pa->out);
}

static void test_psoa_and_std_progress(void)
{
    static const GUID kCLSID_PSOAInterface = { 0x00020424, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = CoGetClassObject(&kCLSID_PSOAInterface, CLSCTX_INPROC_SERVER, NULL, &IID_IPSFactoryBuffer, (void **)&psf);
    CHECK(hr == S_OK && psf != NULL, "CoGetClassObject(CLSID_PSOAInterface) hr=0x%08lx", (unsigned long)hr);
    if (psf) {
        IRpcProxyBuffer *pb = NULL;
        void *pv = NULL;
        hr = psf->lpVtbl->CreateProxy(psf, NULL, &IID_IDispatch, &pb, &pv);
        CHECK(hr == S_OK && pb != NULL && pv != NULL, "CreateProxy(IDispatch) hr=0x%08lx", (unsigned long)hr);
        if (pb) {
            DropChan ch = { { (IUnknownVtbl *)&g_dc_vt }, 1, pb, (IUnknown *)pv };
            hr = pb->lpVtbl->Connect(pb, (IRpcChannelBuffer *)&ch.iface);
            CHECK(hr == E_NOINTERFACE && ch.proxy_to_drop == NULL && ch.itf_to_drop == NULL,
                  "PSOAProxyBuffer::Connect survived self-release hr=0x%08lx", (unsigned long)hr);
        }
        psf->lpVtbl->Release(psf);
    }

    typedef HRESULT (WINAPI *pCreateStdProg)(HWND, LPCWSTR, IUnknown *, IUnknown **);
    pCreateStdProg fn_prog = (pCreateStdProg)gp("ole32.dll", "CreateStdProgressIndicator");
    CHECK(fn_prog != NULL, "CreateStdProgressIndicator export present");
    if (fn_prog) {
        ProgCaller c_seh = { { (IUnknownVtbl *)&g_pc_vt }, 1, 1 };
        struct prog_arg pa = { fn_prog, &c_seh.iface, NULL };
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(call_create_prog, &pa, &sn) == 1 && sn.code == 0xE0001443u && pa.out == NULL,
              "CreateStdProgressIndicator SEH in caller AddRef caught cleanly");

        ProgCaller c_bad = { { (IUnknownVtbl *)&g_pc_vt }, 1, 0 };
        IUnknown *ind = NULL;
        hr = fn_prog(NULL, NULL, &c_bad.iface, &ind);
        CHECK(hr == S_OK && ind != NULL && c_bad.refs == 2, "CreateStdProgressIndicator hr=0x%08lx", (unsigned long)hr);
        if (ind) {
            /* Corrupt caller vtable before destroying indicator -> must not crash */
            c_bad.iface.lpVtbl = (IUnknownVtbl *)g_noaccess;
            IUnknown_Release(ind);
            CHECK(1, "StdProgressIndicatorObj::~dtor survived corrupted caller vtable");
        }
    }
}

/* ================================================================== 6. Propsys / oleaut32 / comdlg */
typedef struct {
    IUnknown iface;
    volatile LONG refs;
    int raise_ar;
} CustUnk;
static HRESULT WINAPI cu_qi(IUnknown *p, REFIID riid, void **out) { (void)p; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cu_ar(IUnknown *p)
{
    CustUnk *u = (CustUnk *)p;
    if (u->raise_ar) RaiseException(0xE0001444u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI cu_rl(IUnknown *p) { return (ULONG)InterlockedDecrement(&((CustUnk *)p)->refs); }
static const IUnknownVtbl g_cu_vt = { cu_qi, cu_ar, cu_rl };

static void call_get_all_cust(void *arg)
{
    ITypeLib2 *tl2 = (ITypeLib2 *)arg;
    CUSTDATA cd = { 0, NULL };
    ITypeLib2_GetAllCustData(tl2, &cd);
}

/* Minimal IPropertyStore + IShellItem2 for SaveDialog::ApplyProperties SEH unwind */
typedef struct {
    IPropertyStore iface;
    volatile LONG refs;
    IUnknown *pv_unk;
    int raise_set;
} FakePS;
static HRESULT WINAPI fps_qi(IPropertyStore *p, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPropertyStore)) { *out = p; p->lpVtbl->AddRef(p); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fps_ar(IPropertyStore *p) { return (ULONG)InterlockedIncrement(&((FakePS *)p)->refs); }
static ULONG WINAPI fps_rl(IPropertyStore *p) { return (ULONG)InterlockedDecrement(&((FakePS *)p)->refs); }
static HRESULT WINAPI fps_cnt(IPropertyStore *p, DWORD *c) { (void)p; if (c) *c = 1; return S_OK; }
static HRESULT WINAPI fps_at(IPropertyStore *p, DWORD i, PROPERTYKEY *pk)
{
    (void)p; (void)i;
    memset(pk, 0, sizeof(*pk));
    pk->pid = 2;
    return S_OK;
}
static HRESULT WINAPI fps_get(IPropertyStore *p, REFPROPERTYKEY pk, PROPVARIANT *pv)
{
    FakePS *f = (FakePS *)p;
    (void)pk;
    PropVariantInit(pv);
    pv->vt = VT_UNKNOWN;
    pv->punkVal = f->pv_unk;
    IUnknown_AddRef(f->pv_unk);
    return S_OK;
}
static HRESULT WINAPI fps_set(IPropertyStore *p, REFPROPERTYKEY pk, REFPROPVARIANT pv)
{
    FakePS *f = (FakePS *)p;
    (void)pk; (void)pv;
    if (f->raise_set) RaiseException(0xE0001445u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI fps_commit(IPropertyStore *p) { (void)p; return S_OK; }
static const IPropertyStoreVtbl g_fps_vt = { fps_qi, fps_ar, fps_rl, fps_cnt, fps_at, fps_get, fps_set, fps_commit };

typedef struct FakeSI2_t FakeSI2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeSI2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeSI2_t *);
    ULONG   (WINAPI *Release)(FakeSI2_t *);
    HRESULT (WINAPI *BindToHandler)(FakeSI2_t *, IBindCtx *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetParent)(FakeSI2_t *, void **);
    HRESULT (WINAPI *GetDisplayName)(FakeSI2_t *, DWORD, LPWSTR *);
    HRESULT (WINAPI *GetAttributes)(FakeSI2_t *, DWORD, DWORD *);
    HRESULT (WINAPI *Compare)(FakeSI2_t *, void *, DWORD, int *);
    HRESULT (WINAPI *GetPropertyStore)(FakeSI2_t *, DWORD, REFIID, void **);
} FakeSI2Vtbl_t;
struct FakeSI2_t {
    const FakeSI2Vtbl_t *lpVtbl;
    volatile LONG refs;
    IPropertyStore *dst_ps;
};
static const GUID kIID_IShellItem2 = { 0x7e9fb0d3, 0x919f, 0x4307, { 0xab, 0x2e, 0x9b, 0x18, 0x60, 0x31, 0x0c, 0x93 } };
static HRESULT WINAPI fsi_qi(FakeSI2_t *p, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IShellItem2)) { *out = p; p->lpVtbl->AddRef(p); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fsi_ar(FakeSI2_t *p) { return (ULONG)InterlockedIncrement(&p->refs); }
static ULONG WINAPI fsi_rl(FakeSI2_t *p) { return (ULONG)InterlockedDecrement(&p->refs); }
static HRESULT WINAPI fsi_stub(FakeSI2_t *p, ...) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI fsi_gps(FakeSI2_t *p, DWORD flags, REFIID riid, void **out)
{
    (void)flags; (void)riid;
    *out = p->dst_ps;
    p->dst_ps->lpVtbl->AddRef(p->dst_ps);
    return S_OK;
}
static const FakeSI2Vtbl_t g_fsi_vt = {
    fsi_qi, fsi_ar, fsi_rl,
    (void *)fsi_stub, (void *)fsi_stub, (void *)fsi_stub, (void *)fsi_stub, (void *)fsi_stub,
    fsi_gps
};

struct apply_arg { IFileSaveDialog *fsd; IShellItem *si; IPropertyStore *src; };
static void call_apply_props(void *a)
{
    struct apply_arg *aa = (struct apply_arg *)a;
    IFileSaveDialog_ApplyProperties(aa->fsd, aa->si, aa->src, NULL, NULL);
}

static void test_propsys_caps(void)
{
    /* 6b: MemoryPropertyStore > 64 MiB VT_BLOB via IPersistSerializedPropStorage */
    typedef HRESULT (WINAPI *pPSCreateMem)(REFIID, void **);
    pPSCreateMem fn_mem = (pPSCreateMem)gp("propsys.dll", "PSCreateMemoryPropertyStore");
    CHECK(fn_mem != NULL, "PSCreateMemoryPropertyStore export present");
    if (fn_mem) {
        static const GUID kIID_IPersistSPS = { 0xe318ad57, 0x0aa0, 0x450f, { 0xac, 0xa5, 0x6f, 0xab, 0x71, 0x03, 0xd9, 0x17 } };
        IPropertyStore *ps = NULL;
        HRESULT hr = fn_mem(&IID_IPropertyStore, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "PSCreateMemoryPropertyStore hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            IPersistSerializedPropStorage *sps = NULL;
            hr = IPropertyStore_QueryInterface(ps, &kIID_IPersistSPS, (void **)&sps);
            CHECK(hr == S_OK && sps != NULL, "QI IPersistSerializedPropStorage hr=0x%08lx", (unsigned long)hr);
            if (sps) {
                /* Build a 1SPS buffer with one VT_BLOB of 64 MiB + 4096 bytes */
                const DWORD blob_cb = (64u << 20) + 4096u;
                const DWORD vbuf_sz = 4u + 4u + blob_cb; /* vt_hdr + cb + blob (4-byte aligned) */
                const DWORD rec_sz = 4u + 4u + 1u + vbuf_sz;
                const DWORD blk_sz = 24u + rec_sz + 4u;
                const DWORD total_cb = blk_sz + 4u;
                BYTE *raw = (BYTE *)VirtualAlloc(NULL, total_cb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(raw != NULL, "VirtualAlloc 64 MiB+ 1SPS");
                if (raw) {
                    static const GUID kFmt = { 0x14402304, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };
                    DWORD magic = 0x53505331u, pid = 7, vt = VT_BLOB;
                    memcpy(raw + 0, &blk_sz, 4);
                    memcpy(raw + 4, &magic, 4);
                    memcpy(raw + 8, &kFmt, 16);
                    memcpy(raw + 24, &rec_sz, 4);
                    memcpy(raw + 28, &pid, 4);
                    raw[32] = 0;
                    memcpy(raw + 33, &vt, 4);
                    memcpy(raw + 37, &blob_cb, 4);
                    raw[41] = 0xA5;
                    raw[41 + blob_cb - 1] = 0x5A;
                    hr = sps->lpVtbl->SetPropertyStorage(sps, (PCUSERIALIZEDPROPSTORAGE)raw, total_cb);
                    CHECK(hr == S_OK, "SetPropertyStorage > 64 MiB hr=0x%08lx", (unsigned long)hr);
                    if (hr == S_OK) {
                        PROPERTYKEY pk; pk.fmtid = kFmt; pk.pid = pid;
                        PROPVARIANT out_pv; PropVariantInit(&out_pv);
                        hr = IPropertyStore_GetValue(ps, &pk, &out_pv);
                        CHECK(hr == S_OK && out_pv.vt == VT_BLOB && out_pv.blob.cbSize == blob_cb &&
                              out_pv.blob.pBlobData && out_pv.blob.pBlobData[0] == 0xA5 &&
                              out_pv.blob.pBlobData[blob_cb - 1] == 0x5A,
                              "GetValue > 64 MiB VT_BLOB hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)out_pv.blob.cbSize);
                        PropVariantClear(&out_pv);
                    }
                    VirtualFree(raw, 0, MEM_RELEASE);
                }
                sps->lpVtbl->Release(sps);
            }
            IPropertyStore_Release(ps);
        }
    }
}

static void test_propsys_oleaut_comdlg(void)
{
    /* 6a: PropVariantToStringVector i386 mul-overflow check */
    typedef HRESULT (WINAPI *pPVToStrVec)(REFPROPVARIANT, PWSTR *, ULONG, ULONG *);
    pPVToStrVec fn_pv2sv = (pPVToStrVec)gp("propsys.dll", "PropVariantToStringVector");
    CHECK(fn_pv2sv != NULL, "PropVariantToStringVector export present");
    if (fn_pv2sv) {
        WCHAR *one_in = (WCHAR *)L"x";
        WCHAR *one_out = NULL;
        PROPVARIANT pv;
        PropVariantInit(&pv);
        pv.vt = VT_VECTOR | VT_LPWSTR;
        pv.calpwstr.cElems = 0x40000001u;
        pv.calpwstr.pElems = &one_in;
        ULONG got = 99;
        HRESULT hr = fn_pv2sv(&pv, &one_out, 0x40000001u, &got);
#ifdef __x86_64__
        CHECK(hr == E_POINTER && got == 0, "PropVariantToStringVector x64 huge count hr=0x%08lx", (unsigned long)hr);
#else
        CHECK(hr == E_OUTOFMEMORY && got == 0, "PropVariantToStringVector i386 mul-overflow hr=0x%08lx", (unsigned long)hr);
#endif
    }

    /* 6c: oleaut32 ctl_deliver_all_cust SEH unwind */
    ICreateTypeLib2 *ctl = NULL;
    WCHAR tmp_tlb[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_tlb);
    lstrcatW(tmp_tlb, L"h23_s4_cust.tlb");
    HRESULT hr = CreateTypeLib2(SYS_WIN32, tmp_tlb, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (ctl) {
        CustUnk u1 = { { (IUnknownVtbl *)&g_cu_vt }, 1, 0 };
        CustUnk u2 = { { (IUnknownVtbl *)&g_cu_vt }, 1, 0 };
        static const GUID g1 = { 0x14400001, 1, 1, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        static const GUID g2 = { 0x14400002, 2, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        VARIANT v1, v2;
        VariantInit(&v1); v1.vt = VT_UNKNOWN; v1.punkVal = &u1.iface;
        VariantInit(&v2); v2.vt = VT_UNKNOWN; v2.punkVal = &u2.iface;
        CHECK(ICreateTypeLib2_SetCustData(ctl, &g1, &v1) == S_OK, "SetCustData #1");
        CHECK(ICreateTypeLib2_SetCustData(ctl, &g2, &v2) == S_OK, "SetCustData #2");
        ITypeLib2 *tl2 = NULL;
        hr = ICreateTypeLib2_QueryInterface(ctl, &IID_ITypeLib2, (void **)&tl2);
        CHECK(hr == S_OK && tl2 != NULL, "QI ITypeLib2");
        if (tl2) {
            LONG u1_before = u1.refs;
            u2.raise_ar = 1;
            struct seh_node sn = { 0, 0 };
            CHECK(seh_call(call_get_all_cust, tl2, &sn) == 1 && sn.code == 0xE0001444u,
                  "GetAllCustData SEH caught");
            CHECK(u1.refs == u1_before, "GetAllCustData SEH unwind released item 1 (before=%ld after=%ld)",
                  (long)u1_before, (long)u1.refs);
            ITypeLib2_Release(tl2);
        }
        ICreateTypeLib2_Release(ctl);
        DeleteFileW(tmp_tlb);
    }

    /* 6d: comdlg SaveDialog::ApplyProperties SEH unwind */
    IFileSaveDialog *fsd = NULL;
    hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&fsd);
    CHECK(hr == S_OK && fsd != NULL, "CoCreateInstance(CLSID_FileSaveDialog) hr=0x%08lx", (unsigned long)hr);
    if (fsd) {
        CustUnk pvu = { { (IUnknownVtbl *)&g_cu_vt }, 1, 0 };
        FakePS src_ps = { { (IPropertyStoreVtbl *)&g_fps_vt }, 1, &pvu.iface, 0 };
        FakePS dst_ps = { { (IPropertyStoreVtbl *)&g_fps_vt }, 1, &pvu.iface, 1 };
        FakeSI2_t fsi = { &g_fsi_vt, 1, &dst_ps.iface };
        struct apply_arg aa = { fsd, (IShellItem *)&fsi, &src_ps.iface };
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(call_apply_props, &aa, &sn) == 1 && sn.code == 0xE0001445u,
              "ApplyProperties SetValue SEH caught");
        CHECK(pvu.refs == 1, "ApplyProperties SEH unwind cleared PROPVARIANT (refs=%ld)", (long)pvu.refs);
        IFileSaveDialog_Release(fsd);
    }
}

/* ================================================================== 7. CoFreeUnusedLibrariesEx TerminateThread & DisconnectCallback */
static const GUID kCLSID_H23Inproc = { 0x6B4E1440, 0x2304, 0x4F00, { 0x90, 0x23, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x23 } };
static volatile LONG g_dcun_calls = 0;
static volatile LONG g_dcun_block = 0;
static HANDLE g_dcun_ev = NULL;

static HRESULT WINAPI cf_qi(IClassFactory *p, REFIID i, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IClassFactory)) { *o = p; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_ar(IClassFactory *p) { (void)p; return 2; }
static ULONG WINAPI cf_rl(IClassFactory *p) { (void)p; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *p, IUnknown *u, REFIID i, void **o)
{
    (void)u;
    if (IsEqualIID(i, &IID_IUnknown)) { *o = p; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI cf_lock(IClassFactory *p, BOOL l) { (void)p; (void)l; return S_OK; }
static const IClassFactoryVtbl g_cf_vt = { cf_qi, cf_ar, cf_rl, cf_create, cf_lock };
static IClassFactory g_cf = { (IClassFactoryVtbl *)&g_cf_vt };

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out)
{
    if (!IsEqualGUID(clsid, &kCLSID_H23Inproc)) { if (out) *out = NULL; return CLASS_E_CLASSNOTAVAILABLE; }
    return cf_qi(&g_cf, iid, out);
}
__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(void)
{
    InterlockedIncrement(&g_dcun_calls);
    if (InterlockedCompareExchange(&g_dcun_block, 0, 1) == 1) {
        if (g_dcun_ev) SetEvent(g_dcun_ev);
        Sleep(10000);
    }
    return S_FALSE;
}

typedef void (WINAPI *pCoFreeUnusedEx)(DWORD, DWORD);
static DWORD WINAPI cofree_worker(void *arg)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ((pCoFreeUnusedEx)arg)(0, 0);
    CoUninitialize();
    return 0;
}

static void WINAPI dummy_disc_cb(void *ctx) { (void)ctx; }

static void test_com_runtime_and_disconnect(void)
{
    /* 7a: InternalCoUnregisterDisconnectCallback probes punk before Release */
    typedef HRESULT (WINAPI *pRegDisc)(REFIID, DWORD, IUnknown *, void *, void *, void **);
    typedef HRESULT (WINAPI *pUnregDisc)(void *);
    pRegDisc fn_reg = (pRegDisc)gp("combase.dll", "InternalCoRegisterDisconnectCallback");
    pUnregDisc fn_unreg = (pUnregDisc)gp("combase.dll", "InternalCoUnregisterDisconnectCallback");
    CHECK(fn_reg && fn_unreg, "InternalCo*DisconnectCallback exports present");
    if (fn_reg && fn_unreg) {
        CustUnk du = { { (IUnknownVtbl *)&g_cu_vt }, 1, 0 };
        void *cookie = NULL;
        HRESULT hr = fn_reg(&IID_IUnknown, 0, &du.iface, (void *)dummy_disc_cb, NULL, &cookie);
        CHECK(hr == S_OK && cookie != NULL && du.refs == 2, "InternalCoRegisterDisconnectCallback hr=0x%08lx", (unsigned long)hr);
        if (cookie) {
            du.iface.lpVtbl = (IUnknownVtbl *)g_noaccess;
            hr = fn_unreg(cookie);
            CHECK(hr == S_OK, "InternalCoUnregisterDisconnectCallback survived corrupted vtable hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* 7b: CoFreeUnusedLibrariesEx TerminateThread clears s.probing */
    pCoFreeUnusedEx fn_free = (pCoFreeUnusedEx)gp("ole32.dll", "CoFreeUnusedLibrariesEx");
    CHECK(fn_free != NULL, "CoFreeUnusedLibrariesEx export present");
    if (fn_free) {
        char exe[MAX_PATH];
        GetModuleFileNameA(NULL, exe, MAX_PATH);
        const char *kpath = "Software\\Classes\\CLSID\\{6B4E1440-2304-4F00-9023-AABBCCDDEE23}\\InprocServer32";
        HKEY hk = NULL;
        RegCreateKeyExA(HKEY_CURRENT_USER, kpath, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        if (hk) {
            RegSetValueExA(hk, NULL, 0, REG_SZ, (const BYTE *)exe, (DWORD)strlen(exe) + 1);
            RegSetValueExA(hk, "ThreadingModel", 0, REG_SZ, (const BYTE *)"Both", 5);
            RegCloseKey(hk);
        }
        IUnknown *u = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_H23Inproc, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "CoCreateInstance self inproc hr=0x%08lx", (unsigned long)hr);
        if (u) IUnknown_Release(u);

        g_dcun_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        InterlockedExchange(&g_dcun_calls, 0);
        InterlockedExchange(&g_dcun_block, 1);
        HANDLE th = CreateThread(NULL, 0, cofree_worker, (void *)fn_free, 0, NULL);
        CHECK(th != NULL, "CreateThread cofree_worker");
        if (th) {
            CHECK(WaitForSingleObject(g_dcun_ev, 2000) == WAIT_OBJECT_0, "worker entered DllCanUnloadNow");
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread cofree_worker");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "cofree_worker exited");
            CloseHandle(th);
        }
        CloseHandle(g_dcun_ev);
        g_dcun_ev = NULL;

        LONG before = g_dcun_calls;
        fn_free(0, 0);
        CHECK(g_dcun_calls > before, "CoFreeUnusedLibrariesEx probed again after TerminateThread (before=%ld after=%ld)",
              (long)before, (long)g_dcun_calls);

        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{6B4E1440-2304-4F00-9023-AABBCCDDEE23}");
    }
}

int main(int argc, char **argv)
{
    const char *sel = argc > 1 ? argv[1] : "all";
    int run_core = strcmp(sel, "all") == 0 || strcmp(sel, "core") == 0;
    int run_caps = strcmp(sel, "all") == 0 || strcmp(sel, "caps") == 0;

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");

    if (run_core) {
        test_undo_manager();
        test_task_malloc_and_pifmgr();
        test_uia_acc_proxy();
        test_agg_std_marshal();
        test_psoa_and_std_progress();
        test_propsys_oleaut_comdlg();
        test_com_runtime_and_disconnect();
    }
    if (run_caps) {
        test_propsys_caps();
    }

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_fails == 0) {
        printf("TEST_H23_S4_P0_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H23_S4_P0_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
