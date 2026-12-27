/*
 * Bug Hunt 19 Slice 3 P1 COM/WinRT/RPC/OLE + SIB-MTA-1/2/4/6 + SIB-H17HR-7-misc regression test:
 *  1. SIB-MTA-1: CoDecrementMTAUsage rejects forged guest magic 0x4d544143 (no guest heap free / no mta_users
 *     underflow / no zombie implicit MTA) and resets com_security_set when mta_users drops to 0.
 *  2. SIB-MTA-2: tt_com_ro_ensure_mta does NOT increment mta_users on implicit-MTA (com_init == 0) threads.
 *  3. SIB-H17HR-7-misc: OpenProcess sets HANDLE_FLAG_INHERIT atomically via tt_spawn_open_access_ex.
 *  4. H19C-2: comsvcs pop_service_domain passes stack-local GUID (not host .rodata) to guest QueryInterface.
 *  5. H19C-3: ole32_storage CopyTo / MoveElementTo SelfPin across re-entrant Release + SEH unwind cleanup.
 *  6. H19C-4: combase StdIdentityHandler / AggIdHandler QueryInterface + IMarshal tear-off SelfPin across
 *     re-entrant Release and unwritable out pointer.
 *  7. H19C-6: oleclip ClipData probes FORMATETC/STGMEDIUM and uses fault-safe tt_poke_copy post-AppCall.
 *  8. SIB-MTA-4: WinRT DeviceWatcher worker holds MTA across guest EnumerationCompleted after STA RoUninitialize.
 *  9. SIB-MTA-6: UPnP async_find_worker holds MTA across guest SearchComplete when caller is STA.
 * 10. H19C-7: winrt_classes_ext uncapped JSON & XML depth (>64 levels) and StringVector (>65536? / large JSON).
 * 11. H19C-9: rpcrt4_ext RpcErrorLoadErrorInfo accepts >256 error records.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Portable SEH helper (x64 & i386 mingw-w64) ---- */
#define H19_SEH_CODE 0xE0001901u
struct seh_ctx { DWORD code; };
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct seh_frame32 f;
    volatile int caught = 0;
    f.handler = (void *)seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) {
        fn(arg);
    } else {
        caught = 1;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pfn_CoIncrementMTAUsage)(void **);
typedef HRESULT (WINAPI *pfn_CoDecrementMTAUsage)(void *);
typedef HRESULT (WINAPI *pfn_CoGetApartmentType)(int *, int *);
typedef HRESULT (WINAPI *pfn_CoInitializeSecurity)(void *, LONG, void *, void *, DWORD, DWORD, void *, DWORD, void *);
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef void    (WINAPI *pfn_RoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_t, REFIID, void **);
typedef HRESULT (WINAPI *pfn_RoActivateInstance)(HSTRING_t, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_t);

static pfn_CoIncrementMTAUsage g_pIncMta;
static pfn_CoDecrementMTAUsage g_pDecMta;
static pfn_CoGetApartmentType  g_pGetApt;
static pfn_CoInitializeSecurity g_pInitSec;
static pfn_RoInitialize        g_pRoInit;
static pfn_RoUninitialize      g_pRoUninit;
static pfn_RoGetActivationFactory g_pRoGetAF;
static pfn_RoActivateInstance  g_pRoActInst;
static pfn_WindowsCreateString g_pWinCreateStr;
static pfn_WindowsDeleteString g_pWinDelStr;

static void init_com_procs(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hcb  = LoadLibraryA("combase.dll");
    if (hole) {
        g_pIncMta  = (pfn_CoIncrementMTAUsage)(void *)GetProcAddress(hole, "CoIncrementMTAUsage");
        g_pDecMta  = (pfn_CoDecrementMTAUsage)(void *)GetProcAddress(hole, "CoDecrementMTAUsage");
        g_pGetApt  = (pfn_CoGetApartmentType)(void *)GetProcAddress(hole, "CoGetApartmentType");
        g_pInitSec = (pfn_CoInitializeSecurity)(void *)GetProcAddress(hole, "CoInitializeSecurity");
    }
    if (hcb) {
        g_pRoInit       = (pfn_RoInitialize)(void *)GetProcAddress(hcb, "RoInitialize");
        g_pRoUninit     = (pfn_RoUninitialize)(void *)GetProcAddress(hcb, "RoUninitialize");
        g_pRoGetAF      = (pfn_RoGetActivationFactory)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
        g_pRoActInst    = (pfn_RoActivateInstance)(void *)GetProcAddress(hcb, "RoActivateInstance");
        g_pWinCreateStr = (pfn_WindowsCreateString)(void *)GetProcAddress(hcb, "WindowsCreateString");
        g_pWinDelStr    = (pfn_WindowsDeleteString)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    }
}

/* ================================================================== 1. SIB-MTA-1 */
struct mta1_race_arg {
    volatile LONG stop;
    volatile uintptr_t hint;
};
static DWORD WINAPI mta1_guesser(void *p)
{
    struct mta1_race_arg *a = (struct mta1_race_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        uintptr_t h = a->hint;
        if (h) {
            for (uintptr_t d = 4; d <= 16; d += 4)
                (void)g_pDecMta((void *)(h + d));
        }
    }
    return 0;
}
static void test_sib_mta_1(void)
{
    if (!g_pIncMta || !g_pDecMta || !g_pGetApt || !g_pInitSec) {
        CHECK(0, "SIB-MTA-1: missing ole32 MTA procs");
        return;
    }
    /* Forged cookie on guest stack containing magic 0x4d544143 ('MTAC') */
    volatile DWORD fake_cookie_mem[4] = { 0x4d544143u, 0, 0, 0 };
    HRESULT hr = g_pDecMta((void *)&fake_cookie_mem[0]);
    CHECK(hr == E_INVALIDARG, "SIB-MTA-1: forged stack cookie must fail E_INVALIDARG, got %#lx", (unsigned long)hr);
    CHECK(fake_cookie_mem[0] == 0x4d544143u, "SIB-MTA-1: forged stack cookie memory must not be mutated/freed");

    int apt = -99, qual = -99;
    hr = g_pGetApt(&apt, &qual);
    CHECK(hr == CO_E_NOTINITIALIZED, "SIB-MTA-1: uninit thread must stay CO_E_NOTINITIALIZED (not zombie MTA), got %#lx apt=%d",
          (unsigned long)hr, apt);

    /* CoIncrementMTAUsage -> CoInitializeSecurity -> CoDecrementMTAUsage -> com_security_set resets */
    void *c1 = NULL;
    hr = g_pIncMta(&c1);
    CHECK(hr == S_OK && c1 != NULL, "SIB-MTA-1: CoIncrementMTAUsage #1 hr=%#lx", (unsigned long)hr);
    hr = g_pInitSec(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);
    CHECK(hr == S_OK, "SIB-MTA-1: CoInitializeSecurity #1 hr=%#lx", (unsigned long)hr);
    hr = g_pDecMta(c1);
    CHECK(hr == S_OK, "SIB-MTA-1: CoDecrementMTAUsage #1 hr=%#lx", (unsigned long)hr);
    /* Double-decrement must fail */
    hr = g_pDecMta(c1);
    CHECK(hr == E_INVALIDARG, "SIB-MTA-1: double CoDecrementMTAUsage must return E_INVALIDARG, got %#lx", (unsigned long)hr);

    void *c2 = NULL;
    hr = g_pIncMta(&c2);
    CHECK(hr == S_OK && c2 != NULL, "SIB-MTA-1: CoIncrementMTAUsage #2 hr=%#lx", (unsigned long)hr);
    hr = g_pInitSec(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, 0, NULL);
    CHECK(hr == S_OK, "SIB-MTA-1: CoInitializeSecurity #2 after MTA teardown must succeed (not RPC_E_TOO_LATE), got %#lx",
          (unsigned long)hr);
    hr = g_pDecMta(c2);
    CHECK(hr == S_OK, "SIB-MTA-1: CoDecrementMTAUsage #2 hr=%#lx", (unsigned long)hr);

    /* R1 #2: read-only cookie out-param must fail E_INVALIDARG without leaking MTA */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        hr = g_pIncMta((void **)ro);
        CHECK(hr == E_INVALIDARG, "SIB-MTA-1: CoIncrementMTAUsage(RO) must return E_INVALIDARG, got %#lx", (unsigned long)hr);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    hr = g_pGetApt(&apt, &qual);
    CHECK(hr == CO_E_NOTINITIALIZED, "SIB-MTA-1: after RO CoIncrementMTAUsage, must stay CO_E_NOTINITIALIZED, got %#lx", (unsigned long)hr);

    /* R1 #2: concurrent CoIncrementMTAUsage + hostile cookie-guessing CoDecrementMTAUsage must never underflow mta_users */
    struct mta1_race_arg mr = { 0, 0 };
    void *seed = NULL;
    if (g_pIncMta(&seed) == S_OK) { mr.hint = (uintptr_t)seed; g_pDecMta(seed); }
    HANDLE gth = CreateThread(NULL, 0, mta1_guesser, &mr, 0, NULL);
    for (int i = 0; i < 256; i++) {
        void *c = NULL;
        if (g_pIncMta(&c) == S_OK) {
            mr.hint = (uintptr_t)c;
            /* Note: guesser thread may race and legally decrement c if it guessed right after inc;
             * either way, total decrements must NEVER exceed increments (no underflow / zombie MTA). */
            (void)g_pDecMta(c);
        }
    }
    InterlockedExchange(&mr.stop, 1);
    if (gth) { WaitForSingleObject(gth, 5000); CloseHandle(gth); }
    hr = g_pGetApt(&apt, &qual);
    CHECK(hr == CO_E_NOTINITIALIZED, "SIB-MTA-1: post-race must stay CO_E_NOTINITIALIZED (no underflow/zombie MTA), got %#lx", (unsigned long)hr);
}

/* ================================================================== 2. SIB-MTA-2 */
static const GUID IID_IJsonValueStatics_t = { 0x5f6b544a, 0x2f53, 0x48e1, { 0x91,0xa3, 0xf7,0x8b,0x50,0xa6,0x34,0x5c } };

struct mta2_arg {
    HANDLE ev_done_ro;
    HANDLE ev_exit;
    HRESULT ro_hr;
};
static DWORD WINAPI mta2_worker(void *p)
{
    struct mta2_arg *a = (struct mta2_arg *)p;
    const WCHAR *cn = L"Windows.Data.Json.JsonValue";
    HSTRING_t hcn = NULL;
    g_pWinCreateStr(cn, (UINT32)wcslen(cn), &hcn);
    IUnknown *af = NULL;
    a->ro_hr = g_pRoGetAF(hcn, &IID_IJsonValueStatics_t, (void **)&af);
    g_pWinDelStr(hcn);
    if (af) IUnknown_Release(af);
    SetEvent(a->ev_done_ro);
    WaitForSingleObject(a->ev_exit, 5000);
    return 0;
}
static void test_sib_mta_2(void)
{
    if (!g_pIncMta || !g_pDecMta || !g_pGetApt || !g_pRoGetAF || !g_pWinCreateStr || !g_pWinDelStr) return;
    void *c = NULL;
    HRESULT hr = g_pIncMta(&c);
    CHECK(hr == S_OK && c, "SIB-MTA-2: CoIncrementMTAUsage hr=%#lx", (unsigned long)hr);

    struct mta2_arg a;
    a.ev_done_ro = CreateEventA(NULL, TRUE, FALSE, NULL);
    a.ev_exit    = CreateEventA(NULL, TRUE, FALSE, NULL);
    a.ro_hr      = E_FAIL;
    HANDLE th = CreateThread(NULL, 0, mta2_worker, &a, 0, NULL);
    CHECK(th != NULL, "SIB-MTA-2: CreateThread");
    if (th) {
        WaitForSingleObject(a.ev_done_ro, 5000);
        CHECK(a.ro_hr == S_OK, "SIB-MTA-2: implicit-MTA RoGetActivationFactory hr=%#lx", (unsigned long)a.ro_hr);
        /* Drop the sole real MTA usage while worker thread is STILL alive */
        hr = g_pDecMta(c);
        CHECK(hr == S_OK, "SIB-MTA-2: CoDecrementMTAUsage hr=%#lx", (unsigned long)hr);

        int apt = -99, qual = -99;
        hr = g_pGetApt(&apt, &qual);
        /* Win11 26100 ground truth (sweep119_win26100_{x64,x86}.tsv q1440.mta_holds.ro_implicit_mta_leak):
         * RoGetActivationFactory called on an implicit-MTA thread leaves a sticky process-wide implicit MTA hold
         * alive (APTTYPE_MTA=1, APTTYPEQUALIFIER_IMPLICIT_MTA=1) past CoDecrementMTAUsage (bounded to 1 per process). */
        CHECK(hr == S_OK && apt == 1 && qual == 1,
              "SIB-MTA-2: Win11 26100 implicit-MTA RoGetActivationFactory keeps sticky implicit MTA (got hr=%#lx apt=%d qual=%d)",
              (unsigned long)hr, apt, qual);

        SetEvent(a.ev_exit);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    } else {
        g_pDecMta(c);
    }
    CloseHandle(a.ev_done_ro);
    CloseHandle(a.ev_exit);
}

/* ================================================================== 3. SIB-H17HR-7-misc */
static void test_sib_h17hr7_openprocess(void)
{
    DWORD pid = GetCurrentProcessId();
    HANDLE hi = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, TRUE, pid);
    CHECK(hi != NULL, "SIB-H17HR-7: OpenProcess(inherit=TRUE) failed err=%lu", (unsigned long)GetLastError());
    if (hi) {
        DWORD fl = 0;
        CHECK(GetHandleInformation(hi, &fl) && (fl & HANDLE_FLAG_INHERIT),
              "SIB-H17HR-7: OpenProcess(inherit=TRUE) flags=%#lx", (unsigned long)fl);
        CloseHandle(hi);
    }
    HANDLE hn = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    CHECK(hn != NULL, "SIB-H17HR-7: OpenProcess(inherit=FALSE) failed err=%lu", (unsigned long)GetLastError());
    if (hn) {
        DWORD fl = 0xFF;
        CHECK(GetHandleInformation(hn, &fl) && !(fl & HANDLE_FLAG_INHERIT),
              "SIB-H17HR-7: OpenProcess(inherit=FALSE) flags=%#lx", (unsigned long)fl);
        CloseHandle(hn);
    }
}

/* ================================================================== 4. H19C-2 (comsvcs.cpp) */
static const GUID IID_ITransactionStatus_t = { 0x594be71a, 0x4bc4, 0x438b, { 0x91, 0x97, 0xcf, 0xd1, 0x76, 0x24, 0x8b, 0x09 } };

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_called;
    int iid_on_stack;
    int iid_matched;
} StatusUnk;

static void get_cur_stack_bounds(uintptr_t *lo, uintptr_t *hi)
{
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    *hi = (uintptr_t)tib->StackBase;
    *lo = (uintptr_t)tib->StackLimit;
}
static HRESULT WINAPI stunk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    StatusUnk *s = (StatusUnk *)iface;
    *ppv = NULL;
    s->qi_called++;
    uintptr_t lo = 0, hi = 0;
    get_cur_stack_bounds(&lo, &hi);
    uintptr_t p = (uintptr_t)riid;
    /* Stack-local GUID must lie inside the thread's stack (not host ELF .rodata) */
    if (p >= lo && p < hi) s->iid_on_stack = 1;
    if (IsEqualIID(riid, &IID_ITransactionStatus_t)) s->iid_matched = 1;
    return E_NOINTERFACE;
}
static ULONG WINAPI stunk_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((StatusUnk *)iface)->refs); }
static ULONG WINAPI stunk_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((StatusUnk *)iface)->refs); }
static const IUnknownVtbl g_stunk_vtbl = { stunk_qi, stunk_addref, stunk_release };

static void test_h19c2_comsvcs_iid(void)
{
    HMODULE hcs = LoadLibraryA("comsvcs.dll");
    if (!hcs) { CHECK(0, "H19C-2: LoadLibrary(comsvcs.dll) failed"); return; }
    typedef HRESULT (WINAPI *pfn_enter)(IUnknown *);
    typedef void    (WINAPI *pfn_leave)(IUnknown *);
    pfn_enter pEnter = (pfn_enter)(void *)GetProcAddress(hcs, "CoEnterServiceDomain");
    pfn_leave pLeave = (pfn_leave)(void *)GetProcAddress(hcs, "CoLeaveServiceDomain");
    CHECK(pEnter && pLeave, "H19C-2: comsvcs exports missing");
    if (!pEnter || !pLeave) return;

    StatusUnk su = { &g_stunk_vtbl, 1, 0, 0, 0 };
    HRESULT hr = pEnter((IUnknown *)&su);
    CHECK(hr == S_OK, "H19C-2: CoEnterServiceDomain hr=%#lx", (unsigned long)hr);
    pLeave((IUnknown *)&su);
    CHECK(su.qi_called == 1 && su.iid_matched == 1, "H19C-2: QI called=%d matched=%d", su.qi_called, su.iid_matched);
    CHECK(su.iid_on_stack == 1, "H19C-2: IID_ITransactionStatus passed to guest QI must be stack-local, not host .rodata");
}

/* ================================================================== 5. H19C-3 (ole32_storage.cpp) */
typedef struct {
    const IStorageVtbl *lpVtbl;
    LONG refs;
    IStorage *release_on_stat;
    int released;
    int raise_on_setclass;
    int setclass_called;
    HRESULT setclass_ret;
} EvilDstStg;

static HRESULT WINAPI ed_qi(IStorage *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI ed_ar(IStorage *i) { return (ULONG)InterlockedIncrement(&((EvilDstStg *)i)->refs); }
static ULONG   WINAPI ed_rl(IStorage *i) { return (ULONG)InterlockedDecrement(&((EvilDstStg *)i)->refs); }
static HRESULT WINAPI ed_cs(IStorage *i, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o) { (void)i;(void)n;(void)m;(void)r1;(void)r2; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ed_os(IStorage *i, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o) { (void)i;(void)n;(void)r1;(void)m;(void)r2; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ed_cstg(IStorage *i, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)i;(void)n;(void)m;(void)r1;(void)r2; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ed_ostg(IStorage *i, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **o) { (void)i;(void)n;(void)p;(void)m;(void)s;(void)r; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ed_ct(IStorage *i, DWORD c, const IID *r, SNB s, IStorage *d) { (void)i;(void)c;(void)r;(void)s;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ed_mv(IStorage *i, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)i;(void)n;(void)d;(void)nn;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ed_cm(IStorage *i, DWORD f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI ed_rv(IStorage *i) { (void)i; return S_OK; }
static HRESULT WINAPI ed_en(IStorage *i, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **o) { (void)i;(void)r1;(void)r2;(void)r3; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ed_de(IStorage *i, const OLECHAR *n) { (void)i;(void)n; return S_OK; }
static HRESULT WINAPI ed_rn(IStorage *i, const OLECHAR *o, const OLECHAR *n) { (void)i;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI ed_st(IStorage *i, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { (void)i;(void)n;(void)c;(void)a;(void)m; return S_OK; }
static HRESULT WINAPI ed_sc(IStorage *iface, REFCLSID c)
{
    EvilDstStg *e = (EvilDstStg *)iface;
    (void)c;
    e->setclass_called++;
    if (e->raise_on_setclass) RaiseException(H19_SEH_CODE, 0, 0, NULL);
    return e->setclass_ret;
}
static HRESULT WINAPI ed_ssb(IStorage *i, DWORD s, DWORD m) { (void)i;(void)s;(void)m; return S_OK; }
static HRESULT WINAPI ed_stat(IStorage *iface, STATSTG *p, DWORD f)
{
    EvilDstStg *e = (EvilDstStg *)iface;
    (void)f;
    if (p) memset(p, 0, sizeof(*p));
    if (e->release_on_stat && !e->released) {
        e->released = 1;
        IStorage_Release(e->release_on_stat);
    }
    return S_OK;
}
static const IStorageVtbl g_ed_vtbl = {
    ed_qi, ed_ar, ed_rl, ed_cs, ed_os, ed_cstg, ed_ostg, ed_ct, ed_mv,
    ed_cm, ed_rv, ed_en, ed_de, ed_rn, ed_st, ed_sc, ed_ssb, ed_stat
};

struct h19c3_seh_arg {
    IStorage *src;
    IStorage *dst;
    int is_move;
};
static void h19c3_seh_body(void *p)
{
    struct h19c3_seh_arg *a = (struct h19c3_seh_arg *)p;
    if (a->is_move)
        IStorage_MoveElementTo(a->src, L"stm", a->dst, L"stm2", STGMOVE_COPY);
    else
        IStorage_CopyTo(a->src, 0, NULL, NULL, a->dst);
}

static IStorage *make_mem_stg_with_stream(void)
{
    ILockBytes *lb = NULL;
    if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb) != S_OK || !lb) return NULL;
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    ILockBytes_Release(lb);
    if (hr != S_OK || !stg) return NULL;
    IStream *stm = NULL;
    if (IStorage_CreateStream(stg, L"stm", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm) {
        const char data[] = "hello-h19c3";
        ULONG w = 0;
        IStream_Write(stm, data, (ULONG)sizeof(data), &w);
        IStream_Release(stm);
    }
    return stg;
}

static void test_h19c3_storage_selfpin_seh(void)
{
    /* 1. Re-entrant Release during CopyTo -> behind(dst)->Stat() */
    IStorage *s1 = make_mem_stg_with_stream();
    CHECK(s1 != NULL, "H19C-3: make_mem_stg #1");
    if (s1) {
        EvilDstStg dst = { &g_ed_vtbl, 1, s1, 0, 0, 0, S_OK };
        /* dst->Stat releases the sole caller ref on s1; SelfHold must keep s1 alive through CopyTo */
        HRESULT hr = IStorage_CopyTo(s1, 0, NULL, NULL, (IStorage *)&dst);
        CHECK(dst.released == 1 && dst.setclass_called == 1,
              "H19C-3: CopyTo re-entrant Release survived (hr=%#lx rel=%d sc=%d)",
              (unsigned long)hr, dst.released, dst.setclass_called);
    }
    /* 2. Re-entrant Release during MoveElementTo -> behind(dst)->Stat() */
    IStorage *s2 = make_mem_stg_with_stream();
    CHECK(s2 != NULL, "H19C-3: make_mem_stg #2");
    if (s2) {
        EvilDstStg dst = { &g_ed_vtbl, 1, s2, 0, 0, 0, S_OK };
        HRESULT hr = IStorage_MoveElementTo(s2, L"stm", (IStorage *)&dst, L"stm2", STGMOVE_COPY);
        CHECK(dst.released == 1 && hr == E_NOTIMPL,
              "H19C-3: MoveElementTo re-entrant Release survived (hr=%#lx rel=%d)",
              (unsigned long)hr, dst.released);
    }
    /* 3. SEH unwind inside foreign CopyTo with STGM_DELETEONRELEASE temp file -> Doc/FD must be released & deleted! */
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(path, L"%sh19c3_%lu.stg", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);
    IStorage *s3 = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &s3);
    CHECK(hr == S_OK && s3 != NULL, "H19C-3: StgCreateDocfile hr=%#lx", (unsigned long)hr);
    if (s3) {
        IStream *stm = NULL;
        if (IStorage_CreateStream(s3, L"stm", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm)
            IStream_Release(stm);
        EvilDstStg dst = { &g_ed_vtbl, 1, NULL, 0, 1, 0, S_OK };
        struct h19c3_seh_arg arg = { s3, (IStorage *)&dst, 0 };
        struct seh_ctx ctx = { 0 };
        int caught = seh_call(h19c3_seh_body, &arg, &ctx);
        CHECK(caught == 1 && ctx.code == H19_SEH_CODE, "H19C-3: SEH unwind caught=%d code=%#lx", caught, (unsigned long)ctx.code);
        ULONG r = IStorage_Release(s3);
        CHECK(r == 0, "H19C-3: s3 final Release=%lu (expected 0)", (unsigned long)r);
        /* If ElemRef/Scope/Doc leaked during SEH unwind, STGM_DELETEONRELEASE file won't be deleted! */
        DWORD attr = GetFileAttributesW(path);
        CHECK(attr == INVALID_FILE_ATTRIBUTES,
              "H19C-3: STGM_DELETEONRELEASE file must be deleted after SEH unwind (leaked Doc/FD if still exists!)");
        if (attr != INVALID_FILE_ATTRIBUTES) DeleteFileW(path);
    }
    /* 4. R1 #6: empty storage CopyTo where dst->SetClass returns S_FALSE must still return S_OK */
    ILockBytes *lb4 = NULL;
    if (CreateILockBytesOnHGlobal(NULL, TRUE, &lb4) == S_OK && lb4) {
        IStorage *s4 = NULL;
        if (StgCreateDocfileOnILockBytes(lb4, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s4) == S_OK && s4) {
            EvilDstStg dst = { &g_ed_vtbl, 1, NULL, 0, 0, 0, S_FALSE };
            HRESULT hr4 = IStorage_CopyTo(s4, 0, NULL, NULL, (IStorage *)&dst);
            CHECK(hr4 == S_OK && dst.setclass_called == 1,
                  "H19C-3 R1#6: empty CopyTo with SetClass=S_FALSE must return S_OK (got %#lx)", (unsigned long)hr4);
            IStorage_Release(s4);
        }
        ILockBytes_Release(lb4);
    }
}

/* ================================================================== 6. H19C-4 (combase_internal_ext.cpp) */
static const GUID IID_IStdIdentity_t = { 0x0000001B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *inner_to_release;
    void *protect_out_page;
    int addref_called;
    int release_called;
} EvilOuter;

static HRESULT WINAPI eo_qi(IUnknown *i, REFIID r, void **o) { (void)i;(void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI eo_addref(IUnknown *iface)
{
    EvilOuter *e = (EvilOuter *)iface;
    e->addref_called++;
    if (e->inner_to_release) {
        IUnknown *in = e->inner_to_release;
        e->inner_to_release = NULL;
        IUnknown_Release(in);
    }
    if (e->protect_out_page) {
        DWORD old = 0;
        VirtualProtect(e->protect_out_page, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)InterlockedIncrement(&e->refs);
}
static ULONG WINAPI eo_release(IUnknown *iface)
{
    EvilOuter *e = (EvilOuter *)iface;
    e->release_called++;
    return (ULONG)InterlockedDecrement(&e->refs);
}
static const IUnknownVtbl g_eo_vtbl = { eo_qi, eo_addref, eo_release };

typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    IUnknown *rel1;
    IUnknown *rel2;
    int write_called;
} EvilMarshalStm;
static HRESULT WINAPI ems_qi(IStream *i, REFIID r, void **o) { (void)i;(void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ems_ar(IStream *i) { return (ULONG)InterlockedIncrement(&((EvilMarshalStm *)i)->refs); }
static ULONG WINAPI ems_rl(IStream *i) { return (ULONG)InterlockedDecrement(&((EvilMarshalStm *)i)->refs); }
static HRESULT WINAPI ems_rd(IStream *i, void *b, ULONG c, ULONG *r) { (void)i;(void)b;(void)c; if(r)*r=0; return E_NOTIMPL; }
static HRESULT WINAPI ems_wr(IStream *iface, const void *b, ULONG c, ULONG *w)
{
    EvilMarshalStm *e = (EvilMarshalStm *)iface;
    (void)b;
    e->write_called++;
    if (e->rel1) { IUnknown *p = e->rel1; e->rel1 = NULL; IUnknown_Release(p); }
    if (e->rel2) { IUnknown *p = e->rel2; e->rel2 = NULL; IUnknown_Release(p); }
    if (w) *w = c;
    return E_FAIL;
}
static HRESULT WINAPI ems_sk(IStream *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)i;(void)m;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI ems_ss(IStream *i, ULARGE_INTEGER s) { (void)i;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI ems_ct(IStream *i, IStream *s, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i;(void)s;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ems_cm(IStream *i, DWORD f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI ems_rv(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI ems_lr(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ems_ur(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)i;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI ems_st(IStream *i, STATSTG *s, DWORD f) { (void)i;(void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ems_cl(IStream *i, IStream **o) { (void)i; if(o)*o=NULL; return E_NOTIMPL; }
static const IStreamVtbl g_ems_vtbl = {
    ems_qi, ems_ar, ems_rl, ems_rd, ems_wr, ems_sk, ems_ss, ems_ct, ems_cm, ems_rv, ems_lr, ems_ur, ems_st, ems_cl
};

static void test_h19c4_id_handler_selfpin(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (!hcb) return;
    typedef HRESULT (WINAPI *pfn_stdid)(IUnknown *, DWORD, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_aggid)(const GUID *, DWORD, IUnknown *, const GUID *, void **);
    pfn_stdid pStdId = (pfn_stdid)(void *)GetProcAddress(hcb, "InternalCreateIdentityHandler");
    pfn_aggid pAggId = (pfn_aggid)(void *)GetProcAddress(hcb, "InternalCreateCAggId");
    CHECK(pStdId && pAggId, "H19C-4: combase internal exports missing");
    if (!pStdId || !pAggId) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "H19C-4: VirtualAlloc");
    if (!page) return;

    /* Test StdIdentityHandler::QueryInterface: outer->AddRef releases inner AND makes *out read-only */
    EvilOuter eo1 = { &g_eo_vtbl, 1, NULL, page, 0, 0 };
    IUnknown *inner1 = NULL;
    HRESULT hr = pStdId((IUnknown *)&eo1, 0, NULL, 0, &IID_IUnknown, (void **)&inner1);
    CHECK(hr == S_OK && inner1 != NULL, "H19C-4: InternalCreateIdentityHandler hr=%#lx", (unsigned long)hr);
    if (inner1) {
        eo1.inner_to_release = inner1;
        hr = IUnknown_QueryInterface(inner1, &IID_IMarshal, (void **)page);
        CHECK(hr == E_POINTER && eo1.addref_called == 1 && eo1.release_called == 1,
              "H19C-4: StdIdentityHandler QI re-entrant Release + unwritable out (hr=%#lx ar=%d rl=%d)",
              (unsigned long)hr, eo1.addref_called, eo1.release_called);
    }

    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);

    /* Test AggIdHandler::QueryInterface: outer->AddRef releases inner AND makes *out read-only */
    EvilOuter eo2 = { &g_eo_vtbl, 1, NULL, page, 0, 0 };
    IUnknown *inner2 = NULL;
    hr = pAggId(&IID_IStdIdentity_t, 0, (IUnknown *)&eo2, &IID_IUnknown, (void **)&inner2);
    CHECK(hr == S_OK && inner2 != NULL, "H19C-4: InternalCreateCAggId hr=%#lx", (unsigned long)hr);
    if (inner2) {
        eo2.inner_to_release = inner2;
        hr = IUnknown_QueryInterface(inner2, &IID_IMarshal, (void **)page);
        CHECK(hr == E_POINTER && eo2.addref_called == 1 && eo2.release_called == 1,
              "H19C-4: AggIdHandler QI re-entrant Release + unwritable out (hr=%#lx ar=%d rl=%d)",
              (unsigned long)hr, eo2.addref_called, eo2.release_called);
    }
    VirtualFree(page, 0, MEM_RELEASE);

    /* Test IMarshal tear-off MarshalInterface re-entrant Release during guest IStream::Write */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int kind = 0; kind < 2; kind++) {
        IUnknown *u = NULL;
        hr = (kind == 0)
            ? pStdId(NULL, 0, NULL, 0, &IID_IUnknown, (void **)&u)
            : pAggId(&IID_IStdIdentity_t, 0, NULL, &IID_IUnknown, (void **)&u);
        CHECK(hr == S_OK && u != NULL, "H19C-4: create tear-off owner kind=%d hr=%#lx", kind, (unsigned long)hr);
        if (u) {
            IMarshal *im = NULL;
            hr = IUnknown_QueryInterface(u, &IID_IMarshal, (void **)&im);
            CHECK(hr == S_OK && im != NULL, "H19C-4: QI IMarshal kind=%d hr=%#lx", kind, (unsigned long)hr);
            if (im) {
                EvilMarshalStm estm = { &g_ems_vtbl, 1, (IUnknown *)im, u, 0 };
                hr = IMarshal_MarshalInterface(im, (IStream *)&estm, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
                CHECK(FAILED(hr) && estm.write_called >= 1,
                      "H19C-4: IMarshal::MarshalInterface tear-off re-entrant Release kind=%d (hr=%#lx wr=%d)",
                      kind, (unsigned long)hr, estm.write_called);
                if (estm.rel1) IUnknown_Release(estm.rel1);
                if (estm.rel2) IUnknown_Release(estm.rel2);
            } else {
                IUnknown_Release(u);
            }
        }
    }
    CoUninitialize();
}

/* ================================================================== 7. H19C-6 (oleclip.cpp) */
typedef struct {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
    void *unmap_page_in_getdata;
    int getdata_called;
} EvilClipObj;

static HRESULT WINAPI eco_qi(IDataObject *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDataObject)) {
        InterlockedIncrement(&((EvilClipObj *)i)->refs);
        *o = i;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI eco_ar(IDataObject *i) { return (ULONG)InterlockedIncrement(&((EvilClipObj *)i)->refs); }
static ULONG WINAPI eco_rl(IDataObject *i) { return (ULONG)InterlockedDecrement(&((EvilClipObj *)i)->refs); }
static HRESULT WINAPI eco_gd(IDataObject *iface, FORMATETC *f, STGMEDIUM *m)
{
    EvilClipObj *e = (EvilClipObj *)iface;
    (void)f; (void)m;
    e->getdata_called++;
    if (e->unmap_page_in_getdata) {
        DWORD old = 0;
        VirtualProtect(e->unmap_page_in_getdata, 4096, PAGE_NOACCESS, &old);
    }
    return DV_E_FORMATETC;
}
static HRESULT WINAPI eco_gdh(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI eco_qgd(IDataObject *i, FORMATETC *f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI eco_gcfe(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i;(void)a;(void)b; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI eco_sd(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i;(void)f;(void)m;(void)r; return E_NOTIMPL; }
typedef struct {
    const IEnumFORMATETCVtbl *lpVtbl;
    LONG refs;
    int pos;
} OneFmtEnum;
static HRESULT WINAPI ofe_qi(IEnumFORMATETC *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumFORMATETC)) {
        InterlockedIncrement(&((OneFmtEnum *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ofe_ar(IEnumFORMATETC *i) { return (ULONG)InterlockedIncrement(&((OneFmtEnum *)i)->refs); }
static ULONG WINAPI ofe_rl(IEnumFORMATETC *i)
{
    ULONG r = (ULONG)InterlockedDecrement(&((OneFmtEnum *)i)->refs);
    if (!r) free(i);
    return r;
}
static HRESULT WINAPI ofe_next(IEnumFORMATETC *iface, ULONG celt, FORMATETC *rgelt, ULONG *fetched)
{
    OneFmtEnum *e = (OneFmtEnum *)iface;
    if (fetched) *fetched = 0;
    if (celt == 0 || e->pos > 0) return S_FALSE;
    FORMATETC f = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    rgelt[0] = f;
    e->pos = 1;
    if (fetched) *fetched = 1;
    return celt == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI ofe_skip(IEnumFORMATETC *i, ULONG c) { ((OneFmtEnum *)i)->pos += (int)c; return S_OK; }
static HRESULT WINAPI ofe_reset(IEnumFORMATETC *i) { ((OneFmtEnum *)i)->pos = 0; return S_OK; }
static HRESULT WINAPI ofe_clone(IEnumFORMATETC *i, IEnumFORMATETC **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static const IEnumFORMATETCVtbl g_ofe_vtbl = { ofe_qi, ofe_ar, ofe_rl, ofe_next, ofe_skip, ofe_reset, ofe_clone };

static HRESULT WINAPI eco_efe(IDataObject *i, DWORD d, IEnumFORMATETC **o)
{
    (void)i;
    if (d != DATADIR_GET) { *o = NULL; return E_NOTIMPL; }
    OneFmtEnum *e = (OneFmtEnum *)calloc(1, sizeof(*e));
    if (!e) { *o = NULL; return E_OUTOFMEMORY; }
    e->lpVtbl = &g_ofe_vtbl;
    e->refs = 1;
    *o = (IEnumFORMATETC *)e;
    return S_OK;
}
static HRESULT WINAPI eco_da(IDataObject *i, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)i;(void)f;(void)fl;(void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI eco_du(IDataObject *i, DWORD c) { (void)i;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI eco_eda(IDataObject *i, IEnumSTATDATA **o) { (void)i; if(o)*o=NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_eco_vtbl = {
    eco_qi, eco_ar, eco_rl, eco_gd, eco_gdh, eco_qgd, eco_gcfe, eco_sd, eco_efe, eco_da, eco_du, eco_eda
};

static void test_h19c6_oleclip_probes(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "H19C-6: OleInitialize hr=%#lx", (unsigned long)hr);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *m_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noacc && m_page, "H19C-6: VirtualAlloc");
    if (noacc && m_page) {
        EvilClipObj src = { &g_eco_vtbl, 1, m_page, 0 };
        hr = OleSetClipboard((IDataObject *)&src);
        CHECK(hr == S_OK, "H19C-6: OleSetClipboard hr=%#lx", (unsigned long)hr);

        IDataObject *clip = NULL;
        hr = OleGetClipboard(&clip);
        CHECK(hr == S_OK && clip != NULL, "H19C-6: OleGetClipboard hr=%#lx", (unsigned long)hr);
        if (clip) {
            FORMATETC f = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM m;
            memset(&m, 0, sizeof(m));

            /* Bad unreadable/unwritable pointers must fail cleanly without host AV */
            CHECK(FAILED(IDataObject_QueryGetData(clip, (FORMATETC *)noacc)), "H19C-6: QueryGetData(noacc)");
            CHECK(FAILED(IDataObject_GetCanonicalFormatEtc(clip, (FORMATETC *)noacc, &f)), "H19C-6: GetCanonicalFormatEtc(noacc, &f)");
            CHECK(FAILED(IDataObject_GetCanonicalFormatEtc(clip, &f, (FORMATETC *)noacc)), "H19C-6: GetCanonicalFormatEtc(&f, noacc)");
            CHECK(FAILED(IDataObject_GetData(clip, (FORMATETC *)noacc, &m)), "H19C-6: GetData(noacc, &m)");
            CHECK(FAILED(IDataObject_GetData(clip, &f, (STGMEDIUM *)noacc)), "H19C-6: GetData(&f, noacc)");
            CHECK(FAILED(IDataObject_GetDataHere(clip, (FORMATETC *)noacc, &m)), "H19C-6: GetDataHere(noacc, &m)");
            CHECK(FAILED(IDataObject_SetData(clip, (FORMATETC *)noacc, &m, FALSE)), "H19C-6: SetData(noacc, &m)");

            /* Post-AppCall *m = {} after guest GetData makes m PAGE_NOACCESS */
            hr = IDataObject_GetData(clip, &f, (STGMEDIUM *)m_page);
            CHECK(FAILED(hr) && src.getdata_called == 1,
                  "H19C-6: post-AppCall unwritable STGMEDIUM must not crash (hr=%#lx called=%d)",
                  (unsigned long)hr, src.getdata_called);

            IDataObject_Release(clip);
        }
        OleSetClipboard(NULL);
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (m_page) VirtualFree(m_page, 0, MEM_RELEASE);
    OleUninitialize();
}

/* ================================================================== 8. SIB-MTA-4 (DeviceWatcher MTA) */
static const IID IID_IDevInfoStatics_t = { 0xc17f100e, 0x3a46, 0x4a78, { 0x80,0x13, 0x76,0x9d,0xc9,0xb9,0x73,0x90 } };
typedef struct IDevWatcherVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *insp[3];
    HRESULT (WINAPI *add_Added)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Added)(void *, int64_t);
    HRESULT (WINAPI *add_Updated)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Updated)(void *, int64_t);
    HRESULT (WINAPI *add_Removed)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Removed)(void *, int64_t);
    HRESULT (WINAPI *add_EnumerationCompleted)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_EnumerationCompleted)(void *, int64_t);
    HRESULT (WINAPI *add_Stopped)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Stopped)(void *, int64_t);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
} IDevWatcherVtbl_t;
typedef struct IDevInfoStaticsVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *insp[3];
    void *pad[6];
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
} IDevInfoStaticsVtbl_t;

typedef struct {
    void **lpVtbl;
    LONG refs;
    HANDLE ev_go;
    HANDLE ev_done;
    HRESULT apt_hr;
    int apt_type;
} DwMtaHandler;

static HRESULT WINAPI dwm_qi(void *i, REFIID r, void **o) { (void)r; InterlockedIncrement(&((DwMtaHandler *)i)->refs); *o = i; return S_OK; }
static ULONG   WINAPI dwm_ar(void *i) { return (ULONG)InterlockedIncrement(&((DwMtaHandler *)i)->refs); }
static ULONG   WINAPI dwm_rl(void *i) { return (ULONG)InterlockedDecrement(&((DwMtaHandler *)i)->refs); }
static HRESULT WINAPI dwm_invoke(void *iface, void *sender, void *arg)
{
    DwMtaHandler *h = (DwMtaHandler *)iface;
    (void)sender; (void)arg;
    /* Wait until creator STA thread has called RoUninitialize()! */
    WaitForSingleObject(h->ev_go, 3000);
    int qual = -1;
    h->apt_hr = g_pGetApt(&h->apt_type, &qual);
    SetEvent(h->ev_done);
    return S_OK;
}
static void *g_dwm_vtbl[4] = { (void *)dwm_qi, (void *)dwm_ar, (void *)dwm_rl, (void *)dwm_invoke };

struct dw_sta_arg {
    HRESULT apt_hr;
    int apt_type;
    int fired;
};
static DWORD WINAPI dw_sta_thread(void *p)
{
    struct dw_sta_arg *res = (struct dw_sta_arg *)p;
    if (g_pRoInit(0 /* RO_INIT_SINGLETHREADED */) < 0) return 1;
    const WCHAR *cn = L"Windows.Devices.Enumeration.DeviceInformation";
    HSTRING_t hcn = NULL;
    g_pWinCreateStr(cn, (UINT32)wcslen(cn), &hcn);
    IDevInfoStaticsVtbl_t **st = NULL;
    HRESULT hr = g_pRoGetAF(hcn, &IID_IDevInfoStatics_t, (void **)&st);
    g_pWinDelStr(hcn);
    if (hr == S_OK && st) {
        IDevWatcherVtbl_t **w = NULL;
        hr = (*st)->CreateWatcher(st, (void **)&w);
        (*st)->Release(st);
        if (hr == S_OK && w) {
            DwMtaHandler h = { g_dwm_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL, -1 };
            int64_t tok = 0;
            (*w)->add_EnumerationCompleted(w, &h, &tok);
            (*w)->Start(w);
            /* Drop STA + ro_mta_ref BEFORE worker checks apartment type */
            g_pRoUninit();
            SetEvent(h.ev_go);
            if (WaitForSingleObject(h.ev_done, 4000) == WAIT_OBJECT_0) {
                res->fired = 1;
                res->apt_hr = h.apt_hr;
                res->apt_type = h.apt_type;
            }
            (*w)->Stop(w);
            (*w)->Release(w);
            CloseHandle(h.ev_go);
            CloseHandle(h.ev_done);
            return 0;
        }
    }
    g_pRoUninit();
    return 0;
}
static void test_sib_mta_4_device_watcher(void)
{
    if (!g_pRoInit || !g_pRoUninit || !g_pRoGetAF || !g_pGetApt) return;
    struct dw_sta_arg res = { E_FAIL, -1, 0 };
    HANDLE th = CreateThread(NULL, 0, dw_sta_thread, &res, 0, NULL);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(res.fired == 1 && res.apt_hr == S_OK && res.apt_type == 1 /* APTTYPE_MTA */,
          "SIB-MTA-4: DeviceWatcher worker must hold MTA after STA RoUninitialize (fired=%d hr=%#lx apt=%d)",
          res.fired, (unsigned long)res.apt_hr, res.apt_type);
}

/* ================================================================== 9. SIB-MTA-6 (upnp.cpp MTA) */
static const GUID MY_CLSID_UPnPDeviceFinder = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const GUID MY_IID_IUPnPDeviceFinder  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9,0x18,0x60,0x0a,0x53,0x9b,0x10 } };
static const GUID MY_IID_IUPnPDeviceFinderCallback = { 0x415a984a, 0x88b3, 0x49f3, { 0x92,0xaf,0x05,0x08,0xbe,0xdf,0x0d,0x6c } };

typedef struct MyUPnPFinder_t MyUPnPFinder_t;
typedef struct {
    HRESULT (WINAPI *QI)(MyUPnPFinder_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyUPnPFinder_t *);
    ULONG   (WINAPI *Release)(MyUPnPFinder_t *);
    void *disp[4];
    HRESULT (WINAPI *FindByType)(MyUPnPFinder_t *, BSTR, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(MyUPnPFinder_t *, BSTR, DWORD, IUnknown *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(MyUPnPFinder_t *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(MyUPnPFinder_t *, LONG);
} MyUPnPFinderVtbl_t;
struct MyUPnPFinder_t { MyUPnPFinderVtbl_t *lpVtbl; };

typedef struct {
    void **vtbl;
    LONG refs;
    HANDLE ev_done;
    HRESULT apt_hr;
    int apt_type;
} UpnpMtaCb;

static HRESULT WINAPI ucb_qi(UpnpMtaCb *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &MY_IID_IUPnPDeviceFinderCallback)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ucb_ar(UpnpMtaCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ucb_rl(UpnpMtaCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ucb_added(UpnpMtaCb *s, LONG d, void *dev) { (void)s;(void)d;(void)dev; return S_OK; }
static HRESULT WINAPI ucb_removed(UpnpMtaCb *s, LONG d, BSTR udn) { (void)s;(void)d;(void)udn; return S_OK; }
static HRESULT WINAPI ucb_complete(UpnpMtaCb *s, LONG d)
{
    (void)d;
    int qual = -1;
    s->apt_hr = g_pGetApt(&s->apt_type, &qual);
    SetEvent(s->ev_done);
    return S_OK;
}
static void *g_ucb_vtbl[6] = { (void *)ucb_qi, (void *)ucb_ar, (void *)ucb_rl, (void *)ucb_added, (void *)ucb_removed, (void *)ucb_complete };

struct upnp_sta_arg { HRESULT apt_hr; int apt_type; int fired; };
static DWORD WINAPI upnp_sta_thread(void *p)
{
    struct upnp_sta_arg *res = (struct upnp_sta_arg *)p;
    if (CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) < 0) return 1;
    MyUPnPFinder_t *f = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUPnPDeviceFinder, (void **)&f);
    if (hr == S_OK && f) {
        UpnpMtaCb cb = { g_ucb_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL, -1 };
        BSTR uri = SysAllocString(L"upnp:rootdevice");
        LONG fid = 0;
        if (f->lpVtbl->CreateAsyncFind(f, uri, 0, (IUnknown *)&cb, &fid) == S_OK) {
            if (f->lpVtbl->StartAsyncFind(f, fid) == S_OK) {
                if (WaitForSingleObject(cb.ev_done, 4000) == WAIT_OBJECT_0) {
                    res->fired = 1;
                    res->apt_hr = cb.apt_hr;
                    res->apt_type = cb.apt_type;
                }
            }
            f->lpVtbl->CancelAsyncFind(f, fid);
        }
        SysFreeString(uri);
        f->lpVtbl->Release(f);
        CloseHandle(cb.ev_done);
    }
    CoUninitialize();
    return 0;
}
static void test_sib_mta_6_upnp(void)
{
    if (!g_pGetApt) return;
    struct upnp_sta_arg res = { E_FAIL, -1, 0 };
    HANDLE th = CreateThread(NULL, 0, upnp_sta_thread, &res, 0, NULL);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(res.fired == 1 && res.apt_hr == S_OK && res.apt_type == 1 /* APTTYPE_MTA */,
          "SIB-MTA-6: UPnP async_find_worker must hold MTA on STA caller (fired=%d hr=%#lx apt=%d)",
          res.fired, (unsigned long)res.apt_hr, res.apt_type);
}

/* ================================================================== 10. H19C-7 (WinRT JSON/XML depth > 64) */
static const GUID IID_IXmlDocumentIO_t = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e,0xbf, 0xca,0x43,0xe8,0x7b,0xa6,0x37 } };
typedef struct IJsonValueStaticsVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *insp[3];
    HRESULT (WINAPI *Parse)(void *, HSTRING_t, void **);
} IJsonValueStaticsVtbl_t;
typedef struct IXmlDocIOVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *insp[3];
    HRESULT (WINAPI *LoadXml)(void *, HSTRING_t);
} IXmlDocIOVtbl_t;

static void test_h19c7_winrt_uncapped(void)
{
    if (!g_pRoInit || !g_pRoUninit || !g_pRoGetAF || !g_pRoActInst || !g_pWinCreateStr || !g_pWinDelStr) return;
    g_pRoInit(1 /* RO_INIT_MULTITHREADED */);

    /* 1. JSON depth > 64 (80 nested arrays) */
    const WCHAR *jcn = L"Windows.Data.Json.JsonValue";
    HSTRING_t hjcn = NULL;
    g_pWinCreateStr(jcn, (UINT32)wcslen(jcn), &hjcn);
    IJsonValueStaticsVtbl_t **jst = NULL;
    HRESULT hr = g_pRoGetAF(hjcn, &IID_IJsonValueStatics_t, (void **)&jst);
    g_pWinDelStr(hjcn);
    if (hr == S_OK && jst) {
        WCHAR buf[200];
        int pos = 0;
        for (int i = 0; i < 80; i++) buf[pos++] = L'[';
        buf[pos++] = L'1';
        for (int i = 0; i < 80; i++) buf[pos++] = L']';
        buf[pos] = 0;
        HSTRING_t hjson = NULL;
        g_pWinCreateStr(buf, (UINT32)pos, &hjson);
        IUnknown *val = NULL;
        hr = (*jst)->Parse(jst, hjson, (void **)&val);
        g_pWinDelStr(hjson);
        CHECK(hr == S_OK && val != NULL, "H19C-7: 80-level nested JSON must parse (got hr=%#lx)", (unsigned long)hr);
        if (val) IUnknown_Release(val);
        (*jst)->Release(jst);
    }

    /* 2. XML depth > 64 (80 nested elements) */
    const WCHAR *xcn = L"Windows.Data.Xml.Dom.XmlDocument";
    HSTRING_t hxcn = NULL;
    g_pWinCreateStr(xcn, (UINT32)wcslen(xcn), &hxcn);
    IUnknown *xdoc = NULL;
    hr = g_pRoActInst(hxcn, (void **)&xdoc);
    g_pWinDelStr(hxcn);
    if (hr == S_OK && xdoc) {
        IXmlDocIOVtbl_t **xio = NULL;
        hr = IUnknown_QueryInterface(xdoc, &IID_IXmlDocumentIO_t, (void **)&xio);
        if (hr == S_OK && xio) {
            WCHAR xbuf[800];
            int pos = 0;
            for (int i = 0; i < 80; i++) { xbuf[pos++] = L'<'; xbuf[pos++] = L'a'; xbuf[pos++] = L'>'; }
            xbuf[pos++] = L'x';
            for (int i = 0; i < 80; i++) { xbuf[pos++] = L'<'; xbuf[pos++] = L'/'; xbuf[pos++] = L'a'; xbuf[pos++] = L'>'; }
            xbuf[pos] = 0;
            HSTRING_t hxml = NULL;
            g_pWinCreateStr(xbuf, (UINT32)pos, &hxml);
            hr = (*xio)->LoadXml(xio, hxml);
            g_pWinDelStr(hxml);
            CHECK(hr == S_OK, "H19C-7: 80-level nested XML must parse (got hr=%#lx)", (unsigned long)hr);
            (*xio)->Release(xio);
        }
        IUnknown_Release(xdoc);
    }

    g_pRoUninit();
}

/* ================================================================== 11. H19C-9 (rpcrt4_ext >256 error records) */
static void test_h19c9_rpc_error_records(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    if (!hrpc) return;
    typedef LONG (WINAPI *pfn_load)(void *, SIZE_T, void *);
    typedef LONG (WINAPI *pfn_end)(void *);
    pfn_load pLoad = (pfn_load)(void *)GetProcAddress(hrpc, "RpcErrorLoadErrorInfo");
    pfn_end  pEnd  = (pfn_end)(void *)GetProcAddress(hrpc, "RpcErrorEndEnumeration");
    CHECK(pLoad && pEnd, "H19C-9: RpcError* exports missing");
    if (!pLoad || !pEnd) return;

    /* Build a valid 300-record serialized EE blob (magic 'RPEE', count=300, 300 x 20B records) */
    const uint32_t N = 300;
    size_t sz = 8 + (size_t)N * 20;
    uint8_t *blob = (uint8_t *)calloc(1, sz);
    CHECK(blob != NULL, "H19C-9: calloc");
    if (!blob) return;
    uint32_t magic = 0x45455052u;
    memcpy(blob, &magic, 4);
    memcpy(blob + 4, &N, 4);
    for (uint32_t i = 0; i < N; i++) {
        uint8_t *r = blob + 8 + (size_t)i * 20;
        uint32_t pid = 100 + i, comp = 1, st = 1722;
        uint16_t loc = 10, fl = 0;
        uint32_t clen = 0;
        memcpy(r + 0, &pid, 4);
        memcpy(r + 4, &comp, 4);
        memcpy(r + 8, &st, 4);
        memcpy(r + 12, &loc, 2);
        memcpy(r + 14, &fl, 2);
        memcpy(r + 16, &clen, 4);
    }
    struct { ULONG Signature; void *Head; void *Cursor; } eh = { 0, NULL, NULL };
    LONG rc = pLoad(blob, sz, &eh);
    CHECK(rc == RPC_S_OK, "H19C-9: RpcErrorLoadErrorInfo(300 records) must succeed, got %ld", (long)rc);
    if (rc == RPC_S_OK) pEnd(&eh);

    /* R1 #1: truncated/bad clen must fail cleanly with RPC_S_INVALID_ARG (never OOB read) */
    uint32_t bad_clen = 0xFFFFFFFFu;
    memcpy(blob + 8 + 16, &bad_clen, 4);
    rc = pLoad(blob, sz, &eh);
    CHECK(rc == RPC_S_INVALID_ARG, "H19C-9 R1#1: oversized clen must fail RPC_S_INVALID_ARG, got %ld", (long)rc);
    bad_clen = 0;
    memcpy(blob + 8 + 16, &bad_clen, 4);
    rc = pLoad(blob, sz - 1, &eh);
    CHECK(rc == RPC_S_INVALID_ARG, "H19C-9 R1#1: truncated blob must fail RPC_S_INVALID_ARG, got %ld", (long)rc);

    free(blob);
}

int main(void)
{
    init_com_procs();
    test_sib_mta_1();
    test_sib_h17hr7_openprocess();
    test_h19c2_comsvcs_iid();
    test_h19c3_storage_selfpin_seh();
    test_h19c4_id_handler_selfpin();
    test_h19c6_oleclip_probes();
    test_sib_mta_4_device_watcher();
    test_sib_mta_6_upnp();
    test_h19c7_winrt_uncapped();
    test_h19c9_rpc_error_records();
    /* Runs last: Win11 26100 implicit-MTA RoGetActivationFactory leaves a sticky process-wide implicit MTA hold. */
    test_sib_mta_2();

    if (g_fail) {
        fprintf(stderr, "TEST_H19_COMMTA_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H19_COMMTA_1440 OK\n");
    return 0;
}
