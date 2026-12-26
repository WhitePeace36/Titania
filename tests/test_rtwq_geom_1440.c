/*
 * Regression test for:
 *   1. Golden-red 1B (src/rtworkq.cpp): Win11 26100 EXC:C0000005 parity on
 *      non-NULL bad pointers in RtwqAllocateWorkQueue, RtwqAllocateSerialWorkQueue,
 *      RtwqLockSharedWorkQueue, RtwqBeginRegisterWorkQueueWithMMCSS, and
 *      RtwqRegisterPlatformWithMMCSS, with zero lock/refcount/queue leaks.
 *   2. SIB-ALIM-21-GEOM (src/user32_geom.cpp): unbounded SetWindowTextW/A
 *      beyond the former artificial 0x100000-char cap, plus bad-pointer
 *      ERROR_NOACCESS handling and title_text_w/a readback.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH harness ---- */
struct seh_info {
    volatile LONG caught;
    volatile DWORD code;
    volatile ULONG_PTR rw;
};
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_info *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_info *n = *(struct seh_info **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->caught);
    n->code = r->ExceptionCode;
    n->rw = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : (ULONG_PTR)-1;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_info *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->caught);
    f->n->code = r->ExceptionCode;
    f->n->rw = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : (ULONG_PTR)-1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_info *n)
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

static uint8_t *g_two_pages = NULL; /* page 0 RW, page 1 PAGE_NOACCESS */
static uint8_t *g_ro_page   = NULL; /* PAGE_READONLY */

typedef HRESULT (WINAPI *pfn_startup)(void);
typedef HRESULT (WINAPI *pfn_shutdown)(void);
typedef HRESULT (WINAPI *pfn_alloc_q)(int, DWORD *);
typedef HRESULT (WINAPI *pfn_alloc_sq)(DWORD, DWORD *);
typedef HRESULT (WINAPI *pfn_unlock_q)(DWORD);
typedef HRESULT (WINAPI *pfn_lock_sh)(const WCHAR *, LONG, DWORD *, DWORD *);
typedef HRESULT (WINAPI *pfn_begin_mmcss)(DWORD, const WCHAR *, DWORD, LONG, void *, IUnknown *);
typedef HRESULT (WINAPI *pfn_reg_plat)(const WCHAR *, DWORD *, LONG);
typedef HRESULT (WINAPI *pfn_unreg_plat)(void);

typedef struct DummyCbVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetParameters)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(void *, void *);
} DummyCbVtbl;
typedef struct DummyCb { const DummyCbVtbl *vtbl; } DummyCb;
static HRESULT WINAPI dcb_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI dcb_ar(void *s) { (void)s; return 1; }
static HRESULT WINAPI dcb_gp(void *s, DWORD *f, DWORD *q) { (void)s; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI dcb_iv(void *s, void *r) { (void)s; (void)r; return S_OK; }
static const DummyCbVtbl g_dcb_vtbl = { dcb_qi, dcb_ar, dcb_ar, dcb_gp, dcb_iv };
static DummyCb g_dcb = { &g_dcb_vtbl };

struct rtwq_ctx {
    pfn_alloc_q     alloc_q;
    pfn_alloc_sq    alloc_sq;
    pfn_lock_sh     lock_sh;
    pfn_begin_mmcss begin_mmcss;
    pfn_reg_plat    reg_plat;
    int             type;
    DWORD           target;
    const WCHAR    *str;
    LONG            prio;
    DWORD          *taskid;
    DWORD          *queue;
    HRESULT         hr;
};

static void call_alloc_q(void *p) { struct rtwq_ctx *c = (struct rtwq_ctx *)p; c->hr = c->alloc_q(c->type, c->queue); }
static void call_alloc_sq(void *p) { struct rtwq_ctx *c = (struct rtwq_ctx *)p; c->hr = c->alloc_sq(c->target, c->queue); }
static void call_lock_sh(void *p) { struct rtwq_ctx *c = (struct rtwq_ctx *)p; c->hr = c->lock_sh(c->str, c->prio, c->taskid, c->queue); }
static void call_begin_mmcss(void *p) { struct rtwq_ctx *c = (struct rtwq_ctx *)p; c->hr = c->begin_mmcss(c->target, c->str, 0, c->prio, &g_dcb, NULL); }
static void call_reg_plat(void *p) { struct rtwq_ctx *c = (struct rtwq_ctx *)p; c->hr = c->reg_plat(c->str, c->taskid, c->prio); }

static void check_av(void (*fn)(void *), struct rtwq_ctx *ctx, ULONG_PTR want_rw, const char *label)
{
    struct seh_info si = { 0, 0, (ULONG_PTR)-1 };
    ctx->hr = 0x12345678;
    int jumped = seh_call(fn, ctx, &si);
    CHECK(jumped == 1 && si.caught == 1 && si.code == STATUS_ACCESS_VIOLATION && si.rw == want_rw,
          "%s: jumped=%d code=0x%08lx rw=%lu (want C0000005 rw=%lu, hr=0x%08lx)",
          label, jumped, (unsigned long)si.code, (unsigned long)si.rw, (unsigned long)want_rw, (unsigned long)ctx->hr);
}

static void check_rtwq_healthy(pfn_alloc_q alloc_q, pfn_unlock_q unlock_q, const char *tag)
{
    DWORD q = 0;
    HRESULT hr = alloc_q(0, &q);
    CHECK(hr == S_OK && q != 0, "%s: post-fault RtwqAllocateWorkQueue hr=0x%08lx q=%lu", tag, (unsigned long)hr, (unsigned long)q);
    if (hr == S_OK) CHECK(unlock_q(q) == S_OK, "%s: post-fault RtwqUnlockWorkQueue", tag);
}

static void test_rtwq_faults(void)
{
    HMODULE h = LoadLibraryW(L"rtworkq.dll");
    CHECK(h != NULL, "load rtworkq.dll");
    if (!h) return;

    pfn_startup     r_start  = (pfn_startup)GetProcAddress(h, "RtwqStartup");
    pfn_shutdown    r_shut   = (pfn_shutdown)GetProcAddress(h, "RtwqShutdown");
    pfn_alloc_q     r_aq     = (pfn_alloc_q)GetProcAddress(h, "RtwqAllocateWorkQueue");
    pfn_alloc_sq    r_asq    = (pfn_alloc_sq)GetProcAddress(h, "RtwqAllocateSerialWorkQueue");
    pfn_unlock_q    r_uq     = (pfn_unlock_q)GetProcAddress(h, "RtwqUnlockWorkQueue");
    pfn_lock_sh     r_lsh    = (pfn_lock_sh)GetProcAddress(h, "RtwqLockSharedWorkQueue");
    pfn_begin_mmcss r_bm     = (pfn_begin_mmcss)GetProcAddress(h, "RtwqBeginRegisterWorkQueueWithMMCSS");
    pfn_reg_plat    r_rp     = (pfn_reg_plat)GetProcAddress(h, "RtwqRegisterPlatformWithMMCSS");
    pfn_unreg_plat  r_urp    = (pfn_unreg_plat)GetProcAddress(h, "RtwqUnregisterPlatformFromMMCSS");
    CHECK(r_start && r_shut && r_aq && r_asq && r_uq && r_lsh && r_bm && r_rp && r_urp, "rtworkq exports");
    if (!r_start || !r_shut || !r_aq || !r_asq || !r_uq || !r_lsh || !r_bm || !r_rp || !r_urp) return;
    CHECK(r_start() == S_OK, "RtwqStartup");

    void *bad_ptr = g_two_pages + 4096;
    struct rtwq_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.alloc_q = r_aq;
    ctx.alloc_sq = r_asq;
    ctx.lock_sh = r_lsh;
    ctx.begin_mmcss = r_bm;
    ctx.reg_plat = r_rp;

    /* 1. RtwqAllocateWorkQueue */
    CHECK(r_aq(0, NULL) == E_POINTER, "RtwqAllocateWorkQueue NULL -> E_POINTER");
    CHECK(r_aq(99, (DWORD *)g_ro_page) == E_INVALIDARG, "RtwqAllocateWorkQueue invalid type -> E_INVALIDARG");
    ctx.type = 0; ctx.queue = (DWORD *)bad_ptr;
    check_av(call_alloc_q, &ctx, 1, "RtwqAllocateWorkQueue NOACCESS");
    ctx.type = 1; ctx.queue = (DWORD *)g_ro_page; /* WQ_WINDOW: must fault before spawning thread */
    check_av(call_alloc_q, &ctx, 1, "RtwqAllocateWorkQueue WQ_WINDOW RO");
    ctx.type = 0; ctx.queue = (DWORD *)(g_two_pages + 4094); /* straddles RW -> NOACCESS */
    check_av(call_alloc_q, &ctx, 1, "RtwqAllocateWorkQueue straddle");
    check_rtwq_healthy(r_aq, r_uq, "alloc_q");

    /* 2. RtwqAllocateSerialWorkQueue */
    CHECK(r_asq(1, NULL) == E_POINTER, "RtwqAllocateSerialWorkQueue NULL -> E_POINTER");
    DWORD sentinel = 0xCAFEBABEu;
    CHECK(r_asq(0x12345u, &sentinel) == (HRESULT)0xC00D36FFu && sentinel == 0xCAFEBABEu,
          "RtwqAllocateSerialWorkQueue invalid target preserves *queue");
    ctx.target = 1; ctx.queue = (DWORD *)bad_ptr;
    check_av(call_alloc_sq, &ctx, 1, "RtwqAllocateSerialWorkQueue NOACCESS");
    ctx.target = 1; ctx.queue = (DWORD *)g_ro_page;
    check_av(call_alloc_sq, &ctx, 1, "RtwqAllocateSerialWorkQueue RO");
    check_rtwq_healthy(r_aq, r_uq, "alloc_sq");

    /* 3. RtwqLockSharedWorkQueue */
    DWORD qid = 0, tid = 0;
    CHECK(r_lsh(NULL, 0, NULL, &qid) == E_POINTER, "RtwqLockSharedWorkQueue NULL str");
    CHECK(r_lsh(L"Audio", 0, &tid, NULL) == E_POINTER, "RtwqLockSharedWorkQueue NULL queue");
    CHECK(r_lsh(L"", 0, &tid, &qid) == E_INVALIDARG, "RtwqLockSharedWorkQueue empty + taskid");

    ctx.str = (const WCHAR *)bad_ptr; ctx.prio = 0; ctx.taskid = &tid; ctx.queue = &qid;
    check_av(call_lock_sh, &ctx, 0, "RtwqLockSharedWorkQueue NOACCESS str");

    WCHAR *straddle_w = (WCHAR *)(g_two_pages + 4092);
    straddle_w[0] = L'G'; straddle_w[1] = L'm';
    ctx.str = straddle_w; ctx.taskid = NULL; ctx.queue = &qid;
    check_av(call_lock_sh, &ctx, 0, "RtwqLockSharedWorkQueue straddle str");

    ctx.str = L"Games1440"; ctx.taskid = (DWORD *)bad_ptr; ctx.queue = &qid;
    check_av(call_lock_sh, &ctx, 0, "RtwqLockSharedWorkQueue NOACCESS taskid");

    ctx.str = L"Games1440"; ctx.taskid = (DWORD *)g_ro_page; ctx.queue = &qid;
    check_av(call_lock_sh, &ctx, 1, "RtwqLockSharedWorkQueue RO taskid");

    ctx.str = L"Games1440"; ctx.taskid = &tid; ctx.queue = (DWORD *)bad_ptr;
    check_av(call_lock_sh, &ctx, 1, "RtwqLockSharedWorkQueue NOACCESS queue");

    ctx.str = L"Games1440"; ctx.taskid = &tid; ctx.queue = (DWORD *)g_ro_page;
    check_av(call_lock_sh, &ctx, 1, "RtwqLockSharedWorkQueue RO queue");

    /* Verify none of the faulted calls leaked a lock on "Games1440" */
    tid = 0; qid = 0;
    CHECK(r_lsh(L"Games1440", 0, &tid, &qid) == S_OK && qid != 0 && tid != 0,
          "RtwqLockSharedWorkQueue fresh lock after faults");
    CHECK(r_uq(qid) == S_OK, "RtwqUnlockWorkQueue first unlock destroys fresh shared queue");
    CHECK(r_uq(qid) == (HRESULT)0xC00D36FFu,
          "RtwqUnlockWorkQueue second unlock returns RTWQ_E_INVALID_WORKQUEUE (no leaked lock)");
    check_rtwq_healthy(r_aq, r_uq, "lock_sh");

    /* 4. RtwqBeginRegisterWorkQueueWithMMCSS */
    CHECK(r_bm(1, NULL, 0, 0, &g_dcb, NULL) == E_INVALIDARG, "RtwqBeginRegister NULL str");
    CHECK(r_bm(1, L"", 0, 0, &g_dcb, NULL) == (HRESULT)0x8007060Eu, "RtwqBeginRegister empty str");
    ctx.target = 1; ctx.str = (const WCHAR *)bad_ptr; ctx.prio = 0;
    check_av(call_begin_mmcss, &ctx, 0, "RtwqBeginRegister NOACCESS str");
    ctx.target = 1; ctx.str = straddle_w; ctx.prio = 0;
    check_av(call_begin_mmcss, &ctx, 0, "RtwqBeginRegister straddle str");
    check_rtwq_healthy(r_aq, r_uq, "begin_mmcss");

    /* 5. RtwqRegisterPlatformWithMMCSS */
    CHECK(r_rp(NULL, &tid, 0) == E_INVALIDARG, "RtwqRegisterPlatform NULL str");
    CHECK(r_rp(L"Games", NULL, 0) == E_INVALIDARG, "RtwqRegisterPlatform NULL taskid");
    ctx.str = (const WCHAR *)bad_ptr; ctx.taskid = &tid; ctx.prio = 0;
    check_av(call_reg_plat, &ctx, 0, "RtwqRegisterPlatform NOACCESS str");
    ctx.str = L"Games"; ctx.taskid = (DWORD *)bad_ptr; ctx.prio = 0;
    check_av(call_reg_plat, &ctx, 0, "RtwqRegisterPlatform NOACCESS taskid");
    ctx.str = L"Games"; ctx.taskid = (DWORD *)g_ro_page; ctx.prio = 0;
    check_av(call_reg_plat, &ctx, 1, "RtwqRegisterPlatform RO taskid");
    /* None of the faulted calls may have incremented platform_mmcss_refs */
    CHECK(r_urp() == (HRESULT)0xC00D36B6u,
          "RtwqUnregisterPlatformFromMMCSS still MF_E_NOT_INITIALIZED after faulted registers");
    tid = 0;
    CHECK(r_rp(L"Games", &tid, 0) == S_OK && tid != 0, "RtwqRegisterPlatform valid");
    CHECK(r_urp() == S_OK, "RtwqUnregisterPlatform valid");
    CHECK(r_urp() == (HRESULT)0xC00D36B6u, "RtwqUnregisterPlatform second -> MF_E_NOT_INITIALIZED");

    CHECK(r_shut() == S_OK, "RtwqShutdown");
}

/* ---- SIB-ALIM-21-GEOM: unbounded SetWindowTextW / SetWindowTextA ---- */
static size_t g_last_w_len = 0;
static WCHAR  g_last_w_first = 0, g_last_w_mid = 0, g_last_w_last = 0;
static int    g_w_calls = 0;

static LRESULT CALLBACK custom_wndproc_w(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETTEXT) {
        const WCHAR *s = (const WCHAR *)lp;
        g_w_calls++;
        g_last_w_len = s ? wcslen(s) : 0;
        g_last_w_first = (s && g_last_w_len > 0) ? s[0] : 0;
        g_last_w_mid   = (s && g_last_w_len > 0) ? s[g_last_w_len / 2] : 0;
        g_last_w_last  = (s && g_last_w_len > 0) ? s[g_last_w_len - 1] : 0;
        return TRUE;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static size_t g_last_a_len = 0;
static char   g_last_a_first = 0, g_last_a_mid = 0, g_last_a_last = 0;
static int    g_a_calls = 0;

static LRESULT CALLBACK custom_wndproc_a(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETTEXT) {
        const char *s = (const char *)lp;
        g_a_calls++;
        g_last_a_len = s ? strlen(s) : 0;
        g_last_a_first = (s && g_last_a_len > 0) ? s[0] : 0;
        g_last_a_mid   = (s && g_last_a_len > 0) ? s[g_last_a_len / 2] : 0;
        g_last_a_last  = (s && g_last_a_len > 0) ? s[g_last_a_len - 1] : 0;
        return TRUE;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_user32_set_window_text_unbounded(void)
{
    const size_t BIG_LEN = 0x100000u + 257u; /* strictly > former 0x100000 artificial cap */
    HINSTANCE hi = GetModuleHandleW(NULL);

    WNDCLASSW wcw;
    memset(&wcw, 0, sizeof(wcw));
    wcw.lpfnWndProc = custom_wndproc_w;
    wcw.hInstance = hi;
    wcw.lpszClassName = L"RtwqGeomBigW_1440";
    CHECK(RegisterClassW(&wcw) != 0, "RegisterClassW");

    WNDCLASSA wca;
    memset(&wca, 0, sizeof(wca));
    wca.lpfnWndProc = custom_wndproc_a;
    wca.hInstance = hi;
    wca.lpszClassName = "RtwqGeomBigA_1440";
    CHECK(RegisterClassA(&wca) != 0, "RegisterClassA");

    HWND hw = CreateWindowExW(0, L"RtwqGeomBigW_1440", L"initW", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hi, NULL);
    HWND ha = CreateWindowExA(0, "RtwqGeomBigA_1440", "initA", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hi, NULL);
    CHECK(hw != NULL && ha != NULL, "CreateWindowExW/A message-only windows");
    if (!hw || !ha) return;

    WCHAR *big_w = (WCHAR *)VirtualAlloc(NULL, (BIG_LEN + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char  *big_a = (char *)VirtualAlloc(NULL, BIG_LEN + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_w != NULL && big_a != NULL, "VirtualAlloc big strings");
    if (!big_w || !big_a) { DestroyWindow(hw); DestroyWindow(ha); return; }

    for (size_t i = 0; i < BIG_LEN; i++) {
        big_w[i] = (WCHAR)(L'A' + (i % 26));
        big_a[i] = (char)('a' + (i % 26));
    }
    big_w[0] = L'X'; big_w[BIG_LEN / 2] = L'Y'; big_w[BIG_LEN - 1] = L'Z'; big_w[BIG_LEN] = 0;
    big_a[0] = 'x';  big_a[BIG_LEN / 2] = 'y';  big_a[BIG_LEN - 1] = 'z';  big_a[BIG_LEN] = 0;

    /* 1. SetWindowTextW > 0x100000 WCHARs on Unicode window */
    g_w_calls = 0; g_last_w_len = 0;
    SetLastError(0);
    BOOL ok = SetWindowTextW(hw, big_w);
    CHECK(ok == TRUE && g_w_calls == 1 && g_last_w_len == BIG_LEN &&
          g_last_w_first == L'X' && g_last_w_mid == L'Y' && g_last_w_last == L'Z',
          "SetWindowTextW >0x100000 ok=%d gle=%lu calls=%d len=%lu",
          ok, (unsigned long)GetLastError(), g_w_calls, (unsigned long)g_last_w_len);

    /* 2. SetWindowTextA > 0x100000 chars on ANSI window */
    g_a_calls = 0; g_last_a_len = 0;
    SetLastError(0);
    ok = SetWindowTextA(ha, big_a);
    CHECK(ok == TRUE && g_a_calls == 1 && g_last_a_len == BIG_LEN &&
          g_last_a_first == 'x' && g_last_a_mid == 'y' && g_last_a_last == 'z',
          "SetWindowTextA >0x100000 ok=%d gle=%lu calls=%d len=%lu",
          ok, (unsigned long)GetLastError(), g_a_calls, (unsigned long)g_last_a_len);

    /* 3. Cross-kind translation > 0x100000 (A->W and W->A) */
    g_w_calls = 0; g_last_w_len = 0;
    ok = SetWindowTextA(hw, big_a);
    CHECK(ok == TRUE && g_w_calls == 1 && g_last_w_len == BIG_LEN &&
          g_last_w_first == L'x' && g_last_w_mid == L'y' && g_last_w_last == L'z',
          "SetWindowTextA->W >0x100000 ok=%d gle=%lu len=%lu",
          ok, (unsigned long)GetLastError(), (unsigned long)g_last_w_len);

    g_a_calls = 0; g_last_a_len = 0;
    ok = SetWindowTextW(ha, big_w);
    CHECK(ok == TRUE && g_a_calls == 1 && g_last_a_len == BIG_LEN &&
          g_last_a_first == 'X' && g_last_a_mid == 'Y' && g_last_a_last == 'Z',
          "SetWindowTextW->A >0x100000 ok=%d gle=%lu len=%lu",
          ok, (unsigned long)GetLastError(), (unsigned long)g_last_a_len);

    /* 4. Unterminated / bad pointer still fails cleanly with ERROR_NOACCESS */
    WCHAR *bad_w = (WCHAR *)(g_two_pages + 4092);
    bad_w[0] = L'A'; bad_w[1] = L'B';
    g_w_calls = 0;
    SetLastError(0);
    ok = SetWindowTextW(hw, bad_w);
    CHECK(ok == FALSE && GetLastError() == ERROR_NOACCESS && g_w_calls == 0,
          "SetWindowTextW bad str ok=%d gle=%lu calls=%d", ok, (unsigned long)GetLastError(), g_w_calls);

    char *bad_a = (char *)(g_two_pages + 4094);
    bad_a[0] = 'A'; bad_a[1] = 'B';
    g_a_calls = 0;
    SetLastError(0);
    ok = SetWindowTextA(ha, bad_a);
    CHECK(ok == FALSE && GetLastError() == ERROR_NOACCESS && g_a_calls == 0,
          "SetWindowTextA bad str ok=%d gle=%lu calls=%d", ok, (unsigned long)GetLastError(), g_a_calls);

    /* 5. NULL string delivers empty string; invalid HWND -> ERROR_INVALID_WINDOW_HANDLE */
    g_w_calls = 0; g_last_w_len = 99;
    CHECK(SetWindowTextW(hw, NULL) == TRUE && g_w_calls == 1 && g_last_w_len == 0, "SetWindowTextW NULL -> empty");
    g_a_calls = 0; g_last_a_len = 99;
    CHECK(SetWindowTextA(ha, NULL) == TRUE && g_a_calls == 1 && g_last_a_len == 0, "SetWindowTextA NULL -> empty");
    SetLastError(0);
    CHECK(SetWindowTextW(NULL, L"x") == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "SetWindowTextW invalid HWND gle=%lu", (unsigned long)GetLastError());

    /* 6. DefWindowProc title_text_w/a readback + RO out-buffer safety */
    HWND hd = CreateWindowExW(0, L"STATIC", L"short", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hi, NULL);
    if (hd) {
        WCHAR buf_w[64] = { 0 };
        char  buf_a[64] = { 0 };
        CHECK(SetWindowTextW(hd, L"Hello1440") == TRUE, "SetWindowTextW DefWindowProc");
        CHECK(GetWindowTextW(hd, buf_w, 64) == 9 && wcscmp(buf_w, L"Hello1440") == 0, "GetWindowTextW readback");
        CHECK(GetWindowTextA(hd, buf_a, 64) == 9 && strcmp(buf_a, "Hello1440") == 0, "GetWindowTextA readback");
        SetLastError(0);
        CHECK(GetWindowTextW(hd, (LPWSTR)g_ro_page, 64) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetWindowTextW RO buf gle=%lu", (unsigned long)GetLastError());
        DestroyWindow(hd);
    }

    VirtualFree(big_w, 0, MEM_RELEASE);
    VirtualFree(big_a, 0, MEM_RELEASE);
    DestroyWindow(hw);
    DestroyWindow(ha);
}

int main(void)
{
    g_two_pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_page   = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (!g_two_pages || !g_ro_page) { fprintf(stderr, "VirtualAlloc failed\n"); return 1; }
    DWORD old_p = 0;
    VirtualProtect(g_two_pages + 4096, 4096, PAGE_NOACCESS, &old_p);

    test_rtwq_faults();
    test_user32_set_window_text_unbounded();

    VirtualFree(g_two_pages, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_RTWQ_GEOM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_RTWQ_GEOM_1440 OK\n");
    return 0;
}
