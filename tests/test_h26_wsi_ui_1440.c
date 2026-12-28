/*
 * Focused regression tests for Bug Hunt 26 GFX/WSI/UI P1 & P2 fixes (w1440-h26-wsi-ui):
 *   1. P1 #2: OpenGL/EGL host driver calls guarded by tt_nosuspend (concurrent SuspendThread stress).
 *   2. P1 #4: D3DKMTCreateAllocation(2) post-commit tt_poke_copy failure rolls back handles & globals.
 *   3. P1 #5: tt::ItemText & win32u w32_send_msg_call SEH unwind + post-WndProc write-protect safety.
 *   4. P1 #6: User32/ComCtl32 SEH unwind safety & pager_forward_notify_ansi NMHDR pointer restore.
 *   5. P2 #7: CascadeWindows/TileWindows huge cKids OOM guard (no abort).
 *   6. P2 #8: ImmAssociateContextEx(IACE_CHILDREN) beyond old 4096-descendant BFS cap (4150 children).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <imm.h>
#include <setjmp.h>
#include <stddef.h>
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

#define EXC_H26_TEST 0xE0002601u

/* ---- Dual-arch real SEH unwind helper (RtlUnwindEx / RtlUnwind) ---- */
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

/* ============================================================================
 * 1. P1 #4: D3DKMTCreateAllocation(2) post-commit rollback on poke failure
 * ============================================================================ */
typedef LONG (WINAPI *kmt_fn)(void *);
#define ST_SUCCESS           ((LONG)0x00000000L)
#define ST_ACCESS_VIOLATION  ((LONG)0xC0000005L)
#define ST_INVALID_PARAMETER ((LONG)0xC000000DL)

typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO Adapters[16]; } KMT_ENUMADAPTERS;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE;
typedef struct {
    UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT VidPnSourceId; UINT Flags;
} KMT_ALLOCINFO1;
typedef struct {
    UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT VidPnSourceId; UINT Flags;
    UINT64 GpuVirtualAddress; ULONG_PTR Priority; ULONG_PTR Reserved[5];
} KMT_ALLOCINFO2;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize; UINT NumAllocations;
    union { KMT_ALLOCINFO1 *pAllocationInfo; KMT_ALLOCINFO2 *pAllocationInfo2; };
    UINT Flags; HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct { UINT hDevice, hResource; const UINT *phAllocationList; UINT AllocationCount; UINT Flags; } KMT_DESTROYALLOC2;

struct kmt_race_ctx {
    void *page;
    volatile LONG stop;
    volatile LONG in_call;
    volatile LONG busy;
};

static DWORD WINAPI kmt_prot_flipper(void *arg)
{
    struct kmt_race_ctx *rc = (struct kmt_race_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&rc->in_call, 0, 0)) {
            SwitchToThread();
            continue;
        }
        InterlockedExchange(&rc->busy, 1);
        if (InterlockedCompareExchange(&rc->in_call, 0, 0)) {
            VirtualProtect(rc->page, 4096, PAGE_READONLY, &old);
            SwitchToThread();
            VirtualProtect(rc->page, 4096, PAGE_READWRITE, &old);
        }
        InterlockedExchange(&rc->busy, 0);
    }
    return 0;
}

static void test_d3dkmt_rollback(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL, "LoadLibrary(gdi32)");
    if (!g) return;
    kmt_fn pEnum = (kmt_fn)GetProcAddress(g, "D3DKMTEnumAdapters");
    kmt_fn pClose = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    kmt_fn pCreateAlloc1 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation");
    kmt_fn pCreateAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTCreateAllocation2");
    kmt_fn pDestroyAlloc2 = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    CHECK(pEnum && pClose && pCreateDev && pDestroyDev && pCreateAlloc1 && pCreateAlloc2 && pDestroyAlloc2,
          "D3DKMT exports missing");
    if (!pEnum || !pCreateDev || !pCreateAlloc1 || !pCreateAlloc2 || !pDestroyAlloc2) return;

    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    CHECK(pEnum(&ea) == ST_SUCCESS && ea.NumAdapters >= 1, "D3DKMTEnumAdapters");
    if (ea.NumAdapters < 1) return;
    UINT hAdapter = ea.Adapters[0].hAdapter;

    KMT_CREATEDEVICE cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice");
    if (!cd.hDevice) return;

    KMT_CREATEALLOC *ca_page = (KMT_CREATEALLOC *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *rt_buf = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ca_page != NULL && rt_buf != NULL, "VirtualAlloc for kmt test");
    if (ca_page && rt_buf) {
        /* 1a. Static read-only out-param returns STATUS_ACCESS_VIOLATION */
        KMT_ALLOCINFO1 ai;
        memset(&ai, 0, sizeof ai);
        memset(ca_page, 0, sizeof *ca_page);
        ca_page->hDevice = cd.hDevice;
        ca_page->NumAllocations = 1;
        ca_page->pAllocationInfo = &ai;
        ca_page->Flags = 3; /* CreateResource | CreateShared */
        DWORD old = 0;
        VirtualProtect(ca_page, 4096, PAGE_READONLY, &old);
        LONG st = pCreateAlloc1(ca_page);
        CHECK(st == ST_INVALID_PARAMETER || st == ST_ACCESS_VIOLATION,
              "static RO CreateAllocation got 0x%08lx", (unsigned long)st);
        VirtualProtect(ca_page, 4096, PAGE_READWRITE, &old);

        /* 1b. Concurrent VirtualProtect race to hit post-commit tt_poke_copy(p, &d) failure */
        struct kmt_race_ctx rc = { ca_page, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, kmt_prot_flipper, &rc, 0, NULL);
        CHECK(th != NULL, "CreateThread kmt_prot_flipper");
        int av_hits = 0, post_commit_rollbacks = 0, ok_hits = 0;
        DWORD t0 = GetTickCount();
        for (int iter = 0; iter < 400 && (GetTickCount() - t0) < 250; iter++) {
            KMT_ALLOCINFO2 ai2;
            memset(&ai2, 0, sizeof ai2);
            VirtualProtect(ca_page, 4096, PAGE_READWRITE, &old);
            memset(ca_page, 0, sizeof *ca_page);
            ca_page->hDevice = cd.hDevice;
            ca_page->pPrivateRuntimeData = rt_buf;
            ca_page->PrivateRuntimeDataSize = 65536;
            ca_page->NumAllocations = 1;
            ca_page->pAllocationInfo2 = &ai2;
            ca_page->Flags = 3; /* CreateResource | CreateShared */
            InterlockedExchange(&rc.in_call, 1);
            LONG r = pCreateAlloc2(ca_page);
            InterlockedExchange(&rc.in_call, 0);
            while (InterlockedCompareExchange(&rc.busy, 0, 0))
                SwitchToThread();
            if (r == ST_SUCCESS) {
                ok_hits++;
                VirtualProtect(ca_page, 4096, PAGE_READWRITE, &old);
                KMT_DESTROYALLOC2 da = { cd.hDevice, ca_page->hResource, NULL, 0, 0 };
                pDestroyAlloc2(&da);
            } else if (r == ST_ACCESS_VIOLATION) {
                av_hits++;
                if (ai2.hAllocation != 0) {
                    /* Committed and wrote ai2.hAllocation, then failed tt_poke_copy(ca_page):
                     * rollback_commit MUST have erased ai2.hAllocation from kernel state! */
                    post_commit_rollbacks++;
                    UINT ha = ai2.hAllocation;
                    KMT_DESTROYALLOC2 da = { cd.hDevice, 0, &ha, 1, 0 };
                    LONG dr = pDestroyAlloc2(&da);
                    CHECK(dr == ST_INVALID_PARAMETER,
                          "rolled-back allocation 0x%x still live (destroy=0x%08lx)", ha, (unsigned long)dr);
                }
            }
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualProtect(ca_page, 4096, PAGE_READWRITE, &old);
        (void)av_hits; (void)post_commit_rollbacks; (void)ok_hits;
        VirtualFree(ca_page, 0, MEM_RELEASE);
        VirtualFree(rt_buf, 0, MEM_RELEASE);
    }

    KMT_DESTROYDEVICE dd = { cd.hDevice };
    pDestroyDev(&dd);
    KMT_CLOSEADAPTER ca_close = { hAdapter };
    pClose(&ca_close);
}

/* ============================================================================
 * 2. P1 #5: tt::ItemText & win32u w32_send_msg_call SEH unwind + write-protect
 * ============================================================================ */
typedef LRESULT (WINAPI *nt_user_msg_call_t)(HWND, UINT, WPARAM, LPARAM, void *, DWORD, BOOL);

static volatile LONG g_w32_throw_lb = 0;
static volatile LONG g_w32_throw_cd = 0;
static volatile LONG g_w32_throw_gt = 0;
static void *g_w32_prot_target = NULL;

static LRESULT CALLBACK w32_test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == LB_GETTEXTLEN) return 3000; /* > SMALL (2048) -> forces tt_heap_alloc */
    if (m == LB_GETTEXT && InterlockedCompareExchange(&g_w32_throw_lb, 0, 1) == 1)
        RaiseException(EXC_H26_TEST, 0, 0, NULL);
    if (m == WM_COPYDATA && InterlockedCompareExchange(&g_w32_throw_cd, 0, 1) == 1)
        RaiseException(EXC_H26_TEST, 0, 0, NULL);
    if (m == WM_GETTEXT) {
        if (InterlockedCompareExchange(&g_w32_throw_gt, 0, 1) == 1)
            RaiseException(EXC_H26_TEST, 0, 0, NULL);
        if (g_w32_prot_target) {
            DWORD old = 0;
            VirtualProtect(g_w32_prot_target, 4096, PAGE_READONLY, &old);
            if (l && w >= 4) {
                WCHAR *dst = (WCHAR *)l;
                dst[0] = 'O'; dst[1] = 'K'; dst[2] = 0;
                return 2;
            }
        }
    }
    return DefWindowProcW(h, m, w, l);
}

struct send_args {
    nt_user_msg_call_t nt_call;
    HWND hwnd;
    UINT msg;
    WPARAM wp;
    LPARAM lp;
    BOOL ansi;
    BOOL use_nt;
};

static void do_send_call(void *arg)
{
    struct send_args *a = (struct send_args *)arg;
    if (a->use_nt)
        a->nt_call(a->hwnd, a->msg, a->wp, a->lp, NULL, 0x02b1 /* NtUserSendMessage */, a->ansi);
    else if (a->ansi)
        SendMessageA(a->hwnd, a->msg, a->wp, a->lp);
    else
        SendMessageW(a->hwnd, a->msg, a->wp, a->lp);
}

static void test_sent_text_and_win32u(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = w32_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H26W32TestCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"H26W32TestCls", L"T", WS_OVERLAPPEDWINDOW,
                              0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindow H26W32TestCls");
    if (!hw) return;

    /* 2a. Cross-ANSI->Unicode SendMessageA(LB_GETTEXT) exercises tt::ItemText + SEH unwind */
    char small_out[64] = {0};
    for (int i = 0; i < 8; i++) {
        struct seh_node n = {0, 0};
        struct send_args a = { NULL, hw, LB_GETTEXT, 0, (LPARAM)small_out, TRUE, FALSE };
        InterlockedExchange(&g_w32_throw_lb, 1);
        int caught = seh_call(do_send_call, &a, &n);
        CHECK(caught == 1 && n.code == EXC_H26_TEST, "ItemText LB_GETTEXT SEH unwind #%d", i);
    }

    HMODULE w32u = LoadLibraryA("win32u.dll");
    nt_user_msg_call_t pMsgCall = w32u ? (nt_user_msg_call_t)GetProcAddress(w32u, "NtUserMessageCall") : NULL;
    if (pMsgCall) {
        /* 2b. NtUserMessageCall WM_COPYDATA (>2560B heap hbuf) SEH unwind */
        static BYTE big_payload[8192];
        COPYDATASTRUCT cds = { 1, sizeof(big_payload), big_payload };
        for (int i = 0; i < 8; i++) {
            struct seh_node n = {0, 0};
            struct send_args a = { pMsgCall, hw, WM_COPYDATA, 0, (LPARAM)&cds, FALSE, TRUE };
            InterlockedExchange(&g_w32_throw_cd, 1);
            int caught = seh_call(do_send_call, &a, &n);
            CHECK(caught == 1 && n.code == EXC_H26_TEST, "w32_send_msg_call WM_COPYDATA SEH unwind #%d", i);
        }

        /* 2c. NtUserMessageCall WM_GETTEXT (>2560B heap hbuf) SEH unwind */
        WCHAR *gt_buf = (WCHAR *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(gt_buf != NULL, "VirtualAlloc gt_buf");
        if (gt_buf) {
            for (int i = 0; i < 4; i++) {
                struct seh_node n = {0, 0};
                struct send_args a = { pMsgCall, hw, WM_GETTEXT, 4096, (LPARAM)gt_buf, FALSE, TRUE };
                InterlockedExchange(&g_w32_throw_gt, 1);
                int caught = seh_call(do_send_call, &a, &n);
                CHECK(caught == 1 && n.code == EXC_H26_TEST, "w32_send_msg_call WM_GETTEXT SEH unwind #%d", i);
            }

            /* 2d. WndProc write-protects lparam during WM_GETTEXT -> tt_poke_copy must not fault */
            DWORD old = 0;
            g_w32_prot_target = gt_buf;
            LRESULT r = pMsgCall(hw, WM_GETTEXT, 2000, (LPARAM)gt_buf, NULL, 0x02b1 /* NtUserSendMessage */, FALSE);
            g_w32_prot_target = NULL;
            CHECK(r == 2, "w32_send_msg_call post-WndProc RO copy-out returned %ld", (long)r);
            VirtualProtect(gt_buf, 8192, PAGE_READWRITE, &old);
            VirtualFree(gt_buf, 0, MEM_RELEASE);
        }
    }
    DestroyWindow(hw);
}

/* ============================================================================
 * 3. P1 #6: ComCtl32 pager_forward_notify_ansi NMHDR pointer restore on SEH unwind
 * ============================================================================ */
static volatile LONG g_pager_seen_code = 0;
static volatile LONG g_pager_ptr_swapped = 0;
static const void *g_pager_orig_ptr = NULL;

static LRESULT CALLBACK pager_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFYFORMAT && l == NF_QUERY) return NFR_ANSI;
    if (m == WM_NOTIFY && l) {
        const NMHDR *hdr = (const NMHDR *)l;
        g_pager_seen_code = (LONG)hdr->code;
        if (hdr->code == (UINT)-150 /* LVN_GETDISPINFOA */) {
            const NMLVDISPINFOA *di = (const NMLVDISPINFOA *)l;
            g_pager_ptr_swapped = ((const void *)di->item.pszText != g_pager_orig_ptr) ? 1 : 0;
            RaiseException(EXC_H26_TEST, 0, 0, NULL);
        }
        if (hdr->code == (UINT)-756 /* DTN_FORMATA */) {
            const NMDATETIMEFORMATA *dt = (const NMDATETIMEFORMATA *)l;
            g_pager_ptr_swapped = ((const void *)dt->pszFormat != g_pager_orig_ptr) ? 1 : 0;
            RaiseException(EXC_H26_TEST, 0, 0, NULL);
        }
        if (hdr->code == (UINT)-300 /* HDN_ITEMCHANGINGA */) {
            const NMHEADERA *hd = (const NMHEADERA *)l;
            g_pager_ptr_swapped = (hd->pitem && (const void *)hd->pitem->pszText != g_pager_orig_ptr) ? 1 : 0;
            RaiseException(EXC_H26_TEST, 0, 0, NULL);
        }
    }
    return DefWindowProcA(h, m, w, l);
}

struct notify_args { HWND pager; LPARAM lp; };
static void do_send_notify(void *arg)
{
    struct notify_args *a = (struct notify_args *)arg;
    SendMessageW(a->pager, WM_NOTIFY, 1, a->lp);
}

static void test_comctl32_pager_nmhdr_unwind(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32)");
    if (!cc) return;
    typedef BOOL (WINAPI *icc_t)(const INITCOMMONCONTROLSEX *);
    icc_t pIcc = (icc_t)GetProcAddress(cc, "InitCommonControlsEx");
    if (pIcc) {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_PAGESCROLLER_CLASS | ICC_USEREX_CLASSES };
        pIcc(&icc);
    }

    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = pager_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H26PagerParentA";
    RegisterClassA(&wc);

    HWND par = CreateWindowExA(0, "H26PagerParentA", "P", WS_OVERLAPPEDWINDOW,
                               0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindow pager parent");
    if (!par) return;
    HWND pager = CreateWindowExW(0, L"SysPager", L"", WS_CHILD | WS_VISIBLE,
                                 0, 0, 100, 100, par, (HMENU)1, wc.hInstance, NULL);
    CHECK(pager != NULL, "CreateWindow SysPager");
    if (!pager) { DestroyWindow(par); return; }
    SendMessageW(pager, WM_NOTIFYFORMAT, (WPARAM)par, NF_REQUERY);

    /* Case 1: LVN_GETDISPINFOW (-177 -> -150) */
    {
        WCHAR orig_buf[64] = L"HelloLV";
        NMLVDISPINFOW di;
        memset(&di, 0, sizeof di);
        di.hdr.hwndFrom = pager;
        di.hdr.idFrom = 1;
        di.hdr.code = (UINT)-177;
        di.item.mask = LVIF_TEXT;
        di.item.pszText = orig_buf;
        di.item.cchTextMax = 64;
        g_pager_orig_ptr = orig_buf;
        g_pager_ptr_swapped = 0;
        struct seh_node n = {0, 0};
        struct notify_args a = { pager, (LPARAM)&di };
        int caught = seh_call(do_send_notify, &a, &n);
        CHECK(caught == 1 && n.code == EXC_H26_TEST, "pager LVN_GETDISPINFOW SEH caught");
        CHECK(g_pager_ptr_swapped == 1, "pager LVN_GETDISPINFOW swapped pszText for ANSI");
        CHECK(di.item.pszText == orig_buf, "pager LVN_GETDISPINFOW MUST restore orig pszText on SEH unwind");
    }

    /* Case 3: DTN_FORMATW (-743 -> -756) */
    {
        static const WCHAR orig_fmt[] = L"yyyy-MM-dd";
        NMDATETIMEFORMATW dt;
        memset(&dt, 0, sizeof dt);
        dt.nmhdr.hwndFrom = pager;
        dt.nmhdr.idFrom = 1;
        dt.nmhdr.code = (UINT)-743;
        dt.pszFormat = orig_fmt;
        g_pager_orig_ptr = orig_fmt;
        g_pager_ptr_swapped = 0;
        struct seh_node n = {0, 0};
        struct notify_args a = { pager, (LPARAM)&dt };
        int caught = seh_call(do_send_notify, &a, &n);
        CHECK(caught == 1 && n.code == EXC_H26_TEST, "pager DTN_FORMATW SEH caught");
        CHECK(g_pager_ptr_swapped == 1, "pager DTN_FORMATW swapped pszFormat for ANSI");
        CHECK(dt.pszFormat == orig_fmt, "pager DTN_FORMATW MUST restore orig pszFormat on SEH unwind");
    }

    /* Case 4: HDN_ITEMCHANGINGW (-320 -> -300) */
    {
        WCHAR orig_txt[32] = L"ColHdr";
        HDITEMW hdi;
        memset(&hdi, 0, sizeof hdi);
        hdi.mask = HDI_TEXT;
        hdi.pszText = orig_txt;
        NMHEADERW hd;
        memset(&hd, 0, sizeof hd);
        hd.hdr.hwndFrom = pager;
        hd.hdr.idFrom = 1;
        hd.hdr.code = (UINT)-320;
        hd.pitem = &hdi;
        g_pager_orig_ptr = orig_txt;
        g_pager_ptr_swapped = 0;
        struct seh_node n = {0, 0};
        struct notify_args a = { pager, (LPARAM)&hd };
        int caught = seh_call(do_send_notify, &a, &n);
        CHECK(caught == 1 && n.code == EXC_H26_TEST, "pager HDN_ITEMCHANGINGW SEH caught");
        CHECK(g_pager_ptr_swapped == 1, "pager HDN_ITEMCHANGINGW swapped pszText for ANSI");
        CHECK(hdi.pszText == orig_txt, "pager HDN_ITEMCHANGINGW MUST restore orig pszText on SEH unwind");
    }

    DestroyWindow(pager);
    DestroyWindow(par);
}

/* ============================================================================
 * 4. P1 #6 & P2 #7: User32 SEH unwinds + CascadeWindows huge cKids OOM guard
 * ============================================================================ */
static volatile LONG g_u32_throw_msg = 0;
static volatile LONG g_veh_armed = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK h26_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_H26_TEST &&
        InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LRESULT CALLBACK u32_unwind_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == (UINT)g_u32_throw_msg && InterlockedCompareExchange(&g_u32_throw_msg, 0, (LONG)m) == (LONG)m)
        RaiseException(EXC_H26_TEST, 0, 0, NULL);
    return DefWindowProcW(h, m, w, l);
}

static void call_show_owned(void *arg) { ShowOwnedPopups((HWND)arg, FALSE); }
static void call_redraw_null(void *arg)
{
    RECT rc = { 0, 0, 200, 200 };
    (void)arg;
    RedrawWindow(NULL, &rc, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW);
}
static void call_cascade(void *arg) { CascadeWindows((HWND)arg, 0, NULL, 0, NULL); }
static void call_tile(void *arg) { TileWindows((HWND)arg, 0, NULL, 0, NULL); }

static int veh_unwind_call(void (*fn)(void *), void *arg, LONG throw_msg)
{
    volatile int caught = 0;
    InterlockedExchange(&g_u32_throw_msg, throw_msg);
    InterlockedExchange(&g_veh_armed, 1);
    if (!setjmp(g_veh_jb)) {
        fn(arg);
    } else {
        caught = 1;
    }
    InterlockedExchange(&g_veh_armed, 0);
    InterlockedExchange(&g_u32_throw_msg, 0);
    return caught;
}

static void test_user32_unwinds_and_oom(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h26_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = u32_unwind_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H26U32UnwindCls";
    RegisterClassW(&wc);

    HWND owner = CreateWindowExW(0, L"H26U32UnwindCls", L"O", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND popup = CreateWindowExW(0, L"H26U32UnwindCls", L"P", WS_POPUP | WS_VISIBLE,
                                 20, 20, 80, 80, owner, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"H26U32UnwindCls", L"C", WS_CHILD | WS_VISIBLE | WS_CAPTION,
                                 0, 0, 60, 60, owner, NULL, wc.hInstance, NULL);
    CHECK(owner && popup && child, "CreateWindow u32 unwind windows");
    if (!owner || !popup || !child) { if (veh) RemoveVectoredExceptionHandler(veh); return; }

    CHECK(veh_unwind_call(call_show_owned, owner, WM_SHOWWINDOW) == 1, "ShowOwnedPopups unwind");
    CHECK(veh_unwind_call(call_redraw_null, NULL, WM_PAINT) == 1, "RedrawWindow(NULL) unwind");
    CHECK(veh_unwind_call(call_cascade, owner, WM_WINDOWPOSCHANGING) == 1, "CascadeWindows unwind");
    CHECK(veh_unwind_call(call_tile, owner, WM_WINDOWPOSCHANGING) == 1, "TileWindows unwind");

    /* P2 #7: Huge cKids must not abort under -fno-exceptions */
    HWND dummy_kid = child;
    WORD r1 = CascadeWindows(owner, 0, NULL, 0x3FFFFFFFu, &dummy_kid);
    WORD r2 = TileWindows(owner, 0, NULL, 0x3FFFFFFFu, &dummy_kid);
    CHECK(r1 == 0 && r2 == 0, "huge cKids Cascade/Tile returned %u/%u (expected 0)", r1, r2);

    DestroyWindow(child);
    DestroyWindow(popup);
    DestroyWindow(owner);
    if (veh) RemoveVectoredExceptionHandler(veh);
}

/* ============================================================================
 * 5. P2 #8: ImmAssociateContextEx(IACE_CHILDREN) > 4096 descendants
 * ============================================================================ */
static void test_imm_gt_4096_children(void)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary(imm32)");
    if (!imm) return;
    typedef HIMC (WINAPI *cc_t)(void);
    typedef BOOL (WINAPI *dc_t)(HIMC);
    typedef BOOL (WINAPI *ace_t)(HWND, HIMC, DWORD);
    typedef HIMC (WINAPI *gc_t)(HWND);
    typedef BOOL (WINAPI *rc_t)(HWND, HIMC);
    cc_t pCreate = (cc_t)GetProcAddress(imm, "ImmCreateContext");
    dc_t pDestroy = (dc_t)GetProcAddress(imm, "ImmDestroyContext");
    ace_t pAssocEx = (ace_t)GetProcAddress(imm, "ImmAssociateContextEx");
    gc_t pGet = (gc_t)GetProcAddress(imm, "ImmGetContext");
    rc_t pRel = (rc_t)GetProcAddress(imm, "ImmReleaseContext");
    CHECK(pCreate && pDestroy && pAssocEx && pGet && pRel, "imm32 exports");
    if (!pCreate || !pDestroy || !pAssocEx || !pGet || !pRel) return;

    HWND parent = CreateWindowExW(0, L"STATIC", L"ImmRoot", WS_OVERLAPPEDWINDOW,
                                  0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent != NULL, "CreateWindow ImmRoot");
    if (!parent) return;

    enum { N_KIDS = 4120 };
    HWND first_kid = NULL, last_kid = NULL;
    for (int i = 0; i < N_KIDS; i++) {
        HWND k = CreateWindowExW(0, L"STATIC", L"", WS_CHILD,
                                 0, 0, 4, 4, parent, NULL, GetModuleHandleW(NULL), NULL);
        if (!k) { CHECK(0, "CreateWindow child %d failed", i); break; }
        if (i == 0) first_kid = k;
        last_kid = k;
    }

    HIMC himc = pCreate();
    CHECK(himc != NULL, "ImmCreateContext");
    if (himc && first_kid && last_kid) {
        BOOL ok = pAssocEx(parent, himc, IACE_CHILDREN);
        CHECK(ok, "ImmAssociateContextEx(IACE_CHILDREN)");
        HIMC g0 = pGet(first_kid);
        HIMC gN = pGet(last_kid);
        CHECK(g0 == himc, "first child HIMC mismatch (%p vs %p)", g0, himc);
        CHECK(gN == himc, "child #%d (>4096) did NOT get HIMC (%p vs %p)", N_KIDS, gN, himc);
        if (g0) pRel(first_kid, g0);
        if (gN) pRel(last_kid, gN);
        pAssocEx(parent, NULL, IACE_CHILDREN | IACE_DEFAULT);
        pDestroy(himc);
    }
    DestroyWindow(parent);
}

/* ============================================================================
 * 6. P1 #2: OpenGL/EGL tt_nosuspend concurrent SuspendThread stress
 * ============================================================================ */
struct gl_stress_ctx {
    HWND hwnd;
    HDC hdc;
    HGLRC hrc;
    volatile LONG stop;
    volatile LONG iters;
    HMODULE gl;
};

static DWORD WINAPI gl_worker_proc(void *arg)
{
    struct gl_stress_ctx *c = (struct gl_stress_ctx *)arg;
    typedef BOOL (WINAPI *mc_t)(HDC, HGLRC);
    typedef void (WINAPI *clear_t)(unsigned int);
    typedef void (WINAPI *vp_t)(int, int, int, int);
    typedef void (WINAPI *flush_t)(void);
    typedef unsigned int (WINAPI *err_t)(void);
    mc_t pMc = (mc_t)GetProcAddress(c->gl, "wglMakeCurrent");
    clear_t pClear = (clear_t)GetProcAddress(c->gl, "glClear");
    vp_t pVp = (vp_t)GetProcAddress(c->gl, "glViewport");
    flush_t pFlush = (flush_t)GetProcAddress(c->gl, "glFlush");
    err_t pErr = (err_t)GetProcAddress(c->gl, "glGetError");
    if (!pMc || !pMc(c->hdc, c->hrc)) return 1;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (pVp) pVp(0, 0, 64, 64);
        if (pClear) pClear(0x00004000u /* GL_COLOR_BUFFER_BIT */);
        if (pFlush) pFlush();
        if (pErr) (void)pErr();
        SwapBuffers(c->hdc);
        InterlockedIncrement(&c->iters);
    }
    pMc(NULL, NULL);
    return 0;
}

static void test_opengl_nosuspend_stress(void)
{
    HMODULE gl = LoadLibraryA("opengl32.dll");
    if (!gl) return;
    typedef HGLRC (WINAPI *cc_t)(HDC);
    typedef BOOL (WINAPI *dc_t)(HGLRC);
    cc_t pCreate = (cc_t)GetProcAddress(gl, "wglCreateContext");
    dc_t pDelete = (dc_t)GetProcAddress(gl, "wglDeleteContext");
    if (!pCreate || !pDelete) return;

    HWND w1 = CreateWindowExW(0, L"STATIC", L"GL1", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND w2 = CreateWindowExW(0, L"STATIC", L"GL2", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!w1 || !w2) return;
    HDC dc1 = GetDC(w1), dc2 = GetDC(w2);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int pf1 = ChoosePixelFormat(dc1, &pfd);
    int pf2 = ChoosePixelFormat(dc2, &pfd);
    if (pf1 > 0 && pf2 > 0 && SetPixelFormat(dc1, pf1, &pfd) && SetPixelFormat(dc2, pf2, &pfd)) {
        HGLRC rc1 = pCreate(dc1);
        if (rc1) {
            struct gl_stress_ctx ctx = { w1, dc1, rc1, 0, 0, gl };
            HANDLE th = CreateThread(NULL, 0, gl_worker_proc, &ctx, 0, NULL);
            CHECK(th != NULL, "CreateThread gl_worker");
            if (th) {
                /* Repeatedly suspend/resume the GL worker while exercising EGL create/destroy on main thread */
                for (int i = 0; i < 30; i++) {
                    if (SuspendThread(th) != (DWORD)-1) {
                        HGLRC tmp = pCreate(dc2);
                        if (tmp) pDelete(tmp);
                        ResumeThread(th);
                    }
                    Sleep(2);
                }
                InterlockedExchange(&ctx.stop, 1);
                DWORD w = WaitForSingleObject(th, 5000);
                CHECK(w == WAIT_OBJECT_0, "GL worker deadlocked under SuspendThread stress (wait=%lu)", (unsigned long)w);
                CloseHandle(th);
            }
            pDelete(rc1);
        }
    }
    ReleaseDC(w1, dc1);
    ReleaseDC(w2, dc2);
    DestroyWindow(w1);
    DestroyWindow(w2);
}

int main(void)
{
    test_d3dkmt_rollback();
    test_sent_text_and_win32u();
    test_comctl32_pager_nmhdr_unwind();
    test_user32_unwinds_and_oom();
    test_imm_gt_4096_children();
    test_opengl_nosuspend_stress();

    if (g_fails) {
        fprintf(stderr, "TEST_H26_WSI_UI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H26_WSI_UI_1440 OK\n");
    return 0;
}
