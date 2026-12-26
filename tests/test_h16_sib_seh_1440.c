/*
 * Hunt-16 Systemic Siblings regression test (w1440-h16-sib-seh):
 *   SIB-H16CB2-10 (src/seh.cpp):       RtlInstallFunctionTableCallback & lookup_dyn tt_code_callable
 *   SIB-H16CB2-11 (src/sync.cpp):      FlsAlloc/FlsFree/fls_run_callbacks/InitOnceExecuteOnce tt_code_callable + AppCall
 *   SIB-H16P-7    (src/sync.cpp):      InitOnceBeginInitialize/InitOnceExecuteOnce/RtlRunOnceBeginInitialize pending probe
 *   H16P-5        (src/wpcap.cpp):     pcap_dispatch/pcap_loop UAF across pcap_close + unprobed name_to_val
 *   SIB-H16P13-CLIP (src/clipboard.cpp): RegisterClipboardFormatW/A unprobed guest deref & snapshot
 *   SIB-H16CB2-13 (src/ddraw.cpp):     DirectDrawEnumerateA/ExA writable host globals & non-LAA i386 pointers
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH helper (real RtlUnwindEx / RtlUnwind so UnwindUndo runs) ---- */
struct seh_node {
    volatile DWORD code;
    volatile ULONG_PTR info0;
    volatile ULONG_PTR info1;
};

#ifdef __x86_64__
int h16s_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h16s_seh_land[];
__asm__(
    ".text\n"
    ".globl h16s_seh_call\n"
    ".def h16s_seh_call; .scl 2; .type 32; .endef\n"
    ".seh_proc h16s_seh_call\n"
    "h16s_seh_call:\n"
    "\tsubq $56, %rsp\n"
    "\t.seh_stackalloc 56\n"
    "\t.seh_endprologue\n"
    "\t.seh_handler h16s_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n"
    "\tmovq %rcx, %rax\n"
    "\tmovq %rdx, %rcx\n"
    "\tcall *%rax\n"
    "\txorl %eax, %eax\n"
    ".globl h16s_seh_land\n"
    "h16s_seh_land:\n"
    "\taddq $56, %rsp\n"
    "\tretq\n"
    ".seh_endproc\n");

__attribute__((used))
EXCEPTION_DISPOSITION h16s_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    n->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwindEx(frame, h16s_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};

static EXCEPTION_DISPOSITION __cdecl h16s_seh_handler(EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    f->n->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}

static __attribute__((noinline)) int h16s_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)(uintptr_t)__readfsdword(0);
    f.handler = (void *)h16s_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)(uintptr_t)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)(uintptr_t)f.prev);
    return caught;
}
#endif

#define TEST_SEH_CODE 0xE0016440u

static unsigned char *alloc_nx_page(void)
{
    unsigned char *p = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0xC3, 4096);
    return p;
}

static unsigned char *alloc_exec_ret0_page(void)
{
    unsigned char *p = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) return NULL;
#ifdef __x86_64__
    /* xor eax, eax; ret */
    p[0] = 0x31; p[1] = 0xC0; p[2] = 0xC3;
#else
    /* __stdcall with 1 arg (FlsCallback): ret 4 */
    p[0] = 0xC2; p[1] = 0x04; p[2] = 0x00;
#endif
    return p;
}

/* =========================================================================
 * 1. SIB-H16CB2-10 (src/seh.cpp): RtlInstallFunctionTableCallback & lookup_dyn
 * ========================================================================= */
#ifdef __x86_64__
static void test_sib_h16cb2_10_seh_cb(void)
{
    unsigned char *nx = alloc_nx_page();
    unsigned char *jit = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    unsigned char *stub = alloc_exec_ret0_page();
    CHECK(nx && jit && stub, "SIB-H16CB2-10 alloc");
    if (!nx || !jit || !stub) return;

    DWORD64 base = (DWORD64)(uintptr_t)jit;
    /* NULL callback must be rejected */
    CHECK(!RtlInstallFunctionTableCallback(base | 3, base, 0x1000, NULL, NULL, NULL),
          "SIB-H16CB2-10 NULL cb accepted");
    /* Non-executable (NX) callback must be rejected */
    CHECK(!RtlInstallFunctionTableCallback(base | 3, base, 0x1000, (PGET_RUNTIME_FUNCTION_CALLBACK)(void *)nx, NULL, NULL),
          "SIB-H16CB2-10 NX cb accepted");

    /* Valid executable callback accepted, then made NX -> RtlLookupFunctionEntry must not crash */
    CHECK(RtlInstallFunctionTableCallback(base | 3, base, 0x1000, (PGET_RUNTIME_FUNCTION_CALLBACK)(void *)stub, NULL, NULL),
          "SIB-H16CB2-10 valid stub rejected");
    DWORD old = 0;
    CHECK(VirtualProtect(stub, 4096, PAGE_READWRITE, &old), "SIB-H16CB2-10 VirtualProtect NX");
    DWORD64 img_base = 0;
    RUNTIME_FUNCTION *rf = RtlLookupFunctionEntry(base + 0x100, &img_base, NULL);
    CHECK(rf == NULL, "SIB-H16CB2-10 lookup after NX returned %p", (void *)rf);
    CHECK(RtlDeleteFunctionTable((RUNTIME_FUNCTION *)(uintptr_t)(base | 3)),
          "SIB-H16CB2-10 RtlDeleteFunctionTable");

    VirtualFree(stub, 0, MEM_RELEASE);
    VirtualFree(jit, 0, MEM_RELEASE);
    VirtualFree(nx, 0, MEM_RELEASE);
}
#endif

/* =========================================================================
 * 2. SIB-H16CB2-11 + SIB-H16P-7 (src/sync.cpp): FLS & InitOnce
 * ========================================================================= */
static DWORD g_fls_exit_slot = FLS_OUT_OF_INDEXES;
static HANDLE g_fls_ready_ev = NULL;
static HANDLE g_fls_go_ev = NULL;

static DWORD WINAPI fls_exit_worker(void *arg)
{
    (void)arg;
    FlsSetValue(g_fls_exit_slot, (void *)(uintptr_t)0x5678);
    SetEvent(g_fls_ready_ev);
    WaitForSingleObject(g_fls_go_ev, 5000);
    return 0;
}

static BOOL CALLBACK valid_init_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    if (ctx) *ctx = param;
    return TRUE;
}

struct bad_pending_arg {
    INIT_ONCE *once;
    BOOL *bad_pending;
};

static void call_init_once_bad_pending(void *a)
{
    struct bad_pending_arg *p = (struct bad_pending_arg *)a;
    InitOnceBeginInitialize(p->once, 0, p->bad_pending, NULL);
}

static void test_sib_h16cb2_11_and_h16p7_sync(void)
{
    unsigned char *nx = alloc_nx_page();
    unsigned char *stub1 = alloc_exec_ret0_page();
    unsigned char *stub2 = alloc_exec_ret0_page();
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(nx && stub1 && stub2 && noaccess, "sync alloc");
    if (!nx || !stub1 || !stub2 || !noaccess) return;

    /* FlsAlloc rejects non-callable NX callback */
    SetLastError(0);
    DWORD bad_fls = FlsAlloc((PFLS_CALLBACK_FUNCTION)(void *)nx);
    CHECK(bad_fls == FLS_OUT_OF_INDEXES && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-H16CB2-11 FlsAlloc(NX) returned %lu gle=%lu", (unsigned long)bad_fls, (unsigned long)GetLastError());

    /* FlsAlloc accepts valid stub; after VirtualProtect(PAGE_READWRITE), FlsFree must not crash */
    DWORD s1 = FlsAlloc((PFLS_CALLBACK_FUNCTION)(void *)stub1);
    CHECK(s1 != FLS_OUT_OF_INDEXES, "SIB-H16CB2-11 FlsAlloc(stub1) failed gle=%lu", (unsigned long)GetLastError());
    if (s1 != FLS_OUT_OF_INDEXES) {
        CHECK(FlsSetValue(s1, (void *)(uintptr_t)0x1234), "FlsSetValue s1");
        DWORD old = 0;
        CHECK(VirtualProtect(stub1, 4096, PAGE_READWRITE, &old), "VirtualProtect stub1 NX");
        CHECK(FlsFree(s1), "SIB-H16CB2-11 FlsFree after NX failed");
    }

    /* Thread-exit fls_run_callbacks after callback page becomes NX must not crash */
    g_fls_exit_slot = FlsAlloc((PFLS_CALLBACK_FUNCTION)(void *)stub2);
    CHECK(g_fls_exit_slot != FLS_OUT_OF_INDEXES, "SIB-H16CB2-11 FlsAlloc(stub2) failed");
    if (g_fls_exit_slot != FLS_OUT_OF_INDEXES) {
        g_fls_ready_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_fls_go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, fls_exit_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread fls_exit_worker");
        if (th) {
            CHECK(WaitForSingleObject(g_fls_ready_ev, 5000) == WAIT_OBJECT_0, "wait fls_ready");
            DWORD old = 0;
            CHECK(VirtualProtect(stub2, 4096, PAGE_READWRITE, &old), "VirtualProtect stub2 NX");
            SetEvent(g_fls_go_ev);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wait fls_exit_worker");
            CloseHandle(th);
        }
        CloseHandle(g_fls_ready_ev);
        CloseHandle(g_fls_go_ev);
        CHECK(FlsFree(g_fls_exit_slot), "FlsFree stub2");
    }

    /* InitOnceExecuteOnce rejects NX callback cleanly and leaves once uninitialized */
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    SetLastError(0);
    BOOL ok = InitOnceExecuteOnce(&once, (PINIT_ONCE_FN)(void *)nx, NULL, NULL);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-H16CB2-11 InitOnceExecuteOnce(NX) ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    void *ctx = NULL;
    void *expected_ctx = (void *)(uintptr_t)0x12340;
    ok = InitOnceExecuteOnce(&once, valid_init_once_cb, expected_ctx, &ctx);
    CHECK(ok && ctx == expected_ctx, "InitOnceExecuteOnce recovery ok=%d ctx=%p", ok, ctx);

    /* InitOnceBeginInitialize with bad guest pending pointer still raises STATUS_ACCESS_VIOLATION */
    INIT_ONCE once2 = INIT_ONCE_STATIC_INIT;
    struct bad_pending_arg bpa = { &once2, (BOOL *)noaccess };
    struct seh_node sn = { 0, 0, 0 };
    int caught = h16s_seh_call(call_init_once_bad_pending, &bpa, &sn);
    CHECK(caught && sn.code == EXCEPTION_ACCESS_VIOLATION,
          "SIB-H16P-7 InitOnceBeginInitialize bad pending caught=%d code=0x%08lx", caught, (unsigned long)sn.code);
    /* Complete the in-progress once2 cleanly */
    CHECK(InitOnceComplete(&once2, INIT_ONCE_INIT_FAILED, NULL), "InitOnceComplete cleanup");

    /* RtlRunOnceBeginInitialize + RtlRunOnceComplete normal round-trip */
    typedef LONG NTSTATUS_;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NTSTATUS_ (WINAPI *pRtlRunOnceBegin)(void *, ULONG, void **) =
        (NTSTATUS_ (WINAPI *)(void *, ULONG, void **))(void *)GetProcAddress(ntdll, "RtlRunOnceBeginInitialize");
    NTSTATUS_ (WINAPI *pRtlRunOnceComplete)(void *, ULONG, void *) =
        (NTSTATUS_ (WINAPI *)(void *, ULONG, void *))(void *)GetProcAddress(ntdll, "RtlRunOnceComplete");
    CHECK(pRtlRunOnceBegin && pRtlRunOnceComplete, "RtlRunOnce exports");
    if (pRtlRunOnceBegin && pRtlRunOnceComplete) {
        INIT_ONCE once3 = INIT_ONCE_STATIC_INIT;
        void *rctx = NULL;
        CHECK(pRtlRunOnceBegin(&once3, 0, &rctx) == 0x103 /* STATUS_PENDING */, "RtlRunOnceBegin pending");
        CHECK(pRtlRunOnceComplete(&once3, 0, (void *)(uintptr_t)0x400) == 0, "RtlRunOnceComplete");
        CHECK(pRtlRunOnceBegin(&once3, 1 /* CHECK_ONLY */, &rctx) == 0 && rctx == (void *)(uintptr_t)0x400,
              "RtlRunOnceBegin check rctx=%p", rctx);
    }

    VirtualFree(noaccess, 0, MEM_RELEASE);
    VirtualFree(stub2, 0, MEM_RELEASE);
    VirtualFree(stub1, 0, MEM_RELEASE);
    VirtualFree(nx, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. H16P-5 (src/wpcap.cpp): pcap_dispatch/loop UAF + unprobed name_to_val
 * ========================================================================= */
typedef void (*pcap_handler_t)(unsigned char *user, const void *hdr, const unsigned char *bytes);
static void (__cdecl *p_pcap_close)(void *);
static int (__cdecl *p_pcap_dispatch)(void *, int, pcap_handler_t, unsigned char *);
static int (__cdecl *p_pcap_loop)(void *, int, pcap_handler_t, unsigned char *);

static int g_pcap_calls = 0;
static int g_pcap_raise = 0;
static void *g_pcap_term_fp = NULL;
static HANDLE g_pcap_term_ready = NULL;
static HANDLE g_pcap_term_hold = NULL;
static void (__cdecl *p_msvcrt_lock_file)(void *) = NULL;

static void __cdecl pcap_close_in_cb(unsigned char *user, const void *hdr, const unsigned char *bytes)
{
    (void)hdr; (void)bytes;
    g_pcap_calls++;
    p_pcap_close((void *)user);
    if (g_pcap_raise) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

static void __cdecl pcap_close_lock_wait_cb(unsigned char *user, const void *hdr, const unsigned char *bytes)
{
    (void)hdr; (void)bytes;
    p_pcap_close((void *)user);
    if (g_pcap_term_fp && p_msvcrt_lock_file) p_msvcrt_lock_file(g_pcap_term_fp);
    SetEvent(g_pcap_term_ready);
    WaitForSingleObject(g_pcap_term_hold, 10000);
}

static DWORD WINAPI pcap_term_worker(void *arg)
{
    p_pcap_dispatch(arg, 4, pcap_close_lock_wait_cb, (unsigned char *)arg);
    return 0;
}

static void call_pcap_dispatch_seh(void *arg)
{
    p_pcap_dispatch(arg, 4, pcap_close_in_cb, (unsigned char *)arg);
}

static int write_tiny_pcap(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    struct {
        uint32_t magic;
        uint16_t vmaj, vmin;
        int32_t thiszone;
        uint32_t sigfigs, snaplen, network;
    } gh = { 0xa1b2c3d4u, 2, 4, 0, 0, 65535, 1 };
    fwrite(&gh, 1, sizeof(gh), f);
    unsigned char pkt[14] = { 0,1,2,3,4,5, 6,7,8,9,10,11, 0x08,0x00 };
    for (uint32_t i = 0; i < 4; i++) {
        uint32_t ph[4] = { 1, i, sizeof(pkt), sizeof(pkt) };
        fwrite(ph, 1, sizeof(ph), f);
        fwrite(pkt, 1, sizeof(pkt), f);
    }
    fclose(f);
    return 1;
}

static void test_h16p5_wpcap(void)
{
    HMODULE wp = LoadLibraryA("wpcap.dll");
    CHECK(wp != NULL, "H16P-5 LoadLibrary(wpcap.dll) gle=%lu", (unsigned long)GetLastError());
    if (!wp) return;

    int (__cdecl *p_dlt_n2v)(const char *) = (int (__cdecl *)(const char *))(void *)GetProcAddress(wp, "pcap_datalink_name_to_val");
    int (__cdecl *p_ts_n2v)(const char *) = (int (__cdecl *)(const char *))(void *)GetProcAddress(wp, "pcap_tstamp_type_name_to_val");
    void *(__cdecl *p_open_offline)(const char *, char *) = (void *(__cdecl *)(const char *, char *))(void *)GetProcAddress(wp, "pcap_open_offline");
    p_pcap_close = (void (__cdecl *)(void *))(void *)GetProcAddress(wp, "pcap_close");
    p_pcap_dispatch = (int (__cdecl *)(void *, int, pcap_handler_t, unsigned char *))(void *)GetProcAddress(wp, "pcap_dispatch");
    p_pcap_loop = (int (__cdecl *)(void *, int, pcap_handler_t, unsigned char *))(void *)GetProcAddress(wp, "pcap_loop");
    CHECK(p_dlt_n2v && p_ts_n2v && p_open_offline && p_pcap_close && p_pcap_dispatch && p_pcap_loop, "H16P-5 wpcap exports");
    if (!p_dlt_n2v || !p_ts_n2v || !p_open_offline || !p_pcap_close || !p_pcap_dispatch || !p_pcap_loop) return;

    /* Unprobed strcasecmp on PAGE_NOACCESS must return -1 without crashing */
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "H16P-5 noaccess alloc");
    if (noaccess) {
        CHECK(p_dlt_n2v((const char *)noaccess) == -1, "H16P-5 datalink_name_to_val(NOACCESS)");
        CHECK(p_ts_n2v((const char *)noaccess) == -1, "H16P-5 tstamp_type_name_to_val(NOACCESS)");
        CHECK(p_dlt_n2v("EN10MB") == 1, "H16P-5 datalink_name_to_val(EN10MB)");
        CHECK(p_ts_n2v("host") == 0, "H16P-5 tstamp_type_name_to_val(host)");
        VirtualFree(noaccess, 0, MEM_RELEASE);
    }

    char tmpdir[MAX_PATH] = { 0 }, path[MAX_PATH] = { 0 };
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(path, sizeof(path), "%sh16_sib_seh_%lu.pcap", tmpdir, (unsigned long)GetCurrentProcessId());
    CHECK(write_tiny_pcap(path), "H16P-5 write_tiny_pcap");

    char errbuf[256] = { 0 };
    /* 1. pcap_dispatch where callback calls pcap_close(p) on packet 1 of 4 */
    void *p1 = p_open_offline(path, errbuf);
    CHECK(p1 != NULL, "H16P-5 open_offline 1: %s", errbuf);
    if (p1) {
        g_pcap_calls = 0; g_pcap_raise = 0;
        int r = p_pcap_dispatch(p1, 4, pcap_close_in_cb, (unsigned char *)p1);
        CHECK(g_pcap_calls == 1 && r == 1, "H16P-5 dispatch close-in-cb calls=%d r=%d", g_pcap_calls, r);
        /* Already-closed handle must be rejected cleanly */
        CHECK(p_pcap_dispatch(p1, 1, pcap_close_in_cb, (unsigned char *)p1) == -1,
              "H16P-5 dispatch on closed handle");
    }

    /* 2. pcap_loop where callback calls pcap_close(p) on packet 1 of 4 */
    void *p2 = p_open_offline(path, errbuf);
    CHECK(p2 != NULL, "H16P-5 open_offline 2: %s", errbuf);
    if (p2) {
        g_pcap_calls = 0; g_pcap_raise = 0;
        int r = p_pcap_loop(p2, 4, pcap_close_in_cb, (unsigned char *)p2);
        CHECK(g_pcap_calls == 1 && r == -2, "H16P-5 loop close-in-cb calls=%d r=%d", g_pcap_calls, r);
    }

    /* 3. pcap_dispatch where callback calls pcap_close(p) AND raises SEH (with pcap_file(p) open) */
    void *(__cdecl *p_pcap_file)(void *) = (void *(__cdecl *)(void *))(void *)GetProcAddress(wp, "pcap_file");
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    p_msvcrt_lock_file = msvcrt ? (void (__cdecl *)(void *))(void *)GetProcAddress(msvcrt, "_lock_file") : NULL;
    CHECK(p_pcap_file && p_msvcrt_lock_file, "H16P-5 pcap_file / msvcrt!_lock_file exports");

    void *p3 = p_open_offline(path, errbuf);
    CHECK(p3 != NULL, "H16P-5 open_offline 3: %s", errbuf);
    if (p3) {
        if (p_pcap_file) CHECK(p_pcap_file(p3) != NULL, "H16P-5 pcap_file(p3)");
        g_pcap_calls = 0; g_pcap_raise = 1;
        struct seh_node sn = { 0, 0, 0 };
        int caught = h16s_seh_call(call_pcap_dispatch_seh, p3, &sn);
        CHECK(caught && sn.code == TEST_SEH_CODE && g_pcap_calls == 1,
              "H16P-5 dispatch SEH unwind caught=%d code=0x%08lx calls=%d", caught, (unsigned long)sn.code, g_pcap_calls);
        g_pcap_raise = 0;
    }

    /* 4. TerminateThread while callback holds _lock_file(pcap_file(p)) after pcap_close(p) must not deadlock */
    void *p4 = p_open_offline(path, errbuf);
    CHECK(p4 != NULL, "H16P-5 open_offline 4: %s", errbuf);
    if (p4 && p_pcap_file && p_msvcrt_lock_file) {
        g_pcap_term_fp = p_pcap_file(p4);
        CHECK(g_pcap_term_fp != NULL, "H16P-5 pcap_file(p4)");
        g_pcap_term_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_pcap_term_hold = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, pcap_term_worker, p4, 0, NULL);
        CHECK(th != NULL, "H16P-5 CreateThread pcap_term_worker");
        if (th) {
            CHECK(WaitForSingleObject(g_pcap_term_ready, 5000) == WAIT_OBJECT_0, "H16P-5 wait term_ready");
            CHECK(TerminateThread(th, 0), "H16P-5 TerminateThread");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H16P-5 wait terminated worker");
            CloseHandle(th);
        }
        CloseHandle(g_pcap_term_ready);
        CloseHandle(g_pcap_term_hold);
        g_pcap_term_fp = NULL;
    }

    DeleteFileA(path);
}

/* =========================================================================
 * 4. SIB-H16P13-CLIP (src/clipboard.cpp): RegisterClipboardFormatW/A probing
 * ========================================================================= */
static void test_sib_h16p13_clip(void)
{
    /* 2-page region: page 0 RW, page 1 NOACCESS */
    unsigned char *pair = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "CLIP alloc");
    if (!pair) return;
    DWORD old = 0;
    CHECK(VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &old), "CLIP guard page");

    /* Unmapped/NOACCESS pointers must fail cleanly with ERROR_NOACCESS */
    SetLastError(0);
    CHECK(RegisterClipboardFormatW((LPCWSTR)(pair + 4096)) == 0 && GetLastError() == ERROR_NOACCESS,
          "SIB-H16P13-CLIP W(NOACCESS) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(RegisterClipboardFormatA((LPCSTR)(pair + 4096)) == 0 && GetLastError() == ERROR_NOACCESS,
          "SIB-H16P13-CLIP A(NOACCESS) gle=%lu", (unsigned long)GetLastError());

    /* Straddling boundary without NUL */
    WCHAR *wstr = (WCHAR *)(pair + 4096 - 8);
    wstr[0] = L'A'; wstr[1] = L'B'; wstr[2] = L'C'; wstr[3] = L'D';
    SetLastError(0);
    CHECK(RegisterClipboardFormatW(wstr) == 0 && GetLastError() == ERROR_NOACCESS,
          "SIB-H16P13-CLIP W(straddle) gle=%lu", (unsigned long)GetLastError());

    char *astr = (char *)(pair + 4096 - 4);
    astr[0] = 'A'; astr[1] = 'B'; astr[2] = 'C'; astr[3] = 'D';
    SetLastError(0);
    CHECK(RegisterClipboardFormatA(astr) == 0 && GetLastError() == ERROR_NOACCESS,
          "SIB-H16P13-CLIP A(straddle) gle=%lu", (unsigned long)GetLastError());

    /* Empty string preserves LastError (Win11 parity) */
    SetLastError(0xdeadbeef);
    CHECK(RegisterClipboardFormatW(L"") == 0 && GetLastError() == 0xdeadbeef,
          "SIB-H16P13-CLIP W(\"\") gle=0x%lx", (unsigned long)GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(RegisterClipboardFormatA("") == 0 && GetLastError() == 0xdeadbeef,
          "SIB-H16P13-CLIP A(\"\") gle=0x%lx", (unsigned long)GetLastError());

    /* NULL sets ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(RegisterClipboardFormatW(NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-H16P13-CLIP W(NULL) gle=%lu", (unsigned long)GetLastError());

    /* Valid round-trip */
    UINT f1 = RegisterClipboardFormatW(L"H16_SIB_SEH_CLIP_FMT");
    UINT f2 = RegisterClipboardFormatA("h16_sib_seh_clip_fmt");
    CHECK(f1 >= 0xC000 && f1 == f2, "SIB-H16P13-CLIP round-trip f1=0x%x f2=0x%x", f1, f2);

    VirtualFree(pair, 0, MEM_RELEASE);
}

/* =========================================================================
 * 5. SIB-H16CB2-13 (src/ddraw.cpp): DirectDrawEnumerateA/ExA guest strings
 * ========================================================================= */
typedef BOOL (WINAPI *DDENUMCBA)(GUID *, LPSTR, LPSTR, LPVOID);
typedef BOOL (WINAPI *DDENUMCBEXA)(GUID *, LPSTR, LPSTR, LPVOID, HMONITOR);

struct dd_enum_obs {
    int calls;
    int desc_ok;
    int name_ok;
    int addr_ok;
    int mutate;
    int raise_seh;
};

static BOOL WINAPI dd_enum_cb_a(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx)
{
    (void)g;
    struct dd_enum_obs *o = (struct dd_enum_obs *)ctx;
    o->calls++;
    o->desc_ok = (desc && strcmp(desc, "Primary Display Driver") == 0);
    o->name_ok = (name && strcmp(name, "display") == 0);
#ifndef __x86_64__
    o->addr_ok = ((uintptr_t)desc < 0x7FFEFFFFu && (uintptr_t)name < 0x7FFEFFFFu);
#else
    o->addr_ok = (desc != NULL && name != NULL);
#endif
    if (o->mutate && desc && name) {
        desc[0] = 'X';
        name[0] = 'Y';
    }
    if (o->raise_seh) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI dd_enum_cb_exa(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx, HMONITOR mon)
{
    (void)mon;
    return dd_enum_cb_a(g, desc, name, ctx);
}

static HRESULT (WINAPI *p_dd_enum_a)(DDENUMCBA, LPVOID);

static void call_dd_enum_seh(void *arg)
{
    p_dd_enum_a(dd_enum_cb_a, arg);
}

static void test_sib_h16cb2_13_ddraw(void)
{
    HMODULE dd = LoadLibraryA("ddraw.dll");
    CHECK(dd != NULL, "SIB-H16CB2-13 LoadLibrary(ddraw.dll) gle=%lu", (unsigned long)GetLastError());
    if (!dd) return;

    p_dd_enum_a = (HRESULT (WINAPI *)(DDENUMCBA, LPVOID))(void *)GetProcAddress(dd, "DirectDrawEnumerateA");
    HRESULT (WINAPI *p_dd_enum_exa)(DDENUMCBEXA, LPVOID, DWORD) =
        (HRESULT (WINAPI *)(DDENUMCBEXA, LPVOID, DWORD))(void *)GetProcAddress(dd, "DirectDrawEnumerateExA");
    CHECK(p_dd_enum_a && p_dd_enum_exa, "SIB-H16CB2-13 ddraw exports");
    if (!p_dd_enum_a || !p_dd_enum_exa) return;

    /* Call 1: verify values, check < 2 GiB on i386, and mutate strings in place */
    struct dd_enum_obs o1 = { 0, 0, 0, 0, 1, 0 };
    CHECK(p_dd_enum_a(dd_enum_cb_a, &o1) == S_OK, "SIB-H16CB2-13 DirectDrawEnumerateA #1");
    CHECK(o1.calls == 1 && o1.desc_ok && o1.name_ok && o1.addr_ok,
          "SIB-H16CB2-13 #1 calls=%d desc=%d name=%d addr=%d", o1.calls, o1.desc_ok, o1.name_ok, o1.addr_ok);

    /* Call 2: mutation in Call 1 must NOT persist into Call 2 */
    struct dd_enum_obs o2 = { 0, 0, 0, 0, 1, 0 };
    CHECK(p_dd_enum_a(dd_enum_cb_a, &o2) == S_OK, "SIB-H16CB2-13 DirectDrawEnumerateA #2");
    CHECK(o2.calls == 1 && o2.desc_ok && o2.name_ok && o2.addr_ok,
          "SIB-H16CB2-13 #2 calls=%d desc=%d name=%d addr=%d", o2.calls, o2.desc_ok, o2.name_ok, o2.addr_ok);

    /* Call 3: DirectDrawEnumerateExA also gets clean guest-heap strings */
    struct dd_enum_obs o3 = { 0, 0, 0, 0, 0, 0 };
    CHECK(p_dd_enum_exa(dd_enum_cb_exa, &o3, 0) == S_OK, "SIB-H16CB2-13 DirectDrawEnumerateExA");
    CHECK(o3.calls == 1 && o3.desc_ok && o3.name_ok && o3.addr_ok,
          "SIB-H16CB2-13 ExA calls=%d desc=%d name=%d addr=%d", o3.calls, o3.desc_ok, o3.name_ok, o3.addr_ok);

    /* Call 4: SEH unwind out of callback frees cleanly and leaves next call intact */
    struct dd_enum_obs o4 = { 0, 0, 0, 0, 1, 1 };
    struct seh_node sn = { 0, 0, 0 };
    int caught = h16s_seh_call(call_dd_enum_seh, &o4, &sn);
    CHECK(caught && sn.code == TEST_SEH_CODE, "SIB-H16CB2-13 SEH unwind caught=%d code=0x%08lx", caught, (unsigned long)sn.code);

    struct dd_enum_obs o5 = { 0, 0, 0, 0, 0, 0 };
    CHECK(p_dd_enum_a(dd_enum_cb_a, &o5) == S_OK && o5.desc_ok && o5.name_ok, "SIB-H16CB2-13 post-SEH");
}

int main(void)
{
#ifdef __x86_64__
    test_sib_h16cb2_10_seh_cb();
#endif
    test_sib_h16cb2_11_and_h16p7_sync();
    test_h16p5_wpcap();
    test_sib_h16p13_clip();
    test_sib_h16cb2_13_ddraw();

    if (g_fails) {
        fprintf(stderr, "TEST_H16_SIB_SEH_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_SIB_SEH_1440 OK\n");
    return 0;
}
