/* Regression tests for Hunt-13 Wave 11A-3 (Misc NT & System):
 *   H13T-12 [P2]: src/cxa_guard.cpp — __cxa_guard_acquire tt_nosuspend_enter before CAS
 *   H13T-13 [P2]: src/wnf.cpp — watcher NULL map_page(), RtlSubscribe probe out, tt_peek_copy into stack
 *   H13T-14 [P2]: src/ntdll_memstream.cpp — RtlCopyOutOfProcessMemoryStreamTo UnwindUndo on Write SEH
 *   H13T-17 [P2]: src/ntdll_propset.cpp — rxact_add_common fault-safe log update under lock, pma_alloc writable probe
 *   H13T-18 [P2]: src/ntdll_rtl_range.cpp — balanced AVL tree, RtlUdiv128 div0/overflow SEH, lookaside double/foreign free, RtlIoEncodeMemIoResource alignment check
 *   H13T-21 [P2]: src/winusb.cpp — ResetPipe errno save, off-lock guest accesses in 7 exports
 *   H13T-23 [P2]: src/fltlib.cpp & src/tdh.cpp — off-lock guest writes, nothrow alloc, Tdh* pointer probes
 *   H13T-24 [P2]: src/eventlog.cpp, src/profile.cpp, src/normaliz.cpp — eventlog string probes, profile put_a null guard, normaliz estimate() overflow & Rtl*NormalizedString probes
 *   H13T-25 [P3]: src/rtl.cpp & src/eventlog.cpp — 64-bit time source (no 32-bit time())
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_UNSUCCESSFUL
#define STATUS_UNSUCCESSFUL ((LONG)0xC0000001L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((LONG)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((LONG)0xC000000DL)
#endif
#ifndef STATUS_INTEGER_DIVIDE_BY_ZERO
#define STATUS_INTEGER_DIVIDE_BY_ZERO ((DWORD)0xC0000094u)
#endif
#ifndef STATUS_INTEGER_OVERFLOW
#define STATUS_INTEGER_OVERFLOW ((DWORD)0xC0000095u)
#endif

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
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

static void *g_noacc;
static void *g_ro;

/* ================================================================== H13T-13: WNF */

typedef LONG (WINAPI *pNtCreateWnfStateName_t)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
typedef LONG (WINAPI *pNtUpdateWnfStateData_t)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
typedef LONG (WINAPI *pNtQueryWnfStateData_t)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
typedef LONG (WINAPI *pNtQueryWnfStateNameInformation_t)(const uint64_t *, ULONG, const void *, void *, ULONG);
typedef LONG (WINAPI *pRtlSubscribeWnf_t)(void **, uint64_t, ULONG, void *, void *, const void *, ULONG, ULONG);

static pNtUpdateWnfStateData_t g_pNtUpdateWnf;
static uint64_t g_wnf_state;
static LONG g_wnf_thread_st;

static LONG WINAPI dummy_wnf_cb(uint64_t state, uint32_t stamp, const void *type, void *ctx, const void *buf, ULONG sz)
{
    (void)state; (void)stamp; (void)type; (void)ctx; (void)buf; (void)sz;
    return 0;
}

struct wnf_sub_args {
    pRtlSubscribeWnf_t fn;
    void **out;
    uint64_t state;
    LONG st;
};
static void call_wnf_sub(void *p)
{
    struct wnf_sub_args *a = (struct wnf_sub_args *)p;
    a->st = a->fn(a->out, a->state, 0, (void *)dummy_wnf_cb, NULL, NULL, 0, 0);
}

static DWORD WINAPI wnf_fresh_stack_thread(void *p)
{
    const BYTE *payload = (const BYTE *)p;
    g_wnf_thread_st = g_pNtUpdateWnf(&g_wnf_state, payload, 4096, NULL, NULL, 0, 0);
    return 0;
}

static void test_wnf(HMODULE ntdll)
{
    pNtCreateWnfStateName_t pCreate = (pNtCreateWnfStateName_t)(void *)GetProcAddress(ntdll, "NtCreateWnfStateName");
    pNtUpdateWnfStateData_t pUpdate = (pNtUpdateWnfStateData_t)(void *)GetProcAddress(ntdll, "NtUpdateWnfStateData");
    pNtQueryWnfStateData_t pQuery = (pNtQueryWnfStateData_t)(void *)GetProcAddress(ntdll, "NtQueryWnfStateData");
    pNtQueryWnfStateNameInformation_t pInfo = (pNtQueryWnfStateNameInformation_t)(void *)GetProcAddress(ntdll, "NtQueryWnfStateNameInformation");
    pRtlSubscribeWnf_t pSub = (pRtlSubscribeWnf_t)(void *)GetProcAddress(ntdll, "RtlSubscribeWnfStateChangeNotification");
    CHECK(pCreate && pUpdate && pQuery && pInfo && pSub, "wnf exports present");
    if (!pCreate || !pUpdate || !pQuery || !pInfo || !pSub) return;

    BYTE sd[64];
    memset(sd, 0, sizeof(sd));
    sd[0] = 1; /* Revision */
    sd[2] = 0x00; sd[3] = 0x80; /* SE_SELF_RELATIVE */
    uint64_t st_name = 0;
    LONG st = pCreate(&st_name, 3 /* Temporary */, 0, FALSE, NULL, 4096, sd);
    CHECK(st == STATUS_SUCCESS && st_name != 0, "NtCreateWnfStateName st=0x%08lX", (unsigned long)st);

    /* 1) RtlSubscribeWnfStateChangeNotification with unwritable out must fail cleanly without leaking a subscription */
    struct wnf_sub_args args = { pSub, (void **)g_noacc, st_name, 0 };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_wnf_sub, &args, &sn);
    CHECK(!caught && args.st == STATUS_ACCESS_VIOLATION, "wnf sub noacc caught=%d st=0x%08lX", caught, (unsigned long)args.st);

    args.out = (void **)g_ro;
    args.st = 0;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(call_wnf_sub, &args, &sn);
    CHECK(!caught && args.st == STATUS_ACCESS_VIOLATION, "wnf sub ro caught=%d st=0x%08lX", caught, (unsigned long)args.st);

    ULONG sub_present = 99;
    st = pInfo(&st_name, 1 /* WnfInfoSubscribersPresent */, NULL, &sub_present, sizeof(sub_present));
    CHECK(st == STATUS_SUCCESS && sub_present == 0, "wnf no leaked subscriber st=0x%08lX present=%lu", (unsigned long)st, (unsigned long)sub_present);

    /* 2) NtUpdateWnfStateData(4096) on a fresh thread stack (touches fresh stack guard page) */
    BYTE payload[4096];
    for (int i = 0; i < 4096; i++) payload[i] = (BYTE)((i * 37) ^ 0xA5);
    g_pNtUpdateWnf = pUpdate;
    g_wnf_state = st_name;
    g_wnf_thread_st = -1;
    HANDLE th = CreateThread(NULL, 65536, wnf_fresh_stack_thread, payload, 0, NULL);
    CHECK(th != NULL, "wnf fresh-stack thread created");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wnf thread finished");
        CloseHandle(th);
    }
    CHECK(g_wnf_thread_st == STATUS_SUCCESS, "wnf update 4096 on fresh stack st=0x%08lX", (unsigned long)g_wnf_thread_st);

    BYTE readback[4096];
    ULONG stamp = 0, rsz = sizeof(readback);
    st = pQuery(&st_name, NULL, NULL, &stamp, readback, &rsz);
    CHECK(st == STATUS_SUCCESS && rsz == 4096 && memcmp(readback, payload, 4096) == 0,
          "wnf query readback st=0x%08lX rsz=%lu", (unsigned long)st, (unsigned long)rsz);
}

/* ================================================================== H13T-14: NTDLL MemStream SEH leak */

struct my_istream;
struct my_istream_vtbl {
    HRESULT (WINAPI *QueryInterface)(struct my_istream *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct my_istream *);
    ULONG   (WINAPI *Release)(struct my_istream *);
    HRESULT (WINAPI *Read)(struct my_istream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(struct my_istream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(struct my_istream *, int64_t, DWORD, uint64_t *);
    HRESULT (WINAPI *SetSize)(struct my_istream *, uint64_t);
    HRESULT (WINAPI *CopyTo)(struct my_istream *, struct my_istream *, uint64_t, uint64_t *, uint64_t *);
    HRESULT (WINAPI *Commit)(struct my_istream *, DWORD);
    HRESULT (WINAPI *Revert)(struct my_istream *);
    HRESULT (WINAPI *LockRegion)(struct my_istream *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *UnlockRegion)(struct my_istream *, uint64_t, uint64_t, DWORD);
    HRESULT (WINAPI *Stat)(struct my_istream *, void *, DWORD);
    HRESULT (WINAPI *Clone)(struct my_istream *, struct my_istream **);
};
struct my_istream { const struct my_istream_vtbl *lpVtbl; };

struct my_rtl_memstream {
    const struct my_istream_vtbl *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    void (WINAPI *FinalRelease)(struct my_rtl_memstream *);
    HANDLE ProcessHandle;
};

static HRESULT WINAPI throwing_write(struct my_istream *t, const void *pv, ULONG cb, ULONG *pw)
{
    (void)t; (void)pv; (void)cb; (void)pw;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return E_FAIL;
}
static const struct my_istream_vtbl g_throw_vtbl = {
    NULL, NULL, NULL, NULL, throwing_write,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef void (WINAPI *pRtlInitOopMemStream_t)(struct my_rtl_memstream *);
typedef HRESULT (WINAPI *pRtlCopyOopMemStreamTo_t)(struct my_istream *, struct my_istream *, uint64_t, uint64_t *, uint64_t *);

struct memstream_call_args {
    pRtlCopyOopMemStreamTo_t fn;
    struct my_rtl_memstream *src;
    struct my_istream *dst;
};
static void call_copy_oop(void *p)
{
    struct memstream_call_args *a = (struct memstream_call_args *)p;
    uint64_t br = 0, bw = 0;
    a->fn((struct my_istream *)a->src, a->dst, 256, &br, &bw);
}

static size_t measure_process_heap_bytes(void)
{
    HANDLE h = GetProcessHeap();
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    size_t total = 0;
    if (!HeapLock(h)) return 0;
    while (HeapWalk(h, &e)) {
        if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) total += e.cbData;
    }
    HeapUnlock(h);
    return total;
}

static void test_memstream_unwind(HMODULE ntdll)
{
    pRtlInitOopMemStream_t pInit = (pRtlInitOopMemStream_t)(void *)GetProcAddress(ntdll, "RtlInitOutOfProcessMemoryStream");
    pRtlCopyOopMemStreamTo_t pCopy = (pRtlCopyOopMemStreamTo_t)(void *)GetProcAddress(ntdll, "RtlCopyOutOfProcessMemoryStreamTo");
    CHECK(pInit && pCopy, "memstream exports present");
    if (!pInit || !pCopy) return;

    BYTE src_data[512];
    memset(src_data, 0x42, sizeof(src_data));
    struct my_rtl_memstream ms;
    memset(&ms, 0, sizeof(ms));
    pInit(&ms);
    ms.Begin = src_data;
    ms.Current = src_data;
    ms.End = src_data + sizeof(src_data);
    ms.ProcessHandle = GetCurrentProcess();

    struct my_istream target = { &g_throw_vtbl };
    struct memstream_call_args a = { pCopy, &ms, &target };

    /* Warm up once */
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_copy_oop, &a, &sn);
    CHECK(caught && sn.code == 0xE0001440u, "memstream initial SEH caught=%d code=0x%08lX", caught, (unsigned long)sn.code);

    size_t before = measure_process_heap_bytes();
    for (int i = 0; i < 200; i++) {
        ms.Current = src_data;
        sn.asked = 0; sn.code = 0;
        caught = seh_call(call_copy_oop, &a, &sn);
        if (!caught || sn.code != 0xE0001440u) {
            CHECK(0, "memstream iter %d caught=%d code=0x%08lX", i, caught, (unsigned long)sn.code);
            break;
        }
    }
    size_t after = measure_process_heap_bytes();
    size_t growth = (after > before) ? (after - before) : 0;
    CHECK(growth < 65536, "memstream SEH unwind leaked %zu bytes (before=%zu after=%zu)", growth, before, after);
}

/* ================================================================== H13T-17: PropSet & RXact */

#ifdef __x86_64__
#define PMA_CALL WINAPI
#else
#define PMA_CALL __attribute__((thiscall))
#endif

struct my_pma;
struct my_pma_vtbl {
    void *(PMA_CALL *Allocate)(struct my_pma *, ULONG);
    void  (PMA_CALL *Free)(struct my_pma *, void *);
};
struct my_pma { const struct my_pma_vtbl *lpVtbl; };

static void *PMA_CALL ro_alloc(struct my_pma *self, ULONG cb)
{
    (void)self; (void)cb;
    return g_ro;
}
static void PMA_CALL ro_free(struct my_pma *self, void *p) { (void)self; (void)p; }
static const struct my_pma_vtbl g_ro_pma_vtbl = { ro_alloc, ro_free };

struct my_propvariant {
    USHORT vt;
    USHORT w1, w2, w3;
    union {
        uint64_t u64;
        void *ptr;
        struct { ULONG cb; BYTE *p; } blob;
    };
};

struct my_unicode_string {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
};

struct my_rxact_log {
    ULONG OperationCount;
    ULONG LogSize;
    ULONG LogSizeInUse;
};

struct my_rxact_context {
    HANDLE RootRegistryKey;
    HANDLE RXactKey;
    BOOLEAN HandlesValid;
    struct my_rxact_log *RXactLog;
    ULONG KeyCount;
    HANDLE *KeyHandles;
};

typedef BOOLEAN (WINAPI *pRtlConvertPropToVar_t)(const void *, USHORT, struct my_propvariant *, struct my_pma *);
typedef LONG (WINAPI *pRtlInitRXact_t)(HANDLE, BOOLEAN, struct my_rxact_context **);
typedef LONG (WINAPI *pRtlStartRXact_t)(struct my_rxact_context *);
typedef LONG (WINAPI *pRtlAddActionToRXact_t)(struct my_rxact_context *, ULONG, const struct my_unicode_string *, ULONG, const void *, ULONG);
typedef LONG (WINAPI *pRtlAbortRXact_t)(struct my_rxact_context *);

struct p2v_args {
    pRtlConvertPropToVar_t fn;
    const void *prop;
    struct my_propvariant *pv;
    struct my_pma *pma;
    BOOLEAN ok;
};
static void call_p2v(void *p)
{
    struct p2v_args *a = (struct p2v_args *)p;
    a->ok = a->fn(a->prop, 1252, a->pv, a->pma);
}

static void test_propset_rxact(HMODULE ntdll)
{
    pRtlConvertPropToVar_t pP2V = (pRtlConvertPropToVar_t)(void *)GetProcAddress(ntdll, "RtlConvertPropertyToVariant");
    pRtlInitRXact_t pInitRX = (pRtlInitRXact_t)(void *)GetProcAddress(ntdll, "RtlInitializeRXact");
    pRtlStartRXact_t pStartRX = (pRtlStartRXact_t)(void *)GetProcAddress(ntdll, "RtlStartRXact");
    pRtlAddActionToRXact_t pAddRX = (pRtlAddActionToRXact_t)(void *)GetProcAddress(ntdll, "RtlAddActionToRXact");
    pRtlAbortRXact_t pAbortRX = (pRtlAbortRXact_t)(void *)GetProcAddress(ntdll, "RtlAbortRXact");
    CHECK(pP2V && pInitRX && pStartRX && pAddRX && pAbortRX, "propset/rxact exports present");
    if (!pP2V || !pInitRX || !pStartRX || !pAddRX || !pAbortRX) return;

    /* 1) RtlConvertPropertyToVariant with PMemoryAllocator returning PAGE_READONLY memory */
    struct my_pma pma = { &g_ro_pma_vtbl };
    BYTE buf_lpstr[32];
    memset(buf_lpstr, 0, sizeof(buf_lpstr));
    DWORD vt = 30 /* VT_LPSTR */;
    DWORD slen = 6;
    memcpy(buf_lpstr, &vt, 4);
    memcpy(buf_lpstr + 4, &slen, 4);
    memcpy(buf_lpstr + 8, "hello", 6);

    struct my_propvariant pv;
    memset(&pv, 0, sizeof(pv));
    struct p2v_args pa = { pP2V, buf_lpstr, &pv, &pma, TRUE };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_p2v, &pa, &sn);
    CHECK(!caught && pa.ok == FALSE && pv.vt == 0, "p2v VT_LPSTR ro alloc caught=%d ok=%d vt=%u", caught, pa.ok, pv.vt);

    BYTE buf_clsid[32];
    memset(buf_clsid, 0x55, sizeof(buf_clsid));
    vt = 72 /* VT_CLSID */;
    memcpy(buf_clsid, &vt, 4);
    pa.prop = buf_clsid; pa.ok = TRUE; sn.asked = 0; sn.code = 0;
    caught = seh_call(call_p2v, &pa, &sn);
    CHECK(!caught && pa.ok == FALSE && pv.vt == 0, "p2v VT_CLSID ro alloc caught=%d ok=%d vt=%u", caught, pa.ok, pv.vt);

    /* 2) rxact_add_common with PAGE_READONLY ctx->RXactLog must not fatal-fault under g_rxact_lock */
    HKEY hKey = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H13_1440", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hKey, NULL);
    CHECK(r == ERROR_SUCCESS && hKey != NULL, "RegCreateKeyExW r=%ld", (long)r);
    if (hKey) {
        struct my_rxact_context *ctx = NULL;
        LONG st = pInitRX(hKey, FALSE, &ctx);
        CHECK(st >= 0 && ctx != NULL, "RtlInitializeRXact st=0x%08lX", (unsigned long)st);
        if (ctx) {
            st = pStartRX(ctx);
            CHECK(st == STATUS_SUCCESS && ctx->RXactLog != NULL, "RtlStartRXact st=0x%08lX", (unsigned long)st);
            if (st == STATUS_SUCCESS && ctx->RXactLog) {
                WCHAR subk[] = L"SubA";
                struct my_unicode_string us = { 8, 10, subk };
                DWORD val = 1234;
                DWORD oldp = 0;
                BOOL vp_ok = VirtualProtect(ctx->RXactLog, sizeof(struct my_rxact_log), PAGE_READONLY, &oldp);
                LONG add_st = pAddRX(ctx, 2 /* RXACT_OP_SET_VALUE */, &us, REG_DWORD, &val, sizeof(val));
                if (vp_ok) VirtualProtect(ctx->RXactLog, sizeof(struct my_rxact_log), oldp, &oldp);
                CHECK(vp_ok && add_st == STATUS_ACCESS_VIOLATION, "rxact ro log vp=%d st=0x%08lX", vp_ok, (unsigned long)add_st);
                pAbortRX(ctx);
            }
            if (ctx->RXactKey) CloseHandle(ctx->RXactKey);
            HeapFree(GetProcessHeap(), 0, ctx);
        }
        RegDeleteKeyW(hKey, L"RXACT");
        RegCloseKey(hKey);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_H13_1440");
    }
}

/* ================================================================== H13T-18: RTL Range/AVL/Udiv128/Lookaside/IoEncode */

struct my_avl_node {
    struct my_avl_node *Children[2];
    ULONG_PTR ParentValue;
};
struct my_avl_tree {
    struct my_avl_node *Root;
};
struct my_avl_item {
    struct my_avl_node node;
    int key;
};

typedef void (WINAPI *pRtlAvlInsertNodeEx_t)(struct my_avl_tree *, struct my_avl_node *, BOOLEAN, struct my_avl_node *);
typedef void (WINAPI *pRtlAvlRemoveNode_t)(struct my_avl_tree *, struct my_avl_node *);
typedef uint64_t (WINAPI *pRtlUdiv128_t)(uint64_t, uint64_t, uint64_t, uint64_t *);
typedef LONG (WINAPI *pRtlCreateMla_t)(void **, ULONG, ULONG, ULONG, ULONG);
typedef LONG (WINAPI *pRtlDestroyMla_t)(void *);
typedef LONG (WINAPI *pRtlAllocMla_t)(void *, ULONG, void **);
typedef LONG (WINAPI *pRtlFreeMla_t)(void *, void *);
typedef LONG (WINAPI *pRtlResetMla_t)(void *);

#pragma pack(push, 4)
struct my_io_res_desc {
    UCHAR Option, Type, ShareDisposition, Spare1;
    USHORT Flags, Spare2;
    ULONG Length, Alignment;
    uint64_t MinAddress, MaxAddress;
};
#pragma pack(pop)

typedef LONG (WINAPI *pRtlIoEncode_t)(struct my_io_res_desc *, UCHAR, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (WINAPI *pRtlIoDecode_t)(const struct my_io_res_desc *, uint64_t *, uint64_t *, uint64_t *);

static struct my_avl_node *avl_par(const struct my_avl_node *n)
{
    return (struct my_avl_node *)(n->ParentValue & ~(ULONG_PTR)3u);
}

static int avl_verify_node(const struct my_avl_node *n, const struct my_avl_node *expected_parent,
                           int *out_count, int *prev_key, int *bad_flags)
{
    if (!n) return 0;
    if (avl_par(n) != expected_parent) *bad_flags |= 1;
    int lh = avl_verify_node(n->Children[0], n, out_count, prev_key, bad_flags);
    int k = ((const struct my_avl_item *)n)->key;
    if (k <= *prev_key) *bad_flags |= 2;
    *prev_key = k;
    (*out_count)++;
    int rh = avl_verify_node(n->Children[1], n, out_count, prev_key, bad_flags);
    int diff = rh - lh;
    if (diff < -1 || diff > 1) *bad_flags |= 4;
    ULONG_PTR bbits = n->ParentValue & 3u;
    int bal = (bbits == 1u) ? 1 : (bbits == 3u ? -1 : 0);
    if (bal != diff) *bad_flags |= 8;
    return (lh > rh ? lh : rh) + 1;
}

static int avl_max_depth_iter(const struct my_avl_node *root)
{
    /* Iterative depth measurement so an unbalanced golden tree of depth 16384 doesn't stack-overflow */
    struct frame { const struct my_avl_node *n; int d; };
    struct frame *stk = (struct frame *)malloc(20000 * sizeof(struct frame));
    if (!stk) return -1;
    int top = 0, maxd = 0;
    if (root) stk[top++] = (struct frame){ root, 1 };
    while (top > 0) {
        struct frame f = stk[--top];
        if (f.d > maxd) maxd = f.d;
        if (f.n->Children[0] && top < 19999) stk[top++] = (struct frame){ f.n->Children[0], f.d + 1 };
        if (f.n->Children[1] && top < 19999) stk[top++] = (struct frame){ f.n->Children[1], f.d + 1 };
    }
    free(stk);
    return maxd;
}

struct udiv_args {
    pRtlUdiv128_t fn;
    uint64_t hi, lo, div, q, rem;
};
static void call_udiv(void *p)
{
    struct udiv_args *a = (struct udiv_args *)p;
    a->q = a->fn(a->hi, a->lo, a->div, &a->rem);
}

static void test_rtl_range(HMODULE ntdll)
{
    pRtlAvlInsertNodeEx_t pAvlIns = (pRtlAvlInsertNodeEx_t)(void *)GetProcAddress(ntdll, "RtlAvlInsertNodeEx");
    pRtlAvlRemoveNode_t pAvlRem = (pRtlAvlRemoveNode_t)(void *)GetProcAddress(ntdll, "RtlAvlRemoveNode");
    pRtlUdiv128_t pUdiv = (pRtlUdiv128_t)(void *)GetProcAddress(ntdll, "RtlUdiv128");
    pRtlCreateMla_t pCreateMla = (pRtlCreateMla_t)(void *)GetProcAddress(ntdll, "RtlCreateMemoryBlockLookaside");
    pRtlDestroyMla_t pDestroyMla = (pRtlDestroyMla_t)(void *)GetProcAddress(ntdll, "RtlDestroyMemoryBlockLookaside");
    pRtlAllocMla_t pAllocMla = (pRtlAllocMla_t)(void *)GetProcAddress(ntdll, "RtlAllocateMemoryBlockLookaside");
    pRtlFreeMla_t pFreeMla = (pRtlFreeMla_t)(void *)GetProcAddress(ntdll, "RtlFreeMemoryBlockLookaside");
    pRtlResetMla_t pResetMla = (pRtlResetMla_t)(void *)GetProcAddress(ntdll, "RtlResetMemoryBlockLookaside");
    pRtlIoEncode_t pIoEnc = (pRtlIoEncode_t)(void *)GetProcAddress(ntdll, "RtlIoEncodeMemIoResource");
    pRtlIoDecode_t pIoDec = (pRtlIoDecode_t)(void *)GetProcAddress(ntdll, "RtlIoDecodeMemIoResource");
    CHECK(pAvlIns && pAvlRem && pUdiv && pCreateMla && pDestroyMla && pAllocMla && pFreeMla && pResetMla && pIoEnc && pIoDec,
          "rtl_range exports present");
    if (!pAvlIns || !pAvlRem || !pUdiv || !pCreateMla || !pDestroyMla || !pAllocMla || !pFreeMla || !pResetMla || !pIoEnc || !pIoDec) return;

    /* 1) AVL Tree: 16384 sequential inserts + 8192 removes */
    enum { N_AVL = 16384 };
    struct my_avl_item *items = (struct my_avl_item *)calloc(N_AVL, sizeof(*items));
    CHECK(items != NULL, "avl items alloc");
    if (items) {
        struct my_avl_tree tree = { NULL };
        for (int i = 0; i < N_AVL; i++) {
            items[i].key = i;
            struct my_avl_node *cur = tree.Root, *par = NULL;
            BOOLEAN right = FALSE;
            while (cur) {
                par = cur;
                if (i < ((struct my_avl_item *)cur)->key) { cur = cur->Children[0]; right = FALSE; }
                else { cur = cur->Children[1]; right = TRUE; }
            }
            pAvlIns(&tree, par, right, &items[i].node);
        }
        int depth = avl_max_depth_iter(tree.Root);
        CHECK(depth > 0 && depth <= 24, "avl 16384 sequential insert depth=%d (expected <= 24)", depth);
        if (depth <= 24) {
            int cnt = 0, prev = -1, bad = 0;
            int h = avl_verify_node(tree.Root, NULL, &cnt, &prev, &bad);
            CHECK(cnt == N_AVL && bad == 0 && h <= 24, "avl insert verify cnt=%d bad=0x%x h=%d", cnt, bad, h);

            /* Remove every other node (including root and internal 2-child nodes) */
            for (int i = 0; i < N_AVL; i += 2) {
                pAvlRem(&tree, &items[i].node);
            }
            cnt = 0; prev = -1; bad = 0;
            h = avl_verify_node(tree.Root, NULL, &cnt, &prev, &bad);
            CHECK(cnt == N_AVL / 2 && bad == 0 && h <= 22, "avl remove verify cnt=%d bad=0x%x h=%d", cnt, bad, h);

            /* Remove remaining nodes in reverse order */
            for (int i = N_AVL - 1; i >= 1; i -= 2) {
                pAvlRem(&tree, &items[i].node);
            }
            CHECK(tree.Root == NULL, "avl empty after removing all");
        }
        free(items);
    }

    /* 2) RtlUdiv128 exceptions */
    struct udiv_args ua = { pUdiv, 0, 100, 0, 0, 0 };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_udiv, &ua, &sn);
    CHECK(caught && sn.code == STATUS_INTEGER_DIVIDE_BY_ZERO, "udiv128 div0 caught=%d code=0x%08lX", caught, (unsigned long)sn.code);

    ua.hi = 1; ua.lo = 0; ua.div = 1;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(call_udiv, &ua, &sn);
    CHECK(caught && sn.code == STATUS_INTEGER_OVERFLOW, "udiv128 overflow caught=%d code=0x%08lX", caught, (unsigned long)sn.code);

    ua.hi = 1; ua.lo = 5; ua.div = 2; ua.q = 0; ua.rem = 0;
    sn.asked = 0; sn.code = 0;
    caught = seh_call(call_udiv, &ua, &sn);
    CHECK(!caught && ua.q == ((1ULL << 63) | 2ULL) && ua.rem == 1ULL, "udiv128 valid q=0x%llx r=%llu",
          (unsigned long long)ua.q, (unsigned long long)ua.rem);

    /* 3) Lookaside double-free and foreign pointer rejection */
    void *la = NULL;
    LONG st = pCreateMla(&la, 0, 64, 64, 64);
    CHECK(st == STATUS_SUCCESS && la != NULL, "RtlCreateMemoryBlockLookaside st=0x%08lX", (unsigned long)st);
    if (la) {
        void *blk = NULL;
        st = pAllocMla(la, 64, &blk);
        CHECK(st == STATUS_SUCCESS && blk != NULL, "RtlAllocateMemoryBlockLookaside st=0x%08lX", (unsigned long)st);
        if (blk) {
            st = pFreeMla(la, blk);
            CHECK(st == STATUS_SUCCESS, "lookaside first free st=0x%08lX", (unsigned long)st);
            st = pFreeMla(la, blk);
            CHECK(st == STATUS_INVALID_PARAMETER, "lookaside double free st=0x%08lX", (unsigned long)st);
        }
        int foreign = 0;
        st = pFreeMla(la, &foreign);
        CHECK(st == STATUS_INVALID_PARAMETER, "lookaside foreign free st=0x%08lX", (unsigned long)st);
        CHECK(pResetMla(la) == STATUS_SUCCESS, "lookaside reset");
        void *blk2 = NULL;
        CHECK(pAllocMla(la, 64, &blk2) == STATUS_SUCCESS && blk2 != NULL, "lookaside realloc after reset");
        CHECK(pFreeMla(la, blk2) == STATUS_SUCCESS, "lookaside free after reset");
        CHECK(pDestroyMla(la) == STATUS_SUCCESS, "lookaside destroy");
    }

    /* 4) RtlIoEncodeMemIoResource alignment validation for CmResourceTypeMemoryLarge (type 7) */
    struct my_io_res_desc desc;
    memset(&desc, 0, sizeof(desc));
    st = pIoEnc(&desc, 7, 0x101ULL, 0x100ULL, 0, 0xFFFFFFFFULL);
    CHECK(st == STATUS_UNSUCCESSFUL, "IoEncode unaligned len=0x101 st=0x%08lX", (unsigned long)st);
    st = pIoEnc(&desc, 7, 0x1000ULL, 0x101ULL, 0, 0xFFFFFFFFULL);
    CHECK(st == STATUS_UNSUCCESSFUL, "IoEncode unaligned align=0x101 st=0x%08lX", (unsigned long)st);
    st = pIoEnc(&desc, 7, 0x10000000000ULL, 0x100ULL, 0, 0xFFFFFFFFFFFFULL);
    CHECK(st == STATUS_UNSUCCESSFUL, "IoEncode shift16 with unaligned align=0x100 st=0x%08lX", (unsigned long)st);

    st = pIoEnc(&desc, 7, 0x100000000ULL, 0x1000ULL, 0x1000ULL, 0x200000000ULL);
    CHECK(st == STATUS_SUCCESS, "IoEncode aligned shift8 st=0x%08lX", (unsigned long)st);
    uint64_t da = 0, dmin = 0, dmax = 0;
    uint64_t dl = pIoDec(&desc, &da, &dmin, &dmax);
    CHECK(dl == 0x100000000ULL && da == 0x1000ULL && dmin == 0x1000ULL && dmax == 0x200000000ULL,
          "IoDecode roundtrip len=0x%llx align=0x%llx", (unsigned long long)dl, (unsigned long long)da);
}

/* ================================================================== H13T-23: TDH & FltLib */

struct my_tdh_event_desc { USHORT Id; UCHAR Version, Channel, Level, Opcode; USHORT Task; ULONGLONG Keyword; };
struct my_tdh_event_hdr {
    USHORT Size, HeaderType, Flags, EventProperty;
    ULONG ThreadId, ProcessId;
    LARGE_INTEGER TimeStamp;
    GUID ProviderId;
    struct my_tdh_event_desc EventDescriptor;
    ULONG KernelTime, UserTime;
    GUID ActivityId;
};
struct my_tdh_event_record {
    struct my_tdh_event_hdr EventHeader;
    USHORT BufferContext[2];
    USHORT ExtendedDataCount, UserDataLength;
    void *ExtendedData;
    void *UserData;
    void *UserContext;
};
struct my_tdh_pred { WCHAR *FieldName; USHORT CompareOp; WCHAR *Value; };
struct my_tdh_ctx_param { ULONG ParameterType; ULONG pad; ULONGLONG ParameterValue; ULONG ParameterSize; ULONG pad2; };

typedef ULONG (WINAPI *pTdhEnumProvField_t)(GUID *, ULONG, void *, ULONG *);
typedef ULONG (WINAPI *pTdhQueryProvField_t)(GUID *, ULONGLONG, ULONG, void *, ULONG *);
typedef ULONG (WINAPI *pTdhGetEvInfo_t)(const void *, ULONG, const void *, void *, ULONG *);
typedef ULONG (WINAPI *pTdhGetEvMap_t)(const void *, WCHAR *, void *, ULONG *);
typedef ULONG (WINAPI *pTdhFormatProp_t)(const void *, const void *, ULONG, USHORT, USHORT, USHORT, USHORT, const BYTE *, ULONG *, WCHAR *, USHORT *);
typedef ULONG (WINAPI *pTdhUnloadManifest_t)(WCHAR *);
typedef ULONG (WINAPI *pTdhCreatePayloadFilter_t)(const GUID *, const void *, BOOLEAN, ULONG, const void *, void **);
typedef ULONG (WINAPI *pTdhCleanupPayloadDesc_t)(void *);
typedef ULONG (WINAPI *pTdhOpenDec_t)(HANDLE *);
typedef ULONG (WINAPI *pTdhCloseDec_t)(HANDLE);
typedef ULONG (WINAPI *pTdhSetDec_t)(HANDLE, const void *);
typedef ULONG (WINAPI *pTdhGetDec_t)(HANDLE, void *);

struct tdh_probe_ctx {
    pTdhEnumProvField_t pEnumF;
    pTdhQueryProvField_t pQueryF;
    pTdhGetEvInfo_t pEvInfo;
    pTdhGetEvMap_t pEvMap;
    pTdhFormatProp_t pFmt;
    pTdhUnloadManifest_t pUnload;
    pTdhCreatePayloadFilter_t pCreatePF;
    pTdhCleanupPayloadDesc_t pCleanPF;
    ULONG r[9];
};
static void call_tdh_probes(void *p)
{
    struct tdh_probe_ctx *c = (struct tdh_probe_ctx *)p;
    ULONG sz = 64;
    USHORT cons = 0;
    WCHAR wbuf[32];
    GUID g = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    struct my_tdh_event_record ev;
    memset(&ev, 0, sizeof(ev));
    struct my_tdh_event_desc ed;
    memset(&ed, 0, sizeof(ed));
    void *flt = NULL;
    struct my_tdh_pred bad_pred = { (WCHAR *)g_noacc, 0, L"1" };

    c->r[0] = c->pEnumF((GUID *)g_noacc, 0, NULL, &sz);
    c->r[1] = c->pQueryF((GUID *)g_noacc, 0, 0, NULL, &sz);
    c->r[2] = c->pEvInfo(g_noacc, 0, NULL, NULL, &sz);
    c->r[3] = c->pEvMap(&ev, (WCHAR *)g_noacc, NULL, &sz);
    c->r[4] = c->pFmt(NULL, NULL, sizeof(void *), 1, 0, 0, 8, (const BYTE *)g_noacc, &sz, wbuf, &cons);
    c->r[5] = c->pUnload((WCHAR *)g_noacc);
    c->r[6] = c->pCreatePF(&g, &ed, FALSE, 1, g_noacc, &flt);
    c->r[7] = c->pCreatePF(&g, &ed, FALSE, 1, &bad_pred, &flt);
    c->r[8] = c->pCleanPF(g_noacc);
}

struct prot_toggle_args {
    void *page;
    volatile LONG stop;
};
static DWORD WINAPI prot_toggle_thread(void *p)
{
    struct prot_toggle_args *a = (struct prot_toggle_args *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    return 0;
}

typedef HRESULT (WINAPI *pFltVolFindFirst_t)(DWORD, void *, DWORD, DWORD *, HANDLE *);
typedef HRESULT (WINAPI *pFltVolFindNext_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
typedef HRESULT (WINAPI *pFltVolFindClose_t)(HANDLE);

static void test_fltlib_tdh(void)
{
    HMODULE tdh = LoadLibraryA("tdh.dll");
    CHECK(tdh != NULL, "LoadLibrary(tdh.dll)");
    if (tdh) {
        struct tdh_probe_ctx c;
        memset(&c, 0, sizeof(c));
        c.pEnumF = (pTdhEnumProvField_t)(void *)GetProcAddress(tdh, "TdhEnumerateProviderFieldInformation");
        c.pQueryF = (pTdhQueryProvField_t)(void *)GetProcAddress(tdh, "TdhQueryProviderFieldInformation");
        c.pEvInfo = (pTdhGetEvInfo_t)(void *)GetProcAddress(tdh, "TdhGetEventInformation");
        c.pEvMap = (pTdhGetEvMap_t)(void *)GetProcAddress(tdh, "TdhGetEventMapInformation");
        c.pFmt = (pTdhFormatProp_t)(void *)GetProcAddress(tdh, "TdhFormatProperty");
        c.pUnload = (pTdhUnloadManifest_t)(void *)GetProcAddress(tdh, "TdhUnloadManifest");
        c.pCreatePF = (pTdhCreatePayloadFilter_t)(void *)GetProcAddress(tdh, "TdhCreatePayloadFilter");
        c.pCleanPF = (pTdhCleanupPayloadDesc_t)(void *)GetProcAddress(tdh, "TdhCleanupPayloadEventFilterDescriptor");
        CHECK(c.pEnumF && c.pQueryF && c.pEvInfo && c.pEvMap && c.pFmt && c.pUnload && c.pCreatePF && c.pCleanPF, "tdh exports");
        if (c.pEnumF && c.pQueryF && c.pEvInfo && c.pEvMap && c.pFmt && c.pUnload && c.pCreatePF && c.pCleanPF) {
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_tdh_probes, &c, &sn);
            CHECK(!caught, "tdh bad pointer probes caused SEH 0x%08lX", (unsigned long)sn.code);
            if (!caught) {
                for (int i = 0; i < 9; i++) {
                    CHECK(c.r[i] == ERROR_INVALID_PARAMETER || c.r[i] == ERROR_NOACCESS,
                          "tdh probe[%d] r=%lu", i, (unsigned long)c.r[i]);
                }
            }
        }

        /* TdhGetDecodingParameter off-lock guest write under concurrent VirtualProtect */
        pTdhOpenDec_t pOpenD = (pTdhOpenDec_t)(void *)GetProcAddress(tdh, "TdhOpenDecodingHandle");
        pTdhCloseDec_t pCloseD = (pTdhCloseDec_t)(void *)GetProcAddress(tdh, "TdhCloseDecodingHandle");
        pTdhSetDec_t pSetD = (pTdhSetDec_t)(void *)GetProcAddress(tdh, "TdhSetDecodingParameter");
        pTdhGetDec_t pGetD = (pTdhGetDec_t)(void *)GetProcAddress(tdh, "TdhGetDecodingParameter");
        if (pOpenD && pCloseD && pSetD && pGetD) {
            HANDLE dh = NULL;
            CHECK(pOpenD(&dh) == ERROR_SUCCESS && dh != NULL, "TdhOpenDecodingHandle");
            if (dh) {
                struct my_tdh_ctx_param *pg = (struct my_tdh_ctx_param *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (pg) {
                    memset(pg, 0, sizeof(*pg));
                    pg->ParameterType = 1;
                    pg->ParameterValue = 0x12345678ULL;
                    pg->ParameterSize = 8;
                    CHECK(pSetD(dh, pg) == ERROR_SUCCESS, "TdhSetDecodingParameter");
                    struct prot_toggle_args ta = { pg, 0 };
                    HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &ta, 0, NULL);
                    for (int i = 0; i < 200; i++) {
                        ULONG gr = pGetD(dh, pg);
                        CHECK(gr == ERROR_SUCCESS || gr == ERROR_INVALID_PARAMETER || gr == ERROR_NOACCESS,
                              "TdhGetDecodingParameter race gr=%lu", (unsigned long)gr);
                    }
                    InterlockedExchange(&ta.stop, 1);
                    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                    VirtualFree(pg, 0, MEM_RELEASE);
                }
                pCloseD(dh);
            }
        }
        FreeLibrary(tdh);
    }

    HMODULE flt = LoadLibraryA("fltlib.dll");
    CHECK(flt != NULL, "LoadLibrary(fltlib.dll)");
    if (flt) {
        pFltVolFindFirst_t pVFF = (pFltVolFindFirst_t)(void *)GetProcAddress(flt, "FilterVolumeFindFirst");
        pFltVolFindNext_t pVFN = (pFltVolFindNext_t)(void *)GetProcAddress(flt, "FilterVolumeFindNext");
        pFltVolFindClose_t pVFC = (pFltVolFindClose_t)(void *)GetProcAddress(flt, "FilterVolumeFindClose");
        CHECK(pVFF && pVFN && pVFC, "fltlib exports");
        if (pVFF && pVFN && pVFC) {
            BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pg) {
                DWORD ret_bytes = 0;
                HANDLE hf = INVALID_HANDLE_VALUE;
                HRESULT hr = pVFF(0, g_ro, 256, &ret_bytes, &hf);
                CHECK(hr == (HRESULT)0x800703E6L && hf == INVALID_HANDLE_VALUE, "FilterVolumeFindFirst ro hr=0x%08lX", (unsigned long)hr);

                struct prot_toggle_args ta = { pg, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &ta, 0, NULL);
                for (int i = 0; i < 100; i++) {
                    hf = INVALID_HANDLE_VALUE;
                    ret_bytes = 0;
                    hr = pVFF(0, pg, 512, &ret_bytes, &hf);
                    if (SUCCEEDED(hr) && hf != INVALID_HANDLE_VALUE) {
                        pVFN(hf, 0, pg, 512, &ret_bytes);
                        pVFC(hf);
                    }
                }
                InterlockedExchange(&ta.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
        FreeLibrary(flt);
    }
}

/* ================================================================== H13T-24 & H13T-25: EventLog, Normaliz, RTL */

typedef int (WINAPI *pNormalizeString_t)(int, LPCWSTR, int, LPWSTR, int);
typedef LONG (WINAPI *pRtlNormalizeString_t)(ULONG, LPCWSTR, int, LPWSTR, int *);
typedef LONG (WINAPI *pRtlIsNormalizedString_t)(ULONG, LPCWSTR, int, BOOLEAN *);

struct ev_norm_args {
    pRtlNormalizeString_t pRtlNorm;
    pRtlIsNormalizedString_t pRtlIsNorm;
    HANDLE evh;
    HANDLE h_bad[5];
    DWORD e_bad[5];
    BOOL clr_ok[2];
    DWORD clr_err[2];
    LONG n_st[5];
};
static void call_ev_norm_probes(void *p)
{
    struct ev_norm_args *a = (struct ev_norm_args *)p;
    SetLastError(0); a->h_bad[0] = OpenEventLogW(NULL, (LPCWSTR)g_noacc); a->e_bad[0] = GetLastError();
    SetLastError(0); a->h_bad[1] = OpenEventLogA(NULL, (LPCSTR)g_noacc); a->e_bad[1] = GetLastError();
    SetLastError(0); a->h_bad[2] = RegisterEventSourceW(NULL, (LPCWSTR)g_noacc); a->e_bad[2] = GetLastError();
    SetLastError(0); a->h_bad[3] = RegisterEventSourceA(NULL, (LPCSTR)g_noacc); a->e_bad[3] = GetLastError();
    SetLastError(0); a->h_bad[4] = OpenEventLogW((LPCWSTR)g_noacc, L"Application"); a->e_bad[4] = GetLastError();

    SetLastError(0); a->clr_ok[0] = ClearEventLogW(a->evh, (LPCWSTR)g_noacc); a->clr_err[0] = GetLastError();
    SetLastError(0); a->clr_ok[1] = ClearEventLogA(a->evh, (LPCSTR)g_noacc); a->clr_err[1] = GetLastError();

    int dlen = 16;
    WCHAR wbuf[16];
    BOOLEAN is_n = 0;
    a->n_st[0] = a->pRtlNorm(1, (LPCWSTR)g_noacc, 4, NULL, &dlen);
    dlen = 16;
    a->n_st[1] = a->pRtlNorm(1, L"abc", 3, (LPWSTR)g_ro, &dlen);
    a->n_st[2] = a->pRtlNorm(1, L"abc", 3, wbuf, (int *)g_ro);
    a->n_st[3] = a->pRtlIsNorm(1, (LPCWSTR)g_noacc, 4, &is_n);
    a->n_st[4] = a->pRtlIsNorm(1, L"abc", 3, (BOOLEAN *)g_ro);
}

static void test_eventlog_normaliz_rtl(HMODULE ntdll)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNormalizeString_t pNorm = (pNormalizeString_t)(void *)GetProcAddress(k32, "NormalizeString");
    pRtlNormalizeString_t pRtlNorm = (pRtlNormalizeString_t)(void *)GetProcAddress(k32, "RtlNormalizeString");
    pRtlIsNormalizedString_t pRtlIsNorm = (pRtlIsNormalizedString_t)(void *)GetProcAddress(k32, "RtlIsNormalizedString");
    if (!pRtlNorm) pRtlNorm = (pRtlNormalizeString_t)(void *)GetProcAddress(ntdll, "RtlNormalizeString");
    if (!pRtlIsNorm) pRtlIsNorm = (pRtlIsNormalizedString_t)(void *)GetProcAddress(ntdll, "RtlIsNormalizedString");
    CHECK(pNorm && pRtlNorm && pRtlIsNorm, "normaliz exports present");
    if (!pNorm || !pRtlNorm || !pRtlIsNorm) return;

    /* 1) Normaliz estimate() signed overflow fix */
    int est = pNorm(1 /* NormalizationC */, L"abc", 0x72000000, NULL, 0);
    CHECK(est == INT_MAX, "NormalizeString huge srclen estimate=%d (expected INT_MAX=%d)", est, INT_MAX);

    /* 2) EventLog & Rtl*NormalizedString pointer probes */
    HANDLE evh = OpenEventLogW(NULL, L"Application");
    CHECK(evh != NULL, "OpenEventLogW(Application) err=%lu", (unsigned long)GetLastError());

    struct ev_norm_args a;
    memset(&a, 0, sizeof(a));
    a.pRtlNorm = pRtlNorm;
    a.pRtlIsNorm = pRtlIsNorm;
    a.evh = evh;
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_ev_norm_probes, &a, &sn);
    CHECK(!caught, "eventlog/normaliz bad pointer probes caused SEH 0x%08lX", (unsigned long)sn.code);
    if (!caught) {
        for (int i = 0; i < 5; i++)
            CHECK(a.h_bad[i] == NULL && a.e_bad[i] == ERROR_INVALID_PARAMETER,
                  "eventlog open bad[%d] h=%p err=%lu", i, a.h_bad[i], (unsigned long)a.e_bad[i]);
        for (int i = 0; i < 2; i++)
            CHECK(a.clr_ok[i] == FALSE && a.clr_err[i] == ERROR_INVALID_PARAMETER,
                  "eventlog clear bad[%d] ok=%d err=%lu", i, a.clr_ok[i], (unsigned long)a.clr_err[i]);
        for (int i = 0; i < 5; i++)
            CHECK(a.n_st[i] == STATUS_ACCESS_VIOLATION, "normaliz bad[%d] st=0x%08lX", i, (unsigned long)a.n_st[i]);
    }

    /* Valid RtlNormalizeString / RtlIsNormalizedString still work */
    WCHAR out[16];
    int dlen = 16;
    LONG st = pRtlNorm(1, L"hello", 5, out, &dlen);
    CHECK(st == STATUS_SUCCESS && dlen == 5 && memcmp(out, L"hello", 10) == 0, "RtlNormalizeString valid st=0x%08lX dlen=%d", (unsigned long)st, dlen);
    BOOLEAN is_n = 0;
    st = pRtlIsNorm(1, L"hello", 5, &is_n);
    CHECK(st == STATUS_SUCCESS && is_n == 1, "RtlIsNormalizedString valid st=0x%08lX res=%u", (unsigned long)st, is_n);

    /* 3) H13T-25: EventLog timestamp sanity & LocalFileTimeToFileTime round-trip */
    if (evh) {
        LPCWSTR msg = L"H13T-25 timestamp test";
        CHECK(ReportEventW(evh, EVENTLOG_INFORMATION_TYPE, 0, 0x1440u, NULL, 1, 0, &msg, NULL), "ReportEventW");
        BYTE rbuf[4096];
        DWORD rd = 0, need = 0;
        if (ReadEventLogW(evh, EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ, 0, rbuf, sizeof(rbuf), &rd, &need) && rd >= sizeof(EVENTLOGRECORD)) {
            const EVENTLOGRECORD *rec = (const EVENTLOGRECORD *)rbuf;
            CHECK(rec->TimeGenerated >= 1700000000u && rec->TimeWritten >= 1700000000u,
                  "EventLog timestamp TimeGenerated=%lu TimeWritten=%lu",
                  (unsigned long)rec->TimeGenerated, (unsigned long)rec->TimeWritten);
        } else {
            CHECK(0, "ReadEventLogW failed err=%lu", (unsigned long)GetLastError());
        }
        CloseEventLog(evh);
    }

    FILETIME utc_in, loc_ft, utc_out;
    GetSystemTimeAsFileTime(&utc_in);
    CHECK(FileTimeToLocalFileTime(&utc_in, &loc_ft), "FileTimeToLocalFileTime");
    CHECK(LocalFileTimeToFileTime(&loc_ft, &utc_out), "LocalFileTimeToFileTime");
    CHECK(utc_in.dwLowDateTime == utc_out.dwLowDateTime && utc_in.dwHighDateTime == utc_out.dwHighDateTime,
          "LocalFileTimeToFileTime roundtrip");
}

/* ================================================================== H13T-12: CXA-Guard suspend stress */

static HANDLE g_cxa_go;
static HRESULT (WINAPI *g_cxa_flt_close)(HANDLE);
static DWORD WINAPI cxa_worker(void *p)
{
    (void)p;
    WaitForSingleObject(g_cxa_go, INFINITE);
    /* First-time call triggers fltlib's function-local static (__cxa_guard_acquire). */
    for (int i = 0; i < 64; i++) g_cxa_flt_close(NULL);
    return 0;
}

static void test_cxa_guard_suspend(void)
{
    HMODULE flt = LoadLibraryA("fltlib.dll");
    g_cxa_flt_close = flt ? (HRESULT (WINAPI *)(HANDLE))(void *)GetProcAddress(flt, "FilterClose") : NULL;
    CHECK(g_cxa_flt_close != NULL, "cxa fltlib FilterClose");
    if (!g_cxa_flt_close) return;

    g_cxa_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[8];
    for (int i = 0; i < 8; i++) th[i] = CreateThread(NULL, 0, cxa_worker, NULL, 0, NULL);
    SetEvent(g_cxa_go);
    for (int r = 0; r < 120; r++) {
        HANDLE t = th[r & 7];
        if (t && SuspendThread(t) != (DWORD)-1) ResumeThread(t);
    }
    for (int i = 0; i < 8; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "cxa worker %d exited cleanly", i);
            CloseHandle(th[i]);
        }
    }
    CloseHandle(g_cxa_go);
    FreeLibrary(flt);
}

/* ================================================================== H13T-21: WinUSB off-lock guest access */

static void test_winusb_offlock(void)
{
    HMODULE wu = LoadLibraryA("winusb.dll");
    CHECK(wu != NULL, "LoadLibrary(winusb.dll)");
    if (!wu) return;

    BOOL (WINAPI *pInit)(HANDLE, void **) = (void *)GetProcAddress(wu, "WinUsb_Initialize");
    BOOL (WINAPI *pFree)(void *) = (void *)GetProcAddress(wu, "WinUsb_Free");
    BOOL (WINAPI *pGetDesc)(void *, UCHAR, UCHAR, USHORT, UCHAR *, ULONG, ULONG *) = (void *)GetProcAddress(wu, "WinUsb_GetDescriptor");
    BOOL (WINAPI *pQueryIface)(void *, UCHAR, void *) = (void *)GetProcAddress(wu, "WinUsb_QueryInterfaceSettings");
    BOOL (WINAPI *pGetAlt)(void *, UCHAR *) = (void *)GetProcAddress(wu, "WinUsb_GetCurrentAlternateSetting");
    BOOL (WINAPI *pQueryPipe)(void *, UCHAR, UCHAR, void *) = (void *)GetProcAddress(wu, "WinUsb_QueryPipe");
    BOOL (WINAPI *pSetPipePol)(void *, UCHAR, ULONG, ULONG, void *) = (void *)GetProcAddress(wu, "WinUsb_SetPipePolicy");
    BOOL (WINAPI *pSetPowPol)(void *, ULONG, ULONG, void *) = (void *)GetProcAddress(wu, "WinUsb_SetPowerPolicy");
    BOOL (WINAPI *pResetPipe)(void *, UCHAR) = (void *)GetProcAddress(wu, "WinUsb_ResetPipe");
    CHECK(pInit && pFree && pGetDesc && pQueryIface && pGetAlt && pQueryPipe && pSetPipePol && pSetPowPol && pResetPipe, "winusb exports");
    if (!pInit || !pFree || !pGetDesc || !pQueryIface || !pGetAlt || !pQueryPipe || !pSetPipePol || !pSetPowPol || !pResetPipe) {
        FreeLibrary(wu);
        return;
    }

    char root_w[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], root_u[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    snprintf(root_w, sizeof(root_w), "Z:\\tmp\\h13_usb_%lu", (unsigned long)pid);
    snprintf(root_u, sizeof(root_u), "/tmp/h13_usb_%lu", (unsigned long)pid);
    CreateDirectoryA(root_w, NULL);
    snprintf(dir, sizeof(dir), "%s\\sys", root_w); CreateDirectoryA(dir, NULL);
    snprintf(dir, sizeof(dir), "%s\\sys\\bus", root_w); CreateDirectoryA(dir, NULL);
    snprintf(dir, sizeof(dir), "%s\\sys\\bus\\usb", root_w); CreateDirectoryA(dir, NULL);
    snprintf(dir, sizeof(dir), "%s\\sys\\bus\\usb\\devices", root_w); CreateDirectoryA(dir, NULL);
    snprintf(dir, sizeof(dir), "%s\\sys\\bus\\usb\\devices\\1-1", root_w); CreateDirectoryA(dir, NULL);

    static const struct { const char *name; const char *val; } kFiles[] = {
        { "idVendor", "1234\n" }, { "idProduct", "5678\n" },
        { "busnum", "1\n" }, { "devnum", "2\n" }, { "product", "TestUSB\n" },
    };
    for (int i = 0; i < 5; i++) {
        snprintf(fpath, sizeof(fpath), "%s\\%s", dir, kFiles[i].name);
        HANDLE f = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, kFiles[i].val, (DWORD)strlen(kFiles[i].val), &w, NULL); CloseHandle(f); }
    }
    static const BYTE kDesc[] = {
        0x12,0x01,0x00,0x02,0x00,0x00,0x00,0x40,0x34,0x12,0x78,0x56,0x00,0x01,0x00,0x00,0x00,0x01,
        0x09,0x02,0x20,0x00,0x01,0x01,0x00,0x80,0x32,
        0x09,0x04,0x00,0x00,0x02,0xff,0x00,0x00,0x00,
        0x07,0x05,0x81,0x02,0x40,0x00,0x00,
        0x07,0x05,0x01,0x02,0x40,0x00,0x00
    };
    snprintf(fpath, sizeof(fpath), "%s\\descriptors", dir);
    HANDLE fd = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fd != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(fd, kDesc, sizeof(kDesc), &w, NULL); CloseHandle(fd); }

    SetEnvironmentVariableA("TITANIA_USB_ROOT", root_u);

    char devpath[512] = "";
    HMODULE sapi = LoadLibraryA("setupapi.dll");
    if (sapi) {
        typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } MY_SP_IFACE_DATA;
        typedef struct { DWORD cbSize; char DevicePath[512]; } MY_SP_IFACE_DETAIL;
        HANDLE (WINAPI *pGetDevs)(const GUID *, LPCSTR, HWND, DWORD) = (void *)GetProcAddress(sapi, "SetupDiGetClassDevsA");
        BOOL (WINAPI *pEnum)(HANDLE, void *, const GUID *, DWORD, MY_SP_IFACE_DATA *) = (void *)GetProcAddress(sapi, "SetupDiEnumDeviceInterfaces");
        BOOL (WINAPI *pDetail)(HANDLE, MY_SP_IFACE_DATA *, MY_SP_IFACE_DETAIL *, DWORD, DWORD *, void *) = (void *)GetProcAddress(sapi, "SetupDiGetDeviceInterfaceDetailA");
        BOOL (WINAPI *pDestroy)(HANDLE) = (void *)GetProcAddress(sapi, "SetupDiDestroyDeviceInfoList");
        static const GUID usb_guid = { 0xa5dcbf10, 0x6530, 0x11d2, { 0x90, 0x1f, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xed } };
        if (pGetDevs && pEnum && pDetail && pDestroy) {
            HANDLE di = pGetDevs(&usb_guid, NULL, NULL, 0x12 /* DIGCF_PRESENT | DIGCF_DEVICEINTERFACE */);
            if (di != INVALID_HANDLE_VALUE) {
                MY_SP_IFACE_DATA ifd;
                memset(&ifd, 0, sizeof(ifd));
                ifd.cbSize = sizeof(ifd);
                for (DWORD idx = 0; pEnum(di, NULL, &usb_guid, idx, &ifd); idx++) {
                    MY_SP_IFACE_DETAIL det;
                    memset(&det, 0, sizeof(det));
                    det.cbSize = (sizeof(void *) == 8) ? 8 : 5;
                    if (pDetail(di, &ifd, &det, sizeof(det), NULL, NULL)) {
                        if (strstr(det.DevicePath, "vid_1234&pid_5678") || strstr(det.DevicePath, "VID_1234&PID_5678")) {
                            snprintf(devpath, sizeof(devpath), "%s", det.DevicePath);
                            break;
                        }
                    }
                }
                pDestroy(di);
            }
        }
        FreeLibrary(sapi);
    }
    CHECK(devpath[0] != 0, "SetupDi found synthetic WinUSB device");
    HANDLE hdev = devpath[0] ? CreateFileA(devpath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
    CHECK(hdev != INVALID_HANDLE_VALUE, "WinUSB synthetic open err=%lu", (unsigned long)GetLastError());
    if (hdev != INVALID_HANDLE_VALUE) {
        void *iface = NULL;
        CHECK(pInit(hdev, &iface) && iface != NULL, "WinUsb_Initialize err=%lu", (unsigned long)GetLastError());
        if (iface) {
            CHECK(pResetPipe(iface, 0x81), "WinUsb_ResetPipe valid pipe");
            CHECK(!pResetPipe(iface, 0x99) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_ResetPipe invalid pipe");

            BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pg) {
                struct prot_toggle_args ta = { pg, 0 };
                HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &ta, 0, NULL);
                for (int i = 0; i < 150; i++) {
                    ULONG len = 0;
                    pGetDesc(iface, 1, 0, 0, pg, 64, &len);
                    pQueryIface(iface, 0, pg);
                    pGetAlt(iface, pg);
                    pQueryPipe(iface, 0, 0, pg);
                    pSetPipePol(iface, 0x81, 3 /* PIPE_TRANSFER_TIMEOUT */, 4, pg);
                    pSetPowPol(iface, 0x81 /* AUTO_SUSPEND */, 1, pg);
                }
                InterlockedExchange(&ta.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            pFree(iface);
        }
        CloseHandle(hdev);
    }
    SetEnvironmentVariableA("TITANIA_USB_ROOT", NULL);
    /* Clean up temp USB dir */
    for (int i = 0; i < 5; i++) { snprintf(fpath, sizeof(fpath), "%s\\%s", dir, kFiles[i].name); DeleteFileA(fpath); }
    snprintf(fpath, sizeof(fpath), "%s\\descriptors", dir); DeleteFileA(fpath);
    RemoveDirectoryA(dir);
    snprintf(dir, sizeof(dir), "%s\\sys\\bus\\usb\\devices", root_w); RemoveDirectoryA(dir);
    snprintf(dir, sizeof(dir), "%s\\sys\\bus\\usb", root_w); RemoveDirectoryA(dir);
    snprintf(dir, sizeof(dir), "%s\\sys\\bus", root_w); RemoveDirectoryA(dir);
    snprintf(dir, sizeof(dir), "%s\\sys", root_w); RemoveDirectoryA(dir);
    RemoveDirectoryA(root_w);
    FreeLibrary(wu);
}

int main(void)
{
    g_noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noacc != NULL && g_ro != NULL, "VirtualAlloc guard pages");

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    test_cxa_guard_suspend();
    test_wnf(ntdll);
    test_memstream_unwind(ntdll);
    test_propset_rxact(ntdll);
    test_rtl_range(ntdll);
    test_fltlib_tdh();
    test_eventlog_normaliz_rtl(ntdll);
    test_winusb_offlock();

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W11A3_MISC_NT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W11A3_MISC_NT_1440 OK\n");
    return 0;
}
