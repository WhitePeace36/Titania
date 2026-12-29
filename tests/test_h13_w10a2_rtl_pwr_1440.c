/* Hunt-13 Wave 10A-2 regression test:
 *   H13P-6  (misc.cpp): WriteClassStm/ReadClassStm/OleSaveToStream/OleLockRunning COM probes, AppCall, CallRefs
 *   H13P-7  (ntdll_rtl_ext.cpp): RtlQueryRegistryValues AppCall, UnwindUndo handle/buf cleanup, REG_EXPAND_SZ >65532
 *   H13P-8  (powrprof.cpp): PowerWritePossible* cap/nothrow, off-lock guest I/O across powrprof exports
 *   H13P-9  (kernelbase_p3_ext.cpp): UpdateResourceW off-lock staging + fallible pe_bytes/payload allocs
 *   H13P-10 (imagehlp.cpp): ImageGetDigestStream & BindImageEx UnwindUndo cleanup on callback SEH unwind
 *   H13P-14 (kernel32_p3_ext.cpp, gdi_font_emf_ext.cpp): GetConsoleAliasW, GetConsoleCommandHistoryW, LpkpInitializeEditControl off-lock I/O
 *   H13P-15 (kernelbase_nls_ext.cpp): NlsDispatchAnsiEnumProc AppCall/UnwindUndo, IoRing off-lock I/O & nothrow
 *   H13P-17 (fusion.cpp): IApplicationContext::GetContextNameObject UnwindUndo on AddRef SEH unwind
 *   H13P-18 (kernel32_console_vdm_ext.cpp): RegisterWaitUntilOOBECompleted AppCall
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0001440u

/* ==== Dual-arch __try/__except helper (same proven mechanism as callback_exceptions_1440.c) ==== */
struct seh_node {
    int (*filter)(struct seh_node *, EXCEPTION_RECORD *);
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
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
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
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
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

static int filter_test_code(struct seh_node *n, EXCEPTION_RECORD *r)
{
    (void)n;
    return r->ExceptionCode == TEST_SEH_CODE ? 1 : 0;
}

/* Helper: allocate 2 pages where page 0 is RW and page 1 is PAGE_NOACCESS */
static BYTE *alloc_guarded_pages(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old);
    return p;
}

/* Helper: background thread flipping a page between RW and NOACCESS */
struct prot_race_ctx {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
};

static DWORD WINAPI prot_race_thread(LPVOID p)
{
    struct prot_race_ctx *c = (struct prot_race_ctx *)p;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
        InterlockedIncrement(&c->flips);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ================================================================== H13P-6: misc.cpp COM */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    int throw_on_lock;
} MockRunnable;

static HRESULT WINAPI mr_qi(MockRunnable *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRunnableObject)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mr_addref(MockRunnable *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mr_release(MockRunnable *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mr_get_cls(MockRunnable *self, CLSID *c) { (void)self; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI mr_run(MockRunnable *self, LPBINDCTX bc) { (void)self; (void)bc; return S_OK; }
static BOOL WINAPI mr_is_running(MockRunnable *self) { (void)self; return TRUE; }
static HRESULT WINAPI mr_lock_running(MockRunnable *self, BOOL lock, BOOL last)
{
    (void)lock; (void)last;
    if (self->throw_on_lock) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mr_set_contained(MockRunnable *self, BOOL c) { (void)self; (void)c; return S_OK; }

static void *g_mr_vtbl[8] = {
    (void *)mr_qi, (void *)mr_addref, (void *)mr_release,
    (void *)mr_get_cls, (void *)mr_run, (void *)mr_is_running,
    (void *)mr_lock_running, (void *)mr_set_contained
};

static void call_ole_lock_running(void *arg)
{
    OleLockRunning((IUnknown *)arg, TRUE, FALSE);
}

static void test_h13p6_misc_com(void)
{
    BYTE *gp = alloc_guarded_pages();
    CHECK(gp != NULL, "alloc_guarded_pages");
    if (!gp) return;

    /* Truncated vtable: only 3 pointer slots before PAGE_NOACCESS (missing Read/Write/GetClassID/Save/LockRunning) */
    void **trunc3 = (void **)(gp + 4096 - 3 * sizeof(void *));
    trunc3[0] = (void *)mr_qi;
    trunc3[1] = (void *)mr_addref;
    trunc3[2] = (void *)mr_release;
    struct { void **vtbl; } bad_obj = { trunc3 };

    /* Truncated vtable: 0 slots readable (points right at PAGE_NOACCESS) */
    struct { void **vtbl; } zero_obj = { (void **)(gp + 4096) };

    CLSID cls = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HRESULT hr = WriteClassStm((IStream *)&bad_obj, &cls);
    CHECK(FAILED(hr), "WriteClassStm trunc3 hr=0x%08lx", (unsigned long)hr);

    hr = ReadClassStm((IStream *)&bad_obj, &cls);
    CHECK(FAILED(hr), "ReadClassStm trunc3 hr=0x%08lx", (unsigned long)hr);

    hr = OleSaveToStream((IPersistStream *)&bad_obj, (IStream *)&bad_obj);
    CHECK(FAILED(hr), "OleSaveToStream trunc3 hr=0x%08lx", (unsigned long)hr);

    hr = OleLockRunning((IUnknown *)&zero_obj, TRUE, FALSE);
    CHECK(FAILED(hr), "OleLockRunning zero_obj hr=0x%08lx", (unsigned long)hr);

    /* Unmapped clsid pointer on a valid stream */
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        hr = WriteClassStm(stm, (const CLSID *)(gp + 4096));
        CHECK(FAILED(hr), "WriteClassStm bad clsid hr=0x%08lx", (unsigned long)hr);
        hr = ReadClassStm(stm, (CLSID *)(gp + 4096));
        CHECK(FAILED(hr), "ReadClassStm bad clsid hr=0x%08lx", (unsigned long)hr);
        IStream_Release(stm);
    }

    /* SEH unwind out of IRunnableObject::LockRunning must Release r */
    MockRunnable mr = { g_mr_vtbl, 1, 1 };
    struct seh_node sn = { filter_test_code, 0 };
    int caught = seh_call(call_ole_lock_running, &mr, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "OleLockRunning SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(mr.refs == 1, "H13P-6 OleLockRunning leaked IRunnableObject ref: refs=%ld (expected 1)", (long)mr.refs);

    VirtualFree(gp, 0, MEM_RELEASE);
}

/* ================================================================== H13P-7: ntdll_rtl_ext.cpp */
typedef LONG (WINAPI *pRtlQueryRegistryValues_t)(ULONG, PCWSTR, void *, PVOID, PVOID);
typedef LONG (WINAPI *pRtlQueryRegRoutine_t)(PCWSTR, ULONG, PVOID, ULONG, PVOID, PVOID);
typedef struct {
    pRtlQueryRegRoutine_t QueryRoutine;
    ULONG Flags;
    PCWSTR Name;
    PVOID EntryContext;
    ULONG DefaultType;
    PVOID DefaultData;
    ULONG DefaultLength;
} MY_RTL_QUERY_REGISTRY_TABLE;

static pRtlQueryRegistryValues_t g_pRtlQueryReg;

static LONG WINAPI rtl_reg_throw_cb(PCWSTR name, ULONG type, PVOID data, ULONG dlen, PVOID ctx, PVOID ectx)
{
    (void)name; (void)type; (void)data; (void)dlen; (void)ctx; (void)ectx;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}

static LONG WINAPI rtl_reg_ok_cb(PCWSTR name, ULONG type, PVOID data, ULONG dlen, PVOID ctx, PVOID ectx)
{
    (void)name; (void)type; (void)data; (void)dlen; (void)ectx;
    if (ctx) (*(int *)ctx)++;
    return 0;
}

static void call_rtl_query_reg(void *arg)
{
    g_pRtlQueryReg(5 /* RTL_REGISTRY_USER */, L"Software\\TitaniaTestH13W10A2", arg, NULL, NULL);
}

static void test_h13p7_rtl_query_reg(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    g_pRtlQueryReg = (pRtlQueryRegistryValues_t)GetProcAddress(hNt, "RtlQueryRegistryValues");
    CHECK(g_pRtlQueryReg != NULL, "GetProcAddress RtlQueryRegistryValues");
    if (!g_pRtlQueryReg) return;

    HKEY hk = NULL, hsub = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH13W10A2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create root key");
    CHECK(RegCreateKeyExW(hk, L"Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL) == ERROR_SUCCESS, "create sub key");
    const WCHAR val[] = L"hello";
    CHECK(RegSetValueExW(hsub, L"Val", 0, REG_SZ, (const BYTE *)val, sizeof(val)) == ERROR_SUCCESS, "set Val");
    const WCHAR exp_val[] = L"%TITANIA_H13_BIG%%TITANIA_H13_BIG%%TITANIA_H13_BIG%";
    CHECK(RegSetValueExW(hk, L"BigExp", 0, REG_EXPAND_SZ, (const BYTE *)exp_val, sizeof(exp_val)) == ERROR_SUCCESS, "set BigExp");
    RegCloseKey(hsub);
    RegCloseKey(hk);

    MY_RTL_QUERY_REGISTRY_TABLE tbl[3];
    memset(tbl, 0, sizeof tbl);
    tbl[0].QueryRoutine = NULL;
    tbl[0].Flags = 0x00000001u /* RTL_QUERY_REGISTRY_SUBKEY */;
    tbl[0].Name = L"Sub";
    tbl[1].QueryRoutine = rtl_reg_throw_cb;
    tbl[1].Flags = 0;
    tbl[1].Name = L"Val";

    /* Warmup 1 call, then check handle delta across 16 SEH-unwound calls */
    struct seh_node sn = { filter_test_code, 0 };
    int caught = seh_call(call_rtl_query_reg, tbl, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "RtlQueryRegistryValues warmup caught=%d", caught);

    DWORD h_before = 0, h_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_before);
    for (int i = 0; i < 16; i++) {
        sn.code = 0;
        caught = seh_call(call_rtl_query_reg, tbl, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "RtlQueryRegistryValues iter %d caught=%d", i, caught);
    }
    GetProcessHandleCount(GetCurrentProcess(), &h_after);
    CHECK(h_after == h_before, "H13P-7 RtlQueryRegistryValues leaked handles on SEH unwind: before=%lu after=%lu",
          (unsigned long)h_before, (unsigned long)h_after);

    /* REG_EXPAND_SZ expansion > 65532 bytes must return STATUS_BUFFER_OVERFLOW, not truncate USHORT */
    WCHAR *big = (WCHAR *)malloc(25002 * sizeof(WCHAR));
    CHECK(big != NULL, "malloc big env");
    if (big) {
        for (int i = 0; i < 25000; i++) big[i] = L'A';
        big[25000] = 0;
        SetEnvironmentVariableW(L"TITANIA_H13_BIG", big);
        int cb_hits = 0;
        MY_RTL_QUERY_REGISTRY_TABLE etbl[2];
        memset(etbl, 0, sizeof etbl);
        etbl[0].QueryRoutine = rtl_reg_ok_cb;
        etbl[0].Name = L"BigExp";
        LONG st = g_pRtlQueryReg(5, L"Software\\TitaniaTestH13W10A2", etbl, &cb_hits, NULL);
        CHECK((ULONG)st == 0x80000005u /* STATUS_BUFFER_OVERFLOW */ && cb_hits == 0,
              "H13P-7 REG_EXPAND_SZ >65532 st=0x%08lx cb_hits=%d", (unsigned long)st, cb_hits);
        SetEnvironmentVariableW(L"TITANIA_H13_BIG", NULL);
        free(big);
    }

    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH13W10A2\\Sub");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH13W10A2");
}

/* ================================================================== H13P-8: powrprof.cpp */
typedef DWORD (WINAPI *pPowerWritePossibleValue_t)(HKEY, const GUID *, const GUID *, ULONG, ULONG, const BYTE *, DWORD);
typedef DWORD (WINAPI *pPowerReadPossibleValue_t)(HKEY, const GUID *, const GUID *, ULONG *, ULONG, BYTE *, DWORD *);
typedef DWORD (WINAPI *pPowerWritePossibleFriendlyName_t)(HKEY, const GUID *, const GUID *, ULONG, const BYTE *, DWORD);
typedef DWORD (WINAPI *pPowerReadPossibleFriendlyName_t)(HKEY, const GUID *, const GUID *, ULONG, BYTE *, DWORD *);
typedef DWORD (WINAPI *pPowerReadValueMin_t)(HKEY, const GUID *, const GUID *, DWORD *);
typedef DWORD (WINAPI *pPowerWriteValueMin_t)(HKEY, const GUID *, const GUID *, DWORD);
typedef DWORD (WINAPI *pPowerReadValueUnitsSpecifier_t)(HKEY, const GUID *, const GUID *, BYTE *, DWORD *);
typedef DWORD (WINAPI *pPowerWriteValueUnitsSpecifier_t)(HKEY, const GUID *, const GUID *, const BYTE *, DWORD);
typedef DWORD (WINAPI *pPowerReadACValue_t)(HKEY, const GUID *, const GUID *, const GUID *, DWORD *, BYTE *, DWORD *);
typedef BOOLEAN (WINAPI *pGetActivePwrScheme_t)(UINT *);
typedef BOOLEAN (WINAPI *pReadGlobalPwrPolicy_t)(void *);
typedef BOOLEAN (WINAPI *pWriteGlobalPwrPolicy_t)(void *);
typedef BOOLEAN (WINAPI *pReadPwrScheme_t)(UINT, void *);
typedef BOOLEAN (WINAPI *pGetCurrentPowerPolicies_t)(void *, void *);
typedef BOOLEAN (WINAPI *pReadProcessorPwrScheme_t)(UINT, void *);
typedef BOOLEAN (WINAPI *pWriteProcessorPwrScheme_t)(UINT, void *);

static void test_h13p8_powrprof(void)
{
    HMODULE hPwr = LoadLibraryA("powrprof.dll");
    CHECK(hPwr != NULL, "LoadLibrary powrprof.dll");
    if (!hPwr) return;

    pPowerWritePossibleValue_t pWritePV = (pPowerWritePossibleValue_t)GetProcAddress(hPwr, "PowerWritePossibleValue");
    pPowerReadPossibleValue_t pReadPV = (pPowerReadPossibleValue_t)GetProcAddress(hPwr, "PowerReadPossibleValue");
    pPowerWritePossibleFriendlyName_t pWritePFN = (pPowerWritePossibleFriendlyName_t)GetProcAddress(hPwr, "PowerWritePossibleFriendlyName");
    pPowerReadPossibleFriendlyName_t pReadPFN = (pPowerReadPossibleFriendlyName_t)GetProcAddress(hPwr, "PowerReadPossibleFriendlyName");
    pPowerReadValueMin_t pReadMin = (pPowerReadValueMin_t)GetProcAddress(hPwr, "PowerReadValueMin");
    pPowerWriteValueMin_t pWriteMin = (pPowerWriteValueMin_t)GetProcAddress(hPwr, "PowerWriteValueMin");
    pPowerReadValueUnitsSpecifier_t pReadUnits = (pPowerReadValueUnitsSpecifier_t)GetProcAddress(hPwr, "PowerReadValueUnitsSpecifier");
    pPowerWriteValueUnitsSpecifier_t pWriteUnits = (pPowerWriteValueUnitsSpecifier_t)GetProcAddress(hPwr, "PowerWriteValueUnitsSpecifier");
    pPowerReadACValue_t pReadAC = (pPowerReadACValue_t)GetProcAddress(hPwr, "PowerReadACValue");
    pGetActivePwrScheme_t pGetActive = (pGetActivePwrScheme_t)GetProcAddress(hPwr, "GetActivePwrScheme");
    pReadGlobalPwrPolicy_t pReadGlob = (pReadGlobalPwrPolicy_t)GetProcAddress(hPwr, "ReadGlobalPwrPolicy");
    pWriteGlobalPwrPolicy_t pWriteGlob = (pWriteGlobalPwrPolicy_t)GetProcAddress(hPwr, "WriteGlobalPwrPolicy");
    pReadPwrScheme_t pReadScheme = (pReadPwrScheme_t)GetProcAddress(hPwr, "ReadPwrScheme");
    pGetCurrentPowerPolicies_t pGetCur = (pGetCurrentPowerPolicies_t)GetProcAddress(hPwr, "GetCurrentPowerPolicies");
    pReadProcessorPwrScheme_t pReadProc = (pReadProcessorPwrScheme_t)GetProcAddress(hPwr, "ReadProcessorPwrScheme");
    pWriteProcessorPwrScheme_t pWriteProc = (pWriteProcessorPwrScheme_t)GetProcAddress(hPwr, "WriteProcessorPwrScheme");

    CHECK(pWritePV && pReadPV && pWritePFN && pReadPFN && pReadMin && pWriteMin &&
          pReadUnits && pWriteUnits && pGetActive && pReadGlob && pWriteGlob &&
          pReadScheme && pGetCur && pReadProc && pWriteProc, "powrprof exports present");
    if (!pWritePV || !pReadPV || !pReadScheme || !pReadGlob || !pWriteGlob) return;

    const GUID sub = { 0xA1B2C3D4, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    const GUID set = { 0xA1B2C3D4, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };

    /* Excessive / unmapped sizes must return clean error without aborting */
    BYTE small_buf[16] = { 1, 2, 3, 4 };
    DWORD rc = pWritePV(NULL, &sub, &set, REG_BINARY, 0, small_buf, 0x7FFFFFFFu);
    CHECK(rc == ERROR_INVALID_PARAMETER || rc == ERROR_NOT_ENOUGH_MEMORY, "WritePV huge size rc=%lu", (unsigned long)rc);
    rc = pWritePV(NULL, &sub, &set, REG_BINARY, 0, (const BYTE *)(uintptr_t)0x1000, 0x7FFFFFFFu);
    CHECK(rc == ERROR_INVALID_PARAMETER || rc == ERROR_NOT_ENOUGH_MEMORY, "WritePV unmapped rc=%lu", (unsigned long)rc);
    rc = pWritePFN(NULL, &sub, &set, 0, small_buf, 0x7FFFFFFFu);
    CHECK(rc == ERROR_INVALID_PARAMETER || rc == ERROR_NOT_ENOUGH_MEMORY, "WritePFN huge size rc=%lu", (unsigned long)rc);

    /* Large mapped region (>old 16 MiB cap) must succeed without artificial limits and round-trip cleanly */
    const DWORD over_cap = 20u * 1024u * 1024u;
    BYTE *big_map = (BYTE *)VirtualAlloc(NULL, over_cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (big_map) {
        big_map[0] = 0x5Au;
        big_map[over_cap / 2] = 0xA5u;
        big_map[over_cap - 1] = 0x3Cu;
        rc = pWritePV(NULL, &sub, &set, REG_BINARY, 0, big_map, over_cap);
        CHECK(rc == ERROR_SUCCESS, "H13P-8 WritePV over-cap rc=%lu (expected %lu)",
              (unsigned long)rc, (unsigned long)ERROR_SUCCESS);
        ULONG rtype_big = 0;
        DWORD rsz_big = 0;
        rc = pReadPV(NULL, &sub, &set, &rtype_big, 0, NULL, &rsz_big);
        CHECK(rc == ERROR_SUCCESS && rtype_big == REG_BINARY && rsz_big == over_cap,
              "H13P-8 ReadPV over-cap size rc=%lu type=%lu sz=%lu",
              (unsigned long)rc, (unsigned long)rtype_big, (unsigned long)rsz_big);
        VirtualFree(big_map, 0, MEM_RELEASE);
    }

    /* Valid round-trip */
    DWORD v = 0x12345678u;
    CHECK(pWritePV(NULL, &sub, &set, REG_DWORD, 0, (const BYTE *)&v, sizeof v) == ERROR_SUCCESS, "WritePV ok");
    ULONG rtype = 0;
    DWORD rval = 0, rsz = sizeof rval;
    CHECK(pReadPV(NULL, &sub, &set, &rtype, 0, (BYTE *)&rval, &rsz) == ERROR_SUCCESS && rtype == REG_DWORD && rval == v,
          "ReadPV roundtrip");
    const WCHAR fn_w[] = L"Fast";
    CHECK(pWritePFN(NULL, &sub, &set, 0, (const BYTE *)fn_w, sizeof fn_w) == ERROR_SUCCESS, "WritePFN ok");
    WCHAR fn_out[16] = {};
    DWORD fnsz = sizeof fn_out;
    CHECK(pReadPFN(NULL, &sub, &set, 0, (BYTE *)fn_out, &fnsz) == ERROR_SUCCESS && wcscmp(fn_out, fn_w) == 0, "ReadPFN roundtrip");
    CHECK(pWriteMin(NULL, &sub, &set, 42u) == ERROR_SUCCESS, "WriteMin ok");
    DWORD min_out = 0;
    CHECK(pReadMin(NULL, &sub, &set, &min_out) == ERROR_SUCCESS && min_out == 42u, "ReadMin roundtrip");
    const WCHAR units_w[] = L"ms";
    CHECK(pWriteUnits(NULL, &sub, &set, (const BYTE *)units_w, sizeof units_w) == ERROR_SUCCESS, "WriteUnits ok");
    WCHAR u_out[16] = {};
    DWORD usz = sizeof u_out;
    CHECK(pReadUnits(NULL, &sub, &set, (BYTE *)u_out, &usz) == ERROR_SUCCESS && wcscmp(u_out, units_w) == 0, "ReadUnits roundtrip");

    /* Review #3: PAGE_READONLY size pointer must return ERROR_INVALID_PARAMETER without mutating type/buf */
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL && pReadAC != NULL, "alloc ro_page and PowerReadACValue");
    if (ro_page && pReadAC) {
        *(DWORD *)ro_page = 64u;
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
        DWORD sent_type = 0xCAFEBABEu;
        DWORD sent_buf = 0xDEADBEEFu;
        rc = pReadAC(NULL, NULL, &sub, &set, &sent_type, (BYTE *)&sent_buf, (DWORD *)ro_page);
        CHECK(rc == ERROR_INVALID_PARAMETER && sent_type == 0xCAFEBABEu && sent_buf == 0xDEADBEEFu,
              "H13P-8 PowerReadACValue RO size unknown rc=%lu type=0x%lx buf=0x%lx",
              (unsigned long)rc, (unsigned long)sent_type, (unsigned long)sent_buf);
        ULONG pv_type = 0xCAFEBABEu;
        DWORD pv_buf = 0xDEADBEEFu;
        rc = pReadPV(NULL, &sub, &set, &pv_type, 0, (BYTE *)&pv_buf, (DWORD *)ro_page);
        CHECK(rc == ERROR_INVALID_PARAMETER && pv_type == 0xCAFEBABEu && pv_buf == 0xDEADBEEFu,
              "H13P-8 PowerReadPossibleValue RO size rc=%lu type=0x%lx buf=0x%lx",
              (unsigned long)rc, (unsigned long)pv_type, (unsigned long)pv_buf);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* Race page protection toggle while calling powrprof APIs — must NEVER hit tt_host_fault_fatal */
    BYTE *race_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "alloc race_page");
    if (race_page) {
        BYTE saved_glob[256] = {};
        CHECK(pReadGlob(saved_glob) != 0, "ReadGlobalPwrPolicy baseline");
        memcpy(race_page, saved_glob, 192);

        struct prot_race_ctx rc_ctx = { race_page, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rc_ctx, 0, NULL);
        CHECK(th != NULL, "spawn powrprof race thread");
        if (th) {
            for (int i = 0; i < 600; i++) {
                UINT id = 0;
                pGetActive((UINT *)race_page);
                pReadGlob(race_page);
                pWriteGlob(race_page);
                pReadScheme(0, race_page);
                pGetCur(race_page, race_page + 256);
                pReadProc(0, race_page);
                pWriteProc(0, race_page);
                ULONG tp = 0;
                DWORD sz = 64;
                pReadPV(NULL, &sub, &set, &tp, 0, race_page, &sz);
                pReadMin(NULL, &sub, &set, (DWORD *)race_page);
                sz = 64;
                pReadUnits(NULL, &sub, &set, race_page, &sz);
                (void)id;
            }
            InterlockedExchange(&rc_ctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        /* Restore global policy and confirm g_pwr_lock is healthy */
        CHECK(pWriteGlob(saved_glob) != 0, "WriteGlobalPwrPolicy post-race");
        UINT active_id = 99;
        CHECK(pGetActive(&active_id) != 0 && active_id <= 10, "GetActivePwrScheme post-race");
        VirtualFree(race_page, 0, MEM_RELEASE);
    }
}

/* ================================================================== H13P-9: kernelbase_p3_ext.cpp */
static void test_h13p9_resupd(void)
{
    WCHAR self_path[MAX_PATH], tmp_dir[MAX_PATH], tmp_exe[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self_path, MAX_PATH) > 0, "GetModuleFileNameW");
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h13", 0, tmp_exe) != 0, "GetTempFileNameW");
    CHECK(CopyFileW(self_path, tmp_exe, FALSE) != 0, "CopyFileW for resupd");

    HANDLE h = BeginUpdateResourceW(tmp_exe, FALSE);
    CHECK(h != NULL, "BeginUpdateResourceW le=%lu", (unsigned long)GetLastError());
    if (h) {
        /* Unmapped pointer with huge size */
        SetLastError(0);
        BOOL ok = UpdateResourceW(h, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(101), 0x0409, (void *)(uintptr_t)0x1000, 0x40000000u);
        DWORD le = GetLastError();
        CHECK(!ok && (le == ERROR_NOACCESS || le == ERROR_NOT_ENOUGH_MEMORY),
              "UpdateResourceW unmapped ok=%d le=%lu", ok, (unsigned long)le);

        /* PAGE_NOACCESS buffer */
        BYTE *gp = alloc_guarded_pages();
        if (gp) {
            SetLastError(0);
            ok = UpdateResourceW(h, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(102), 0x0409, gp + 4096, 64);
            le = GetLastError();
            CHECK(!ok && le == ERROR_NOACCESS, "UpdateResourceW NOACCESS ok=%d le=%lu", ok, (unsigned long)le);

            /* Race VirtualProtect during UpdateResourceW (must not hit tt_host_fault_fatal under g_resupd_lock) */
            struct prot_race_ctx rc_ctx = { gp, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rc_ctx, 0, NULL);
            if (th) {
                for (int i = 0; i < 300; i++) {
                    UpdateResourceW(h, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(103), 0x0409, gp, 128);
                }
                InterlockedExchange(&rc_ctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            VirtualFree(gp, 0, MEM_RELEASE);
        }

        /* Valid update + discard proves g_resupd_lock & handle remain healthy */
        const char payload[] = "titania-h13p9";
        CHECK(UpdateResourceW(h, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(104), 0x0409, (void *)payload, sizeof(payload)) != 0,
              "UpdateResourceW valid post-race");
        CHECK(EndUpdateResourceW(h, TRUE) != 0, "EndUpdateResourceW discard");
    }
    DeleteFileW(tmp_exe);
}

/* ================================================================== H13P-10: imagehlp.cpp */
typedef BOOL (WINAPI *pDigestFn_t)(PVOID, PBYTE, DWORD);
typedef BOOL (WINAPI *pImageGetDigestStream_t)(HANDLE, DWORD, pDigestFn_t, PVOID);
typedef BOOL (WINAPI *pBindStatusFn_t)(DWORD, PCSTR, PCSTR, ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *pBindImageEx_t)(DWORD, PCSTR, PCSTR, PCSTR, pBindStatusFn_t);

static pImageGetDigestStream_t g_pImageGetDigestStream;
static pBindImageEx_t g_pBindImageEx;

static BOOL WINAPI digest_throw_cb(PVOID h, PBYTE data, DWORD len)
{
    (void)h; (void)data; (void)len;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

static void call_digest(void *arg)
{
    g_pImageGetDigestStream((HANDLE)arg, 4 /* CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO */, digest_throw_cb, NULL);
}

static DWORD g_bind_throw_reason = 5;
static BOOL WINAPI bind_throw_cb(DWORD reason, PCSTR img, PCSTR dll, ULONG_PTR va, ULONG_PTR param)
{
    (void)img; (void)dll; (void)va; (void)param;
    if (reason == g_bind_throw_reason) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

static void call_bind_ex(void *arg)
{
    g_pBindImageEx(0 /* writable so li.hFile stays open! */, (const char *)arg, NULL, NULL, bind_throw_cb);
}

static void test_h13p10_imagehlp(void)
{
    HMODULE hImg = LoadLibraryA("imagehlp.dll");
    CHECK(hImg != NULL, "LoadLibrary imagehlp.dll");
    if (!hImg) return;
    g_pImageGetDigestStream = (pImageGetDigestStream_t)GetProcAddress(hImg, "ImageGetDigestStream");
    g_pBindImageEx = (pBindImageEx_t)GetProcAddress(hImg, "BindImageEx");
    CHECK(g_pImageGetDigestStream && g_pBindImageEx, "imagehlp exports present");
    if (!g_pImageGetDigestStream || !g_pBindImageEx) return;

    char self_a[MAX_PATH], tmp_dir[MAX_PATH], dig_exe[MAX_PATH], bind_exe[MAX_PATH];
    CHECK(GetModuleFileNameA(NULL, self_a, MAX_PATH) > 0, "GetModuleFileNameA");
    CHECK(GetTempPathA(MAX_PATH, tmp_dir) > 0, "GetTempPathA");
    CHECK(GetTempFileNameA(tmp_dir, "dig", 0, dig_exe) != 0, "GetTempFileNameA dig");
    CHECK(GetTempFileNameA(tmp_dir, "bnd", 0, bind_exe) != 0, "GetTempFileNameA bnd");
    CHECK(CopyFileA(self_a, dig_exe, FALSE) != 0, "CopyFileA dig");
    CHECK(CopyFileA(self_a, bind_exe, FALSE) != 0, "CopyFileA bnd");

    /* 1. ImageGetDigestStream SEH unwind: must not leak tt::Ref / file handle */
    HANDLE hf = CreateFileA(dig_exe, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open dig_exe");
    if (hf != INVALID_HANDLE_VALUE) {
        struct seh_node sn = { filter_test_code, 0 };
        for (int i = 0; i < 8; i++) {
            sn.code = 0;
            int caught = seh_call(call_digest, hf, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "ImageGetDigestStream SEH iter %d caught=%d", i, caught);
        }
        CloseHandle(hf);
    }
    CHECK(DeleteFileA(dig_exe) != 0, "H13P-10 DeleteFileA(dig_exe) after SEH unwind le=%lu", (unsigned long)GetLastError());

    /* 2. BindImageEx SEH unwind at reason=5 (BindImportModule) and reason=6 (BindImportProcedure) */
    struct seh_node sn = { filter_test_code, 0 };
    /* Warmup once so any lazy DLL/module init is settled */
    g_bind_throw_reason = 5;
    int caught = seh_call(call_bind_ex, bind_exe, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "BindImageEx warmup caught=%d", caught);

    DWORD h_before = 0, h_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &h_before);
    for (int i = 0; i < 6; i++) {
        g_bind_throw_reason = (i & 1) ? 6 : 5;
        sn.code = 0;
        caught = seh_call(call_bind_ex, bind_exe, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "BindImageEx SEH iter %d reason=%lu caught=%d",
              i, (unsigned long)g_bind_throw_reason, caught);
    }
    GetProcessHandleCount(GetCurrentProcess(), &h_after);
    CHECK(h_after == h_before, "H13P-10 BindImageEx leaked handles on SEH unwind: before=%lu after=%lu",
          (unsigned long)h_before, (unsigned long)h_after);
    CHECK(DeleteFileA(bind_exe) != 0, "H13P-10 DeleteFileA(bind_exe) after SEH unwind le=%lu", (unsigned long)GetLastError());
}

/* ================================================================== H13P-14: console + LPK */
typedef BOOL (WINAPI *pAddConsoleAliasW_t)(LPCWSTR, LPCWSTR, LPCWSTR);
typedef DWORD (WINAPI *pGetConsoleAliasW_t)(LPCWSTR, LPWSTR, DWORD, LPCWSTR);
typedef DWORD (WINAPI *pGetConsoleCommandHistoryW_t)(LPWSTR, DWORD, LPCWSTR);
typedef BOOL (WINAPI *pLpkpInitializeEditControl_t)(void *, DWORD);

static void test_h13p14_console_lpk(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    HMODULE hGdi = LoadLibraryA("gdi32.dll");
    pAddConsoleAliasW_t pAddAlias = (pAddConsoleAliasW_t)GetProcAddress(hK32, "AddConsoleAliasW");
    pGetConsoleAliasW_t pGetAlias = (pGetConsoleAliasW_t)GetProcAddress(hK32, "GetConsoleAliasW");
    pGetConsoleCommandHistoryW_t pGetHist = (pGetConsoleCommandHistoryW_t)GetProcAddress(hK32, "GetConsoleCommandHistoryW");
    pLpkpInitializeEditControl_t pLpkInit = hGdi ? (pLpkpInitializeEditControl_t)GetProcAddress(hGdi, "LpkpInitializeEditControl") : NULL;

    CHECK(pAddAlias && pGetAlias && pGetHist && pLpkInit, "H13P-14 exports present");
    if (!pAddAlias || !pGetAlias || !pGetHist || !pLpkInit) return;

    CHECK(pAddAlias(L"h13src", L"h13target_value", L"h13test.exe") != 0, "AddConsoleAliasW");
    WCHAR out[64] = {};
    DWORD n = pGetAlias(L"h13src", out, sizeof out, L"h13test.exe");
    CHECK(n > 0 && wcscmp(out, L"h13target_value") == 0, "GetConsoleAliasW roundtrip");

    BYTE *gp = alloc_guarded_pages();
    CHECK(gp != NULL, "alloc_guarded_pages H13P-14");
    if (gp) {
        SetLastError(0);
        CHECK(pGetAlias(L"h13src", (LPWSTR)(gp + 4096), 64, L"h13test.exe") == 0 && GetLastError() == ERROR_NOACCESS,
              "GetConsoleAliasW NOACCESS");
        SetLastError(0);
        CHECK(pGetHist((LPWSTR)(gp + 4096), 64, L"h13test.exe") == 0 && GetLastError() == ERROR_NOACCESS,
              "GetConsoleCommandHistoryW NOACCESS");
        SetLastError(0);
        CHECK(pLpkInit(gp + 4096, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "LpkpInitializeEditControl NOACCESS");

        /* Race VirtualProtect against GetConsoleAliasW and LpkpInitializeEditControl */
        struct prot_race_ctx rc_ctx = { gp, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rc_ctx, 0, NULL);
        if (th) {
            for (int i = 0; i < 400; i++) {
                pGetAlias(L"h13src", (LPWSTR)gp, 128, L"h13test.exe");
                pGetHist((LPWSTR)gp, 128, L"h13test.exe");
                pLpkInit(gp, 64);
            }
            InterlockedExchange(&rc_ctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Post-race sanity: locks still usable */
    memset(out, 0, sizeof out);
    CHECK(pGetAlias(L"h13src", out, sizeof out, L"h13test.exe") > 0 && wcscmp(out, L"h13target_value") == 0,
          "GetConsoleAliasW post-race");
    void *tbl[4] = { (void *)1, (void *)2, (void *)3, (void *)4 };
    CHECK(pLpkInit(tbl, sizeof tbl) != 0, "LpkpInitializeEditControl post-race");
}

/* ================================================================== H13P-15: kernelbase_nls_ext.cpp */
typedef BOOL (WINAPI *pNlsDispatchAnsiEnumProc_t)(DWORD, void *, DWORD, const WCHAR *, const WCHAR *, DWORD, DWORD, LPARAM, DWORD);
typedef struct { DWORD Required; DWORD Advisory; } MY_IORING_CREATE_FLAGS;
typedef struct { DWORD IoRingVersion; MY_IORING_CREATE_FLAGS Flags; UINT32 SqSize; UINT32 CqSize; } MY_IORING_INFO;
typedef struct { UINT_PTR UserData; HRESULT ResultCode; ULONG_PTR Information; } MY_IORING_CQE;
typedef struct { DWORD Kind; union { HANDLE Handle; UINT32 Index; } Handle; } MY_IORING_HANDLE_REF;
typedef HRESULT (WINAPI *pCreateIoRing_t)(DWORD, MY_IORING_CREATE_FLAGS, UINT32, UINT32, HANDLE *);
typedef HRESULT (WINAPI *pCloseIoRing_t)(HANDLE);
typedef HRESULT (WINAPI *pGetIoRingInfo_t)(HANDLE, MY_IORING_INFO *);
typedef HRESULT (WINAPI *pPopIoRingCompletion_t)(HANDLE, MY_IORING_CQE *);
typedef HRESULT (WINAPI *pBuildIoRingCancelRequest_t)(HANDLE, MY_IORING_HANDLE_REF, UINT_PTR, UINT_PTR);
typedef HRESULT (WINAPI *pSubmitIoRing_t)(HANDLE, UINT32, UINT32, UINT32 *);

static pNlsDispatchAnsiEnumProc_t g_pNlsDispatch;
static WCHAR g_nls_str[512];

static BOOL WINAPI nls_throw_cb(char *s)
{
    (void)s;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

static BOOL WINAPI nls_ok_cb(char *s)
{
    return (s && s[0] == 'x') ? TRUE : FALSE;
}

static void call_nls_dispatch(void *arg)
{
    (void)arg;
    g_pNlsDispatch(0x0409, (void *)nls_throw_cb, 0, g_nls_str, NULL, 0, 0, 0, 0);
}

static void heap_busy_stats(HANDLE heap, SIZE_T *out_bytes, SIZE_T *out_blocks)
{
    PROCESS_HEAP_ENTRY ent;
    memset(&ent, 0, sizeof ent);
    SIZE_T total = 0, blocks = 0;
    if (!HeapLock(heap)) { *out_bytes = 0; *out_blocks = 0; return; }
    while (HeapWalk(heap, &ent)) {
        if (ent.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
            total += ent.cbData;
            blocks++;
        }
    }
    HeapUnlock(heap);
    *out_bytes = total;
    *out_blocks = blocks;
}

static void test_h13p15_nls_ioring(void)
{
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (!hKb) hKb = LoadLibraryA("kernelbase.dll");
    CHECK(hKb != NULL, "load kernelbase.dll");
    if (!hKb) return;

    g_pNlsDispatch = (pNlsDispatchAnsiEnumProc_t)GetProcAddress(hKb, "NlsDispatchAnsiEnumProc");
    pCreateIoRing_t pCreate = (pCreateIoRing_t)GetProcAddress(hKb, "CreateIoRing");
    pCloseIoRing_t pClose = (pCloseIoRing_t)GetProcAddress(hKb, "CloseIoRing");
    pGetIoRingInfo_t pGetInfo = (pGetIoRingInfo_t)GetProcAddress(hKb, "GetIoRingInfo");
    pPopIoRingCompletion_t pPop = (pPopIoRingCompletion_t)GetProcAddress(hKb, "PopIoRingCompletion");
    pBuildIoRingCancelRequest_t pCancel = (pBuildIoRingCancelRequest_t)GetProcAddress(hKb, "BuildIoRingCancelRequest");
    pSubmitIoRing_t pSubmit = (pSubmitIoRing_t)GetProcAddress(hKb, "SubmitIoRing");
    CHECK(g_pNlsDispatch && pCreate && pClose && pGetInfo && pPop && pCancel && pSubmit, "H13P-15 exports present");
    if (!g_pNlsDispatch || !pCreate || !pClose || !pGetInfo || !pPop) return;

    /* 1. NlsDispatchAnsiEnumProc must not leak GuestScratch blocks or bytes (normal return & SEH unwind) */
    for (int i = 0; i < 500; i++) g_nls_str[i] = L'x';
    g_nls_str[500] = 0;
    CHECK(g_pNlsDispatch(0x0409, (void *)nls_ok_cb, 0, g_nls_str, NULL, 0, 0, 0, 0) != 0, "NlsDispatchAnsiEnumProc normal warmup");
    struct seh_node sn = { filter_test_code, 0 };
    int caught = seh_call(call_nls_dispatch, NULL, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "NlsDispatchAnsiEnumProc warmup caught=%d", caught);

    HANDLE heap = GetProcessHeap();
    SIZE_T before_bytes = 0, before_blocks = 0, after_bytes = 0, after_blocks = 0;
    heap_busy_stats(heap, &before_bytes, &before_blocks);
    for (int i = 0; i < 128; i++) {
        CHECK(g_pNlsDispatch(0x0409, (void *)nls_ok_cb, 0, g_nls_str, NULL, 0, 0, 0, 0) != 0, "NlsDispatchAnsiEnumProc normal iter %d", i);
    }
    for (int i = 0; i < 128; i++) {
        sn.code = 0;
        caught = seh_call(call_nls_dispatch, NULL, &sn);
        if (!caught) { CHECK(0, "NlsDispatchAnsiEnumProc iter %d not caught", i); break; }
    }
    heap_busy_stats(heap, &after_bytes, &after_blocks);
    SIZE_T delta_bytes = (after_bytes > before_bytes) ? (after_bytes - before_bytes) : 0;
    SIZE_T delta_blocks = (after_blocks > before_blocks) ? (after_blocks - before_blocks) : 0;
    CHECK(delta_bytes < 4096u && delta_blocks < 8u,
          "H13P-15 NlsDispatchAnsiEnumProc leaked heap: bytes %llu->%llu (d=%llu), blocks %llu->%llu (d=%llu)",
          (unsigned long long)before_bytes, (unsigned long long)after_bytes, (unsigned long long)delta_bytes,
          (unsigned long long)before_blocks, (unsigned long long)after_blocks, (unsigned long long)delta_blocks);

    /* 2. IoRing off-lock I/O & error handling */
    MY_IORING_CREATE_FLAGS flags = { 0, 0 };
    HANDLE ring = NULL;
    CHECK(pCreate(300, flags, 64, 128, &ring) == S_OK && ring != NULL, "CreateIoRing");
    if (ring) {
        MY_IORING_INFO info = {};
        CHECK(pGetInfo(ring, &info) == S_OK && info.IoRingVersion == 300, "GetIoRingInfo");
        CHECK(pGetInfo(ring, NULL) == E_INVALIDARG, "GetIoRingInfo NULL");
        CHECK(pPop(ring, NULL) == E_INVALIDARG, "PopIoRingCompletion NULL");

        BYTE *gp = alloc_guarded_pages();
        if (gp) {
            CHECK(pGetInfo(ring, (MY_IORING_INFO *)(gp + 4096)) == E_INVALIDARG, "GetIoRingInfo NOACCESS");
            CHECK(pPop(ring, (MY_IORING_CQE *)(gp + 4096)) == E_INVALIDARG, "PopIoRingCompletion NOACCESS");

            struct prot_race_ctx rc_ctx = { gp, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_race_thread, &rc_ctx, 0, NULL);
            if (th) {
                MY_IORING_HANDLE_REF href = { 0, { NULL } };
                for (int i = 0; i < 250; i++) {
                    pGetInfo(ring, (MY_IORING_INFO *)gp);
                    pCancel(ring, href, 1, (UINT_PTR)i);
                    UINT32 sub = 0;
                    pSubmit(ring, 0, 0, &sub);
                    pPop(ring, (MY_IORING_CQE *)gp);
                }
                InterlockedExchange(&rc_ctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            VirtualFree(gp, 0, MEM_RELEASE);
        }
        CHECK(pGetInfo(ring, &info) == S_OK && info.IoRingVersion == 300, "GetIoRingInfo post-race");
        CHECK(pClose(ring) == S_OK, "CloseIoRing");
    }
}

/* ================================================================== H13P-17: fusion.cpp */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG addref_calls;
} MockAsmName;

static HRESULT WINAPI man_qi(MockAsmName *self, REFIID riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&self->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI man_addref(MockAsmName *self)
{
    LONG n = InterlockedIncrement(&self->addref_calls);
    if (n == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI man_release(MockAsmName *self)
{
    return (ULONG)InterlockedDecrement(&self->refs);
}

static void *g_man_vtbl[3] = { (void *)man_qi, (void *)man_addref, (void *)man_release };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetContextNameObject)(void *, void *);
    HRESULT (WINAPI *GetContextNameObject)(void *, void **);
} MY_IAppCtxVtbl;
typedef struct { MY_IAppCtxVtbl *lpVtbl; } MY_IAppCtx;

typedef HRESULT (WINAPI *pCreateApplicationContext_t)(void *, void **);

static void call_get_ctx_name(void *arg)
{
    MY_IAppCtx *ctx = (MY_IAppCtx *)arg;
    void *out = NULL;
    ctx->lpVtbl->GetContextNameObject(ctx, &out);
}

static void test_h13p17_fusion(void)
{
    HMODULE hFus = LoadLibraryA("fusion.dll");
    CHECK(hFus != NULL, "LoadLibrary fusion.dll");
    if (!hFus) return;
    pCreateApplicationContext_t pCreateCtx = (pCreateApplicationContext_t)GetProcAddress(hFus, "CreateApplicationContext");
    CHECK(pCreateCtx != NULL, "GetProcAddress CreateApplicationContext");
    if (!pCreateCtx) return;

    MockAsmName man = { g_man_vtbl, 0, 0 };
    MY_IAppCtx *ctx = NULL;
    HRESULT hr = pCreateCtx(&man, (void **)&ctx);
    CHECK(SUCCEEDED(hr) && ctx != NULL && man.refs == 1 && man.addref_calls == 1,
          "CreateApplicationContext hr=0x%08lx refs=%ld calls=%ld",
          (unsigned long)hr, (long)man.refs, (long)man.addref_calls);
    if (ctx) {
        struct seh_node sn = { filter_test_code, 0 };
        int caught = seh_call(call_get_ctx_name, ctx, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "GetContextNameObject SEH caught=%d", caught);
        ctx->lpVtbl->Release(ctx);
        CHECK(man.refs == 0, "H13P-17 GetContextNameObject leaked NameBox/IAssemblyName ref: refs=%ld (expected 0)",
              (long)man.refs);
    }
}

/* ================================================================== H13P-18: OOBE */
typedef BOOL (WINAPI *pRegOOBE_t)(void (WINAPI *)(void *), void *, void **);
typedef BOOL (WINAPI *pUnregOOBE_t)(void *);

static pRegOOBE_t g_pRegOOBE;
static void *g_oobe_wh;

static void WINAPI oobe_throw_cb(void *ctx)
{
    (void)ctx;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

static void call_oobe_reg(void *arg)
{
    (void)arg;
    g_pRegOOBE(oobe_throw_cb, NULL, &g_oobe_wh);
}

static void test_h13p18_oobe(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    g_pRegOOBE = (pRegOOBE_t)GetProcAddress(hK32, "RegisterWaitUntilOOBECompleted");
    pUnregOOBE_t pUnreg = (pUnregOOBE_t)GetProcAddress(hK32, "UnregisterWaitUntilOOBECompleted");
    CHECK(g_pRegOOBE && pUnreg, "OOBE exports present");
    if (!g_pRegOOBE || !pUnreg) return;

    g_oobe_wh = NULL;
    struct seh_node sn = { filter_test_code, 0 };
    int caught = seh_call(call_oobe_reg, NULL, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H13P-18 OOBE SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
    CHECK(g_oobe_wh != NULL, "H13P-18 OOBE waitHandle set");
    if (g_oobe_wh) CHECK(pUnreg(g_oobe_wh) != 0, "UnregisterWaitUntilOOBECompleted");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_h13p6_misc_com();
    test_h13p7_rtl_query_reg();
    test_h13p8_powrprof();
    test_h13p9_resupd();
    test_h13p10_imagehlp();
    test_h13p14_console_lpk();
    test_h13p15_nls_ioring();
    test_h13p17_fusion();
    test_h13p18_oobe();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H13_W10A2_RTL_PWR_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H13_W10A2_RTL_PWR_1440 OK\n");
    return 0;
}
