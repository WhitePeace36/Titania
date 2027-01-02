/*
 * Bug Hunt 90 P1 SEH-Unwind & COM Fault-Safety Batch 1 regression test:
 *   - H90-DLK-02: devenum.cpp SetupDiCallClassInstaller re-arming drain_loaded_cos
 *   - H90-DLK-03: ole32_ext.cpp prop_vec_free_guard chained SEH re-arming drain (zero double-free/leak)
 *   - H90-DLK-04: shell32_pidl.cpp SHCreateShellItemArrayFromDataObject & SHGetItemFromDataObject
 *                 boxed items + scoped path across ReleaseStgMedium SEH unwind
 *   - H90-AV-07 (ole32_ext): ClassMoniker, ObjrefMoniker, OleCache, OleDefaultHandler
 *                 fault-safe in/out params, zero clobber on bad sibling out-params, zero leaks
 *   - H90-AV-07 (upnp): UpnpVariantEnum::Next (celt > 1 && !fetched, bad rgVar/fetched) & Clone
 *   - x64 XMM6-15 callee-saved preservation across touched APIs
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlobj.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
static volatile const char *g_stage = "init";

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d [%s]: %s: " fmt "\n", __LINE__, g_stage, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static DWORD WINAPI watchdog_thread(void *arg)
{
    (void)arg;
    Sleep(15000);
    fprintf(stderr, "WATCHDOG TIMEOUT at stage=%s (pass=%ld fail=%ld)\n",
            g_stage, (long)g_pass, (long)g_fail);
    fflush(stderr);
    ExitProcess(99);
}

/* ---- Cross-arch real SEH helper (RtlUnwindEx / RtlUnwind) ---- */
#define H90_SEH_CODE 0xE0009001u

struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int h90_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char h90_seh_call_land[];
__asm__(
    ".text\n.globl h90_seh_call\n.def h90_seh_call; .scl 2; .type 32; .endef\n.seh_proc h90_seh_call\nh90_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h90_seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h90_seh_call_land\nh90_seh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h90_seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, h90_seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h90_seh_frame32 {
    struct h90_seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h90_seh_call_handler(
    EXCEPTION_RECORD *r, struct h90_seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h90_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct h90_seh_frame32 f;
    int caught = 0;
    f.handler = (void *)h90_seh_call_handler;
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

static BYTE *g_ro_page = NULL;
static BYTE *g_na_page = NULL;

/* ================================================================ 1. H90-DLK-02 (devenum) */

typedef struct {
    BOOL PostProcessing;
    DWORD InstallResult;
    void *PrivateData;
} H90_COINST_CTX;

static volatile LONG g_co_a_pre = 0, g_co_a_post = 0;
static volatile LONG g_co_b_pre = 0, g_co_b_post = 0;
static volatile LONG g_co_c_pre = 0;
static volatile int g_co_b_throw_post = 0;
static volatile int g_co_c_throw_pre = 0;

__declspec(dllexport) DWORD WINAPI H90CoInstA(DWORD dif, HANDLE h, void *dev, H90_COINST_CTX *ctx)
{
    (void)dif; (void)h; (void)dev;
    if (ctx && ctx->PostProcessing) {
        InterlockedIncrement(&g_co_a_post);
        return 0;
    }
    InterlockedIncrement(&g_co_a_pre);
    return 0xE0000226u; /* ERROR_DI_POSTPROCESSING_REQUIRED */
}

__declspec(dllexport) DWORD WINAPI H90CoInstB(DWORD dif, HANDLE h, void *dev, H90_COINST_CTX *ctx)
{
    (void)dif; (void)h; (void)dev;
    if (ctx && ctx->PostProcessing) {
        InterlockedIncrement(&g_co_b_post);
        if (g_co_b_throw_post) RaiseException(H90_SEH_CODE, 0, 0, NULL);
        return 0;
    }
    InterlockedIncrement(&g_co_b_pre);
    return 0xE0000226u; /* ERROR_DI_POSTPROCESSING_REQUIRED */
}

__declspec(dllexport) DWORD WINAPI H90CoInstC(DWORD dif, HANDLE h, void *dev, H90_COINST_CTX *ctx)
{
    (void)dif; (void)h; (void)dev; (void)ctx;
    InterlockedIncrement(&g_co_c_pre);
    if (g_co_c_throw_pre) RaiseException(H90_SEH_CODE, 0, 0, NULL);
    return 0;
}

typedef HANDLE (WINAPI *pSetupDiCreateDeviceInfoList_t)(const GUID *, HWND);
typedef BOOL (WINAPI *pSetupDiDestroyDeviceInfoList_t)(HANDLE);
typedef BOOL (WINAPI *pSetupDiCallClassInstaller_t)(DWORD, HANDLE, void *);

struct dlk02_call_ctx {
    pSetupDiCallClassInstaller_t fn;
    HANDLE h;
};
static void dlk02_invoke(void *arg)
{
    struct dlk02_call_ctx *c = (struct dlk02_call_ctx *)arg;
    c->fn(0x12 /* DIF_PROPERTYCHANGE */, c->h, NULL);
}

static const char *resolve_self_sym(const char *base)
{
    HMODULE self = GetModuleHandleW(NULL);
    if (GetProcAddress(self, base)) return base;
    static char buf[3][64];
    static int idx = 0;
    char *dst = buf[idx++ % 3];
    snprintf(dst, 64, "%s@16", base);
    return dst;
}

static void test_h90_dlk02_devenum(void)
{
    g_stage = "H90-DLK-02";
    HMODULE hsup = LoadLibraryA("setupapi.dll");
    CHECK(hsup != NULL, "LoadLibrary setupapi");
    if (!hsup) return;
    pSetupDiCreateDeviceInfoList_t pCre = (pSetupDiCreateDeviceInfoList_t)(void *)GetProcAddress(hsup, "SetupDiCreateDeviceInfoList");
    pSetupDiDestroyDeviceInfoList_t pDes = (pSetupDiDestroyDeviceInfoList_t)(void *)GetProcAddress(hsup, "SetupDiDestroyDeviceInfoList");
    pSetupDiCallClassInstaller_t pCall = (pSetupDiCallClassInstaller_t)(void *)GetProcAddress(hsup, "SetupDiCallClassInstaller");
    CHECK(pCre && pDes && pCall, "SetupDi exports present");
    if (!pCre || !pDes || !pCall) return;

    char self_path[MAX_PATH] = {0};
    DWORD plen = GetModuleFileNameA(NULL, self_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameA");
    if (!plen || plen >= MAX_PATH) return;

    static const GUID kCls = { 0x90d1c002, 0x1440, 0x4902, { 0x90, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 } };
    static const WCHAR kVal[] = L"{90D1C002-1440-4902-9002-AABBCCDDEE02}";
    HKEY hk = NULL;
    LONG rl = RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                              L"SYSTEM\\CurrentControlSet\\Control\\CoDeviceInstallers",
                              0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rl == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW CoDeviceInstallers rl=%ld", rl);
    if (rl != ERROR_SUCCESS || !hk) return;

    WCHAR msz[MAX_PATH * 4];
    int pos = 0;
    pos += swprintf(msz + pos, (int)(sizeof(msz) / sizeof(msz[0])) - pos, L"%S,%S", self_path, resolve_self_sym("H90CoInstA")) + 1;
    pos += swprintf(msz + pos, (int)(sizeof(msz) / sizeof(msz[0])) - pos, L"%S,%S", self_path, resolve_self_sym("H90CoInstB")) + 1;
    pos += swprintf(msz + pos, (int)(sizeof(msz) / sizeof(msz[0])) - pos, L"%S,%S", self_path, resolve_self_sym("H90CoInstC")) + 1;
    msz[pos++] = 0;
    RegSetValueExW(hk, kVal, 0, REG_MULTI_SZ, (const BYTE *)msz, (DWORD)(pos * sizeof(WCHAR)));

    HANDLE h = pCre(&kCls, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
    if (h != INVALID_HANDLE_VALUE) {
        /* Case A: CoInstA & CoInstB request post-processing, CoInstC throws SEH -> drain_loaded_cos unwinds both */
        g_co_a_pre = g_co_a_post = g_co_b_pre = g_co_b_post = g_co_c_pre = 0;
        g_co_b_throw_post = 0;
        g_co_c_throw_pre = 1;
        struct dlk02_call_ctx cc = { pCall, h };
        struct seh_ctx sc = {0};
        int caught = h90_seh_call(dlk02_invoke, &cc, &sc);
        CHECK(caught == 1 && sc.code == H90_SEH_CODE, "DLK-02 case A caught=%d code=0x%lx", caught, (unsigned long)sc.code);
        CHECK(g_co_a_pre == 1 && g_co_b_pre == 1 && g_co_c_pre == 1 && g_co_a_post == 0 && g_co_b_post == 0,
              "DLK-02 case A counts a=%ld/%ld b=%ld/%ld c=%ld",
              (long)g_co_a_pre, (long)g_co_a_post, (long)g_co_b_pre, (long)g_co_b_post, (long)g_co_c_pre);

        /* Case B: CoInstC succeeds, CoInstB throws during post-processing -> drain_loaded_cos cleans up B & A */
        g_co_a_pre = g_co_a_post = g_co_b_pre = g_co_b_post = g_co_c_pre = 0;
        g_co_b_throw_post = 1;
        g_co_c_throw_pre = 0;
        memset(&sc, 0, sizeof sc);
        caught = h90_seh_call(dlk02_invoke, &cc, &sc);
        CHECK(caught == 1 && sc.code == H90_SEH_CODE, "DLK-02 case B caught=%d code=0x%lx", caught, (unsigned long)sc.code);
        CHECK(g_co_a_pre == 1 && g_co_b_pre == 1 && g_co_b_post == 1 && g_co_a_post == 0,
              "DLK-02 case B counts a=%ld/%ld b=%ld/%ld",
              (long)g_co_a_pre, (long)g_co_a_post, (long)g_co_b_pre, (long)g_co_b_post);

        /* Case C: Normal run succeeds after repeated SEH unwinds */
        g_co_a_pre = g_co_a_post = g_co_b_pre = g_co_b_post = g_co_c_pre = 0;
        g_co_b_throw_post = 0;
        g_co_c_throw_pre = 0;
        BOOL ok = pCall(0x12 /* DIF_PROPERTYCHANGE */, h, NULL);
        CHECK(ok == TRUE && g_co_a_post == 1 && g_co_b_post == 1,
              "DLK-02 normal ok=%d a_post=%ld b_post=%ld", ok, (long)g_co_a_post, (long)g_co_b_post);

        CHECK(pDes(h) == TRUE, "SetupDiDestroyDeviceInfoList");
    }
    RegDeleteValueW(hk, kVal);
    RegCloseKey(hk);
}

/* ================================================================ 2. H90-DLK-03 (ole32_ext prop_vec_free_guard) */

typedef struct H90Pma H90Pma;
#ifdef _WIN64
#define PMA_CALL WINAPI
#else
#define PMA_CALL __attribute__((thiscall))
#endif
typedef struct {
    void *(PMA_CALL *Allocate)(H90Pma *, ULONG);
    void (PMA_CALL *Free)(H90Pma *, void *);
} H90PmaVtbl;
struct H90Pma {
    const H90PmaVtbl *vtbl;
    void *ptrs[16];
    int freed[16];
    int allocs;
    int frees;
    int dup_frees;
    int fail_on_alloc;    /* 0 = none; >0 = throw SEH; <0 = return NULL at -fail_on_alloc */
    unsigned free_throw_mask; /* bit k => throw SEH on (k+1)-th Free call */
};

static void *PMA_CALL h90_pma_alloc(H90Pma *This, ULONG cb)
{
    int idx = This->allocs++;
    if (This->fail_on_alloc > 0 && This->allocs == This->fail_on_alloc)
        RaiseException(H90_SEH_CODE, 0, 0, NULL);
    if (This->fail_on_alloc < 0 && This->allocs == -This->fail_on_alloc)
        return NULL;
    void *p = malloc(cb ? cb : 1);
    if (idx < 16) This->ptrs[idx] = p;
    return p;
}

static void PMA_CALL h90_pma_free(H90Pma *This, void *p)
{
    if (!p) return;
    int call_no = This->frees++;
    for (int i = 0; i < 16; i++) {
        if (This->ptrs[i] == p) {
            if (This->freed[i]) This->dup_frees++;
            This->freed[i]++;
            break;
        }
    }
    free(p);
    if (call_no < 16 && (This->free_throw_mask & (1u << call_no)))
        RaiseException(H90_SEH_CODE, 0, 0, NULL);
}

static const H90PmaVtbl g_h90_pma_vtbl = { h90_pma_alloc, h90_pma_free };

typedef BOOLEAN (WINAPI *pStgConvPropToVar_t)(const void *, USHORT, PROPVARIANT *, void *);
struct prop_call_ctx {
    pStgConvPropToVar_t fn;
    const void *prop;
    PROPVARIANT *pv;
    void *pma;
};
static void invoke_prop_conv(void *arg)
{
    struct prop_call_ctx *c = (struct prop_call_ctx *)arg;
    c->fn(c->prop, 1252, c->pv, c->pma);
}

static void test_h90_dlk03_prop_vec_guard(HMODULE ole32)
{
    g_stage = "H90-DLK-03";
    pStgConvPropToVar_t conv = (pStgConvPropToVar_t)(void *)GetProcAddress(ole32, "StgConvertPropertyToVariant");
    CHECK(conv != NULL, "StgConvertPropertyToVariant present");
    if (!conv) return;

    struct {
        DWORD dwType;
        DWORD count;
        DWORD l0; char s0[4];
        DWORD l1; char s1[4];
        DWORD l2; char s2[4];
        DWORD l3; char s3[4];
    } vec;
    vec.dwType = VT_VECTOR | VT_LPSTR;
    vec.count = 4;
    vec.l0 = 4; memcpy(vec.s0, "aa0", 4);
    vec.l1 = 4; memcpy(vec.s1, "bb1", 4);
    vec.l2 = 4; memcpy(vec.s2, "cc2", 4);
    vec.l3 = 4; memcpy(vec.s3, "dd3", 4);

    /* Case 1: OOM on elem 3 (alloc #5 returns NULL) -> direct prop_vec_free_guard;
     * Free #0 (s2) and Free #1 (s1) both raise SEH! Re-arming must still free s0 and outer array (total=4, 0 dups). */
    H90Pma pma1;
    memset(&pma1, 0, sizeof pma1);
    pma1.vtbl = &g_h90_pma_vtbl;
    pma1.fail_on_alloc = -5;
    pma1.free_throw_mask = (1u << 0) | (1u << 1);
    PROPVARIANT pv1;
    memset(&pv1, 0, sizeof pv1);
    struct prop_call_ctx pc1 = { conv, &vec, &pv1, &pma1 };
    struct seh_ctx sc1 = {0};
    int caught1 = h90_seh_call(invoke_prop_conv, &pc1, &sc1);
    CHECK(caught1 == 1 && sc1.code == H90_SEH_CODE, "DLK-03 case 1 caught=%d code=0x%lx", caught1, (unsigned long)sc1.code);
    CHECK(pma1.frees == 4 && pma1.dup_frees == 0 &&
          pma1.freed[0] == 1 && pma1.freed[1] == 1 && pma1.freed[2] == 1 && pma1.freed[3] == 1,
          "DLK-03 case 1 all 4 allocs freed once (frees=%d dups=%d [%d,%d,%d,%d])",
          pma1.frees, pma1.dup_frees, pma1.freed[0], pma1.freed[1], pma1.freed[2], pma1.freed[3]);

    /* Case 2: SEH on elem 3 (alloc #5 throws) -> UnwindUndo triggers prop_vec_free_guard;
     * Free #0 (s2), #1 (s1), AND #3 (outer array) all raise SEH! Zero double-free, all 4 freed once. */
    H90Pma pma2;
    memset(&pma2, 0, sizeof pma2);
    pma2.vtbl = &g_h90_pma_vtbl;
    pma2.fail_on_alloc = 5;
    pma2.free_throw_mask = (1u << 0) | (1u << 1) | (1u << 3);
    PROPVARIANT pv2;
    memset(&pv2, 0, sizeof pv2);
    struct prop_call_ctx pc2 = { conv, &vec, &pv2, &pma2 };
    struct seh_ctx sc2 = {0};
    int caught2 = h90_seh_call(invoke_prop_conv, &pc2, &sc2);
    CHECK(caught2 == 1 && sc2.code == H90_SEH_CODE, "DLK-03 case 2 caught=%d code=0x%lx", caught2, (unsigned long)sc2.code);
    CHECK(pma2.frees == 4 && pma2.dup_frees == 0 &&
          pma2.freed[0] == 1 && pma2.freed[1] == 1 && pma2.freed[2] == 1 && pma2.freed[3] == 1,
          "DLK-03 case 2 all 4 allocs freed once (frees=%d dups=%d [%d,%d,%d,%d])",
          pma2.frees, pma2.dup_frees, pma2.freed[0], pma2.freed[1], pma2.freed[2], pma2.freed[3]);
}

/* ================================================================ 3. H90-AV-07 (ole32_ext COM fault-safety) */

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} SimpleUnk;
static HRESULT WINAPI su_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((SimpleUnk *)s)->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SimpleUnk *)s)->refs); }
static ULONG WINAPI su_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SimpleUnk *)s)->refs); }
static IUnknownVtbl g_su_vtbl = { su_qi, su_addref, su_release };

typedef struct {
    IClassFactoryVtbl *lpVtbl;
    LONG refs;
    SimpleUnk *obj;
} SimpleCF;
static HRESULT WINAPI scf_qi(IClassFactory *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) {
        InterlockedIncrement(&((SimpleCF *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI scf_addref(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((SimpleCF *)s)->refs); }
static ULONG WINAPI scf_release(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((SimpleCF *)s)->refs); }
static HRESULT WINAPI scf_create(IClassFactory *s, IUnknown *outer, REFIID iid, void **out)
{
    (void)outer;
    return su_qi((IUnknown *)((SimpleCF *)s)->obj, iid, out);
}
static HRESULT WINAPI scf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IClassFactoryVtbl g_scf_vtbl = { scf_qi, scf_addref, scf_release, scf_create, scf_lock };

static const GUID MY_IID_IROTData = { 0xf29f6bc0, 0x5021, 0x11ce, { 0xaa, 0x15, 0x00, 0x00, 0x69, 0x01, 0x29, 0x3f } };

static void test_h90_av07_ole32_ext(HMODULE ole32)
{
    g_stage = "H90-AV-07-ole32";
    typedef HRESULT (WINAPI *pCreateClassMoniker_t)(const CLSID *, IMoniker **);
    typedef HRESULT (WINAPI *pCreateObjrefMoniker_t)(IUnknown *, IMoniker **);
    typedef HRESULT (WINAPI *pCreateDataCache_t)(IUnknown *, const CLSID *, REFIID, void **);
    typedef HRESULT (WINAPI *pOleCreateDefaultHandler_t)(const CLSID *, IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *pOleCreateEmbeddingHelper_t)(const CLSID *, IUnknown *, DWORD, IClassFactory *, REFIID, void **);

    pCreateClassMoniker_t pCCM = (pCreateClassMoniker_t)(void *)GetProcAddress(ole32, "CreateClassMoniker");
    pCreateObjrefMoniker_t pCOM = (pCreateObjrefMoniker_t)(void *)GetProcAddress(ole32, "CreateObjrefMoniker");
    pCreateDataCache_t pCDC = (pCreateDataCache_t)(void *)GetProcAddress(ole32, "CreateDataCache");
    pOleCreateDefaultHandler_t pODH = (pOleCreateDefaultHandler_t)(void *)GetProcAddress(ole32, "OleCreateDefaultHandler");
    pOleCreateEmbeddingHelper_t pOEH = (pOleCreateEmbeddingHelper_t)(void *)GetProcAddress(ole32, "OleCreateEmbeddingHelper");
    CHECK(pCCM && pCOM && pCDC && pODH, "ole32 moniker/cache/handler exports present");

    static const GUID kCls = { 0x12345678, 0x9abc, 0xdef0, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

    /* 1) ClassMoniker */
    if (pCCM) {
        IMoniker *cm = NULL;
        CHECK(pCCM(&kCls, &cm) == S_OK && cm != NULL, "CreateClassMoniker");
        if (cm) {
            DWORD dw = 0;
            CHECK(IMoniker_Hash(cm, NULL) == E_POINTER, "ClassMoniker::Hash(NULL)");
            CHECK(IMoniker_Hash(cm, (DWORD *)g_ro_page) == E_POINTER, "ClassMoniker::Hash(ro)");
            CHECK(IMoniker_Hash(cm, (DWORD *)g_na_page) == E_POINTER, "ClassMoniker::Hash(na)");
            CHECK(IMoniker_Hash(cm, &dw) == S_OK && dw == kCls.Data1, "ClassMoniker::Hash(ok)");

            CHECK(IMoniker_IsSystemMoniker(cm, NULL) == E_POINTER, "ClassMoniker::IsSystemMoniker(NULL)");
            CHECK(IMoniker_IsSystemMoniker(cm, (DWORD *)g_ro_page) == E_POINTER, "ClassMoniker::IsSystemMoniker(ro)");
            CHECK(IMoniker_IsSystemMoniker(cm, &dw) == S_OK && dw == 7u, "ClassMoniker::IsSystemMoniker(ok)");

            GUID g = {0};
            CHECK(IMoniker_GetClassID(cm, NULL) == E_POINTER, "ClassMoniker::GetClassID(NULL)");
            CHECK(IMoniker_GetClassID(cm, (GUID *)g_ro_page) == E_POINTER, "ClassMoniker::GetClassID(ro)");
            CHECK(IMoniker_GetClassID(cm, &g) == S_OK, "ClassMoniker::GetClassID(ok)");

            ULARGE_INTEGER sz = {{0}};
            CHECK(IMoniker_GetSizeMax(cm, NULL) == E_POINTER, "ClassMoniker::GetSizeMax(NULL)");
            CHECK(IMoniker_GetSizeMax(cm, (ULARGE_INTEGER *)g_ro_page) == E_POINTER, "ClassMoniker::GetSizeMax(ro)");
            CHECK(IMoniker_GetSizeMax(cm, &sz) == S_OK && sz.QuadPart >= 20, "ClassMoniker::GetSizeMax(ok)");

            LPOLESTR dn = NULL;
            CHECK(IMoniker_GetDisplayName(cm, NULL, NULL, NULL) == E_POINTER, "ClassMoniker::GetDisplayName(NULL)");
            CHECK(IMoniker_GetDisplayName(cm, NULL, NULL, (LPOLESTR *)g_ro_page) == E_POINTER, "ClassMoniker::GetDisplayName(ro)");
            CHECK(IMoniker_GetDisplayName(cm, NULL, NULL, &dn) == S_OK && dn != NULL, "ClassMoniker::GetDisplayName(ok)");
            if (dn) CoTaskMemFree(dn);

            /* IROTData::GetComparisonData sibling zero-clobber */
            IROTData *rd = NULL;
            if (IMoniker_QueryInterface(cm, &MY_IID_IROTData, (void **)&rd) == S_OK && rd) {
                BYTE cmp_buf[64];
                memset(cmp_buf, 0xA5, sizeof cmp_buf);
                ULONG got = 0xDEADBEEFu;
                CHECK(IROTData_GetComparisonData(rd, cmp_buf, sizeof cmp_buf, (ULONG *)g_ro_page) == E_POINTER &&
                      cmp_buf[0] == 0xA5, "ClassMoniker::GetComparisonData(ro got, no clobber data)");
                CHECK(IROTData_GetComparisonData(rd, g_ro_page, 64, &got) == E_POINTER &&
                      got == 0xDEADBEEFu, "ClassMoniker::GetComparisonData(ro data, no clobber got)");
                CHECK(IROTData_GetComparisonData(rd, cmp_buf, 8, &got) == E_OUTOFMEMORY && got == 32,
                      "ClassMoniker::GetComparisonData(short)");
                CHECK(IROTData_GetComparisonData(rd, cmp_buf, sizeof cmp_buf, &got) == S_OK && got == 32,
                      "ClassMoniker::GetComparisonData(ok)");
                IROTData_Release(rd);
            }
            IMoniker_Release(cm);
        }
    }

    /* 2) ObjrefMoniker */
    if (pCOM) {
        SimpleUnk su = { &g_su_vtbl, 1 };
        IMoniker *om = NULL;
        CHECK(pCOM((IUnknown *)&su, &om) == S_OK && om != NULL, "CreateObjrefMoniker");
        if (om) {
            GUID g = {0};
            DWORD dw = 0;
            CHECK(IMoniker_GetClassID(om, NULL) == E_POINTER, "ObjrefMoniker::GetClassID(NULL)");
            CHECK(IMoniker_GetClassID(om, (GUID *)g_ro_page) == E_POINTER, "ObjrefMoniker::GetClassID(ro)");
            CHECK(IMoniker_GetClassID(om, &g) == S_OK, "ObjrefMoniker::GetClassID(ok)");

            CHECK(IMoniker_Hash(om, NULL) == E_POINTER, "ObjrefMoniker::Hash(NULL)");
            CHECK(IMoniker_Hash(om, (DWORD *)g_ro_page) == E_POINTER, "ObjrefMoniker::Hash(ro)");
            CHECK(IMoniker_Hash(om, &dw) == S_OK, "ObjrefMoniker::Hash(ok)");

            CHECK(IMoniker_IsSystemMoniker(om, NULL) == E_POINTER, "ObjrefMoniker::IsSystemMoniker(NULL)");
            CHECK(IMoniker_IsSystemMoniker(om, (DWORD *)g_ro_page) == E_POINTER, "ObjrefMoniker::IsSystemMoniker(ro)");
            CHECK(IMoniker_IsSystemMoniker(om, &dw) == S_OK && dw == 8u, "ObjrefMoniker::IsSystemMoniker(ok)");
            IMoniker_Release(om);
        }
        CHECK(su.refs == 1, "ObjrefMoniker released target ref (refs=%ld)", (long)su.refs);
    }

    /* 3) OleCache (CreateDataCache) */
    if (pCDC) {
        IDataObject *pdo = NULL;
        CHECK(pCDC(NULL, &kCls, &IID_IDataObject, (void **)&pdo) == S_OK && pdo != NULL, "CreateDataCache");
        if (pdo) {
            FORMATETC fin = { CF_TEXT, (DVTARGETDEVICE *)(uintptr_t)0x1234, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            FORMATETC fout;
            memset(&fout, 0xCC, sizeof fout);
            CHECK(IDataObject_GetCanonicalFormatEtc(pdo, &fin, NULL) == E_POINTER, "OleCache::GetCanonicalFormatEtc(NULL out)");
            CHECK(IDataObject_GetCanonicalFormatEtc(pdo, &fin, (FORMATETC *)g_ro_page) == E_POINTER, "OleCache::GetCanonicalFormatEtc(ro out)");
            CHECK(IDataObject_GetCanonicalFormatEtc(pdo, (FORMATETC *)g_na_page, &fout) == E_POINTER &&
                  fout.cfFormat == 0xCCCC, "OleCache::GetCanonicalFormatEtc(na in, no clobber out)");
            CHECK(IDataObject_GetCanonicalFormatEtc(pdo, &fin, &fout) == DATA_S_SAMEFORMATETC &&
                  fout.cfFormat == CF_TEXT && fout.ptd == NULL, "OleCache::GetCanonicalFormatEtc(ok)");

            CHECK(IDataObject_QueryGetData(pdo, (FORMATETC *)g_na_page) == E_POINTER, "OleCache::QueryGetData(na)");

            IEnumFORMATETC *ef = NULL;
            CHECK(IDataObject_EnumFormatEtc(pdo, DATADIR_SET, (IEnumFORMATETC **)g_ro_page) == E_POINTER, "OleCache::EnumFormatEtc(ro set)");
            CHECK(IDataObject_EnumFormatEtc(pdo, DATADIR_GET, (IEnumFORMATETC **)g_ro_page) == E_POINTER, "OleCache::EnumFormatEtc(ro get)");
            CHECK(IDataObject_EnumFormatEtc(pdo, DATADIR_GET, &ef) == S_OK && ef != NULL, "OleCache::EnumFormatEtc(ok)");
            if (ef) IEnumFORMATETC_Release(ef);

            IPersistStorage *ps = NULL;
            if (IDataObject_QueryInterface(pdo, &IID_IPersistStorage, (void **)&ps) == S_OK && ps) {
                GUID g = {0};
                CHECK(IPersistStorage_GetClassID(ps, NULL) == E_POINTER, "OleCache::GetClassID(NULL)");
                CHECK(IPersistStorage_GetClassID(ps, (GUID *)g_ro_page) == E_POINTER, "OleCache::GetClassID(ro)");
                CHECK(IPersistStorage_GetClassID(ps, &g) == S_OK && IsEqualGUID(&g, &kCls), "OleCache::GetClassID(ok)");
                IPersistStorage_Release(ps);
            }
            IDataObject_Release(pdo);
        }
    }

    /* 4) OleDefaultHandler (OleCreateDefaultHandler + running via OleCreateEmbeddingHelper) */
    if (pODH) {
        IOleObject *oo = NULL;
        CHECK(pODH(&kCls, NULL, &IID_IOleObject, (void **)&oo) == S_OK && oo != NULL, "OleCreateDefaultHandler");
        if (oo) {
            GUID g = {0};
            CHECK(IOleObject_GetUserClassID(oo, NULL) == E_POINTER, "OleDefaultHandler::GetUserClassID(NULL)");
            CHECK(IOleObject_GetUserClassID(oo, (GUID *)g_ro_page) == E_POINTER, "OleDefaultHandler::GetUserClassID(ro)");
            CHECK(IOleObject_GetUserClassID(oo, &g) == S_OK && IsEqualGUID(&g, &kCls), "OleDefaultHandler::GetUserClassID(ok)");

            LPOLESTR ut = NULL;
            CHECK(IOleObject_GetUserType(oo, USERCLASSTYPE_FULL, NULL) == E_POINTER, "OleDefaultHandler::GetUserType(NULL)");
            CHECK(IOleObject_GetUserType(oo, USERCLASSTYPE_FULL, (LPOLESTR *)g_ro_page) == E_POINTER, "OleDefaultHandler::GetUserType(ro)");
            CHECK(IOleObject_GetUserType(oo, USERCLASSTYPE_FULL, &ut) == S_OK && ut != NULL, "OleDefaultHandler::GetUserType(ok)");
            if (ut) CoTaskMemFree(ut);

            SIZE sz = { 100, 200 };
            CHECK(IOleObject_SetExtent(oo, DVASPECT_CONTENT, (SIZEL *)g_na_page) == OLE_E_NOTRUNNING,
                  "OleDefaultHandler::SetExtent(not running)");
            CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, NULL) == E_POINTER, "OleDefaultHandler::GetExtent(NULL)");
            CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, (SIZEL *)g_ro_page) == E_POINTER, "OleDefaultHandler::GetExtent(ro)");
            CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, &sz) == OLE_E_BLANK && sz.cx == 0 && sz.cy == 0,
                  "OleDefaultHandler::GetExtent(blank)");

            IEnumSTATDATA *es = (IEnumSTATDATA *)(uintptr_t)0x1234;
            CHECK(IOleObject_EnumAdvise(oo, NULL) == E_POINTER, "OleDefaultHandler::EnumAdvise(NULL)");
            CHECK(IOleObject_EnumAdvise(oo, (IEnumSTATDATA **)g_ro_page) == E_POINTER, "OleDefaultHandler::EnumAdvise(ro)");
            CHECK(IOleObject_EnumAdvise(oo, &es) == S_OK && es == NULL, "OleDefaultHandler::EnumAdvise(ok)");

            IRunnableObject *ro = NULL;
            if (IOleObject_QueryInterface(oo, &IID_IRunnableObject, (void **)&ro) == S_OK && ro) {
                memset(&g, 0, sizeof g);
                CHECK(IRunnableObject_GetRunningClass(ro, NULL) == E_POINTER, "OleDefaultHandler::GetRunningClass(NULL)");
                CHECK(IRunnableObject_GetRunningClass(ro, (GUID *)g_ro_page) == E_POINTER, "OleDefaultHandler::GetRunningClass(ro)");
                CHECK(IRunnableObject_GetRunningClass(ro, &g) == S_OK && IsEqualGUID(&g, &kCls), "OleDefaultHandler::GetRunningClass(ok)");
                IRunnableObject_Release(ro);
            }
            IOleObject_Release(oo);
        }
    }

    if (pOEH) {
        SimpleUnk su = { &g_su_vtbl, 1 };
        SimpleCF scf = { &g_scf_vtbl, 1, &su };
        IOleObject *oo = NULL;
        HRESULT hr = pOEH(&kCls, NULL, 0, (IClassFactory *)&scf, &IID_IOleObject, (void **)&oo);
        CHECK(hr == S_OK && oo != NULL, "OleCreateEmbeddingHelper hr=0x%lx", (unsigned long)hr);
        if (oo) {
            IRunnableObject *ro = NULL;
            if (IOleObject_QueryInterface(oo, &IID_IRunnableObject, (void **)&ro) == S_OK && ro) {
                CHECK(IRunnableObject_Run(ro, NULL) == S_OK, "OleDefaultHandler::Run");
                CHECK(IOleObject_SetExtent(oo, DVASPECT_CONTENT, (SIZEL *)g_na_page) == E_POINTER,
                      "OleDefaultHandler::SetExtent(running, na)");
                SIZE in_sz = { 320, 240 }, out_sz = { 0, 0 };
                CHECK(IOleObject_SetExtent(oo, DVASPECT_CONTENT, &in_sz) == S_OK, "OleDefaultHandler::SetExtent(ok)");
                CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, (SIZEL *)g_ro_page) == E_POINTER,
                      "OleDefaultHandler::GetExtent(running, ro)");
                CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, &out_sz) == S_OK &&
                      out_sz.cx == 320 && out_sz.cy == 240, "OleDefaultHandler::GetExtent(running, ok)");
                IOleObject_Close(oo, OLECLOSE_NOSAVE);
                IRunnableObject_Release(ro);
            }
            IOleObject_Release(oo);
        }
    }
}

/* ================================================================ 4. H90-DLK-04 (shell32_pidl) */

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG releases;
    int throw_on_release;
} ThrowRelUnk;
static HRESULT WINAPI tru_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((ThrowRelUnk *)s)->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tru_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((ThrowRelUnk *)s)->refs); }
static ULONG WINAPI tru_release(IUnknown *s)
{
    ThrowRelUnk *t = (ThrowRelUnk *)s;
    InterlockedIncrement(&t->releases);
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (t->throw_on_release) RaiseException(H90_SEH_CODE, 0, 0, NULL);
    return r;
}
static IUnknownVtbl g_tru_vtbl = { tru_qi, tru_addref, tru_release };

typedef struct {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    ThrowRelUnk *rel_unk;
    WCHAR path1[MAX_PATH];
    WCHAR path2[MAX_PATH];
} HdropDataObj;

static HRESULT WINAPI hdo_qi(IDataObject *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) {
        InterlockedIncrement(&((HdropDataObj *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hdo_addref(IDataObject *s) { return (ULONG)InterlockedIncrement(&((HdropDataObj *)s)->refs); }
static ULONG WINAPI hdo_release(IDataObject *s) { return (ULONG)InterlockedDecrement(&((HdropDataObj *)s)->refs); }
static HRESULT WINAPI hdo_getdata(IDataObject *s, FORMATETC *fmt, STGMEDIUM *med)
{
    HdropDataObj *d = (HdropDataObj *)s;
    if (!fmt || !med || fmt->cfFormat != CF_HDROP) return DV_E_FORMATETC;
    size_t l1 = wcslen(d->path1) + 1;
    size_t l2 = wcslen(d->path2) + 1;
    size_t sz = sizeof(DROPFILES) + (l1 + l2 + 1) * sizeof(WCHAR);
    HGLOBAL hg = GlobalAlloc(GHND, sz);
    if (!hg) return E_OUTOFMEMORY;
    BYTE *p = (BYTE *)GlobalLock(hg);
    DROPFILES *df = (DROPFILES *)p;
    df->pFiles = sizeof(DROPFILES);
    df->fWide = TRUE;
    WCHAR *w = (WCHAR *)(p + sizeof(DROPFILES));
    memcpy(w, d->path1, l1 * sizeof(WCHAR));
    memcpy(w + l1, d->path2, l2 * sizeof(WCHAR));
    w[l1 + l2] = 0;
    GlobalUnlock(hg);
    med->tymed = TYMED_HGLOBAL;
    med->hGlobal = hg;
    med->pUnkForRelease = (IUnknown *)d->rel_unk;
    if (d->rel_unk) InterlockedIncrement(&d->rel_unk->refs);
    return S_OK;
}
static HRESULT WINAPI hdo_getdatahere(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI hdo_querygetdata(IDataObject *s, FORMATETC *f) { (void)s; return (f && f->cfFormat == CF_HDROP) ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI hdo_getcanon(IDataObject *s, FORMATETC *i, FORMATETC *o) { (void)s; (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI hdo_setdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI hdo_enumfmt(IDataObject *s, DWORD d, IEnumFORMATETC **o) { (void)s; (void)d; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI hdo_dadvise(IDataObject *s, FORMATETC *f, DWORD a, IAdviseSink *k, DWORD *c) { (void)s; (void)f; (void)a; (void)k; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI hdo_dunadvise(IDataObject *s, DWORD c) { (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI hdo_enumdadvise(IDataObject *s, IEnumSTATDATA **o) { (void)s; (void)o; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl g_hdo_vtbl = {
    hdo_qi, hdo_addref, hdo_release, hdo_getdata, hdo_getdatahere,
    hdo_querygetdata, hdo_getcanon, hdo_setdata, hdo_enumfmt,
    hdo_dadvise, hdo_dunadvise, hdo_enumdadvise
};

typedef HRESULT (WINAPI *pSHCreateShellItemArrayFromDataObject_t)(IDataObject *, REFIID, void **);
typedef HRESULT (WINAPI *pSHGetItemFromDataObject_t)(IDataObject *, DWORD, REFIID, void **);
static const GUID MY_IID_IShellItemArray = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b } };
static const GUID MY_IID_IShellItem      = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };

struct sh_call_ctx {
    pSHCreateShellItemArrayFromDataObject_t fn_arr;
    pSHGetItemFromDataObject_t fn_item;
    IDataObject *pdo;
    int which;
    void *out;
};
static void invoke_sh_do(void *arg)
{
    struct sh_call_ctx *c = (struct sh_call_ctx *)arg;
    if (c->which == 0)
        c->fn_arr(c->pdo, &MY_IID_IShellItemArray, &c->out);
    else
        c->fn_item(c->pdo, 0, &MY_IID_IShellItem, &c->out);
}

static void test_h90_dlk04_shell32_pidl(void)
{
    g_stage = "H90-DLK-04";
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary shell32");
    if (!sh32) return;
    pSHCreateShellItemArrayFromDataObject_t pArr =
        (pSHCreateShellItemArrayFromDataObject_t)(void *)GetProcAddress(sh32, "SHCreateShellItemArrayFromDataObject");
    pSHGetItemFromDataObject_t pItem =
        (pSHGetItemFromDataObject_t)(void *)GetProcAddress(sh32, "SHGetItemFromDataObject");
    CHECK(pArr && pItem, "shell32 DataObject exports present");
    if (!pArr || !pItem) return;

    ThrowRelUnk tru = { &g_tru_vtbl, 1, 0, 1 };
    HdropDataObj hdo;
    memset(&hdo, 0, sizeof hdo);
    hdo.lpVtbl = &g_hdo_vtbl;
    hdo.refs = 1;
    hdo.rel_unk = &tru;
    /* Long paths (> SSO) so wstr path allocates heap memory before ReleaseStgMedium */
    wcscpy(hdo.path1, L"C:\\Windows\\System32\\kernel32.dll");
    wcscpy(hdo.path2, L"C:\\Windows\\System32\\ntdll.dll");

    for (int iter = 0; iter < 4; iter++) {
        struct sh_call_ctx sc = { pArr, pItem, (IDataObject *)&hdo, iter & 1, NULL };
        struct seh_ctx ctx = {0};
        int caught = h90_seh_call(invoke_sh_do, &sc, &ctx);
        CHECK(caught == 1 && ctx.code == H90_SEH_CODE && sc.out == NULL,
              "DLK-04 iter=%d caught=%d code=0x%lx out=%p", iter, caught, (unsigned long)ctx.code, sc.out);
    }
    CHECK(tru.releases == 4 && tru.refs == 1,
          "DLK-04 ReleaseStgMedium called 4 times (rel=%ld refs=%ld)", (long)tru.releases, (long)tru.refs);

    /* Normal (non-throwing) calls succeed */
    tru.throw_on_release = 0;
    void *arr = NULL, *item = NULL;
    CHECK(pArr((IDataObject *)&hdo, &MY_IID_IShellItemArray, &arr) == S_OK && arr != NULL,
          "DLK-04 normal SHCreateShellItemArrayFromDataObject");
    if (arr) IUnknown_Release((IUnknown *)arr);
    CHECK(pItem((IDataObject *)&hdo, 0, &MY_IID_IShellItem, &item) == S_OK && item != NULL,
          "DLK-04 normal SHGetItemFromDataObject");
    if (item) IUnknown_Release((IUnknown *)item);
    /* DOGIF_ONLY_IF_ONE (0x0008) with 2 items must fail cleanly without leaking items */
    item = NULL;
    CHECK(pItem((IDataObject *)&hdo, 0x0008u, &MY_IID_IShellItem, &item) == E_FAIL && item == NULL,
          "DLK-04 DOGIF_ONLY_IF_ONE fails cleanly");
}

/* ================================================================ 5. H90-AV-07 (upnp UpnpVariantEnum) */

static const GUID MY_CLSID_UPnPDeviceFinder = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02 } };
static const GUID MY_IID_IUPnPDeviceFinder  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10 } };

static void test_h90_av07_upnp(void)
{
    g_stage = "H90-AV-07-upnp";
    void *finder = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUPnPDeviceFinder, &finder);
    CHECK(hr == S_OK && finder != NULL, "CoCreateInstance(UPnPDeviceFinder) hr=0x%lx", (unsigned long)hr);
    if (!finder) return;

    void **fvt = *(void ***)finder;
    typedef HRESULT (WINAPI *find_by_type_fn)(void *, BSTR, DWORD, void **);
    find_by_type_fn pFindByType = (find_by_type_fn)fvt[7];
    BSTR uri = SysAllocString(L"urn:titania-test:h90-no-device:1");
    void *devs = NULL;
    hr = pFindByType(finder, uri, 0, &devs);
    SysFreeString(uri);
    CHECK(hr == S_OK && devs != NULL, "FindByType collection hr=0x%lx", (unsigned long)hr);
    if (devs) {
        void **dvt = *(void ***)devs;
        typedef HRESULT (WINAPI *get_enum_fn)(void *, IUnknown **);
        IUnknown *unk = NULL;
        hr = ((get_enum_fn)dvt[8])(devs, &unk);
        CHECK(hr == S_OK && unk != NULL, "get__NewEnum hr=0x%lx", (unsigned long)hr);
        if (unk) {
            IEnumVARIANT *ev = NULL;
            hr = IUnknown_QueryInterface(unk, &IID_IEnumVARIANT, (void **)&ev);
            CHECK(hr == S_OK && ev != NULL, "QI IEnumVARIANT hr=0x%lx", (unsigned long)hr);
            if (ev) {
                VARIANT v;
                memset(&v, 0x5A, sizeof v);
                ULONG fetched = 0x12345678u;

                /* Missing celt > 1 && !fetched check */
                CHECK(IEnumVARIANT_Next(ev, 2, &v, NULL) == E_INVALIDARG, "UpnpVariantEnum::Next(celt=2, NULL fetched)");
                /* celt == 0 && !fetched is S_OK */
                CHECK(IEnumVARIANT_Next(ev, 0, NULL, NULL) == S_OK, "UpnpVariantEnum::Next(0, NULL, NULL)");
                /* Unwritable fetched must fail with E_POINTER and not clobber rgVar */
                CHECK(IEnumVARIANT_Next(ev, 1, &v, (ULONG *)g_ro_page) == E_POINTER && v.vt == 0x5A5A,
                      "UpnpVariantEnum::Next(ro fetched, no clobber rgVar)");
                CHECK(IEnumVARIANT_Next(ev, 1, &v, (ULONG *)g_na_page) == E_POINTER,
                      "UpnpVariantEnum::Next(na fetched)");
                /* Unwritable rgVar clears fetched=0 and returns E_POINTER */
                fetched = 77;
                CHECK(IEnumVARIANT_Next(ev, 1, (VARIANT *)g_ro_page, &fetched) == E_POINTER && fetched == 0,
                      "UpnpVariantEnum::Next(ro rgVar)");
                /* Clone fault-safety */
                CHECK(IEnumVARIANT_Clone(ev, NULL) == E_POINTER, "UpnpVariantEnum::Clone(NULL)");
                CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_ro_page) == E_POINTER, "UpnpVariantEnum::Clone(ro)");
                CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)g_na_page) == E_POINTER, "UpnpVariantEnum::Clone(na)");
                IEnumVARIANT *cl = NULL;
                CHECK(IEnumVARIANT_Clone(ev, &cl) == S_OK && cl != NULL, "UpnpVariantEnum::Clone(ok)");
                if (cl) IEnumVARIANT_Release(cl);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(unk);
        }
        ((ULONG (WINAPI *)(void *))dvt[2])(devs);
    }
    IUnknown_Release((IUnknown *)finder);
}

/* ================================================================ 6. x64 XMM6-15 preservation */

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static __attribute__((noinline)) void xmm_save_and_load(xmm128_t saved[10], const xmm128_t want[10])
{
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\tmovdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\tmovdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\tmovdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\tmovdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\tmovdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\tmovdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\tmovdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\tmovdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\tmovdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\tmovdqu 0x90(%1), %%xmm15\n\t"
        :: "r"(saved), "r"(want) : "memory");
}
static __attribute__((noinline)) void xmm_check_and_restore(xmm128_t got[10], const xmm128_t saved[10])
{
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\tmovdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\tmovdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\tmovdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\tmovdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\tmovdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\tmovdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\tmovdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\tmovdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\tmovdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\tmovdqu 0x90(%1), %%xmm15\n\t"
        :: "r"(got), "r"(saved) : "memory");
}
static void test_xmm6_15_preservation(HMODULE ole32)
{
    g_stage = "XMM6-15";
    typedef HRESULT (WINAPI *pCreateClassMoniker_t)(const CLSID *, IMoniker **);
    typedef HRESULT (WINAPI *pCreateDataCache_t)(IUnknown *, const CLSID *, REFIID, void **);
    typedef HRESULT (WINAPI *pOleCreateDefaultHandler_t)(const CLSID *, IUnknown *, REFIID, void **);
    pCreateClassMoniker_t pCCM = (pCreateClassMoniker_t)(void *)GetProcAddress(ole32, "CreateClassMoniker");
    pCreateDataCache_t pCDC = (pCreateDataCache_t)(void *)GetProcAddress(ole32, "CreateDataCache");
    pOleCreateDefaultHandler_t pODH = (pOleCreateDefaultHandler_t)(void *)GetProcAddress(ole32, "OleCreateDefaultHandler");
    static const GUID kCls = { 0xabcdef01, 0x1122, 0x3344, { 1,2,3,4,5,6,7,8 } };

    IMoniker *cm = NULL;
    IDataObject *pdo = NULL;
    IOleObject *oo = NULL;
    if (pCCM) pCCM(&kCls, &cm);
    if (pCDC) pCDC(NULL, &kCls, &IID_IDataObject, (void **)&pdo);
    if (pODH) pODH(&kCls, NULL, &IID_IOleObject, (void **)&oo);

    xmm128_t saved[10], want[10], got[10];
    for (int i = 0; i < 10; i++) {
        want[i].lo = 0x9000000000001440ULL ^ ((uint64_t)(i + 6) << 40);
        want[i].hi = 0xCAFEBABE00000000ULL | (uint64_t)(i + 6);
    }
    DWORD dw = 0;
    GUID g = {0};
    FORMATETC fin = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL }, fout = {0};
    LPOLESTR dn = NULL;
    SIZE sz = {0};

    xmm_save_and_load(saved, want);
    if (cm) {
        IMoniker_Hash(cm, &dw);
        IMoniker_IsSystemMoniker(cm, &dw);
        IMoniker_GetClassID(cm, &g);
        IMoniker_GetDisplayName(cm, NULL, NULL, &dn);
    }
    if (pdo) IDataObject_GetCanonicalFormatEtc(pdo, &fin, &fout);
    if (oo) {
        IOleObject_GetUserClassID(oo, &g);
        IOleObject_GetExtent(oo, DVASPECT_CONTENT, &sz);
    }
    xmm_check_and_restore(got, saved);

    CHECK(memcmp(want, got, sizeof want) == 0, "x64 XMM6-15 preserved across touched COM calls");
    if (dn) CoTaskMemFree(dn);
    if (cm) IMoniker_Release(cm);
    if (pdo) IDataObject_Release(pdo);
    if (oo) IOleObject_Release(oo);
}
#endif

int main(void)
{
    CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc ro/na pages");
    if (g_ro_page) {
        DWORD oldp = 0;
        memset(g_ro_page, 0x11, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "LoadLibrary ole32");

    test_h90_dlk02_devenum();
    if (ole32) {
        test_h90_dlk03_prop_vec_guard(ole32);
        test_h90_av07_ole32_ext(ole32);
    }
    test_h90_dlk04_shell32_pidl();
    test_h90_av07_upnp();
#ifdef __x86_64__
    if (ole32) test_xmm6_15_preservation(ole32);
#endif

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H90_P1_DLK1_1440 FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H90_P1_DLK1_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
