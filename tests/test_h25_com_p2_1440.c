/*
 * Regression tests for Bug Hunt 25 COM / Shell / 2D / Cabinet / Caps fixes (w1440-h25-com-p2):
 *   1. P1-5: MtxHolderImpl bad-vtable driver rejection & SEH-throwing AddRef safety
 *   2. P2-2a: ShellExecuteExA zeroes hProcess before ShellExecuteHooks return S_OK
 *   3. P2-2b: DWrite BitmapRenderTarget::SetCurrentTransform probes transform pointer
 *   4. P2-3: FDICopy / tt_cab::extract SEH unwind from notify callback closes open handles cleanly
 *   5. P2-4a: p123_com_classes dispatch_get_ids >256 names and >1024-WCHAR names
 *   6. P2-4b: richedit TOM IDispatch & ITypeInfo GetIDsOfNames >256 names
 *   7. P2-4c: adsldpc LdapCreatePageControl / LdapParsePageControl >1 MiB cookie round-trip
 *   8. P2-4d: feclient EfsClientWriteFileWithHeaderRaw >4 MiB header streaming write
 *   9. P1-7: SpMMAudioObj timer thread (tt_cond_wait_look) clean start/stop/release
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shellapi.h>
#include <richedit.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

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

static void *g_noaccess = NULL;

/* ============================================================================
 * 1. P1-5: MtxHolderImpl bad-vtable driver & SEH-throwing AddRef
 * ============================================================================ */
typedef struct IDispenserManagerT IDispenserManagerT;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispenserManagerT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispenserManagerT *);
    ULONG   (WINAPI *Release)(IDispenserManagerT *);
    HRESULT (WINAPI *RegisterDispenser)(IDispenserManagerT *, IUnknown *, LPCWSTR, IUnknown **);
} IDispenserManagerTVtbl;
struct IDispenserManagerT { const IDispenserManagerTVtbl *lpVtbl; };

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG addrefs;
    LONG releases;
    int throw_on_addref;
} MockDriver;

static HRESULT WINAPI mock_drv_qi(IUnknown *u, REFIID riid, void **out)
{
    (void)u; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_drv_addref(IUnknown *u)
{
    MockDriver *d = (MockDriver *)u;
    InterlockedIncrement(&d->addrefs);
    if (d->throw_on_addref)
        RaiseException(0xE0001440u, 0, 0, NULL);
    return (ULONG)d->addrefs;
}
static ULONG WINAPI mock_drv_release(IUnknown *u)
{
    MockDriver *d = (MockDriver *)u;
    InterlockedIncrement(&d->releases);
    return 1;
}
static const IUnknownVtbl kMockDrvVtbl = { mock_drv_qi, mock_drv_addref, mock_drv_release };

struct mtx_seh_ctx {
    IDispenserManagerT *dm;
    IUnknown *drv;
    IUnknown *holder;
    HRESULT hr;
};
static void call_register_dispenser(void *p)
{
    struct mtx_seh_ctx *c = (struct mtx_seh_ctx *)p;
    c->hr = c->dm->lpVtbl->RegisterDispenser(c->dm, c->drv, L"test", &c->holder);
}

static void test_p1_5_mtx_holder(void)
{
    HMODULE hm = LoadLibraryA("mtxdm.dll");
    CHECK(hm != NULL, "load mtxdm.dll");
    if (!hm) return;
    typedef HRESULT (__cdecl *fn_gdm)(void **);
    fn_gdm gdm = (fn_gdm)(void *)GetProcAddress(hm, "GetDispenserManager");
    CHECK(gdm != NULL, "GetDispenserManager export");
    if (!gdm) return;

    IDispenserManagerT *dm = NULL;
    HRESULT hr = gdm((void **)&dm);
    CHECK(hr == S_OK && dm != NULL, "GetDispenserManager hr=%#lx", (unsigned long)hr);
    if (!dm) return;

    /* Bad vtable (unmapped) must fail cleanly without crashing */
    void *bad_obj[1] = { g_noaccess };
    IUnknown *holder = (IUnknown *)(uintptr_t)0x1234;
    hr = dm->lpVtbl->RegisterDispenser(dm, (IUnknown *)bad_obj, L"bad", &holder);
    CHECK(hr == E_INVALIDARG && holder == NULL, "bad driver hr=%#lx holder=%p", (unsigned long)hr, (void *)holder);

    /* SEH-throwing AddRef must unwind cleanly without leaking MtxHolderImpl */
    MockDriver throw_drv = { &kMockDrvVtbl, 0, 0, 1 };
    struct mtx_seh_ctx ctx = { dm, (IUnknown *)&throw_drv, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_register_dispenser, &ctx, &sn);
    CHECK(caught == 1 && sn.code == 0xE0001440u, "throw driver SEH caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(throw_drv.addrefs == 1 && ctx.holder == NULL, "throw driver addrefs=%ld holder=%p", throw_drv.addrefs, (void *)ctx.holder);

    /* Valid driver retains on RegisterDispenser and releases on holder->Release */
    MockDriver ok_drv = { &kMockDrvVtbl, 0, 0, 0 };
    holder = NULL;
    hr = dm->lpVtbl->RegisterDispenser(dm, (IUnknown *)&ok_drv, L"ok", &holder);
    CHECK(hr == S_OK && holder != NULL && ok_drv.addrefs == 1, "valid driver hr=%#lx addrefs=%ld", (unsigned long)hr, ok_drv.addrefs);
    if (holder) {
        IUnknown_Release(holder);
        CHECK(ok_drv.releases == 1, "holder release dropped driver releases=%ld", ok_drv.releases);
    }
    dm->lpVtbl->Release(dm);
}

/* ============================================================================
 * 2. P2-2a: ShellExecuteExA zeroes hProcess before ShellExecuteHooks
 * ============================================================================ */
static const GUID kCLSID_TestSeHook = { 0x6A144025, 0x2525, 0x4440, { 0x91,0x25,0x48,0x32,0x35,0x00,0x14,0x40 } };
static const GUID kIID_IShellExecuteHookA = { 0x000214F5, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactoryT = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Execute)(void *, SHELLEXECUTEINFOA *);
} TestSeHookVtbl;

typedef struct {
    const TestSeHookVtbl *lpVtbl;
    LONG calls;
    HRESULT ret_hr;
} TestSeHook;

static TestSeHook g_se_hook;

static HRESULT WINAPI se_hook_qi(void *p, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IShellExecuteHookA)) {
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI se_hook_addref(void *p) { (void)p; return 2; }
static ULONG WINAPI se_hook_release(void *p) { (void)p; return 1; }
static HRESULT WINAPI se_hook_exec(void *p, SHELLEXECUTEINFOA *sei)
{
    TestSeHook *h = (TestSeHook *)p;
    InterlockedIncrement(&h->calls);
    /* Must already be zeroed BEFORE hook runs */
    if (sei->hProcess != NULL) return E_UNEXPECTED;
    return h->ret_hr;
}
static const TestSeHookVtbl kSeHookVtbl = { se_hook_qi, se_hook_addref, se_hook_release, se_hook_exec };

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
} TestSeFactory;

static HRESULT WINAPI se_cf_qi(IClassFactory *cf, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IClassFactoryT)) {
        *out = cf;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI se_cf_addref(IClassFactory *cf) { (void)cf; return 2; }
static ULONG WINAPI se_cf_release(IClassFactory *cf) { (void)cf; return 1; }
static HRESULT WINAPI se_cf_create(IClassFactory *cf, IUnknown *outer, REFIID riid, void **out)
{
    (void)cf;
    if (outer) return CLASS_E_NOAGGREGATION;
    return se_hook_qi(&g_se_hook, riid, out);
}
static HRESULT WINAPI se_cf_lock(IClassFactory *cf, BOOL f) { (void)cf; (void)f; return S_OK; }
static const IClassFactoryVtbl kSeCfVtbl = { se_cf_qi, se_cf_addref, se_cf_release, se_cf_create, se_cf_lock };
static TestSeFactory g_se_cf = { &kSeCfVtbl };

static void test_p2_2a_shellexecuteexa_hprocess(void)
{
    g_se_hook.lpVtbl = &kSeHookVtbl;
    g_se_hook.calls = 0;
    g_se_hook.ret_hr = S_OK;

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_TestSeHook, (IUnknown *)&g_se_cf,
                                       CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=%#lx", (unsigned long)hr);
    if (hr != S_OK) return;

    HKEY hk = NULL;
    const WCHAR *sub = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellExecuteHooks";
    const WCHAR *clsid_str = L"{6A144025-2525-4440-9125-483235001440}";
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW ShellExecuteHooks rc=%ld", rc);
    if (rc == ERROR_SUCCESS && hk) {
        RegSetValueExW(hk, clsid_str, 0, REG_SZ, (const BYTE *)L"", sizeof(WCHAR));

        SHELLEXECUTEINFOA sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.lpFile = "C:\\does_not_matter.txt";
        sei.hProcess = (HANDLE)(uintptr_t)0xDEADBEEFu;
        BOOL ok = ShellExecuteExA(&sei);
        CHECK(ok == TRUE && g_se_hook.calls == 1 && sei.hProcess == NULL,
              "ShellExecuteExA hook ok=%d calls=%ld hProcess=%p", ok, g_se_hook.calls, sei.hProcess);

        g_se_hook.ret_hr = E_ACCESSDENIED;
        sei.hProcess = (HANDLE)(uintptr_t)0xCAFEBABEu;
        ok = ShellExecuteExA(&sei);
        CHECK(ok == FALSE && g_se_hook.calls == 2 && sei.hProcess == NULL,
              "ShellExecuteExA hook fail ok=%d calls=%ld hProcess=%p", ok, g_se_hook.calls, sei.hProcess);

        RegDeleteValueW(hk, clsid_str);
        RegCloseKey(hk);
    }
    CoRevokeClassObject(cookie);
}

/* ============================================================================
 * 3. P2-2b: DWrite BitmapRenderTarget::SetCurrentTransform probe
 * ============================================================================ */
typedef struct { float m11, m12, m21, m22, dx, dy; } DWriteMatrixT;

static const GUID kIID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48 } };

static void test_p2_2b_dwrite_transform_probe(void)
{
    HMODULE hd = LoadLibraryA("dwrite.dll");
    CHECK(hd != NULL, "load dwrite.dll");
    if (!hd) return;
    typedef HRESULT (WINAPI *fn_dwcf)(UINT, REFIID, IUnknown **);
    fn_dwcf pCreate = (fn_dwcf)(void *)GetProcAddress(hd, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) return;

    IUnknown *fac = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &kIID_IDWriteFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* IDWriteFactory::GetGdiInterop = slot 17 */
    typedef HRESULT (WINAPI *fn_ggi)(void *, IUnknown **);
    IUnknown *gdi = NULL;
    void **fvt = *(void ***)fac;
    hr = ((fn_ggi)fvt[17])(fac, &gdi);
    CHECK(hr == S_OK && gdi != NULL, "GetGdiInterop hr=%#lx", (unsigned long)hr);
    if (gdi) {
        /* IDWriteGdiInterop::CreateBitmapRenderTarget = slot 7 */
        typedef HRESULT (WINAPI *fn_cbrt)(void *, HDC, UINT32, UINT32, IUnknown **);
        IUnknown *brt = NULL;
        void **gvt = *(void ***)gdi;
        hr = ((fn_cbrt)gvt[7])(gdi, NULL, 16, 16, &brt);
        CHECK(hr == S_OK && brt != NULL, "CreateBitmapRenderTarget hr=%#lx", (unsigned long)hr);
        if (brt) {
            /* IDWriteBitmapRenderTarget: GetCurrentTransform = slot 7, SetCurrentTransform = slot 8 */
            typedef HRESULT (WINAPI *fn_gct)(void *, DWriteMatrixT *);
            typedef HRESULT (WINAPI *fn_sct)(void *, const DWriteMatrixT *);
            void **bvt = *(void ***)brt;
            hr = ((fn_sct)bvt[8])(brt, (const DWriteMatrixT *)g_noaccess);
            CHECK(hr == E_INVALIDARG, "SetCurrentTransform(noaccess) hr=%#lx", (unsigned long)hr);

            DWriteMatrixT m = { 2.0f, 0.0f, 0.0f, 3.0f, 4.0f, 5.0f }, out = { 0 };
            hr = ((fn_sct)bvt[8])(brt, &m);
            CHECK(hr == S_OK, "SetCurrentTransform(valid) hr=%#lx", (unsigned long)hr);
            hr = ((fn_sct)bvt[8])(brt, NULL);
            CHECK(hr == S_OK, "SetCurrentTransform(NULL) hr=%#lx", (unsigned long)hr);
            hr = ((fn_gct)bvt[7])(brt, &out);
            CHECK(hr == S_OK && out.m11 == 1.0f && out.m22 == 1.0f && out.dx == 0.0f,
                  "GetCurrentTransform after NULL hr=%#lx m11=%f", (unsigned long)hr, out.m11);
            IUnknown_Release(brt);
        }
        IUnknown_Release(gdi);
    }
    IUnknown_Release(fac);
}

/* ============================================================================
 * 4. P2-3: FDICopy / tt_cab::extract SEH unwind from notify callback
 * ============================================================================ */
typedef struct { int oper, type; BOOL error; } ERF_T;
typedef struct {
    LONG cb;
    char *psz1, *psz2, *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
} FDINOTIF_T;

/* Minimal valid stored CAB containing 1 file "a.txt" with payload "hello" (5 bytes). */
static unsigned char g_mem_cab[256];
static size_t g_mem_cab_len = 0;

static void build_tiny_cab(void)
{
    memset(g_mem_cab, 0, sizeof(g_mem_cab));
    /* CFHEADER (36 bytes) + CFFOLDER (8 bytes) + CFFILE (16 + 6 = 22 bytes) + CFDATA (8 + 5 = 13 bytes) = 79 bytes */
    const unsigned char payload[5] = { 'h', 'e', 'l', 'l', 'o' };
    const char *fname = "a.txt";
    size_t off_folder = 36;
    size_t off_files  = 44;
    size_t off_data   = 44 + 16 + 6; /* 66 */
    size_t total      = off_data + 8 + 5; /* 79 */
    g_mem_cab_len = total;

    /* CFHEADER */
    memcpy(g_mem_cab, "MSCF", 4);
    *(uint32_t *)(g_mem_cab + 8)  = (uint32_t)total;     /* cbCabinet */
    *(uint32_t *)(g_mem_cab + 16) = (uint32_t)off_files; /* coffFiles */
    g_mem_cab[24] = 3; g_mem_cab[25] = 1;                /* version 1.3 */
    *(uint16_t *)(g_mem_cab + 26) = 1;                   /* cFolders */
    *(uint16_t *)(g_mem_cab + 28) = 1;                   /* cFiles */

    /* CFFOLDER */
    *(uint32_t *)(g_mem_cab + off_folder + 0) = (uint32_t)off_data; /* coffCabStart */
    *(uint16_t *)(g_mem_cab + off_folder + 4) = 1;                  /* cCFData */
    *(uint16_t *)(g_mem_cab + off_folder + 6) = 0;                  /* tcompTYPE_NONE */

    /* CFFILE */
    *(uint32_t *)(g_mem_cab + off_files + 0)  = 5;       /* cbFile */
    *(uint32_t *)(g_mem_cab + off_files + 4)  = 0;       /* uoffFolderStart */
    *(uint16_t *)(g_mem_cab + off_files + 8)  = 0;       /* iFolder */
    memcpy(g_mem_cab + off_files + 16, fname, 6);

    /* CFDATA */
    *(uint16_t *)(g_mem_cab + off_data + 4) = 5;         /* cbData */
    *(uint16_t *)(g_mem_cab + off_data + 6) = 5;         /* cbUncomp */
    memcpy(g_mem_cab + off_data + 8, payload, 5);
}

static size_t g_cab_pos = 0;
static LONG g_cab_open_handles = 0;
static LONG g_target_open_handles = 0;
static int g_fdi_throw_mode = 0;
static char g_fdi_extracted[16];
static size_t g_fdi_extracted_len = 0;

static void *__cdecl fdi_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl fdi_free(void *p) { free(p); }
static INT_PTR __cdecl fdi_open(char *name, int oflag, int pmode)
{
    (void)name; (void)oflag; (void)pmode;
    g_cab_pos = 0;
    InterlockedIncrement(&g_cab_open_handles);
    return (INT_PTR)101;
}
static UINT __cdecl fdi_read(INT_PTR hf, void *pv, UINT cb)
{
    if (hf != 101) return (UINT)-1;
    if (g_cab_pos >= g_mem_cab_len) return 0;
    size_t rem = g_mem_cab_len - g_cab_pos;
    if (cb > rem) cb = (UINT)rem;
    memcpy(pv, g_mem_cab + g_cab_pos, cb);
    g_cab_pos += cb;
    return cb;
}
static UINT __cdecl fdi_write(INT_PTR hf, void *pv, UINT cb)
{
    if (hf != 202) return (UINT)-1;
    if (g_fdi_throw_mode == 2) RaiseException(0xE0001442u, 0, 0, NULL);
    if (g_fdi_extracted_len + cb <= sizeof(g_fdi_extracted)) {
        memcpy(g_fdi_extracted + g_fdi_extracted_len, pv, cb);
        g_fdi_extracted_len += cb;
    }
    return cb;
}
static int __cdecl fdi_close(INT_PTR hf)
{
    if (hf == 101) InterlockedDecrement(&g_cab_open_handles);
    else if (hf == 202) InterlockedDecrement(&g_target_open_handles);
    return 0;
}
static LONG __cdecl fdi_seek(INT_PTR hf, LONG dist, int whence)
{
    if (hf != 101) return -1;
    LONG np = (whence == 0) ? dist : (whence == 1) ? (LONG)g_cab_pos + dist : (LONG)g_mem_cab_len + dist;
    if (np < 0 || (size_t)np > g_mem_cab_len) return -1;
    g_cab_pos = (size_t)np;
    return np;
}
static INT_PTR __cdecl fdi_notify(int fdint, FDINOTIF_T *pfdin)
{
    if (fdint == 2 /* fdintCOPY_FILE */) {
        if (g_fdi_throw_mode == 1) RaiseException(0xE0001441u, 0, 0, NULL);
        InterlockedIncrement(&g_target_open_handles);
        return (INT_PTR)202;
    }
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) {
        fdi_close(pfdin->hf);
        return 1;
    }
    return 0;
}

typedef void *(__cdecl *fn_FDICreate)(void *, void *, void *, void *, void *, void *, void *, int, ERF_T *);
typedef BOOL  (__cdecl *fn_FDICopy)(void *, char *, char *, int, void *, void *, void *);
typedef BOOL  (__cdecl *fn_FDIDestroy)(void *);

struct fdi_seh_ctx {
    fn_FDICopy pCopy;
    void *hfdi;
    BOOL ok;
};
static void call_fdicopy(void *p)
{
    struct fdi_seh_ctx *c = (struct fdi_seh_ctx *)p;
    c->ok = c->pCopy(c->hfdi, (char *)"tiny.cab", (char *)"", 0, (void *)fdi_notify, NULL, NULL);
}

static void test_p2_3_fdi_seh_unwind(void)
{
    build_tiny_cab();
    HMODULE hc = LoadLibraryA("cabinet.dll");
    CHECK(hc != NULL, "load cabinet.dll");
    if (!hc) return;
    fn_FDICreate  pCreate  = (fn_FDICreate)(void *)GetProcAddress(hc, "FDICreate");
    fn_FDICopy    pCopy    = (fn_FDICopy)(void *)GetProcAddress(hc, "FDICopy");
    fn_FDIDestroy pDestroy = (fn_FDIDestroy)(void *)GetProcAddress(hc, "FDIDestroy");
    CHECK(pCreate && pCopy && pDestroy, "cabinet FDI exports");
    if (!pCreate || !pCopy || !pDestroy) return;

    ERF_T erf = { 0, 0, 0 };
    void *hfdi = pCreate((void *)fdi_alloc, (void *)fdi_free, (void *)fdi_open,
                         (void *)fdi_read, (void *)fdi_write, (void *)fdi_close,
                         (void *)fdi_seek, 1 /* cpuUNKNOWN */, &erf);
    CHECK(hfdi != NULL, "FDICreate");
    if (!hfdi) return;

    /* SEH unwind inside fdintCOPY_FILE notify callback */
    g_cab_open_handles = 0; g_target_open_handles = 0;
    g_fdi_throw_mode = 1;
    struct fdi_seh_ctx fc = { pCopy, hfdi, FALSE };
    struct seh_node sn1 = { 0, 0 };
    int caught1 = seh_call(call_fdicopy, &fc, &sn1);
    CHECK(caught1 == 1 && sn1.code == 0xE0001441u, "FDICopy notify SEH caught=%d code=%#lx", caught1, (unsigned long)sn1.code);
    CHECK(g_cab_open_handles == 0 && g_target_open_handles == 0,
          "FDICopy notify SEH closed handles cab=%ld tgt=%ld", g_cab_open_handles, g_target_open_handles);

    /* SEH unwind inside write callback (target handle open + tt_cab::extract active) */
    g_fdi_throw_mode = 2;
    struct seh_node sn2 = { 0, 0 };
    int caught2 = seh_call(call_fdicopy, &fc, &sn2);
    CHECK(caught2 == 1 && sn2.code == 0xE0001442u, "FDICopy write SEH caught=%d code=%#lx", caught2, (unsigned long)sn2.code);
    CHECK(g_cab_open_handles == 0 && g_target_open_handles == 0,
          "FDICopy write SEH closed handles cab=%ld tgt=%ld", g_cab_open_handles, g_target_open_handles);

    /* Normal copy still works after unwinds */
    g_fdi_throw_mode = 0;
    g_fdi_extracted_len = 0;
    memset(g_fdi_extracted, 0, sizeof(g_fdi_extracted));
    BOOL ok = pCopy(hfdi, (char *)"tiny.cab", (char *)"", 0, (void *)fdi_notify, NULL, NULL);
    CHECK(ok == TRUE && g_fdi_extracted_len == 5 && memcmp(g_fdi_extracted, "hello", 5) == 0,
          "FDICopy normal ok=%d len=%u", ok, (unsigned)g_fdi_extracted_len);
    CHECK(pDestroy(hfdi) == TRUE, "FDIDestroy");
}

/* ============================================================================
 * 5. P2-4a: p123_com_classes dispatch_get_ids >256 names & >1024-WCHAR names
 * ============================================================================ */
static const GUID kCLSID_Pathname = { 0x080D0D78, 0xF421, 0x11D0, { 0xA3,0x6E,0x00,0xC0,0x4F,0xB9,0x50,0xDC } };

static void test_p2_4a_p123_dispatch_ids(void)
{
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Pathname, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "CoCreateInstance(Pathname, IDispatch) hr=%#lx", (unsigned long)hr);
    if (!disp) return;

    enum { N = 300 };
    LPOLESTR names[N];
    DISPID ids[N];
    WCHAR long_name[1300];
    for (int i = 0; i < 1299; i++) long_name[i] = L'x';
    long_name[1299] = 0;

    names[0] = (LPOLESTR)L"Set";
    names[1] = long_name;
    for (int i = 2; i < N; i++) names[i] = (LPOLESTR)L"Set";
    memset(ids, 0, sizeof(ids));

    hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, names, N, LOCALE_USER_DEFAULT, ids);
    CHECK(hr == DISP_E_UNKNOWNNAME && ids[0] != DISPID_UNKNOWN && ids[1] == DISPID_UNKNOWN && ids[N - 1] == ids[0],
          "Pathname GetIDsOfNames(300, >1024w) hr=%#lx id0=%ld id1=%ld id299=%ld",
          (unsigned long)hr, (long)ids[0], (long)ids[1], (long)ids[N - 1]);

    names[1] = (LPOLESTR)L"Set";
    hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, names, N, LOCALE_USER_DEFAULT, ids);
    CHECK(hr == S_OK && ids[0] != DISPID_UNKNOWN && ids[N - 1] == ids[0],
          "Pathname GetIDsOfNames(300 all known) hr=%#lx id0=%ld", (unsigned long)hr, (long)ids[0]);
    IDispatch_Release(disp);
}

/* ============================================================================
 * 6. P2-4b: richedit TOM IDispatch & ITypeInfo GetIDsOfNames >256 names
 * ============================================================================ */
static const GUID kIID_ITextDocument = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80,0x98,0x00,0xAA,0x00,0x47,0xBE,0x5D } };

static void test_p2_4b_richedit_tom_ids(void)
{
    HMODULE hre = LoadLibraryA("riched20.dll");
    CHECK(hre != NULL, "load riched20.dll");
    if (!hre) return;

    HWND hw = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP, 0, 0, 100, 40, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW RichEdit20W");
    if (!hw) return;

    IUnknown *ole = NULL;
    SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole);
    CHECK(ole != NULL, "EM_GETOLEINTERFACE");
    if (ole) {
        IDispatch *doc = NULL;
        HRESULT hr = IUnknown_QueryInterface(ole, &kIID_ITextDocument, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "QI ITextDocument hr=%#lx", (unsigned long)hr);
        if (doc) {
            enum { N = 300 };
            LPOLESTR names[N];
            DISPID ids[N];
            names[0] = (LPOLESTR)L"Name";
            for (int i = 1; i < N; i++) names[i] = (LPOLESTR)L"Arg";
            memset(ids, 0, sizeof(ids));
            hr = IDispatch_GetIDsOfNames(doc, &IID_NULL, names, N, LOCALE_USER_DEFAULT, ids);
            CHECK(hr == DISP_E_UNKNOWNNAME && ids[0] != DISPID_UNKNOWN && ids[N - 1] == DISPID_UNKNOWN,
                  "TOM IDispatch::GetIDsOfNames(300) hr=%#lx id0=%ld id299=%ld",
                  (unsigned long)hr, (long)ids[0], (long)ids[N - 1]);

            ITypeInfo *ti = NULL;
            hr = IDispatch_GetTypeInfo(doc, 0, LOCALE_USER_DEFAULT, &ti);
            CHECK(hr == S_OK && ti != NULL, "TOM GetTypeInfo hr=%#lx", (unsigned long)hr);
            if (ti) {
                memset(ids, 0, sizeof(ids));
                hr = ITypeInfo_GetIDsOfNames(ti, names, N, ids);
                CHECK(hr == DISP_E_UNKNOWNNAME && ids[0] == DISPID_UNKNOWN && ids[N - 1] == DISPID_UNKNOWN,
                      "TOM ITypeInfo::GetIDsOfNames(300) hr=%#lx id0=%ld id299=%ld",
                      (unsigned long)hr, (long)ids[0], (long)ids[N - 1]);
                ITypeInfo_Release(ti);
            }
            IDispatch_Release(doc);
        }
        IUnknown_Release(ole);
    }
    DestroyWindow(hw);
}

/* ============================================================================
 * 7. P2-4c: adsldpc LdapCreatePageControl / LdapParsePageControl >1 MiB cookie
 * ============================================================================ */
typedef struct { ULONG bv_len; char *bv_val; } BERVAL_T;
typedef struct { WCHAR *ldctl_oid; BERVAL_T ldctl_value; UCHAR ldctl_iscritical; } LDAPCONTROLW_T;

static void test_p2_4c_adsldpc_page_control(void)
{
    HMODULE ha = LoadLibraryA("adsldpc.dll");
    CHECK(ha != NULL, "load adsldpc.dll");
    if (!ha) return;
    typedef HRESULT (WINAPI *fn_create)(void *, ULONG, BERVAL_T *, UCHAR, LDAPCONTROLW_T **);
    typedef HRESULT (WINAPI *fn_parse)(void *, LDAPCONTROLW_T **, ULONG *, BERVAL_T **);
    typedef void    (WINAPI *fn_cfree)(LDAPCONTROLW_T *);
    typedef BOOL    (WINAPI *fn_mfree)(void *);
    fn_create pCreate = (fn_create)(void *)GetProcAddress(ha, "LdapCreatePageControl");
    fn_parse  pParse  = (fn_parse)(void *)GetProcAddress(ha, "LdapParsePageControl");
    fn_cfree  pCFree  = (fn_cfree)(void *)GetProcAddress(ha, "LdapControlFree");
    fn_mfree  pMFree  = (fn_mfree)(void *)GetProcAddress(ha, "FreeADsMem");
    CHECK(pCreate && pParse && pCFree && pMFree, "adsldpc exports");
    if (!pCreate || !pParse || !pCFree || !pMFree) return;

    const ULONG big_len = (1024u * 1024u) + (256u * 1024u); /* 1.25 MiB > old 1 MiB cap */
    char *buf = (char *)malloc(big_len);
    CHECK(buf != NULL, "malloc 1.25 MiB");
    if (!buf) return;
    for (ULONG i = 0; i < big_len; i++) buf[i] = (char)((i * 37u + 13u) & 0xFFu);

    BERVAL_T in_bv = { big_len, buf };
    LDAPCONTROLW_T *ctrl = NULL;
    HRESULT hr = pCreate(NULL, 77, &in_bv, 1, &ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "LdapCreatePageControl(1.25 MiB) hr=%#lx", (unsigned long)hr);
    if (ctrl) {
        LDAPCONTROLW_T *arr[2] = { ctrl, NULL };
        ULONG total = 0;
        BERVAL_T *out_bv = NULL;
        hr = pParse(NULL, arr, &total, &out_bv);
        CHECK(hr == S_OK && total == 77 && out_bv != NULL && out_bv->bv_len == big_len &&
              out_bv->bv_val != NULL && memcmp(out_bv->bv_val, buf, big_len) == 0,
              "LdapParsePageControl(1.25 MiB) hr=%#lx total=%lu len=%lu",
              (unsigned long)hr, (unsigned long)total, out_bv ? (unsigned long)out_bv->bv_len : 0UL);
        if (out_bv) {
            if (out_bv->bv_val) pMFree(out_bv->bv_val);
            pMFree(out_bv);
        }
        pCFree(ctrl);
    }
    free(buf);
}

/* ============================================================================
 * 8. P2-4d: feclient EfsClientWriteFileWithHeaderRaw >4 MiB header
 * ============================================================================ */
static DWORD WINAPI efs_empty_import_cb(BYTE *data, void *ctx, ULONG *len)
{
    (void)data; (void)ctx;
    *len = 0;
    return ERROR_SUCCESS;
}

static void test_p2_4d_efs_large_header(void)
{
    HMODULE hf = LoadLibraryA("feclient.dll");
    CHECK(hf != NULL, "load feclient.dll");
    if (!hf) return;
    typedef DWORD (WINAPI *fn_open)(const WCHAR *, ULONG, void **);
    typedef DWORD (WINAPI *fn_write_hdr)(DWORD (WINAPI *)(BYTE *, void *, ULONG *), void *, void *,
                                         const void *, ULONG, ULONG, ULONG, ULONG);
    typedef void  (WINAPI *fn_close)(void *);
    fn_open      pOpen  = (fn_open)(void *)GetProcAddress(hf, "EfsClientOpenFileRaw");
    fn_write_hdr pWrite = (fn_write_hdr)(void *)GetProcAddress(hf, "EfsClientWriteFileWithHeaderRaw");
    fn_close     pClose = (fn_close)(void *)GetProcAddress(hf, "EfsClientCloseFileRaw");
    CHECK(pOpen && pWrite && pClose, "feclient exports");
    if (!pOpen || !pWrite || !pClose) return;

    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h25", 0, tpath);

    const ULONG hdr_sz = (4u << 20) + (256u << 10); /* 4.25 MiB > old 4 MiB cap */
    BYTE *hdr = (BYTE *)malloc(hdr_sz);
    CHECK(hdr != NULL, "malloc 4.25 MiB header");
    if (!hdr) { DeleteFileW(tpath); return; }
    memset(hdr, 0x5A, hdr_sz);
    hdr[0] = 0xA1; hdr[hdr_sz - 1] = 0xE9;

    void *ctx = NULL;
    DWORD rc = pOpen(tpath, 1 /* CREATE_FOR_IMPORT */, &ctx);
    CHECK(rc == ERROR_SUCCESS && ctx != NULL, "EfsClientOpenFileRaw rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && ctx) {
        rc = pWrite(efs_empty_import_cb, NULL, ctx, hdr, hdr_sz, 0, 0, 0);
        CHECK(rc == ERROR_SUCCESS, "EfsClientWriteFileWithHeaderRaw(4.25 MiB) rc=%lu", (unsigned long)rc);
        pClose(ctx);

        HANDLE fh = CreateFileW(tpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "reopen written raw file");
        if (fh != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz;
            sz.QuadPart = 0;
            GetFileSizeEx(fh, &sz);
            CHECK((ULONG)sz.QuadPart == hdr_sz, "written size=%lu expected=%lu",
                  (unsigned long)sz.QuadPart, (unsigned long)hdr_sz);
            CloseHandle(fh);
        }
    }
    free(hdr);
    DeleteFileW(tpath);
}

/* ============================================================================
 * 9. P1-7: SpMMAudioObj timer thread (tt_cond_wait_look) clean lifecycle
 * ============================================================================ */
static const GUID kCLSID_SpMMAudioOut = { 0xA8C680EB, 0x3D32, 0x11D2, { 0x9E,0xE7,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID kIID_ISpAudio       = { 0xC05C768F, 0xFAE8, 0x4EC2, { 0x8E,0x07,0x33,0x83,0x21,0xC1,0x24,0x52 } };

static void test_p1_7_sp_mmaudio_timer(void)
{
    IUnknown *au = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpMMAudioOut, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpAudio, (void **)&au);
    CHECK(hr == S_OK && au != NULL, "CoCreateInstance(SpMMAudioOut) hr=%#lx", (unsigned long)hr);
    if (!au) return;

    /* ISpAudio: IUnknown(0..2), ISequentialStream(Read=3, Write=4), IStream(5..13),
     * ISpStreamFormat(GetFormat=14), ISpAudio::SetState = slot 15 */
    typedef HRESULT (WINAPI *fn_write)(void *, const void *, ULONG, ULONG *);
    typedef HRESULT (WINAPI *fn_setstate)(void *, DWORD, ULONGLONG);
    void **vt = *(void ***)au;
    hr = ((fn_setstate)vt[15])(au, 3 /* SPAS_RUN */, 0);
    CHECK(hr == S_OK, "SpMMAudioOut::SetState(RUN) hr=%#lx", (unsigned long)hr);

    BYTE silence[1600];
    memset(silence, 0, sizeof(silence));
    ULONG written = 0;
    hr = ((fn_write)vt[4])(au, silence, sizeof(silence), &written);
    CHECK(hr == S_OK && written == sizeof(silence), "SpMMAudioOut::Write hr=%#lx w=%lu", (unsigned long)hr, (unsigned long)written);

    hr = ((fn_setstate)vt[15])(au, 1 /* SPAS_STOP */, 0);
    CHECK(hr == S_OK, "SpMMAudioOut::SetState(STOP) hr=%#lx", (unsigned long)hr);
    IUnknown_Release(au);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_p1_5_mtx_holder();
    test_p2_2a_shellexecuteexa_hprocess();
    test_p2_2b_dwrite_transform_probe();
    test_p2_3_fdi_seh_unwind();
    test_p2_4a_p123_dispatch_ids();
    test_p2_4b_richedit_tom_ids();
    test_p2_4c_adsldpc_page_control();
    test_p2_4d_efs_large_header();
    test_p1_7_sp_mmaudio_timer();

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H25_COM_P2_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H25_COM_P2_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
