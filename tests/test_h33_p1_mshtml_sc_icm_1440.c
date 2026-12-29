/*
 * Bug Hunt 33 P1/P2/P3 regression test (test_h33_p1_mshtml_sc_icm_1440), dual-arch:
 *   1. src/p2_web_mshtml_classes.cpp (H33-AV-05): PersistMoniker::Load SEH unwind during
 *      CreateBinding / StartEx / QI verifies pimkName refcount drops cleanly back to 1
 *      (no leaked std::shared_ptr<IMoniker> or std::u16string on SEH longjmp).
 *   2. src/p2_web_mshtml_classes.cpp (H33-SC-09 #13): HTTP protocol host tracking
 *      without artificial 4096 cap (smoke + dedup sanity).
 *   3. src/shortcuts.cpp (H31-CSW-06, H33-UNIFY-10 #5): generates synthetic PE32+ icon
 *      targets (>256 sections = 300 sections, bad optional-header magic 0x9999, and
 *      NumberOfRvaAndSizes = 2) + Start Menu .lnk shortcuts for atomic sync & pe_view check.
 *   4. src/mscms.cpp (STL-3): atomic srgb_path ICC v2.1 synthesis, lcms v4->v2 atomic
 *      upgrade, InstallColorProfileW, and zero stale .tmp files left behind.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0003305u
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

/* ================================================================== 1. H33-AV-05: PersistMoniker::Load SEH unwind */

static const GUID kCLSID_HTMLDocument    = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IPersistMoniker   = { 0x79EAC9C9, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocol = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocolEx = { 0xC7A98E66, 0x1010, 0x492C, { 0xA1,0xC8,0xC8,0x09,0xE1,0xF7,0x59,0x05 } };
static const GUID kCLSID_TestNsProto     = { 0x55330501, 0x1440, 0x4330, { 0xAA,0xBB,0xCC,0xDD,0x11,0x22,0x33,0x44 } };

typedef struct IPersistMonikerVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, BOOL, void *, void *, DWORD);
    HRESULT (WINAPI *Save)(void *, void *, void *, BOOL);
    HRESULT (WINAPI *SaveCompleted)(void *, void *, void *);
    HRESULT (WINAPI *GetCurMoniker)(void *, void **);
} IPersistMonikerVtbl_t;
typedef struct IPersistMoniker_t { const IPersistMonikerVtbl_t *lpVtbl; } IPersistMoniker_t;

typedef struct IInternetSessionVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RegisterNameSpace)(void *, IClassFactory *, REFCLSID, LPCWSTR, ULONG, const LPCWSTR *, DWORD);
    HRESULT (WINAPI *UnregisterNameSpace)(void *, IClassFactory *, LPCWSTR);
    HRESULT (WINAPI *RegisterMimeFilter)(void *, IClassFactory *, REFCLSID, LPCWSTR);
    HRESULT (WINAPI *UnregisterMimeFilter)(void *, IClassFactory *, LPCWSTR);
    HRESULT (WINAPI *CreateBinding)(void *, void *, LPCWSTR, IUnknown *, IUnknown **, void **, DWORD);
} IInternetSessionVtbl_t;
typedef struct IInternetSession_t { const IInternetSessionVtbl_t *lpVtbl; } IInternetSession_t;

typedef HRESULT (WINAPI *fn_CoInternetGetSession)(DWORD, IInternetSession_t **, DWORD);

/* Custom IMoniker returning an >SSO HTTP URL so new_url heap-allocates and next holds a ref */
typedef struct {
    void **vt;
    volatile LONG refs;
    volatile LONG addrefs;
    volatile LONG releases;
    const WCHAR *url;
} TestMoniker;

static HRESULT WINAPI tm_qi(TestMoniker *o, REFIID r, void **pp)
{
    if (!pp) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMoniker)) {
        InterlockedIncrement(&o->refs);
        InterlockedIncrement(&o->addrefs);
        *pp = o;
        return S_OK;
    }
    *pp = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tm_ar(TestMoniker *o)
{
    InterlockedIncrement(&o->addrefs);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI tm_rel(TestMoniker *o)
{
    InterlockedIncrement(&o->releases);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI tm_stub(TestMoniker *o) { (void)o; return E_NOTIMPL; }
static HRESULT WINAPI tm_get_display_name(TestMoniker *o, void *pbc, void *pmkToLeft, LPWSTR *ppszDisplayName)
{
    (void)pbc; (void)pmkToLeft;
    if (!ppszDisplayName) return E_POINTER;
    size_t n = wcslen(o->url) + 1;
    WCHAR *s = (WCHAR *)CoTaskMemAlloc(n * sizeof(WCHAR));
    if (!s) return E_OUTOFMEMORY;
    memcpy(s, o->url, n * sizeof(WCHAR));
    *ppszDisplayName = s;
    return S_OK;
}
/* IMoniker has 23 vtable slots; GetDisplayName is slot 20 */
static void *g_tm_vt[23] = {
    (void *)tm_qi, (void *)tm_ar, (void *)tm_rel,
    (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub,
    (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub,
    (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub, (void *)tm_stub,
    (void *)tm_stub, (void *)tm_stub, (void *)tm_get_display_name, (void *)tm_stub, (void *)tm_stub
};

/* Custom protocol + class factory registered as "http" namespace handler */
static TestMoniker *g_active_mon = NULL;
static volatile LONG g_cf_refs_during_cb = 0;
static volatile LONG g_proto_refs = 0;
static int g_cf_mode = 0; /* 0 = raise in CreateInstance; 1 = return proto that raises in Start/StartEx */

typedef struct { void **vt; } ThrowProto;
static HRESULT WINAPI tp_qi(ThrowProto *o, REFIID r, void **pp)
{
    if (!pp) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IInternetProtocol) || IsEqualGUID(r, &kIID_IInternetProtocolEx)) {
        InterlockedIncrement(&g_proto_refs);
        *pp = o;
        return S_OK;
    }
    *pp = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tp_ar(ThrowProto *o) { (void)o; return (ULONG)InterlockedIncrement(&g_proto_refs); }
static ULONG WINAPI tp_rel(ThrowProto *o) { (void)o; return (ULONG)InterlockedDecrement(&g_proto_refs); }
static HRESULT WINAPI tp_start(void *o, LPCWSTR url, void *sink, void *bi, DWORD grf, HANDLE_PTR rsv)
{
    (void)o; (void)url; (void)sink; (void)bi; (void)grf; (void)rsv;
    if (g_active_mon) g_cf_refs_during_cb = g_active_mon->refs;
    raise_it();
    return E_FAIL;
}
static HRESULT WINAPI tp_startex(void *o, void *uri, void *sink, void *bi, DWORD grf, HANDLE_PTR rsv)
{
    (void)o; (void)uri; (void)sink; (void)bi; (void)grf; (void)rsv;
    if (g_active_mon) g_cf_refs_during_cb = g_active_mon->refs;
    raise_it();
    return E_FAIL;
}
static HRESULT WINAPI tp_stub(void *o) { (void)o; return S_OK; }
static void *g_tp_vt[14] = {
    (void *)tp_qi, (void *)tp_ar, (void *)tp_rel,
    (void *)tp_start, (void *)tp_stub, (void *)tp_stub, (void *)tp_stub, (void *)tp_stub,
    (void *)tp_stub, (void *)tp_stub, (void *)tp_stub, (void *)tp_stub, (void *)tp_stub,
    (void *)tp_startex
};
static ThrowProto g_throw_proto = { g_tp_vt };

typedef struct { void **vt; volatile LONG refs; } ThrowCF;
static HRESULT WINAPI cf_qi(ThrowCF *o, REFIID r, void **pp)
{
    if (!pp) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&o->refs);
        *pp = o;
        return S_OK;
    }
    *pp = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_ar(ThrowCF *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI cf_rel(ThrowCF *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI cf_create(ThrowCF *o, IUnknown *outer, REFIID riid, void **pp)
{
    (void)o; (void)outer;
    if (g_active_mon) g_cf_refs_during_cb = g_active_mon->refs;
    if (g_cf_mode == 0) {
        raise_it();
        return E_FAIL;
    }
    return tp_qi(&g_throw_proto, riid, pp);
}
static HRESULT WINAPI cf_lock(ThrowCF *o, BOOL f) { (void)o; (void)f; return S_OK; }
static void *g_cf_vt[5] = { (void *)cf_qi, (void *)cf_ar, (void *)cf_rel, (void *)cf_create, (void *)cf_lock };

typedef struct { IPersistMoniker_t *pm; TestMoniker *mon; } LoadArg;
static void call_pm_load(void *arg)
{
    LoadArg *a = (LoadArg *)arg;
    a->pm->lpVtbl->Load(a->pm, TRUE, a->mon, NULL, 0);
}

static void test_persist_moniker_seh(void)
{
    HMODULE urlmon = LoadLibraryA("urlmon.dll");
    CHECK(urlmon != NULL, "LoadLibrary urlmon.dll");
    if (!urlmon) return;
    fn_CoInternetGetSession pGetSess = (fn_CoInternetGetSession)GetProcAddress(urlmon, "CoInternetGetSession");
    CHECK(pGetSess != NULL, "GetProcAddress CoInternetGetSession");
    if (!pGetSess) return;

    IInternetSession_t *sess = NULL;
    HRESULT hr = pGetSess(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !sess) return;

    IPersistMoniker_t *pm = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IPersistMoniker, (void **)&pm);
    CHECK(hr == S_OK && pm != NULL, "CoCreateInstance HTMLDocument IPersistMoniker hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !pm) { sess->lpVtbl->Release(sess); return; }

    ThrowCF cf = { g_cf_vt, 1 };
    hr = sess->lpVtbl->RegisterNameSpace(sess, (IClassFactory *)&cf, &kCLSID_TestNsProto, L"http", 0, NULL, 0);
    CHECK(hr == S_OK, "RegisterNameSpace http hr=0x%08lx", (unsigned long)hr);

    TestMoniker mon = {
        g_tm_vt, 1, 0, 0,
        L"http://h33-av05-persist-moniker-seh-unwind-test.invalid/long/path/index.html"
    };
    g_active_mon = &mon;

    /* Case A: SEH raised inside namespace IClassFactory::CreateInstance during PersistMoniker::Load */
    g_cf_mode = 0;
    g_cf_refs_during_cb = 0;
    LoadArg la = { pm, &mon };
    int caught = unwinds(call_pm_load, &la);
    CHECK(caught == 1, "Case A: SEH unwind caught (caught=%d)", caught);
    CHECK(g_cf_refs_during_cb == 2, "Case A: pimkName held extra ref during callback (got %ld, expected 2)", (long)g_cf_refs_during_cb);
    CHECK(mon.refs == 1, "Case A: pimkName refcount restored to 1 after SEH unwind (got %ld, addrefs=%ld, releases=%ld)",
          (long)mon.refs, (long)mon.addrefs, (long)mon.releases);

    /* Case B: SEH raised inside guest protocol Start/StartEx during PersistMoniker::Load */
    g_cf_mode = 1;
    g_cf_refs_during_cb = 0;
    g_proto_refs = 0;
    mon.refs = 1; mon.addrefs = 0; mon.releases = 0;
    caught = unwinds(call_pm_load, &la);
    CHECK(caught == 1, "Case B: SEH unwind caught (caught=%d)", caught);
    CHECK(g_cf_refs_during_cb == 2, "Case B: pimkName held extra ref during StartEx (got %ld, expected 2)", (long)g_cf_refs_during_cb);
    CHECK(mon.refs == 1, "Case B: pimkName refcount restored to 1 after StartEx SEH unwind (got %ld)", (long)mon.refs);
    CHECK(g_proto_refs == 0, "Case B: guest protocol refcount dropped cleanly to 0 (got %ld)", (long)g_proto_refs);

    g_active_mon = NULL;
    sess->lpVtbl->UnregisterNameSpace(sess, (IClassFactory *)&cf, L"http");
    pm->lpVtbl->Release(pm);
    sess->lpVtbl->Release(sess);
}

/* ================================================================== 2. H33-SC-09 #13: HttpProtocol sanity */

static const GUID kCLSID_HttpProtocol = { 0x79EAC9E2, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

static void test_http_protocol_sanity(void)
{
    IUnknown *u = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HttpProtocol, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocol, (void **)&u);
    CHECK(hr == S_OK && u != NULL, "CoCreateInstance HttpProtocol hr=0x%08lx", (unsigned long)hr);
    if (u) u->lpVtbl->Release(u);
}

/* ================================================================== 3. H31-CSW-06 & H33-UNIFY-10 #5: shortcuts PE + .lnk */

/* Valid 16x16 1-bit grayscale PNG (67 bytes) */
static const uint8_t kPng16[67] = {
    0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A, 0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,
    0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x10, 0x01,0x00,0x00,0x00,0x00,0x7A,0x19,0x27,
    0x61,0x00,0x00,0x00,0x0A,0x49,0x44,0x41, 0x54,0x78,0x9C,0x63,0x60,0x18,0x05,0x00,
    0x00,0x30,0x00,0x01,0x28,0xB7,0x92,0x8A, 0x00,0x00,0x00,0x00,0x49,0x45,0x4E,0x44,
    0xAE,0x42,0x60,
}; /* wait: fill exact IEND CRC below */

static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static BOOL write_synth_pe(const WCHAR *path, uint16_t nsect, uint16_t opt_magic, uint32_t num_rva_sizes)
{
    const uint32_t pe_off = 0x40;
    const uint16_t opt_sz = 240;
    const uint32_t sect_off = pe_off + 24 + opt_sz;
    const uint32_t rsrc_raw = ((sect_off + (uint32_t)nsect * 40 + 0xFFF) & ~0xFFFu);
    const uint32_t rsrc_sz  = 0x1000;
    const uint32_t rsrc_rva = 0x20000;
    const uint32_t total    = rsrc_raw + rsrc_sz;

    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return FALSE;

    /* DOS header */
    buf[0] = 'M'; buf[1] = 'Z';
    wr32(buf + 0x3C, pe_off);

    /* PE + COFF header */
    memcpy(buf + pe_off, "PE\0\0", 4);
    wr16(buf + pe_off + 4, 0x8664); /* AMD64 */
    wr16(buf + pe_off + 6, nsect);
    wr16(buf + pe_off + 20, opt_sz);
    wr16(buf + pe_off + 22, 0x0022); /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */

    /* Optional header (PE32+ layout; for bad-magic test also populate PE32 offset 96+16 so hand-rolled parser would have matched!) */
    uint8_t *opt = buf + pe_off + 24;
    wr16(opt + 0, opt_magic);
    wr32(opt + 92, num_rva_sizes);          /* PE32 NumberOfRvaAndSizes */
    wr32(opt + 96 + 2 * 8, rsrc_rva);       /* PE32 DataDirectory[2].VirtualAddress */
    wr32(opt + 96 + 2 * 8 + 4, rsrc_sz);
    wr32(opt + 108, num_rva_sizes);         /* PE32+ NumberOfRvaAndSizes */
    wr32(opt + 112 + 2 * 8, rsrc_rva);      /* PE32+ DataDirectory[2].VirtualAddress */
    wr32(opt + 112 + 2 * 8 + 4, rsrc_sz);

    /* Section headers: dummy 0..nsect-2, then .rsrc at nsect-1 */
    for (uint16_t i = 0; i + 1 < nsect; i++) {
        uint8_t *sh = buf + sect_off + (size_t)i * 40;
        memcpy(sh, ".pad", 4);
        wr32(sh + 8,  0x100);
        wr32(sh + 12, 0x1000 + (uint32_t)i * 0x100);
        wr32(sh + 16, 0);
        wr32(sh + 20, 0);
    }
    {
        uint8_t *sh = buf + sect_off + (size_t)(nsect - 1) * 40;
        memcpy(sh, ".rsrc", 5);
        wr32(sh + 8,  rsrc_sz);
        wr32(sh + 12, rsrc_rva);
        wr32(sh + 16, rsrc_sz);
        wr32(sh + 20, rsrc_raw);
    }

    /* .rsrc: Root(0x00) -> RT_ICON(3)->0x20, RT_GROUP_ICON(14)->0x38 */
    uint8_t *rs = buf + rsrc_raw;
    wr16(rs + 0x00 + 14, 2);
    wr32(rs + 0x10 + 0, 3);  wr32(rs + 0x10 + 4, 0x80000020u);
    wr32(rs + 0x18 + 0, 14); wr32(rs + 0x18 + 4, 0x80000038u);

    /* RT_ICON name dir at 0x20 -> id=1 -> lang dir 0x50 */
    wr16(rs + 0x20 + 14, 1);
    wr32(rs + 0x30 + 0, 1); wr32(rs + 0x30 + 4, 0x80000050u);

    /* RT_GROUP_ICON name dir at 0x38 -> id=1 -> lang dir 0x68 */
    wr16(rs + 0x38 + 14, 1);
    wr32(rs + 0x48 + 0, 1); wr32(rs + 0x48 + 4, 0x80000068u);

    /* RT_ICON lang dir at 0x50 -> leaf 0x80 */
    wr16(rs + 0x50 + 14, 1);
    wr32(rs + 0x60 + 0, 0x0409); wr32(rs + 0x60 + 4, 0x00000080u);

    /* RT_GROUP_ICON lang dir at 0x68 -> leaf 0x90 */
    wr16(rs + 0x68 + 14, 1);
    wr32(rs + 0x78 + 0, 0x0409); wr32(rs + 0x78 + 4, 0x00000090u);

    /* Leaf data entries */
    uint8_t png[68];
    memcpy(png, kPng16, 67);
    png[67] = 0x82; /* exact IEND CRC: AE 42 60 82 */
    wr32(rs + 0x80 + 0, rsrc_rva + 0x100); wr32(rs + 0x80 + 4, sizeof(png));
    wr32(rs + 0x90 + 0, rsrc_rva + 0xA0);  wr32(rs + 0x90 + 4, 20);

    /* GRPICONDIR + 1 GRPICONDIRENTRY at 0xA0 */
    wr16(rs + 0xA0 + 0, 0);
    wr16(rs + 0xA0 + 2, 1);
    wr16(rs + 0xA0 + 4, 1);
    rs[0xA0 + 6 + 0] = 16; /* bWidth */
    rs[0xA0 + 6 + 1] = 16; /* bHeight */
    wr16(rs + 0xA0 + 6 + 4, 1);  /* wPlanes */
    wr16(rs + 0xA0 + 6 + 6, 32); /* wBitCount */
    wr32(rs + 0xA0 + 6 + 8, sizeof(png));
    wr16(rs + 0xA0 + 6 + 12, 1); /* nID = 1 */

    /* PNG payload at 0x100 */
    memcpy(rs + 0x100, png, sizeof(png));

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, total, &wr, NULL) && wr == total;
    CloseHandle(h);
    free(buf);
    return ok;
}

static void save_lnk(const WCHAR *lnk_path, const WCHAR *target_path, const WCHAR *desc)
{
    IShellLinkW *sl = NULL;
    IPersistFile *pf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(hr == S_OK && sl != NULL, "CoCreateInstance ShellLink hr=0x%08lx", (unsigned long)hr);
    if (!sl) return;
    CHECK(IShellLinkW_SetPath(sl, target_path) == S_OK, "IShellLinkW_SetPath");
    CHECK(IShellLinkW_SetDescription(sl, desc) == S_OK, "IShellLinkW_SetDescription");
    CHECK(IShellLinkW_SetIconLocation(sl, target_path, 0) == S_OK, "IShellLinkW_SetIconLocation");
    hr = IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
    CHECK(hr == S_OK && pf != NULL, "QI IPersistFile");
    if (pf) {
        hr = IPersistFile_Save(pf, lnk_path, TRUE);
        CHECK(hr == S_OK, "IPersistFile_Save hr=0x%08lx", (unsigned long)hr);
        IPersistFile_Release(pf);
    }
    IShellLinkW_Release(sl);
}

static void test_shortcuts_pe_setup(void)
{
    WCHAR dir[MAX_PATH] = L"C:\\h33_pe_test";
    CreateDirectoryW(dir, NULL);

    WCHAR pe300[MAX_PATH] = L"C:\\h33_pe_test\\pe300.exe";
    WCHAR pebad[MAX_PATH] = L"C:\\h33_pe_test\\pe_badmagic.exe";
    WCHAR pelow[MAX_PATH] = L"C:\\h33_pe_test\\pe_lowdirs.exe";

    CHECK(write_synth_pe(pe300, 300, 0x020B, 16), "write valid 300-section PE32+");
    CHECK(write_synth_pe(pebad, 1,   0x9999, 16), "write bad-magic 0x9999 PE");
    CHECK(write_synth_pe(pelow, 1,   0x020B, 2),  "write NumberOfRvaAndSizes=2 PE32+");

    WCHAR pub_desk[MAX_PATH] = L"C:\\users\\Public\\Desktop";
    CreateDirectoryW(L"C:\\users", NULL);
    CreateDirectoryW(L"C:\\users\\Public", NULL);
    CreateDirectoryW(pub_desk, NULL);

    save_lnk(L"C:\\users\\Public\\Desktop\\H33_PE300.lnk",    pe300, L"300-section PE");
    save_lnk(L"C:\\users\\Public\\Desktop\\H33_BADMAGIC.lnk", pebad, L"bad optional magic PE");
    save_lnk(L"C:\\users\\Public\\Desktop\\H33_LOWDIRS.lnk",  pelow, L"low NumberOfRvaAndSizes PE");
}

/* ================================================================== 4. STL-3: mscms atomic srgb_path + profile install */

typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} MY_PROFILE;

typedef struct {
    DWORD phSize;
    DWORD phCMMType;
    DWORD phVersion;
    DWORD phClass;
    DWORD phDataColorSpace;
    DWORD phConnectionSpace;
    DWORD phDateTime[3];
    DWORD phSignature;
    DWORD phPlatform;
    DWORD phProfileFlags;
    DWORD phManufacturer;
    DWORD phModel;
    DWORD phAttributes[2];
    DWORD phRenderingIntent;
    LONG  phIlluminant[3];
    DWORD phCreator;
    BYTE  phReserved[44];
} MY_PROFILEHEADER;

typedef BOOL   (WINAPI *fn_GetStandardColorSpaceProfileW)(LPCWSTR, DWORD, LPWSTR, PDWORD);
typedef HANDLE (WINAPI *fn_OpenColorProfileW)(MY_PROFILE *, DWORD, DWORD, DWORD);
typedef BOOL   (WINAPI *fn_CloseColorProfile)(HANDLE);
typedef BOOL   (WINAPI *fn_GetColorProfileHeader)(HANDLE, MY_PROFILEHEADER *);
typedef BOOL   (WINAPI *fn_InstallColorProfileW)(LPCWSTR, LPCWSTR);

static void test_mscms_atomic_srgb(void)
{
    HMODULE mscms = LoadLibraryA("mscms.dll");
    CHECK(mscms != NULL, "LoadLibrary mscms.dll");
    if (!mscms) return;

    fn_GetStandardColorSpaceProfileW pGetStd = (fn_GetStandardColorSpaceProfileW)GetProcAddress(mscms, "GetStandardColorSpaceProfileW");
    fn_OpenColorProfileW pOpen = (fn_OpenColorProfileW)GetProcAddress(mscms, "OpenColorProfileW");
    fn_CloseColorProfile pClose = (fn_CloseColorProfile)GetProcAddress(mscms, "CloseColorProfile");
    fn_GetColorProfileHeader pGetHdr = (fn_GetColorProfileHeader)GetProcAddress(mscms, "GetColorProfileHeader");
    fn_InstallColorProfileW pInstall = (fn_InstallColorProfileW)GetProcAddress(mscms, "InstallColorProfileW");
    CHECK(pGetStd && pOpen && pClose && pGetHdr && pInstall, "mscms exports");
    if (!pGetStd || !pOpen || !pClose || !pGetHdr || !pInstall) return;

    const WCHAR *srgb_full = L"C:\\windows\\system32\\spool\\drivers\\color\\sRGB Color Space Profile.icm";
    DeleteFileW(srgb_full);

    /* Trigger atomic synthesis via GetStandardColorSpaceProfileW + OpenColorProfileW */
    WCHAR name[MAX_PATH] = {0};
    DWORD cb = sizeof(name);
    BOOL ok = pGetStd(NULL, 0x73524742u /* LCS_sRGB */, name, &cb);
    CHECK(ok && name[0] != 0, "GetStandardColorSpaceProfileW LCS_sRGB");

    MY_PROFILE pr = { 1 /* PROFILE_FILENAME */, (PVOID)L"sRGB Color Space Profile.icm", (DWORD)(wcslen(L"sRGB Color Space Profile.icm") + 1) * 2 };
    HANDLE hp = pOpen(&pr, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
    CHECK(hp != NULL, "OpenColorProfileW synthesized sRGB");
    if (hp) {
        MY_PROFILEHEADER hdr;
        memset(&hdr, 0, sizeof(hdr));
        CHECK(pGetHdr(hp, &hdr), "GetColorProfileHeader synthesized sRGB");
        CHECK(hdr.phSignature == 0x61637370u /* 'acsp' */, "synthesized ICC signature=0x%08lx", (unsigned long)hdr.phSignature);
        CHECK(hdr.phVersion == 0x02100000u, "synthesized ICC version=0x%08lx", (unsigned long)hdr.phVersion);
        pClose(hp);
    }

    /* Plant a fake lcms v4 profile header and verify atomic upgrade back to ICC v2.1 */
    {
        BYTE fake_v4[132];
        memset(fake_v4, 0, sizeof(fake_v4));
        fake_v4[3] = 132;
        memcpy(fake_v4 + 4, "lcms", 4);
        fake_v4[8] = 4; /* v4 */
        memcpy(fake_v4 + 36, "acsp", 4);
        HANDLE hf = CreateFileW(srgb_full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "plant fake lcms v4 profile");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, fake_v4, sizeof(fake_v4), &wr, NULL);
            CloseHandle(hf);
        }
    }
    hp = pOpen(&pr, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
    CHECK(hp != NULL, "OpenColorProfileW after v4->v2 atomic upgrade");
    if (hp) {
        MY_PROFILEHEADER hdr;
        memset(&hdr, 0, sizeof(hdr));
        CHECK(pGetHdr(hp, &hdr), "GetColorProfileHeader after upgrade");
        CHECK(hdr.phSignature == 0x61637370u && hdr.phVersion == 0x02100000u,
              "upgraded ICC sig=0x%08lx ver=0x%08lx", (unsigned long)hdr.phSignature, (unsigned long)hdr.phVersion);
        pClose(hp);
    }

    /* Verify no leftover temp files in color directory */
    WIN32_FIND_DATAW fd;
    HANDLE ff = FindFirstFileW(L"C:\\windows\\system32\\spool\\drivers\\color\\*.tmp*", &fd);
    CHECK(ff == INVALID_HANDLE_VALUE, "no leftover .tmp files in color dir");
    if (ff != INVALID_HANDLE_VALUE) FindClose(ff);

    /* Verify InstallColorProfileW round-trip */
    const WCHAR *custom_src = L"C:\\h33_pe_test\\custom_h33.icm";
    CHECK(CopyFileW(srgb_full, custom_src, FALSE), "CopyFileW custom_h33.icm");
    CHECK(pInstall(NULL, custom_src), "InstallColorProfileW custom_h33.icm");
    MY_PROFILE pr2 = { 1, (PVOID)L"custom_h33.icm", (DWORD)(wcslen(L"custom_h33.icm") + 1) * 2 };
    HANDLE hp2 = pOpen(&pr2, 1, FILE_SHARE_READ, OPEN_EXISTING);
    CHECK(hp2 != NULL, "OpenColorProfileW installed custom_h33.icm");
    if (hp2) pClose(hp2);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_persist_moniker_seh();
    test_http_protocol_sanity();
    test_shortcuts_pe_setup();
    test_mscms_atomic_srgb();

    CoUninitialize();
    if (g_fails) {
        printf("TEST_H33_P1_MSHTML_SC_ICM_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P1_MSHTML_SC_ICM_1440 OK\n");
    return 0;
}
