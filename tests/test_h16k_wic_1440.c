/*
 * Hunt-16 Priority #5A WIC / Printing / t2embed / usp10 regression test:
 *   - H16K-1  : wic_proxy.cpp COM slot probe + tt::AppCall across WIC proxy exports
 *   - H16K-2  : winspool/winspool_ext non-LAA i386 AddPrinter/SetPrinter(2,8) DEVMODE & OpenPrinter TOCTOU
 *   - H16K-9  : wic_meta/wic_codecs SelfPin UAFs, post-AppCall raw writes, qr SEH unwind, MT locking
 *   - H16K-12 : t2embed/fontsub post-AppCall raw writes, rollback, and CreateFontPackage un-reprobed src
 *   - H16K-13 : usp10 10 unprobed Script* exports + ScriptJustify 64-bit overflow-safe accumulation
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <usp10.h>
#include <winspool.h>
#include <limits.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Cross-arch SEH helper (real RtlUnwindEx / RtlUnwind) ---- */
#define H16K_SEH_CODE 0xE0001616u
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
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
    int caught = 0;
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

/* ================================================================ H16K-1: WIC COM proxies */

typedef HRESULT (WINAPI *pfn_IEnumString_Reset_Proxy)(IEnumString *);
typedef HRESULT (WINAPI *pfn_IWICBitmapSource_GetSize_Proxy)(IWICBitmapSource *, UINT *, UINT *);
typedef HRESULT (WINAPI *pfn_IWICColorTransform_Init_Proxy)(IWICColorTransform *, IWICBitmapSource *,
    IWICColorContext *, IWICColorContext *, const GUID *);

typedef struct {
    IEnumStringVtbl *lpVtbl;
    LONG refs;
    int reset_calls;
    int raise_seh;
    HANDLE ev_in;
    volatile LONG *p_done;
} MockEnumStr;

static HRESULT WINAPI mes_qi(IEnumString *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumString)) {
        InterlockedIncrement(&((MockEnumStr *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mes_addref(IEnumString *s) { return (ULONG)InterlockedIncrement(&((MockEnumStr *)s)->refs); }
static ULONG WINAPI mes_release(IEnumString *s) { return (ULONG)InterlockedDecrement(&((MockEnumStr *)s)->refs); }
static HRESULT WINAPI mes_next(IEnumString *s, ULONG c, LPOLESTR *rg, ULONG *f) { (void)s; (void)c; (void)rg; if (f) *f = 0; return S_FALSE; }
static HRESULT WINAPI mes_skip(IEnumString *s, ULONG c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mes_reset(IEnumString *s)
{
    MockEnumStr *m = (MockEnumStr *)s;
    m->reset_calls++;
    if (m->raise_seh) RaiseException(H16K_SEH_CODE, 0, 0, NULL);
    if (m->ev_in && m->p_done) {
        SetEvent(m->ev_in);
        DWORD t0 = GetTickCount();
        while (!InterlockedCompareExchange(m->p_done, 0, 0) && GetTickCount() - t0 < 1000)
            YieldProcessor();
    }
    return S_OK;
}
static HRESULT WINAPI mes_clone(IEnumString *s, IEnumString **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }

static IEnumStringVtbl g_mes_vtbl = { mes_qi, mes_addref, mes_release, mes_next, mes_skip, mes_reset, mes_clone };

struct proxy_call_arg {
    pfn_IEnumString_Reset_Proxy reset_fn;
    pfn_IWICBitmapSource_GetSize_Proxy size_fn;
    pfn_IWICColorTransform_Init_Proxy xform_fn;
    void *iface;
    UINT w, h;
    HRESULT hr;
};
static void call_reset_proxy(void *p) { struct proxy_call_arg *a = (struct proxy_call_arg *)p; a->hr = a->reset_fn((IEnumString *)a->iface); }
static void call_size_proxy(void *p) { struct proxy_call_arg *a = (struct proxy_call_arg *)p; a->hr = a->size_fn((IWICBitmapSource *)a->iface, &a->w, &a->h); }
static void call_xform_proxy(void *p) { struct proxy_call_arg *a = (struct proxy_call_arg *)p; a->hr = a->xform_fn((IWICColorTransform *)a->iface, NULL, NULL, NULL, &GUID_WICPixelFormat32bppBGRA); }

static void test_h16k1_wic_proxy(void)
{
    HMODULE hwc = LoadLibraryW(L"windowscodecs.dll");
    HMODULE hwce = LoadLibraryW(L"windowscodecsext.dll");
    CHECK(hwc != NULL, "LoadLibrary windowscodecs.dll failed");
    CHECK(hwce != NULL, "LoadLibrary windowscodecsext.dll failed");
    if (!hwc || !hwce) return;

    pfn_IEnumString_Reset_Proxy pReset = (pfn_IEnumString_Reset_Proxy)GetProcAddress(hwc, "IEnumString_Reset_WIC_Proxy");
    pfn_IWICBitmapSource_GetSize_Proxy pSize = (pfn_IWICBitmapSource_GetSize_Proxy)GetProcAddress(hwc, "IWICBitmapSource_GetSize_Proxy");
    pfn_IWICColorTransform_Init_Proxy pXform = (pfn_IWICColorTransform_Init_Proxy)GetProcAddress(hwce, "IWICColorTransform_Initialize_Proxy");
    CHECK(pReset && pSize && pXform, "missing WIC proxy exports");
    if (!pReset || !pSize || !pXform) return;

    MockEnumStr mes = { &g_mes_vtbl, 1, 0, 0, NULL, NULL };
    CHECK(pReset((IEnumString *)&mes) == S_OK && mes.reset_calls == 1, "valid IEnumString_Reset_WIC_Proxy failed");

    /* SEH unwind through proxy */
    mes.raise_seh = 1;
    struct proxy_call_arg arg = { pReset, pSize, pXform, &mes, 0, 0, E_FAIL };
    struct seh_ctx sctx = { 0 };
    int caught = seh_call(call_reset_proxy, &arg, &sctx);
    CHECK(caught == 1 && sctx.code == H16K_SEH_CODE, "SEH through proxy caught=%d code=0x%lx", caught, (unsigned long)sctx.code);
    mes.raise_seh = 0;

    /* NX data-page vtable slot must be rejected cleanly */
    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc nx_page failed");
    if (nx_page) {
        memset(nx_page, 0xC3, 64);
        void *bad_vtbl[16];
        for (int i = 0; i < 16; i++) bad_vtbl[i] = nx_page;
        void *bad_obj = bad_vtbl;

        arg.iface = &bad_obj;
        arg.hr = S_OK;
        caught = seh_call(call_reset_proxy, &arg, &sctx);
        CHECK(caught == 0 && arg.hr == E_INVALIDARG, "NX Reset proxy caught=%d hr=0x%lx", caught, (unsigned long)arg.hr);

        arg.hr = S_OK;
        caught = seh_call(call_size_proxy, &arg, &sctx);
        CHECK(caught == 0 && arg.hr == E_INVALIDARG, "NX GetSize proxy caught=%d hr=0x%lx", caught, (unsigned long)arg.hr);

        arg.hr = S_OK;
        caught = seh_call(call_xform_proxy, &arg, &sctx);
        CHECK(caught == 0 && arg.hr == E_INVALIDARG, "NX ColorTransform proxy caught=%d hr=0x%lx", caught, (unsigned long)arg.hr);

        VirtualFree(nx_page, 0, MEM_RELEASE);
    }

    /* Unmapped iface pointer rejected cleanly */
    arg.iface = (void *)(uintptr_t)0x1000;
    arg.hr = S_OK;
    caught = seh_call(call_reset_proxy, &arg, &sctx);
    CHECK(caught == 0 && arg.hr == E_INVALIDARG, "unmapped Reset proxy caught=%d hr=0x%lx", caught, (unsigned long)arg.hr);
}

/* ================================================================ H16K-2: winspool DEVMODE */

static void test_h16k2_winspool_devmode(void)
{
    WCHAR pname[64];
    swprintf(pname, 64, L"TitaniaH16K2Prn_%lu", (unsigned long)GetCurrentProcessId());

    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof(dm);
    dm.dmFields = DM_ORIENTATION | DM_COPIES;
    dm.dmOrientation = DMORIENT_LANDSCAPE;
    dm.dmCopies = 7;

    PRINTER_INFO_2W pi2 = { 0 };
    pi2.pPrinterName = pname;
    pi2.pPortName = (LPWSTR)L"NUL:";
    pi2.pDriverName = (LPWSTR)L"Microsoft Print To PDF";
    pi2.pPrintProcessor = (LPWSTR)L"winprint";
    pi2.pDatatype = (LPWSTR)L"RAW";
    pi2.pDevMode = &dm;

    HANDLE hp = AddPrinterW(NULL, 2, (LPBYTE)&pi2);
    CHECK(hp != NULL, "AddPrinterW failed err=%lu", (unsigned long)GetLastError());
    if (!hp) return;

    BYTE buf[4096];
    DWORD needed = 0;
    memset(buf, 0, sizeof(buf));
    BOOL ok = GetPrinterW(hp, 2, buf, sizeof(buf), &needed);
    CHECK(ok, "GetPrinterW after AddPrinterW failed err=%lu", (unsigned long)GetLastError());
    if (ok) {
        PRINTER_INFO_2W *got = (PRINTER_INFO_2W *)buf;
        CHECK(got->pDevMode != NULL && got->pDevMode->dmOrientation == DMORIENT_LANDSCAPE && got->pDevMode->dmCopies == 7,
              "AddPrinterW dropped DEVMODE: dm=%p orient=%d copies=%d",
              (void *)got->pDevMode,
              got->pDevMode ? got->pDevMode->dmOrientation : -1,
              got->pDevMode ? got->pDevMode->dmCopies : -1);
    }

    /* SetPrinterW level 2 */
    dm.dmOrientation = DMORIENT_PORTRAIT;
    dm.dmCopies = 5;
    pi2.pDevMode = &dm;
    CHECK(SetPrinterW(hp, 2, (LPBYTE)&pi2, 0), "SetPrinterW(2) failed err=%lu", (unsigned long)GetLastError());
    memset(buf, 0, sizeof(buf));
    ok = GetPrinterW(hp, 2, buf, sizeof(buf), &needed);
    CHECK(ok, "GetPrinterW after SetPrinterW(2) failed");
    if (ok) {
        PRINTER_INFO_2W *got = (PRINTER_INFO_2W *)buf;
        CHECK(got->pDevMode != NULL && got->pDevMode->dmOrientation == DMORIENT_PORTRAIT && got->pDevMode->dmCopies == 5,
              "SetPrinterW(2) dropped DEVMODE: orient=%d copies=%d",
              got->pDevMode ? got->pDevMode->dmOrientation : -1,
              got->pDevMode ? got->pDevMode->dmCopies : -1);
    }

    /* SetPrinterW level 8 */
    dm.dmOrientation = DMORIENT_LANDSCAPE;
    dm.dmCopies = 9;
    PRINTER_INFO_8W pi8 = { &dm };
    CHECK(SetPrinterW(hp, 8, (LPBYTE)&pi8, 0), "SetPrinterW(8) failed err=%lu", (unsigned long)GetLastError());
    memset(buf, 0, sizeof(buf));
    ok = GetPrinterW(hp, 2, buf, sizeof(buf), &needed);
    CHECK(ok, "GetPrinterW after SetPrinterW(8) failed");
    if (ok) {
        PRINTER_INFO_2W *got = (PRINTER_INFO_2W *)buf;
        CHECK(got->pDevMode != NULL && got->pDevMode->dmOrientation == DMORIENT_LANDSCAPE && got->pDevMode->dmCopies == 9,
              "SetPrinterW(8) dropped DEVMODE: orient=%d copies=%d",
              got->pDevMode ? got->pDevMode->dmOrientation : -1,
              got->pDevMode ? got->pDevMode->dmCopies : -1);
    }

    /* OpenPrinterW with valid and invalid DEVMODE */
    HANDLE hp2 = NULL;
    dm.dmCopies = 4;
    PRINTER_DEFAULTSW pd = { NULL, &dm, PRINTER_ALL_ACCESS };
    CHECK(OpenPrinterW(pname, &hp2, &pd) && hp2 != NULL, "OpenPrinterW with DEVMODE failed err=%lu", (unsigned long)GetLastError());
    if (hp2) ClosePrinter(hp2);

    PRINTER_DEFAULTSW pd_bad = { NULL, (LPDEVMODEW)(uintptr_t)0x1000, PRINTER_ALL_ACCESS };
    hp2 = (HANDLE)(uintptr_t)0xDEAD;
    SetLastError(0);
    BOOL bad_ok = OpenPrinterW(pname, &hp2, &pd_bad);
    CHECK(!bad_ok && GetLastError() == ERROR_INVALID_PARAMETER, "OpenPrinterW bad DEVMODE ok=%d err=%lu", bad_ok, (unsigned long)GetLastError());

    DeletePrinter(hp);
    ClosePrinter(hp);
}

/* ================================================================ H16K-9: WIC meta & codecs */

typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
    IUnknown *release_on_seek;
    void *unmap_on_seek;
    void *unmap_on_read;
    int seek_armed;
    int read_armed;
} EvilStream;

static HRESULT WINAPI es_qi(IStream *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((EvilStream *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI es_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((EvilStream *)s)->refs); }
static ULONG WINAPI es_release(IStream *s) { return (ULONG)InterlockedDecrement(&((EvilStream *)s)->refs); }
static HRESULT WINAPI es_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    EvilStream *e = (EvilStream *)s;
    if (e->read_armed) {
        e->read_armed = 0;
        if (e->release_on_seek) { IUnknown *u = e->release_on_seek; e->release_on_seek = NULL; IUnknown_Release(u); }
        if (e->unmap_on_read) { void *p = e->unmap_on_read; e->unmap_on_read = NULL; VirtualFree(p, 0, MEM_RELEASE); }
    }
    ULONG avail = e->pos < e->size ? e->size - e->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take && pv) memcpy(pv, e->data + e->pos, take);
    e->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI es_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten) { (void)s; (void)pv; (void)cb; if (pcbWritten) *pcbWritten = 0; return E_NOTIMPL; }
static HRESULT WINAPI es_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newPos)
{
    EvilStream *e = (EvilStream *)s;
    if (e->seek_armed) {
        e->seek_armed = 0;
        if (e->release_on_seek) { IUnknown *u = e->release_on_seek; e->release_on_seek = NULL; IUnknown_Release(u); }
        if (e->unmap_on_seek) { void *p = e->unmap_on_seek; e->unmap_on_seek = NULL; VirtualFree(p, 0, MEM_RELEASE); }
    }
    int64_t base = (origin == STREAM_SEEK_SET) ? 0 : (origin == STREAM_SEEK_CUR) ? (int64_t)e->pos : (int64_t)e->size;
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    e->pos = (ULONG)np;
    if (newPos) newPos->QuadPart = (ULONGLONG)e->pos;
    return S_OK;
}
static HRESULT WINAPI es_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI es_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI es_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI es_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI es_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI es_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI es_stat(IStream *s, STATSTG *st, DWORD f)
{
    EvilStream *e = (EvilStream *)s;
    (void)f;
    if (!st) return STG_E_INVALIDPOINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = e->size;
    return S_OK;
}
static HRESULT WINAPI es_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_es_vtbl = {
    es_qi, es_addref, es_release, es_read, es_write, es_seek,
    es_setsize, es_copyto, es_commit, es_revert, es_lock, es_unlock, es_stat, es_clone
};

/* Mock IWICMetadataBlockWriter for H16K-9b */
typedef struct {
    IWICMetadataBlockWriterVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_on_fmt;
    int raise_on_count;
} EvilBlockWriter;

static HRESULT WINAPI ebw_qi(IWICMetadataBlockWriter *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataBlockReader) || IsEqualIID(riid, &IID_IWICMetadataBlockWriter)) {
        InterlockedIncrement(&((EvilBlockWriter *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ebw_addref(IWICMetadataBlockWriter *s) { return (ULONG)InterlockedIncrement(&((EvilBlockWriter *)s)->refs); }
static ULONG WINAPI ebw_release(IWICMetadataBlockWriter *s) { return (ULONG)InterlockedDecrement(&((EvilBlockWriter *)s)->refs); }
static HRESULT WINAPI ebw_get_fmt(IWICMetadataBlockWriter *s, GUID *g)
{
    EvilBlockWriter *b = (EvilBlockWriter *)s;
    if (b->release_on_fmt) {
        IUnknown *u = b->release_on_fmt;
        b->release_on_fmt = NULL;
        IUnknown_Release(u);
    }
    if (g) *g = GUID_ContainerFormatPng;
    return S_OK;
}
static HRESULT WINAPI ebw_get_count(IWICMetadataBlockWriter *s, UINT *cnt)
{
    EvilBlockWriter *b = (EvilBlockWriter *)s;
    if (b->raise_on_count) RaiseException(H16K_SEH_CODE, 0, 0, NULL);
    if (cnt) *cnt = 0;
    return S_OK;
}
static HRESULT WINAPI ebw_get_reader(IWICMetadataBlockWriter *s, UINT i, IWICMetadataReader **r) { (void)s; (void)i; if (r) *r = NULL; return WINCODEC_ERR_VALUEOUTOFRANGE; }
static HRESULT WINAPI ebw_get_enum(IWICMetadataBlockWriter *s, IEnumUnknown **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ebw_init_br(IWICMetadataBlockWriter *s, IWICMetadataBlockReader *br) { (void)s; (void)br; return S_OK; }
static HRESULT WINAPI ebw_get_writer(IWICMetadataBlockWriter *s, UINT i, IWICMetadataWriter **w) { (void)s; (void)i; if (w) *w = NULL; return WINCODEC_ERR_VALUEOUTOFRANGE; }
static HRESULT WINAPI ebw_add_writer(IWICMetadataBlockWriter *s, IWICMetadataWriter *w) { (void)s; (void)w; return S_OK; }
static HRESULT WINAPI ebw_set_writer(IWICMetadataBlockWriter *s, UINT i, IWICMetadataWriter *w) { (void)s; (void)i; (void)w; return S_OK; }
static HRESULT WINAPI ebw_rem_writer(IWICMetadataBlockWriter *s, UINT i) { (void)s; (void)i; return S_OK; }

static IWICMetadataBlockWriterVtbl g_ebw_vtbl = {
    ebw_qi, ebw_addref, ebw_release, ebw_get_fmt, ebw_get_count, ebw_get_reader, ebw_get_enum,
    ebw_init_br, ebw_get_writer, ebw_add_writer, ebw_set_writer, ebw_rem_writer
};

struct get_stream_arg { IWICStreamProvider *sp; IStream **out; HRESULT hr; };
static void call_get_stream(void *p) { struct get_stream_arg *a = (struct get_stream_arg *)p; a->hr = IWICStreamProvider_GetStream(a->sp, a->out); }

struct qw_call_arg { IWICMetadataQueryWriter *qw; PROPVARIANT *pv; IEnumString **en; HRESULT hr; };
static void call_qw_get(void *p) { struct qw_call_arg *a = (struct qw_call_arg *)p; a->hr = IWICMetadataQueryWriter_GetMetadataByName(a->qw, L"/tEXt/Key", a->pv); }
static void call_qw_enum(void *p) { struct qw_call_arg *a = (struct qw_call_arg *)p; a->hr = IWICMetadataQueryWriter_GetEnumerator(a->qw, a->en); }

struct mri_call_arg { IWICMetadataReaderInfo *mri; IStream *stm; BOOL *out; HRESULT hr; };
static void call_mri_match(void *p) { struct mri_call_arg *a = (struct mri_call_arg *)p; a->hr = IWICMetadataReaderInfo_MatchesPattern(a->mri, &GUID_ContainerFormatPng, a->stm, a->out); }

struct di_call_arg { IWICBitmapDecoderInfo *di; IStream *stm; BOOL *out; HRESULT hr; };
static void call_di_match(void *p) { struct di_call_arg *a = (struct di_call_arg *)p; a->hr = IWICBitmapDecoderInfo_MatchesPattern(a->di, a->stm, a->out); }

/* Mock IUnknown for R1 findings 1-3 (EnumItems::Next, QueryWriter::SetMetadataByName, load_stream SEH) */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_on_addref;
    void *unmap_on_addref;
    int addref_armed;
    int raise_on_release;
} EvilUnk;

static HRESULT WINAPI eu_qi(IUnknown *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((EvilUnk *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI eu_addref(IUnknown *s)
{
    EvilUnk *e = (EvilUnk *)s;
    ULONG r = (ULONG)InterlockedIncrement(&e->refs);
    if (e->addref_armed) {
        e->addref_armed = 0;
        if (e->release_on_addref) { IUnknown *u = e->release_on_addref; e->release_on_addref = NULL; IUnknown_Release(u); }
        if (e->unmap_on_addref) { void *p = e->unmap_on_addref; e->unmap_on_addref = NULL; VirtualFree(p, 0, MEM_RELEASE); }
    }
    return r;
}
static ULONG WINAPI eu_release(IUnknown *s)
{
    EvilUnk *e = (EvilUnk *)s;
    ULONG r = (ULONG)InterlockedDecrement(&e->refs);
    if (e->raise_on_release) {
        e->raise_on_release = 0;
        RaiseException(H16K_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static IUnknownVtbl g_eu_vtbl = { eu_qi, eu_addref, eu_release };

struct enum_next_arg { IWICEnumMetadataItem *en; ULONG n; PROPVARIANT *ids; PROPVARIANT *vals; ULONG *fetched; HRESULT hr; };
static void call_enum_next(void *p) { struct enum_next_arg *a = (struct enum_next_arg *)p; a->hr = IWICEnumMetadataItem_Next(a->en, a->n, NULL, a->ids, a->vals, a->fetched); }

struct gvbi_arg { IWICMetadataReader *mr; UINT idx; PROPVARIANT *sc; PROPVARIANT *id; PROPVARIANT *val; HRESULT hr; };
static void call_gvbi(void *p) { struct gvbi_arg *a = (struct gvbi_arg *)p; a->hr = IWICMetadataReader_GetValueByIndex(a->mr, a->idx, a->sc, a->id, a->val); }

struct qw_set_arg { IWICMetadataQueryWriter *qw; const WCHAR *name; const PROPVARIANT *pv; HRESULT hr; };
static void call_qw_set(void *p) { struct qw_set_arg *a = (struct qw_set_arg *)p; a->hr = IWICMetadataQueryWriter_SetMetadataByName(a->qw, a->name, a->pv); }

struct loadex_arg { IWICPersistStream *ps; IStream *s; HRESULT hr; };
static void call_loadex(void *p) { struct loadex_arg *a = (struct loadex_arg *)p; a->hr = IWICPersistStream_LoadEx(a->ps, a->s, NULL, 0); }

struct mt_wic_ctx {
    IWICMetadataWriter *mw;
    IWICPersistStream *ps;
    IWICStreamProvider *sp;
    IWICMetadataQueryWriter *qw;
    volatile LONG go;
};

static DWORD WINAPI mt_wic_worker(void *param)
{
    struct mt_wic_ctx *ctx = (struct mt_wic_ctx *)param;
    while (!InterlockedCompareExchange(&ctx->go, 0, 0)) YieldProcessor();
    for (int i = 0; i < 60; i++) {
        WCHAR kbuf[32];
        swprintf(kbuf, 32, L"k%d", i % 5);
        PROPVARIANT id, val, outv;
        memset(&id, 0, sizeof(id)); memset(&val, 0, sizeof(val)); memset(&outv, 0, sizeof(outv));
        id.vt = VT_LPWSTR; id.pwszVal = kbuf;
        val.vt = VT_LPWSTR; val.pwszVal = (LPWSTR)L"val";
        IWICMetadataWriter_SetValue(ctx->mw, NULL, &id, &val);
        if (SUCCEEDED(IWICMetadataWriter_GetValue(ctx->mw, NULL, &id, &outv))) PropVariantClear(&outv);
        UINT cnt = 0;
        IWICMetadataWriter_GetCount(ctx->mw, &cnt);
        if (cnt > 0) {
            PROPVARIANT o1, o2, o3;
            memset(&o1, 0, sizeof(o1)); memset(&o2, 0, sizeof(o2)); memset(&o3, 0, sizeof(o3));
            if (SUCCEEDED(IWICMetadataWriter_GetValueByIndex(ctx->mw, 0, &o1, &o2, &o3))) {
                PropVariantClear(&o1); PropVariantClear(&o2); PropVariantClear(&o3);
            }
        }
        if ((i & 7) == 0) IWICMetadataWriter_RemoveValue(ctx->mw, NULL, &id);
        if ((i & 15) == 0) {
            IStream *st = NULL;
            if (SUCCEEDED(IWICStreamProvider_GetStream(ctx->sp, &st)) && st) IStream_Release(st);
        }
        if (ctx->qw) {
            WCHAR qname[32];
            swprintf(qname, 32, L"/tEXt/k%d", i % 5);
            PROPVARIANT qv, qout;
            memset(&qv, 0, sizeof(qv)); memset(&qout, 0, sizeof(qout));
            qv.vt = VT_LPWSTR; qv.pwszVal = (LPWSTR)L"hello";
            IWICMetadataQueryWriter_SetMetadataByName(ctx->qw, qname, &qv);
            if (SUCCEEDED(IWICMetadataQueryWriter_GetMetadataByName(ctx->qw, qname, &qout))) PropVariantClear(&qout);
            if ((i & 7) == 0) IWICMetadataQueryWriter_RemoveMetadataByName(ctx->qw, qname);
            if ((i & 15) == 0) {
                IEnumString *en = NULL;
                if (SUCCEEDED(IWICMetadataQueryWriter_GetEnumerator(ctx->qw, &en)) && en) IEnumString_Release(en);
            }
        }
    }
    return 0;
}

static void test_h16k9_wic_meta_codecs(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance WICImagingFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IWICComponentFactory *cfac = NULL;
    hr = IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cfac);
    CHECK(SUCCEEDED(hr) && cfac != NULL, "QI IWICComponentFactory hr=0x%lx", (unsigned long)hr);

    /* 9a: MetaReader::StreamProvSub::GetStream SelfPin + post-AppCall raw write */
    {
        IWICMetadataReader *mr = NULL;
        hr = CoCreateInstance(&CLSID_WICUnknownMetadataReader, NULL, CLSCTX_INPROC_SERVER, &IID_IWICMetadataReader, (void **)&mr);
        CHECK(SUCCEEDED(hr) && mr != NULL, "create UnknownMetadataReader hr=0x%lx", (unsigned long)hr);
        if (mr) {
            IWICPersistStream *ps = NULL;
            IWICStreamProvider *sp = NULL;
            IWICMetadataReader_QueryInterface(mr, &IID_IWICPersistStream, (void **)&ps);
            IWICMetadataReader_QueryInterface(mr, &IID_IWICStreamProvider, (void **)&sp);
            CHECK(ps && sp, "QI PersistStream/StreamProvider failed");
            if (ps && sp) {
                static const BYTE payload[4] = { 1, 2, 3, 4 };
                EvilStream es = { &g_es_vtbl, 1, payload, 4, 0, NULL, NULL, NULL, 0, 0 };
                hr = IWICPersistStream_LoadEx(ps, (IStream *)&es, NULL, 0);
                CHECK(SUCCEEDED(hr), "LoadEx hr=0x%lx", (unsigned long)hr);
                IWICPersistStream_Release(ps); ps = NULL;
                IWICMetadataReader_Release(mr); mr = NULL;
                /* Now sp holds the SOLE ref to MetaReader! */
                IStream **out_page = (IStream **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(out_page != NULL, "VirtualAlloc out_page");
                if (out_page) {
                    es.release_on_seek = (IUnknown *)sp;
                    es.unmap_on_seek = out_page;
                    es.seek_armed = 1;
                    struct get_stream_arg a = { sp, out_page, S_OK };
                    struct seh_ctx sctx = { 0 };
                    int caught = seh_call(call_get_stream, &a, &sctx);
                    CHECK(caught == 0 && a.hr == E_INVALIDARG, "GetStream post-AppCall/SelfPin caught=%d hr=0x%lx", caught, (unsigned long)a.hr);
                    CHECK(es.refs == 1, "GetStream leaked stream ref: refs=%ld", (long)es.refs);
                }
            }
            if (ps) IWICPersistStream_Release(ps);
            if (mr) IWICMetadataReader_Release(mr);
        }
    }

    /* 9b: QueryWriter::GetMetadataByName SelfPin + qr SEH unwind */
    if (cfac) {
        EvilBlockWriter bw = { &g_ebw_vtbl, 1, NULL, 0 };
        IWICMetadataQueryWriter *qw = NULL;
        hr = IWICComponentFactory_CreateQueryWriterFromBlockWriter(cfac, (IWICMetadataBlockWriter *)&bw, &qw);
        CHECK(SUCCEEDED(hr) && qw != NULL, "CreateQueryWriterFromBlockWriter hr=0x%lx", (unsigned long)hr);
        if (qw) {
            /* SelfPin test: GetContainerFormat releases caller's sole ref to qw */
            bw.release_on_fmt = (IUnknown *)qw;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            struct qw_call_arg a = { qw, &pv, NULL, S_OK };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_qw_get, &a, &sctx);
            CHECK(caught == 0 && a.hr == WINCODEC_ERR_PROPERTYNOTFOUND, "QueryWriter SelfPin caught=%d hr=0x%lx", caught, (unsigned long)a.hr);
            CHECK(bw.refs == 1, "QueryWriter SelfPin bw.refs=%ld", (long)bw.refs);
        }

        /* SEH unwind inside GetMetadataByName & GetEnumerator must not leak qr holding bw */
        qw = NULL;
        hr = IWICComponentFactory_CreateQueryWriterFromBlockWriter(cfac, (IWICMetadataBlockWriter *)&bw, &qw);
        if (SUCCEEDED(hr) && qw) {
            bw.raise_on_count = 1;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            IEnumString *en = NULL;
            struct qw_call_arg a = { qw, &pv, &en, S_OK };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_qw_get, &a, &sctx);
            CHECK(caught == 1 && sctx.code == H16K_SEH_CODE, "QW GetMetadataByName SEH caught=%d", caught);
            sctx.code = 0;
            caught = seh_call(call_qw_enum, &a, &sctx);
            CHECK(caught == 1 && sctx.code == H16K_SEH_CODE, "QW GetEnumerator SEH caught=%d", caught);
            bw.raise_on_count = 0;
            IWICMetadataQueryWriter_Release(qw);
            CHECK(bw.refs == 1, "QW SEH leaked QueryReader ref on bw: refs=%ld", (long)bw.refs);
        }
    }

    /* 9c: MetadataReaderInfo::MatchesPattern & DecoderInfo::MatchesPattern */
    {
        static const BYTE png_sig[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n' };
        static const BYTE text_pat[8] = { 0, 0, 0, 4, 't', 'E', 'X', 't' };

        IWICComponentInfo *ci = NULL;
        hr = IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngDecoder, &ci);
        CHECK(SUCCEEDED(hr) && ci != NULL, "CreateComponentInfo PngDecoder hr=0x%lx", (unsigned long)hr);
        if (ci) {
            IWICBitmapDecoderInfo *di = NULL;
            IWICComponentInfo_QueryInterface(ci, &IID_IWICBitmapDecoderInfo, (void **)&di);
            CHECK(di != NULL, "QI IWICBitmapDecoderInfo");
            if (di) {
                EvilStream es = { &g_es_vtbl, 1, png_sig, 8, 0, NULL, NULL, NULL, 0, 0 };
                /* Unprobed bad r pointer */
                struct di_call_arg a = { di, (IStream *)&es, (BOOL *)(uintptr_t)0x1000, S_OK };
                struct seh_ctx sctx = { 0 };
                int caught = seh_call(call_di_match, &a, &sctx);
                CHECK(caught == 0 && a.hr == E_INVALIDARG, "DecoderInfo::MatchesPattern bad r caught=%d hr=0x%lx", caught, (unsigned long)a.hr);

                /* Post-AppCall unmapped r pointer */
                BOOL *rpage = (BOOL *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (rpage) {
                    es.pos = 0; es.unmap_on_read = rpage; es.read_armed = 1;
                    a.out = rpage; a.hr = S_OK;
                    caught = seh_call(call_di_match, &a, &sctx);
                    CHECK(caught == 0 && a.hr == E_INVALIDARG, "DecoderInfo::MatchesPattern unmapped r caught=%d hr=0x%lx", caught, (unsigned long)a.hr);
                }
                IWICBitmapDecoderInfo_Release(di);
            }
            IWICComponentInfo_Release(ci);
        }

        ci = NULL;
        hr = IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngTextMetadataReader, &ci);
        CHECK(SUCCEEDED(hr) && ci != NULL, "CreateComponentInfo PngTextReader hr=0x%lx", (unsigned long)hr);
        if (ci) {
            IWICMetadataReaderInfo *mri = NULL;
            IWICComponentInfo_QueryInterface(ci, &IID_IWICMetadataReaderInfo, (void **)&mri);
            CHECK(mri != NULL, "QI IWICMetadataReaderInfo");
            if (mri) {
                EvilStream es = { &g_es_vtbl, 1, text_pat, 8, 0, NULL, NULL, NULL, 0, 0 };
                BOOL *rpage = (BOOL *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (rpage) {
                    es.unmap_on_read = rpage; es.read_armed = 1;
                    struct mri_call_arg a = { mri, (IStream *)&es, rpage, S_OK };
                    struct seh_ctx sctx = { 0 };
                    int caught = seh_call(call_mri_match, &a, &sctx);
                    CHECK(caught == 0 && a.hr == E_INVALIDARG, "MetadataReaderInfo::MatchesPattern unmapped r caught=%d hr=0x%lx", caught, (unsigned long)a.hr);
                }
                IWICMetadataReaderInfo_Release(mri);
            }
            IWICComponentInfo_Release(ci);
        }
    }

    /* 9d: Concurrent MetaReader & QueryWriter stress */
    {
        IWICMetadataWriter *mw = NULL;
        hr = CoCreateInstance(&CLSID_WICPngTextMetadataWriter, NULL, CLSCTX_INPROC_SERVER, &IID_IWICMetadataWriter, (void **)&mw);
        IWICMetadataQueryWriter *qw = NULL;
        IWICImagingFactory_CreateQueryWriter(fac, &GUID_MetadataFormatChunktEXt, NULL, &qw);
        if (SUCCEEDED(hr) && mw) {
            IWICPersistStream *ps = NULL;
            IWICStreamProvider *sp = NULL;
            IWICMetadataWriter_QueryInterface(mw, &IID_IWICPersistStream, (void **)&ps);
            IWICMetadataWriter_QueryInterface(mw, &IID_IWICStreamProvider, (void **)&sp);
            struct mt_wic_ctx ctx = { mw, ps, sp, qw, 0 };
            HANDLE th[4];
            for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, mt_wic_worker, &ctx, 0, NULL);
            InterlockedExchange(&ctx.go, 1);
            WaitForMultipleObjects(4, th, TRUE, 10000);
            for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
            if (ps) IWICPersistStream_Release(ps);
            if (sp) IWICStreamProvider_Release(sp);
            IWICMetadataWriter_Release(mw);
            CHECK(1, "concurrent MetaReader/QueryWriter stress ok");
        }
        if (qw) IWICMetadataQueryWriter_Release(qw);
    }

    /* 9e (R1 #1/#2/#3): EnumItems::Next SelfPin+fetched rollback, GetValueByIndex partial poke,
     * standalone QueryWriter::SetMetadataByName post-AppCall name unmap, load_stream old_stream SEH */
    {
        /* R1 #1a: EnumItems::Next SelfPin + fetched unmap rollback */
        IWICMetadataWriter *mw = NULL;
        hr = CoCreateInstance(&CLSID_WICIfdMetadataWriter, NULL, CLSCTX_INPROC_SERVER, &IID_IWICMetadataWriter, (void **)&mw);
        CHECK(SUCCEEDED(hr) && mw != NULL, "R1 #1 create IfdMetadataWriter hr=0x%lx", (unsigned long)hr);
        if (mw) {
            EvilUnk eu = { &g_eu_vtbl, 1, NULL, NULL, 0, 0 };
            PROPVARIANT id1, v1, id2, v2;
            memset(&id1, 0, sizeof(id1)); memset(&v1, 0, sizeof(v1));
            memset(&id2, 0, sizeof(id2)); memset(&v2, 0, sizeof(v2));
            id1.vt = VT_UI2; id1.uiVal = 1;
            v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&eu;
            id2.vt = VT_UI2; id2.uiVal = 2;
            v2.vt = VT_UI4; v2.ulVal = 42;
            CHECK(SUCCEEDED(IWICMetadataWriter_SetValue(mw, NULL, &id1, &v1)), "R1 #1 SetValue 1");
            CHECK(SUCCEEDED(IWICMetadataWriter_SetValue(mw, NULL, &id2, &v2)), "R1 #1 SetValue 2");
            LONG base_refs = eu.refs; /* 2: caller + mw */

            IWICEnumMetadataItem *en = NULL;
            hr = IWICMetadataWriter_GetEnumerator(mw, &en);
            CHECK(SUCCEEDED(hr) && en != NULL, "R1 #1 GetEnumerator hr=0x%lx", (unsigned long)hr);
            if (en) {
                ULONG *fpage = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (fpage) {
                    PROPVARIANT ids[2], vals[2];
                    memset(ids, 0, sizeof(ids)); memset(vals, 0, sizeof(vals));
                    eu.release_on_addref = (IUnknown *)en; /* drops sole caller ref to en */
                    eu.unmap_on_addref = fpage;
                    eu.addref_armed = 1;
                    struct enum_next_arg a = { en, 2, ids, vals, fpage, S_OK };
                    struct seh_ctx sctx = { 0 };
                    int caught = seh_call(call_enum_next, &a, &sctx);
                    CHECK(caught == 0 && a.hr == E_INVALIDARG, "R1 #1 EnumItems::Next SelfPin+fetched caught=%d hr=0x%lx", caught, (unsigned long)a.hr);
                    CHECK(eu.refs == base_refs, "R1 #1 EnumItems::Next leaked ref on fetched failure: refs=%ld base=%ld", (long)eu.refs, (long)base_refs);
                }
            }

            /* R1 #1b: GetValueByIndex partial poke failure zeroes already-poked id slot */
            PROPVARIANT *vpage = (PROPVARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (vpage) {
                PROPVARIANT sc_out, id_out;
                memset(&sc_out, 0, sizeof(sc_out)); memset(&id_out, 0, sizeof(id_out));
                eu.release_on_addref = NULL;
                eu.unmap_on_addref = vpage;
                eu.addref_armed = 1;
                struct gvbi_arg ga = { (IWICMetadataReader *)mw, 0, &sc_out, &id_out, vpage, S_OK };
                struct seh_ctx sctx = { 0 };
                int caught = seh_call(call_gvbi, &ga, &sctx);
                CHECK(caught == 0 && ga.hr == E_INVALIDARG && id_out.vt == VT_EMPTY,
                      "R1 #1b GetValueByIndex partial poke caught=%d hr=0x%lx id_vt=%u", caught, (unsigned long)ga.hr, (unsigned)id_out.vt);
                CHECK(eu.refs == base_refs, "R1 #1b GetValueByIndex ref leak: refs=%ld base=%ld", (long)eu.refs, (long)base_refs);
            }

            /* R1 #3: MetaReader::load_stream old_stream SEH unwind leak */
            IWICPersistStream *ps = NULL;
            IWICMetadataWriter_QueryInterface(mw, &IID_IWICPersistStream, (void **)&ps);
            if (ps) {
                static const BYTE dummy[4] = { 0, 0, 0, 0 };
                EvilStream es = { &g_es_vtbl, 1, dummy, 4, 0, NULL, NULL, NULL, 0, 0 };
                hr = IWICPersistStream_LoadEx(ps, (IStream *)&es, NULL, 0);
                CHECK(SUCCEEDED(hr) && es.refs == 2, "R1 #3 LoadEx cached stream hr=0x%lx refs=%ld", (unsigned long)hr, (long)es.refs);
                /* Put EvilUnk in items, arm raise_on_release, then LoadEx(NULL) */
                CHECK(SUCCEEDED(IWICMetadataWriter_SetValue(mw, NULL, &id1, &v1)), "R1 #3 SetValue EvilUnk");
                eu.raise_on_release = 1;
                struct loadex_arg la = { ps, NULL, S_OK };
                struct seh_ctx sctx = { 0 };
                int caught = seh_call(call_loadex, &la, &sctx);
                CHECK(caught == 1 && sctx.code == H16K_SEH_CODE, "R1 #3 load_stream SEH caught=%d code=0x%lx", caught, (unsigned long)sctx.code);
                CHECK(es.refs == 1, "R1 #3 load_stream leaked old_stream on SEH unwind: refs=%ld", (long)es.refs);
                IWICPersistStream_Release(ps);
            }

            IWICMetadataWriter_Release(mw);
        }

        /* R1 #2: Standalone QueryWriter::SetMetadataByName post-AppCall unmapped name */
        IWICBitmapEncoder *enc = NULL;
        hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
        CHECK(SUCCEEDED(hr) && enc != NULL, "R1 #2 CreateEncoder hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && enc) {
            IWICStream *wstm = NULL;
            BYTE mem[256] = { 0 };
            hr = IWICImagingFactory_CreateStream(fac, &wstm);
            CHECK(SUCCEEDED(hr) && wstm != NULL, "R1 #2 CreateStream hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && wstm) {
                CHECK(SUCCEEDED(IWICStream_InitializeFromMemory(wstm, mem, sizeof(mem))), "R1 #2 InitStream");
                hr = IWICBitmapEncoder_Initialize(enc, (IStream *)wstm, WICBitmapEncoderNoCache);
                CHECK(SUCCEEDED(hr), "R1 #2 Encoder Init hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    IWICBitmapFrameEncode *fe = NULL;
                    hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL);
                    CHECK(SUCCEEDED(hr) && fe != NULL, "R1 #2 CreateNewFrame hr=0x%lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && fe) {
                        hr = IWICBitmapFrameEncode_Initialize(fe, NULL);
                        CHECK(SUCCEEDED(hr), "R1 #2 Frame Init hr=0x%lx", (unsigned long)hr);
                        IWICMetadataQueryWriter *sqw = NULL;
                        hr = IWICBitmapFrameEncode_GetMetadataQueryWriter(fe, &sqw);
                        CHECK(SUCCEEDED(hr) && sqw != NULL, "R1 #2 GetMetadataQueryWriter hr=0x%lx", (unsigned long)hr);
                        if (SUCCEEDED(hr) && sqw) {
                            WCHAR *npage = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                            CHECK(npage != NULL, "R1 #2 VirtualAlloc npage");
                            if (npage) {
                                wcscpy(npage, L"/xmp/TestKey");
                                EvilUnk eu = { &g_eu_vtbl, 1, NULL, npage, 1, 0 };
                                PROPVARIANT pv;
                                memset(&pv, 0, sizeof(pv));
                                pv.vt = VT_UNKNOWN; pv.punkVal = (IUnknown *)&eu;
                                struct qw_set_arg sa = { sqw, npage, &pv, S_OK };
                                struct seh_ctx sctx = { 0 };
                                int caught = seh_call(call_qw_set, &sa, &sctx);
                                /* 6a6b2b9d9 snapshots name at entry before wic_pv_copy/AddRef, so unmapping npage
                                 * inside EvilUnk::AddRef does not fail SetMetadataByName; f->meta holds 1 ref
                                 * until sqw, fe, and enc are all released. */
                                CHECK(caught == 0 && sa.hr == S_OK, "R1 #2 SetMetadataByName snapshotted name caught=%d hr=0x%lx", caught, (unsigned long)sa.hr);
                                CHECK(eu.refs == 2, "R1 #2 SetMetadataByName expected qw ref: refs=%ld", (long)eu.refs);
                                IWICMetadataQueryWriter_Release(sqw); sqw = NULL;
                                IWICBitmapFrameEncode_Release(fe);    fe  = NULL;
                                IWICStream_Release(wstm);             wstm = NULL;
                                IWICBitmapEncoder_Release(enc);       enc = NULL;
                                CHECK(eu.refs == 1, "R1 #2 SetMetadataByName ref released with enc/qw: refs=%ld", (long)eu.refs);
                            }
                            if (sqw) IWICMetadataQueryWriter_Release(sqw);
                        }
                        if (fe) IWICBitmapFrameEncode_Release(fe);
                    }
                }
                if (wstm) IWICStream_Release(wstm);
            }
            if (enc) IWICBitmapEncoder_Release(enc);
        }
    }

    if (cfac) IWICComponentFactory_Release(cfac);
    IWICImagingFactory_Release(fac);
}

/* ================================================================ H16K-12: t2embed / fontsub */

typedef LONG (WINAPI *pfn_TTLoadEmbeddedFont)(HANDLE *, ULONG, ULONG *, ULONG, ULONG *,
    void *, void *, LPWSTR, LPSTR, void *);
typedef LONG (WINAPI *pfn_TTGetEmbeddedFontInfo)(ULONG, ULONG *, ULONG, ULONG *, void *, void *, void *);
typedef ULONG (__cdecl *pfn_CreateFontPackage)(const unsigned char *, ULONG, unsigned char **, ULONG *, ULONG *,
    unsigned short, unsigned short, unsigned short, unsigned short, unsigned short, unsigned short,
    const unsigned short *, unsigned short, void *, void *, void *, void *);

static void wr_be16(BYTE *p, uint16_t v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void wr_be32(BYTE *p, uint32_t v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }

/* Build a minimal valid SFNT (head + OS/2 table with chosen fsType) */
static size_t build_min_sfnt(BYTE *buf, uint16_t fsType)
{
    memset(buf, 0, 256);
    /* Offset table: sfntVersion=0x00010000, numTables=2 */
    wr_be32(buf + 0, 0x00010000u);
    wr_be16(buf + 4, 2);
    /* Table 0: "OS/2" at offset 44, length 96 */
    memcpy(buf + 12, "OS/2", 4);
    wr_be32(buf + 20, 44);
    wr_be32(buf + 24, 96);
    /* Table 1: "head" at offset 140, length 54 */
    memcpy(buf + 28, "head", 4);
    wr_be32(buf + 36, 140);
    wr_be32(buf + 40, 54);
    /* OS/2 fsType at table offset + 8 */
    wr_be16(buf + 44 + 8, fsType);
    return 194;
}

struct t2_reader_ctx {
    const BYTE *data;
    ULONG len;
    ULONG pos;
    void *unmap_at_eof;
};

static ULONG __cdecl t2_evil_read(void *ctx_p, void *dst, ULONG cb)
{
    struct t2_reader_ctx *c = (struct t2_reader_ctx *)ctx_p;
    if (c->pos >= c->len) {
        if (c->unmap_at_eof) {
            void *p = c->unmap_at_eof;
            c->unmap_at_eof = NULL;
            VirtualFree(p, 0, MEM_RELEASE);
        }
        return 0;
    }
    ULONG rem = c->len - c->pos;
    ULONG take = cb < rem ? cb : rem;
    memcpy(dst, c->data + c->pos, take);
    c->pos += take;
    return take;
}

struct t2_load_arg {
    pfn_TTLoadEmbeddedFont fn;
    HANDLE *ph; ULONG *ppriv; ULONG *pstat;
    struct t2_reader_ctx *rctx;
    LONG ret;
};
static void call_t2_load(void *p)
{
    struct t2_load_arg *a = (struct t2_load_arg *)p;
    a->ret = a->fn(a->ph, 0, a->ppriv, 0, a->pstat, (void *)t2_evil_read, a->rctx, NULL, NULL, NULL);
}

struct t2_info_arg {
    pfn_TTGetEmbeddedFontInfo fn;
    ULONG *ppriv; ULONG *pstat;
    struct t2_reader_ctx *rctx;
    LONG ret;
};
static void call_t2_info(void *p)
{
    struct t2_info_arg *a = (struct t2_info_arg *)p;
    a->ret = a->fn(0, a->ppriv, 0, a->pstat, (void *)t2_evil_read, a->rctx, NULL);
}

static void *g_cfp_unmap = NULL;
static LONG g_cfp_frees = 0;
static void *__cdecl cfp_evil_alloc(size_t n)
{
    if (g_cfp_unmap) {
        void *p = g_cfp_unmap;
        g_cfp_unmap = NULL;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    return malloc(n ? n : 1);
}
static void *__cdecl cfp_realloc(void *p, size_t n) { return realloc(p, n); }
static void __cdecl cfp_free(void *p) { InterlockedIncrement(&g_cfp_frees); free(p); }

struct cfp_arg {
    pfn_CreateFontPackage fn;
    const BYTE *src;
    ULONG src_len;
    unsigned char **dest;
    ULONG *dest_len;
    ULONG *written;
    ULONG ret;
};
static void call_cfp(void *p)
{
    struct cfp_arg *a = (struct cfp_arg *)p;
    a->ret = a->fn(a->src, a->src_len, a->dest, a->dest_len, a->written,
                   0, 0, 0, 0, 0, 0, NULL, 0,
                   (void *)cfp_evil_alloc, (void *)cfp_realloc, (void *)cfp_free, NULL);
}

static void test_h16k12_t2embed(void)
{
    HMODULE ht2 = LoadLibraryW(L"t2embed.dll");
    HMODULE hfs = LoadLibraryW(L"fontsub.dll");
    CHECK(ht2 != NULL && hfs != NULL, "LoadLibrary t2embed/fontsub failed");
    if (!ht2 || !hfs) return;

    pfn_TTLoadEmbeddedFont pLoad = (pfn_TTLoadEmbeddedFont)GetProcAddress(ht2, "TTLoadEmbeddedFont");
    pfn_TTGetEmbeddedFontInfo pInfo = (pfn_TTGetEmbeddedFontInfo)GetProcAddress(ht2, "TTGetEmbeddedFontInfo");
    pfn_CreateFontPackage pCfp = (pfn_CreateFontPackage)GetProcAddress(hfs, "CreateFontPackage");
    CHECK(pLoad && pInfo && pCfp, "missing t2embed/fontsub exports");
    if (!pLoad || !pInfo || !pCfp) return;

    /* 12a (NOEMBEDDING path): TTLoadEmbeddedFont unmaps pulPrivStatus on EOF */
    BYTE sfnt_noemb[256];
    size_t sfnt_noemb_len = build_min_sfnt(sfnt_noemb, 0x0002 /* restricted/no-embedding */);
    {
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc page");
        if (page) {
            struct t2_reader_ctx rctx = { sfnt_noemb, (ULONG)sfnt_noemb_len, 0, page };
            struct t2_load_arg a = { pLoad, (HANDLE *)page, (ULONG *)(page + 16), (ULONG *)(page + 32), &rctx, 0 };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_t2_load, &a, &sctx);
            CHECK(caught == 0 && a.ret != 0, "TTLoadEmbeddedFont(noemb) post-AppCall caught=%d ret=0x%lx", caught, (unsigned long)a.ret);
        }
    }

    /* 12a (success/installable path with real GDI font data): TTLoadEmbeddedFont unmaps out page on EOF */
    {
        HDC hdc = CreateCompatibleDC(NULL);
        HFONT hf = CreateFontW(16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        HGDIOBJ oldf = SelectObject(hdc, hf);
        DWORD fsz = GetFontData(hdc, 0, 0, NULL, 0);
        if (fsz != GDI_ERROR && fsz >= 12 && fsz <= 16u * 1024u * 1024u) {
            BYTE *fbuf = (BYTE *)malloc(fsz);
            if (fbuf && GetFontData(hdc, 0, 0, fbuf, fsz) == fsz) {
                BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (page) {
                    struct t2_reader_ctx rctx = { fbuf, fsz, 0, page };
                    struct t2_load_arg a = { pLoad, (HANDLE *)page, (ULONG *)(page + 16), (ULONG *)(page + 32), &rctx, 0 };
                    struct seh_ctx sctx = { 0 };
                    int caught = seh_call(call_t2_load, &a, &sctx);
                    CHECK(caught == 0 && a.ret != 0, "TTLoadEmbeddedFont(real) post-AppCall caught=%d ret=0x%lx", caught, (unsigned long)a.ret);
                }
            }
            free(fbuf);
        }
        SelectObject(hdc, oldf);
        if (hf) DeleteObject(hf);
        DeleteDC(hdc);
    }

    /* 12b: TTGetEmbeddedFontInfo unmaps out page on EOF */
    BYTE sfnt_ok[256];
    size_t sfnt_ok_len = build_min_sfnt(sfnt_ok, 0x0000);
    {
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (page) {
            struct t2_reader_ctx rctx = { sfnt_ok, (ULONG)sfnt_ok_len, 0, page };
            struct t2_info_arg a = { pInfo, (ULONG *)page, (ULONG *)(page + 16), &rctx, 0 };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_t2_info, &a, &sctx);
            CHECK(caught == 0 && a.ret != 0, "TTGetEmbeddedFontInfo post-AppCall caught=%d ret=0x%lx", caught, (unsigned long)a.ret);
        }
    }

    /* 12c case 1: CreateFontPackage allocfn unmaps src */
    {
        BYTE *src_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (src_page) {
            memcpy(src_page, sfnt_ok, sfnt_ok_len);
            unsigned char *dest = NULL;
            ULONG dest_len = 0, written = 0;
            g_cfp_unmap = src_page;
            g_cfp_frees = 0;
            struct cfp_arg a = { pCfp, src_page, (ULONG)sfnt_ok_len, &dest, &dest_len, &written, 0 };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_cfp, &a, &sctx);
            CHECK(caught == 0 && a.ret == 1000 && g_cfp_frees == 1,
                  "CreateFontPackage unmapped src caught=%d ret=%lu frees=%ld",
                  caught, (unsigned long)a.ret, (long)g_cfp_frees);
        }
    }

    /* 12c case 2: CreateFontPackage allocfn unmaps dest/dest_len/written page */
    {
        BYTE *out_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (out_page) {
            g_cfp_unmap = out_page;
            g_cfp_frees = 0;
            struct cfp_arg a = { pCfp, sfnt_ok, (ULONG)sfnt_ok_len,
                                 (unsigned char **)out_page, (ULONG *)(out_page + 16), (ULONG *)(out_page + 32), 0 };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_cfp, &a, &sctx);
            CHECK(caught == 0 && a.ret == 1000 && g_cfp_frees == 1,
                  "CreateFontPackage unmapped out caught=%d ret=%lu frees=%ld",
                  caught, (unsigned long)a.ret, (long)g_cfp_frees);
        }
    }
}

/* ================================================================ H16K-13: usp10 probes + ScriptJustify */

struct usp_arg {
    int which;
    HDC hdc;
    SCRIPT_CACHE sc;
    HRESULT hr;
};

static void call_usp_bad(void *p)
{
    struct usp_arg *a = (struct usp_arg *)p;
    void *bad = (void *)(uintptr_t)0x1000;
    int num = 0;
    const SCRIPT_PROPERTIES **props = NULL;
    SCRIPT_CONTROL ctl = { 0 };
    SCRIPT_STATE st = { 0 };
    ULONG tags[4] = { 0 };
    WORD alts[4] = { 0 };
    WORD out_g = 0;
    int out_adv = 0;
    GOFFSET out_off = { 0, 0 };
    GOFFSET in_off = { 1, 2 };
    switch (a->which) {
    case 0: a->hr = ScriptGetProperties((const SCRIPT_PROPERTIES ***)bad, &num); break;
    case 1: a->hr = ScriptGetProperties(&props, (int *)bad); break;
    case 2: a->hr = ScriptIsComplex((const WCHAR *)bad, 4, SIC_COMPLEX); break;
    case 3: a->hr = ScriptRecordDigitSubstitution(0x409, (SCRIPT_DIGITSUBSTITUTE *)bad); break;
    case 4: a->hr = ScriptApplyDigitSubstitution((const SCRIPT_DIGITSUBSTITUTE *)bad, &ctl, &st); break;
    case 5: a->hr = ScriptApplyDigitSubstitution(NULL, (SCRIPT_CONTROL *)bad, &st); break;
    case 6: a->hr = ScriptApplyDigitSubstitution(NULL, &ctl, (SCRIPT_STATE *)bad); break;
    case 7: a->hr = ScriptGetFontScriptTags(a->hdc, &a->sc, (SCRIPT_ANALYSIS *)bad, 4, tags, &num); break;
    case 8: a->hr = ScriptGetFontScriptTags(a->hdc, &a->sc, NULL, 4, (OPENTYPE_TAG *)bad, &num); break;
    case 9: a->hr = ScriptGetFontScriptTags(a->hdc, &a->sc, NULL, 4, tags, (int *)bad); break;
    case 10: a->hr = ScriptGetFontLanguageTags(a->hdc, &a->sc, (SCRIPT_ANALYSIS *)bad, 0, 4, tags, &num); break;
    case 11: a->hr = ScriptGetFontLanguageTags(a->hdc, &a->sc, NULL, 0, 4, (OPENTYPE_TAG *)bad, &num); break;
    case 12: a->hr = ScriptGetFontFeatureTags(a->hdc, &a->sc, (SCRIPT_ANALYSIS *)bad, 0, 0, 4, tags, &num); break;
    case 13: a->hr = ScriptGetFontFeatureTags(a->hdc, &a->sc, NULL, 0, 0, 4, tags, (int *)bad); break;
    case 14: a->hr = ScriptGetFontAlternateGlyphs(a->hdc, &a->sc, (SCRIPT_ANALYSIS *)bad, 0, 0, 0, 1, 4, alts, &num); break;
    case 15: a->hr = ScriptGetFontAlternateGlyphs(a->hdc, &a->sc, NULL, 0, 0, 0, 1, 4, (WORD *)bad, &num); break;
    case 16: a->hr = ScriptSubstituteSingleGlyph(a->hdc, &a->sc, (SCRIPT_ANALYSIS *)bad, 0, 0, 0, 0, 1, &out_g); break;
    case 17: a->hr = ScriptSubstituteSingleGlyph(a->hdc, &a->sc, NULL, 0, 0, 0, 0, 1, (WORD *)bad); break;
    case 18: a->hr = ScriptPositionSingleGlyph(a->hdc, &a->sc, (SCRIPT_ANALYSIS *)bad, 0, 0, 0, 0, 1, 10, in_off, &out_adv, &out_off); break;
    case 19: a->hr = ScriptPositionSingleGlyph(a->hdc, &a->sc, NULL, 0, 0, 0, 0, 1, 10, in_off, (int *)bad, &out_off); break;
    case 20: a->hr = ScriptPositionSingleGlyph(a->hdc, &a->sc, NULL, 0, 0, 0, 0, 1, 10, in_off, &out_adv, (GOFFSET *)bad); break;
    }
}

static void test_h16k13_usp10(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ oldf = SelectObject(hdc, hf);

    struct usp_arg a = { 0, hdc, NULL, S_OK };
    for (int i = 0; i <= 20; i++) {
        a.which = i;
        a.hr = S_OK;
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(call_usp_bad, &a, &sctx);
        CHECK(caught == 0 && a.hr == E_INVALIDARG, "usp10 bad-ptr case %d: caught=%d hr=0x%lx", i, caught, (unsigned long)a.hr);
    }

    if (a.sc) ScriptFreeCache(&a.sc);
    SelectObject(hdc, oldf);
    if (hf) DeleteObject(hf);
    DeleteDC(hdc);

    /* ScriptJustify signed 32-bit overflow UB */
    SCRIPT_VISATTR va[3];
    memset(va, 0, sizeof(va));
    va[0].uJustification = SCRIPT_JUSTIFY_BLANK;
    va[1].uJustification = SCRIPT_JUSTIFY_BLANK;
    va[2].uJustification = SCRIPT_JUSTIFY_BLANK;

    int adv0[3] = { 1000000000, 1000000000, 1000000000 };
    int just0[3] = { -1, -1, -1 };
    HRESULT hr = ScriptJustify(va, adv0, 3, 0, 0, just0);
    CHECK(hr == S_OK && just0[0] == 0 && just0[1] == 0 && just0[2] == 0,
          "ScriptJustify 3*1e9: hr=0x%lx j=%d,%d,%d", (unsigned long)hr, just0[0], just0[1], just0[2]);

    int adv1[2] = { INT_MAX, INT_MAX };
    int just1[2] = { -1, -1 };
    hr = ScriptJustify(va, adv1, 2, 0, 0, just1);
    CHECK(hr == S_OK && just1[0] == 0 && just1[1] == 0,
          "ScriptJustify INT_MAX+INT_MAX: hr=0x%lx j=%d,%d", (unsigned long)hr, just1[0], just1[1]);

    int adv2[2] = { INT_MIN, 100 };
    int just2[2] = { -1, -1 };
    va[1].uJustification = SCRIPT_JUSTIFY_NONE;
    hr = ScriptJustify(va, adv2, 2, 0, 0, just2);
    CHECK(hr == S_OK && just2[0] == 0 && just2[1] == 100,
          "ScriptJustify INT_MIN: hr=0x%lx j=%d,%d", (unsigned long)hr, just2[0], just2[1]);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_h16k1_wic_proxy();
    test_h16k2_winspool_devmode();
    test_h16k9_wic_meta_codecs();
    test_h16k12_t2embed();
    test_h16k13_usp10();
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H16K_WIC_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H16K_WIC_1440 FAILED (%ld failed, %ld passed)\n", (long)g_fail, (long)g_pass);
    return 1;
}
