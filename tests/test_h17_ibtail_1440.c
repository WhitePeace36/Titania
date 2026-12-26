/*
 * Hunt-17 Host-Box / Post-AppCall / at_end=false Regression Tests:
 *   - SIB-H17IB-2 (src/dshow_base.cpp):   OutputPin::try_connect guest-staged AM_MEDIA_TYPE + .rodata IIDs
 *   - SIB-H17IB-3 (src/wmi.cpp):          Refresher::{AddObjectByTemplate,Refresh} guest-staged out/in structs
 *   - SIB-H17IB-4 (src/wic_meta.cpp):     wic_create_metadata_writer_from_reader_depth PvTriple,
 *                                         Query{Reader,Writer}::make_nested, wic_query_{reader,writer}_from_block_*
 *   - H17H-9 / H16P-12 / H16P-24 (src/p4_tail_w4.cpp):
 *                                         HrSaveAttachToFile, Ess*Encode/DecodeEx, MimeEditCreateMimeDocument,
 *                                         MimeEditDocumentFromStream, wminet_utils!GetDemultiplexedStub
 *   - SIB-H17AE-20 (src/kernel32_ext.cpp): K32EnumPageFiles{W,A} UnwindUndo at_end=false (SEH + TerminateThread)
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <dshow.h>
#include <wbemidl.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <psapi.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Cross-arch SEH helper (real RtlUnwindEx / RtlUnwind) ---- */
#define H17_SEH_CODE 0xE0171440u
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

static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#else
    if ((uintptr_t)p >= 0x0000800000000000ULL) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

static void *alloc_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void make_noaccess(void *pg)
{
    DWORD old = 0;
    VirtualProtect(pg, 4096, PAGE_NOACCESS, &old);
}

static void make_rw(void *pg)
{
    DWORD old = 0;
    VirtualProtect(pg, 4096, PAGE_READWRITE, &old);
}

/* ============================================================================
 * 1. SIB-H17IB-2 (src/dshow_base.cpp): OutputPin::try_connect AM_MEDIA_TYPE
 * ============================================================================ */

typedef struct {
    IPin iface;
    LONG refs;
    int rc_calls;
    int bad_mt_ptr;
    int bad_qi_ptr;
    int raise_on_rc;
} MockDsPin;

static HRESULT WINAPI mds_qi(IPin *This, REFIID riid, void **ppv)
{
    MockDsPin *m = (MockDsPin *)This;
    if (!is_guest_addr(riid)) m->bad_qi_ptr++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        InterlockedIncrement(&m->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mds_addref(IPin *This) { return (ULONG)InterlockedIncrement(&((MockDsPin *)This)->refs); }
static ULONG WINAPI mds_release(IPin *This) { return (ULONG)InterlockedDecrement(&((MockDsPin *)This)->refs); }
static HRESULT WINAPI mds_connect(IPin *This, IPin *r, const AM_MEDIA_TYPE *mt) { (void)This; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mds_recv_conn(IPin *This, IPin *conn, const AM_MEDIA_TYPE *pmt)
{
    MockDsPin *m = (MockDsPin *)This;
    (void)conn;
    m->rc_calls++;
    if (!is_guest_addr(pmt)) m->bad_mt_ptr++;
    if (m->raise_on_rc) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mds_disconnect(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI mds_conn_to(IPin *This, IPin **pp) { (void)This; if (pp) *pp = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mds_conn_mt(IPin *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mds_qpi(IPin *This, PIN_INFO *pi) { (void)This; if (pi) memset(pi, 0, sizeof(*pi)); return E_NOTIMPL; }
static HRESULT WINAPI mds_qdir(IPin *This, PIN_DIRECTION *d) { (void)This; if (d) *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI mds_qid(IPin *This, LPWSTR *id) { (void)This; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mds_qa(IPin *This, const AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT WINAPI mds_emt(IPin *This, IEnumMediaTypes **e) { (void)This; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mds_qic(IPin *This, IPin **ap, ULONG *n) { (void)This; (void)ap; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mds_eos(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI mds_bf(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI mds_ef(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI mds_ns(IPin *This, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)This; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_mds_vtbl = {
    mds_qi, mds_addref, mds_release, mds_connect, mds_recv_conn, mds_disconnect,
    mds_conn_to, mds_conn_mt, mds_qpi, mds_qdir, mds_qid, mds_qa, mds_emt,
    mds_qic, mds_eos, mds_bf, mds_ef, mds_ns
};

struct ds_conn_arg { IPin *out_pin; IPin *in_pin; const AM_MEDIA_TYPE *mt; HRESULT hr; };
static void call_ds_connect(void *p)
{
    struct ds_conn_arg *a = (struct ds_conn_arg *)p;
    a->hr = IPin_Connect(a->out_pin, a->in_pin, a->mt);
}

static void test_dshow_base_try_connect(void)
{
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;
    swprintf(tmpfile, MAX_PATH, L"%sh17_ds_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create dshow temp file");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    static const BYTE kData[64] = { 1, 2, 3, 4 };
    WriteFile(hf, kData, sizeof(kData), &wr, NULL);
    CloseHandle(hf);

    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance CLSID_AsyncReader hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && flt) {
        IFileSourceFilter *fs = NULL;
        hr = IBaseFilter_QueryInterface(flt, &IID_IFileSourceFilter, (void **)&fs);
        CHECK(SUCCEEDED(hr) && fs != NULL, "QI IFileSourceFilter hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fs) {
            hr = IFileSourceFilter_Load(fs, tmpfile, NULL);
            CHECK(SUCCEEDED(hr), "IFileSourceFilter::Load hr=0x%08lx", (unsigned long)hr);
            IFileSourceFilter_Release(fs);
        }
        IEnumPins *ep = NULL;
        IPin *out_pin = NULL;
        hr = IBaseFilter_EnumPins(flt, &ep);
        if (SUCCEEDED(hr) && ep) {
            ULONG got = 0;
            IEnumPins_Next(ep, 1, &out_pin, &got);
            IEnumPins_Release(ep);
        }
        CHECK(out_pin != NULL, "AsyncReader output pin");
        if (out_pin) {
            MockDsPin mp;
            memset(&mp, 0, sizeof(mp));
            mp.iface.lpVtbl = &g_mds_vtbl;
            mp.refs = 1;

            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Stream;
            mt.subtype = MEDIASUBTYPE_None;
            mt.formattype = FORMAT_None;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = 1;

            hr = IPin_Connect(out_pin, &mp.iface, &mt);
            CHECK(SUCCEEDED(hr), "OutputPin::Connect hr=0x%08lx", (unsigned long)hr);
            CHECK(mp.rc_calls == 1 && mp.bad_mt_ptr == 0 && mp.bad_qi_ptr == 0,
                  "SIB-H17IB-2: ReceiveConnection mt_arg/riid in guest range (calls=%d bad_mt=%d bad_qi=%d)",
                  mp.rc_calls, mp.bad_mt_ptr, mp.bad_qi_ptr);
            IPin_Disconnect(out_pin);
            CHECK(mp.refs == 1, "MockDsPin refs after Disconnect=%ld", (long)mp.refs);

            mp.rc_calls = 0;
            mp.bad_mt_ptr = 0;
            mp.raise_on_rc = 1;
            struct ds_conn_arg arg = { out_pin, &mp.iface, &mt, S_OK };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_ds_connect, &arg, &sctx);
            CHECK(caught == 1 && sctx.code == H17_SEH_CODE,
                  "SIB-H17IB-2: ReceiveConnection SEH unwind caught=%d code=0x%08lx",
                  caught, (unsigned long)sctx.code);
            CHECK(mp.bad_mt_ptr == 0, "SIB-H17IB-2: SEH run mt_arg in guest range (bad=%d)", mp.bad_mt_ptr);
            CHECK(mp.refs == 1, "SIB-H17IB-2: MockDsPin refs after SEH unwind=%ld", (long)mp.refs);

            IPin_Release(out_pin);
        }
        IBaseFilter_Release(flt);
    }
    DeleteFileW(tmpfile);
}

/* ============================================================================
 * 2. SIB-H17IB-3 (src/wmi.cpp): Refresher::Refresh guest-staged out/in structs
 * ============================================================================ */

typedef struct {
    IWbemClassObject iface;
    LONG refs;
    int is_fresh;
    int next_idx;
    int next_calls;
    int put_calls;
    int bad_ptr;
    int raise_on_put;
    const WCHAR *relpath;
} MockWbemObj;

static HRESULT WINAPI mwo_qi(IWbemClassObject *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemClassObject)) {
        InterlockedIncrement(&((MockWbemObj *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mwo_addref(IWbemClassObject *This) { return (ULONG)InterlockedIncrement(&((MockWbemObj *)This)->refs); }
static ULONG WINAPI mwo_release(IWbemClassObject *This) { return (ULONG)InterlockedDecrement(&((MockWbemObj *)This)->refs); }
static HRESULT WINAPI mwo_get_qs(IWbemClassObject *This, IWbemQualifierSet **p) { (void)This; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mwo_get(IWbemClassObject *This, LPCWSTR name, LONG fl, VARIANT *val, CIMTYPE *t, LONG *fv)
{
    MockWbemObj *m = (MockWbemObj *)This;
    (void)fl; (void)t; (void)fv;
    if (!is_guest_addr(name) || !is_guest_addr(val)) m->bad_ptr++;
    if (name && wcscmp(name, L"__RELPATH") == 0 && m->relpath && val) {
        VariantInit(val);
        val->vt = VT_BSTR;
        val->bstrVal = SysAllocString(m->relpath);
        return S_OK;
    }
    return WBEM_E_NOT_FOUND;
}
static HRESULT WINAPI mwo_put(IWbemClassObject *This, LPCWSTR name, LONG fl, VARIANT *val, CIMTYPE t)
{
    MockWbemObj *m = (MockWbemObj *)This;
    (void)fl; (void)t;
    m->put_calls++;
    if (!is_guest_addr(name) || !is_guest_addr(val)) m->bad_ptr++;
    if (m->raise_on_put) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mwo_del(IWbemClassObject *This, LPCWSTR n) { (void)This; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mwo_get_names(IWbemClassObject *This, LPCWSTR q, LONG f, VARIANT *v, SAFEARRAY **p) { (void)This; (void)q; (void)f; (void)v; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mwo_begin_enum(IWbemClassObject *This, LONG fl)
{
    MockWbemObj *m = (MockWbemObj *)This;
    (void)fl;
    m->next_idx = 0;
    return S_OK;
}
static HRESULT WINAPI mwo_next(IWbemClassObject *This, LONG fl, BSTR *strName, VARIANT *pVal, CIMTYPE *pType, LONG *plFlavor)
{
    MockWbemObj *m = (MockWbemObj *)This;
    (void)fl; (void)plFlavor;
    m->next_calls++;
    if (!is_guest_addr(strName) || !is_guest_addr(pVal) || (pType && !is_guest_addr(pType)))
        m->bad_ptr++;
    if (m->next_idx == 0) {
        m->next_idx = 1;
        *strName = SysAllocString(L"PropA");
        VariantInit(pVal);
        pVal->vt = VT_I4;
        pVal->lVal = 42;
        if (pType) *pType = CIM_SINT32;
        return S_OK;
    }
    return WBEM_S_NO_MORE_DATA;
}
static HRESULT WINAPI mwo_end_enum(IWbemClassObject *This) { (void)This; return S_OK; }
static HRESULT WINAPI mwo_get_pqs(IWbemClassObject *This, LPCWSTR n, IWbemQualifierSet **p) { (void)This; (void)n; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mwo_clone(IWbemClassObject *This, IWbemClassObject **p) { (void)This; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mwo_get_text(IWbemClassObject *This, LONG f, BSTR *s) { (void)This; (void)f; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mwo_spawn_der(IWbemClassObject *This, LONG f, IWbemClassObject **p) { (void)This; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mwo_spawn_inst(IWbemClassObject *This, LONG f, IWbemClassObject **p) { (void)This; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mwo_compare(IWbemClassObject *This, LONG f, IWbemClassObject *o) { (void)This; (void)f; (void)o; return S_FALSE; }
static HRESULT WINAPI mwo_get_orig(IWbemClassObject *This, LPCWSTR n, BSTR *s) { (void)This; (void)n; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mwo_inherits(IWbemClassObject *This, LPCWSTR n) { (void)This; (void)n; return S_FALSE; }
static HRESULT WINAPI mwo_get_meth(IWbemClassObject *This, LPCWSTR n, LONG f, IWbemClassObject **i, IWbemClassObject **o) { (void)This; (void)n; (void)f; (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mwo_put_meth(IWbemClassObject *This, LPCWSTR n, LONG f, IWbemClassObject *i, IWbemClassObject *o) { (void)This; (void)n; (void)f; (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mwo_del_meth(IWbemClassObject *This, LPCWSTR n) { (void)This; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mwo_bm_enum(IWbemClassObject *This, LONG f) { (void)This; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI mwo_nm(IWbemClassObject *This, LONG f, BSTR *s, IWbemClassObject **i, IWbemClassObject **o) { (void)This; (void)f; (void)s; (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mwo_em_enum(IWbemClassObject *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI mwo_get_mqs(IWbemClassObject *This, LPCWSTR n, IWbemQualifierSet **p) { (void)This; (void)n; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mwo_get_morig(IWbemClassObject *This, LPCWSTR n, BSTR *s) { (void)This; (void)n; (void)s; return E_NOTIMPL; }

static IWbemClassObjectVtbl g_mwo_vtbl = {
    mwo_qi, mwo_addref, mwo_release, mwo_get_qs, mwo_get, mwo_put, mwo_del, mwo_get_names,
    mwo_begin_enum, mwo_next, mwo_end_enum, mwo_get_pqs, mwo_clone, mwo_get_text,
    mwo_spawn_der, mwo_spawn_inst, mwo_compare, mwo_get_orig, mwo_inherits,
    mwo_get_meth, mwo_put_meth, mwo_del_meth, mwo_bm_enum, mwo_nm, mwo_em_enum,
    mwo_get_mqs, mwo_get_morig
};

typedef struct {
    IWbemServices iface;
    LONG refs;
    MockWbemObj *first_obj;
    MockWbemObj *fresh_obj;
    int get_obj_calls;
    int bad_ptr;
} MockWbemSvc;

static HRESULT WINAPI mws_qi(IWbemServices *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemServices)) {
        InterlockedIncrement(&((MockWbemSvc *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mws_addref(IWbemServices *This) { return (ULONG)InterlockedIncrement(&((MockWbemSvc *)This)->refs); }
static ULONG WINAPI mws_release(IWbemServices *This) { return (ULONG)InterlockedDecrement(&((MockWbemSvc *)This)->refs); }
static HRESULT WINAPI mws_open_ns(IWbemServices *s, const BSTR a, LONG b, IWbemContext *c, IWbemServices **d, IWbemCallResult **e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI mws_cancel(IWbemServices *s, IWbemObjectSink *a) { (void)s;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI mws_q_sink(IWbemServices *s, LONG a, IWbemObjectSink **b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI mws_get_obj(IWbemServices *This, const BSTR path, LONG fl, IWbemContext *ctx, IWbemClassObject **ppObj, IWbemCallResult **ppRes)
{
    MockWbemSvc *m = (MockWbemSvc *)This;
    (void)path; (void)fl; (void)ctx; (void)ppRes;
    m->get_obj_calls++;
    if (!is_guest_addr(ppObj)) m->bad_ptr++;
    MockWbemObj *ret = (m->get_obj_calls == 1) ? m->first_obj : m->fresh_obj;
    if (ppObj && ret) {
        InterlockedIncrement(&ret->refs);
        *ppObj = &ret->iface;
        return S_OK;
    }
    return WBEM_E_NOT_FOUND;
}
static HRESULT WINAPI mws_stub(void) { return E_NOTIMPL; }

static IWbemServicesVtbl g_mws_vtbl = {
    mws_qi, mws_addref, mws_release, mws_open_ns, mws_cancel, mws_q_sink, mws_get_obj,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub
};

struct wmi_ref_arg { IWbemRefresher *r; HRESULT hr; };
static void call_wmi_refresh(void *p)
{
    struct wmi_ref_arg *a = (struct wmi_ref_arg *)p;
    a->hr = IWbemRefresher_Refresh(a->r, WBEM_FLAG_REFRESH_AUTO_RECONNECT);
}

static void test_wmi_refresher(void)
{
    IWbemRefresher *ref = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&ref);
    CHECK(SUCCEEDED(hr) && ref != NULL, "CoCreateInstance CLSID_WbemRefresher hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ref) return;

    IWbemConfigureRefresher *cfg = NULL;
    hr = IWbemRefresher_QueryInterface(ref, &IID_IWbemConfigureRefresher, (void **)&cfg);
    CHECK(SUCCEEDED(hr) && cfg != NULL, "QI IWbemConfigureRefresher hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cfg) {
        MockWbemObj tmpl, live_obj, fresh_obj;
        MockWbemSvc svc;
        memset(&tmpl, 0, sizeof(tmpl));
        memset(&live_obj, 0, sizeof(live_obj));
        memset(&fresh_obj, 0, sizeof(fresh_obj));
        memset(&svc, 0, sizeof(svc));
        tmpl.iface.lpVtbl = &g_mwo_vtbl; tmpl.refs = 1; tmpl.relpath = L"Win32_Mock.Id=1";
        live_obj.iface.lpVtbl = &g_mwo_vtbl; live_obj.refs = 1;
        fresh_obj.iface.lpVtbl = &g_mwo_vtbl; fresh_obj.refs = 1; fresh_obj.is_fresh = 1;
        svc.iface.lpVtbl = &g_mws_vtbl; svc.refs = 1; svc.first_obj = &live_obj; svc.fresh_obj = &fresh_obj;

        IWbemClassObject *out_obj = NULL;
        LONG oid = 0;
        hr = IWbemConfigureRefresher_AddObjectByTemplate(cfg, &svc.iface, &tmpl.iface, 0, NULL, &out_obj, &oid);
        CHECK(SUCCEEDED(hr) && out_obj == &live_obj.iface && oid > 0,
              "AddObjectByTemplate hr=0x%08lx oid=%ld", (unsigned long)hr, (long)oid);
        CHECK(tmpl.bad_ptr == 0, "SIB-H17IB-3: AddObjectByTemplate tmpl->Get guest ptrs (bad=%d)", tmpl.bad_ptr);

        hr = IWbemRefresher_Refresh(ref, WBEM_FLAG_REFRESH_AUTO_RECONNECT);
        CHECK(SUCCEEDED(hr), "IWbemRefresher::Refresh hr=0x%08lx", (unsigned long)hr);
        CHECK(svc.get_obj_calls == 2 && svc.bad_ptr == 0,
              "SIB-H17IB-3: Refresh GetObject &fresh in guest range (calls=%d bad=%d)", svc.get_obj_calls, svc.bad_ptr);
        CHECK(fresh_obj.next_calls >= 2 && fresh_obj.bad_ptr == 0,
              "SIB-H17IB-3: Refresh Next &pn/&v in guest range (calls=%d bad=%d)", fresh_obj.next_calls, fresh_obj.bad_ptr);
        CHECK(live_obj.put_calls == 1 && live_obj.bad_ptr == 0,
              "SIB-H17IB-3: Refresh Put &v in guest range (calls=%d bad=%d)", live_obj.put_calls, live_obj.bad_ptr);
        CHECK(fresh_obj.refs == 1, "Refresh released fresh_obj (refs=%ld)", (long)fresh_obj.refs);

        /* SEH unwind inside Put: fresh_obj must be released and active_refreshers popped */
        live_obj.raise_on_put = 1;
        struct wmi_ref_arg rarg = { ref, S_OK };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(call_wmi_refresh, &rarg, &sctx);
        CHECK(caught == 1 && sctx.code == H17_SEH_CODE,
              "SIB-H17IB-3: Refresh SEH unwind caught=%d code=0x%08lx", caught, (unsigned long)sctx.code);
        CHECK(fresh_obj.refs == 1, "SIB-H17IB-3: SEH unwind released fresh_obj (refs=%ld)", (long)fresh_obj.refs);

        /* Subsequent Refresh must still run (active_refreshers popped) */
        live_obj.raise_on_put = 0;
        int prev_calls = svc.get_obj_calls;
        hr = IWbemRefresher_Refresh(ref, WBEM_FLAG_REFRESH_AUTO_RECONNECT);
        CHECK(SUCCEEDED(hr) && svc.get_obj_calls == prev_calls + 1,
              "SIB-H17IB-3: post-SEH Refresh ran (hr=0x%08lx calls=%d->%d)",
              (unsigned long)hr, prev_calls, svc.get_obj_calls);

        if (out_obj) IWbemClassObject_Release(out_obj);
        IWbemConfigureRefresher_Release(cfg);
    }
    IWbemRefresher_Release(ref);
}

/* ============================================================================
 * 3. SIB-H17IB-4 (src/wic_meta.cpp): PvTriple & Query{Reader,Writer}::make_nested
 * ============================================================================ */

typedef struct {
    IWICMetadataReader iface;
    LONG refs;
    int qi_calls;
    int bad_qi_ptr;
    int fmt_calls;
    int bad_fmt_ptr;
    int val_calls;
    int bad_val_ptr;
    int raise_on_val;
    int raise_on_fmt;
} MockWicReader;

static HRESULT WINAPI mwr_qi(IWICMetadataReader *This, REFIID riid, void **ppv)
{
    MockWicReader *m = (MockWicReader *)This;
    m->qi_calls++;
    if (!is_guest_addr(riid)) m->bad_qi_ptr++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataReader)) {
        InterlockedIncrement(&m->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mwr_addref(IWICMetadataReader *This) { return (ULONG)InterlockedIncrement(&((MockWicReader *)This)->refs); }
static ULONG WINAPI mwr_release(IWICMetadataReader *This) { return (ULONG)InterlockedDecrement(&((MockWicReader *)This)->refs); }
static HRESULT WINAPI mwr_get_fmt(IWICMetadataReader *This, GUID *pguid)
{
    MockWicReader *m = (MockWicReader *)This;
    m->fmt_calls++;
    if (!is_guest_addr(pguid)) m->bad_fmt_ptr++;
    if (m->raise_on_fmt) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (pguid) *pguid = GUID_MetadataFormatIfd;
    return S_OK;
}
static HRESULT WINAPI mwr_get_info(IWICMetadataReader *This, IWICMetadataHandlerInfo **pp) { (void)This; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mwr_get_cnt(IWICMetadataReader *This, UINT *pc) { (void)This; if (pc) *pc = 1; return S_OK; }
static HRESULT WINAPI mwr_get_by_idx(IWICMetadataReader *This, UINT idx, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    MockWicReader *m = (MockWicReader *)This;
    m->val_calls++;
    if (!is_guest_addr(sc) || !is_guest_addr(id) || !is_guest_addr(val)) m->bad_val_ptr++;
    if (m->raise_on_val) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (idx != 0) return E_INVALIDARG;
    PropVariantInit(sc);
    PropVariantInit(id); id->vt = VT_UI2; id->uiVal = 0x010F;
    PropVariantInit(val); val->vt = VT_UI4; val->ulVal = 123;
    return S_OK;
}
static HRESULT WINAPI mwr_get_val(IWICMetadataReader *This, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *val)
{
    (void)This; (void)sc; (void)id; (void)val;
    return WINCODEC_ERR_PROPERTYNOTFOUND;
}
static HRESULT WINAPI mwr_get_enum(IWICMetadataReader *This, IWICEnumMetadataItem **pp) { (void)This; if (pp) *pp = NULL; return E_NOTIMPL; }

static IWICMetadataReaderVtbl g_mwr_vtbl = {
    mwr_qi, mwr_addref, mwr_release, mwr_get_fmt, mwr_get_info, mwr_get_cnt, mwr_get_by_idx, mwr_get_val, mwr_get_enum
};

typedef struct {
    IWICMetadataBlockReader iface;
    LONG refs;
    MockWicReader *reader;
    void *protect_page;
} MockWicBlockReader;

static HRESULT WINAPI mwbr_qi(IWICMetadataBlockReader *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWICMetadataBlockReader)) {
        InterlockedIncrement(&((MockWicBlockReader *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mwbr_addref(IWICMetadataBlockReader *This) { return (ULONG)InterlockedIncrement(&((MockWicBlockReader *)This)->refs); }
static ULONG WINAPI mwbr_release(IWICMetadataBlockReader *This) { return (ULONG)InterlockedDecrement(&((MockWicBlockReader *)This)->refs); }
static HRESULT WINAPI mwbr_get_cfmt(IWICMetadataBlockReader *This, GUID *g)
{
    MockWicBlockReader *m = (MockWicBlockReader *)This;
    if (m->protect_page) make_noaccess(m->protect_page);
    if (g) *g = GUID_ContainerFormatTiff;
    return S_OK;
}
static HRESULT WINAPI mwbr_get_cnt(IWICMetadataBlockReader *This, UINT *c) { (void)This; if (c) *c = 1; return S_OK; }
static HRESULT WINAPI mwbr_get_rbi(IWICMetadataBlockReader *This, UINT i, IWICMetadataReader **pp)
{
    MockWicBlockReader *m = (MockWicBlockReader *)This;
    if (i != 0 || !pp) return E_INVALIDARG;
    InterlockedIncrement(&m->reader->refs);
    *pp = &m->reader->iface;
    return S_OK;
}
static HRESULT WINAPI mwbr_get_enum(IWICMetadataBlockReader *This, IEnumUnknown **pp) { (void)This; if (pp) *pp = NULL; return E_NOTIMPL; }

static IWICMetadataBlockReaderVtbl g_mwbr_vtbl = {
    mwbr_qi, mwbr_addref, mwbr_release, mwbr_get_cfmt, mwbr_get_cnt, mwbr_get_rbi, mwbr_get_enum
};

struct wic_wfr_arg { IWICComponentFactory *cf; IWICMetadataReader *r; IWICMetadataWriter *w; HRESULT hr; };
static void call_wic_wfr(void *p)
{
    struct wic_wfr_arg *a = (struct wic_wfr_arg *)p;
    a->hr = IWICComponentFactory_CreateMetadataWriterFromReader(a->cf, a->r, NULL, &a->w);
}

struct wic_qget_arg { IWICMetadataQueryReader *qr; PROPVARIANT pv; HRESULT hr; };
static void call_wic_qget(void *p)
{
    struct wic_qget_arg *a = (struct wic_qget_arg *)p;
    a->hr = IWICMetadataQueryReader_GetMetadataByName(a->qr, L"/ifd", &a->pv);
}

static void test_wic_meta(void)
{
    IWICComponentFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoCreateInstance IWICComponentFactory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !cf) return;

    MockWicReader mr;
    memset(&mr, 0, sizeof(mr));
    mr.iface.lpVtbl = &g_mwr_vtbl;
    mr.refs = 1;

    /* 3a: wic_create_metadata_writer_from_reader_depth PvTriple guest heap */
    IWICMetadataWriter *mw = NULL;
    hr = IWICComponentFactory_CreateMetadataWriterFromReader(cf, &mr.iface, NULL, &mw);
    CHECK(SUCCEEDED(hr) && mw != NULL, "CreateMetadataWriterFromReader hr=0x%08lx", (unsigned long)hr);
    CHECK(mr.val_calls == 1 && mr.bad_val_ptr == 0 && mr.qi_calls >= 1 && mr.bad_qi_ptr == 0,
          "SIB-H17IB-4: GetValueByIndex PvTriple & StreamProvider QI in guest range (vals=%d bad_v=%d qi=%d bad_q=%d)",
          mr.val_calls, mr.bad_val_ptr, mr.qi_calls, mr.bad_qi_ptr);
    if (mw) {
        UINT cnt = 0;
        IWICMetadataWriter_GetCount(mw, &cnt);
        CHECK(cnt == 1, "created writer count=%u", cnt);
        IWICMetadataWriter_Release(mw);
    }

    /* SEH unwind in GetValueByIndex */
    mr.val_calls = 0; mr.bad_val_ptr = 0; mr.raise_on_val = 1;
    struct wic_wfr_arg warg = { cf, &mr.iface, NULL, S_OK };
    struct seh_ctx sctx = { 0 };
    int caught = seh_call(call_wic_wfr, &warg, &sctx);
    CHECK(caught == 1 && sctx.code == H17_SEH_CODE,
          "SIB-H17IB-4: GetValueByIndex SEH caught=%d code=0x%08lx", caught, (unsigned long)sctx.code);
    CHECK(mr.refs == 1, "SIB-H17IB-4: reader refs after GetValueByIndex SEH=%ld", (long)mr.refs);
    mr.raise_on_val = 0;

    /* 3b: QueryReader::make_nested guest-range &fmt + SEH unwind */
    MockWicBlockReader br;
    memset(&br, 0, sizeof(br));
    br.iface.lpVtbl = &g_mwbr_vtbl;
    br.refs = 1;
    br.reader = &mr;

    IWICMetadataQueryReader *qr = NULL;
    hr = IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, &br.iface, &qr);
    CHECK(SUCCEEDED(hr) && qr != NULL, "CreateQueryReaderFromBlockReader hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && qr) {
        mr.fmt_calls = 0; mr.bad_fmt_ptr = 0;
        PROPVARIANT pv;
        PropVariantInit(&pv);
        hr = IWICMetadataQueryReader_GetMetadataByName(qr, L"/ifd", &pv);
        CHECK(SUCCEEDED(hr) && pv.vt == VT_UNKNOWN && pv.punkVal != NULL,
              "GetMetadataByName(/ifd) hr=0x%08lx vt=%u", (unsigned long)hr, pv.vt);
        CHECK(mr.fmt_calls >= 2 && mr.bad_fmt_ptr == 0,
              "SIB-H17IB-4: make_nested GetMetadataFormat in guest range (calls=%d bad=%d)",
              mr.fmt_calls, mr.bad_fmt_ptr);
        PropVariantClear(&pv);
        CHECK(mr.refs == 1, "reader refs after nested QueryReader release=%ld", (long)mr.refs);

        /* SEH unwind inside make_nested -> GetMetadataFormat */
        mr.raise_on_fmt = 1;
        struct wic_qget_arg qarg;
        memset(&qarg, 0, sizeof(qarg));
        qarg.qr = qr;
        sctx.code = 0;
        caught = seh_call(call_wic_qget, &qarg, &sctx);
        CHECK(caught == 1 && sctx.code == H17_SEH_CODE,
              "SIB-H17IB-4: make_nested GetMetadataFormat SEH caught=%d code=0x%08lx",
              caught, (unsigned long)sctx.code);
        mr.raise_on_fmt = 0;
        IWICMetadataQueryReader_Release(qr);
    }

    /* Post-AppCall PAGE_NOACCESS on out in CreateQueryReaderFromBlockReader */
    void *pg = alloc_page();
    CHECK(pg != NULL, "alloc page for wic");
    if (pg) {
        LONG refs_before = br.refs;
        br.protect_page = pg;
        hr = IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, &br.iface, (IWICMetadataQueryReader **)pg);
        CHECK(hr == E_INVALIDARG && br.refs == refs_before,
              "SIB-H17IB-4: CreateQueryReaderFromBlockReader PAGE_NOACCESS hr=0x%08lx refs=%ld/%ld",
              (unsigned long)hr, (long)br.refs, (long)refs_before);
        br.protect_page = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    IWICComponentFactory_Release(cf);
}

/* ============================================================================
 * 4. H17H-9 / H16P-12 / H16P-24 (src/p4_tail_w4.cpp)
 * ============================================================================ */

typedef struct {
    void **vtbl;
    LONG refs;
    const BYTE *data;
    ULONG len;
    ULONG pos;
    int read_calls;
    int bad_ptr;
    void *protect_page;
    int raise_on_read;
} MockW4Stream;

static HRESULT WINAPI mw4s_qi(void *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        InterlockedIncrement(&((MockW4Stream *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mw4s_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockW4Stream *)This)->refs); }
static ULONG WINAPI mw4s_release(void *This) { return (ULONG)InterlockedDecrement(&((MockW4Stream *)This)->refs); }
static HRESULT WINAPI mw4s_read(void *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockW4Stream *s = (MockW4Stream *)This;
    s->read_calls++;
    if (!is_guest_addr(pv) || (pcbRead && !is_guest_addr(pcbRead))) s->bad_ptr++;
    if (s->protect_page) { make_noaccess(s->protect_page); s->protect_page = NULL; }
    if (s->raise_on_read && s->read_calls >= 2) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    ULONG rem = s->pos < s->len ? (s->len - s->pos) : 0;
    ULONG take = rem < cb ? rem : cb;
    if (take > 0) { memcpy(pv, s->data + s->pos, take); s->pos += take; }
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI mw4s_stub(void) { return E_NOTIMPL; }

static void *g_mw4s_vtbl[14] = {
    (void *)mw4s_qi, (void *)mw4s_addref, (void *)mw4s_release, (void *)mw4s_read,
    (void *)mw4s_stub, (void *)mw4s_stub, (void *)mw4s_stub, (void *)mw4s_stub,
    (void *)mw4s_stub, (void *)mw4s_stub, (void *)mw4s_stub, (void *)mw4s_stub,
    (void *)mw4s_stub, (void *)mw4s_stub
};

typedef struct {
    void **vtbl;
    LONG refs;
    MockW4Stream *stm;
    const char *disp;
} MockW4Body;

static HRESULT WINAPI mw4b_qi(void *This, REFIID riid, void **ppv) { (void)This; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mw4b_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockW4Body *)This)->refs); }
static ULONG WINAPI mw4b_release(void *This) { return (ULONG)InterlockedDecrement(&((MockW4Body *)This)->refs); }
static HRESULT WINAPI mw4b_get_disp(void *This, LPSTR *ppsz)
{
    MockW4Body *b = (MockW4Body *)This;
    if (!ppsz) return E_POINTER;
    size_t n = strlen(b->disp) + 1;
    char *s = (char *)CoTaskMemAlloc(n);
    if (!s) return E_OUTOFMEMORY;
    memcpy(s, b->disp, n);
    *ppsz = s;
    return S_OK;
}
static HRESULT WINAPI mw4b_get_data(void *This, DWORD enc, void **ppstm)
{
    MockW4Body *b = (MockW4Body *)This;
    (void)enc;
    if (!ppstm) return E_POINTER;
    InterlockedIncrement(&b->stm->refs);
    *ppstm = b->stm;
    return S_OK;
}

static void *g_mw4b_vtbl[40];

typedef struct {
    void **vtbl;
    LONG refs;
    MockW4Body *body;
    int bind_calls;
    int bad_ptr;
} MockW4Tree;

static HRESULT WINAPI mw4t_qi(void *This, REFIID riid, void **ppv) { (void)This; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mw4t_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockW4Tree *)This)->refs); }
static ULONG WINAPI mw4t_release(void *This) { return (ULONG)InterlockedDecrement(&((MockW4Tree *)This)->refs); }
static HRESULT WINAPI mw4t_bind(void *This, HANDLE hBody, REFIID riid, void **ppv)
{
    MockW4Tree *t = (MockW4Tree *)This;
    (void)hBody;
    t->bind_calls++;
    if (!is_guest_addr(riid) || !is_guest_addr(ppv)) t->bad_ptr++;
    if (!ppv) return E_POINTER;
    InterlockedIncrement(&t->body->refs);
    *ppv = t->body;
    return S_OK;
}

static void *g_mw4t_vtbl[20];

typedef struct {
    IUnknown iface;
    LONG refs;
    void *protect_page;
} MockProtUnk;

static HRESULT WINAPI mpu_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((MockProtUnk *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mpu_addref(IUnknown *This)
{
    MockProtUnk *m = (MockProtUnk *)This;
    if (m->protect_page) { make_noaccess(m->protect_page); m->protect_page = NULL; }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mpu_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((MockProtUnk *)This)->refs); }
static IUnknownVtbl g_mpu_vtbl = { mpu_qi, mpu_addref, mpu_release };

/* Custom allocator for EssSignCertificate{Encode,Decode}Ex */
typedef struct {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(SIZE_T);
    void (WINAPI *pfnFree)(void *);
} ESS_PARA;

static void *g_ess_prot_page = NULL;
static int g_ess_allocs = 0, g_ess_frees = 0;

static void *WINAPI ess_test_alloc(SIZE_T cb)
{
    g_ess_allocs++;
    if (g_ess_prot_page) { make_noaccess(g_ess_prot_page); g_ess_prot_page = NULL; }
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 1);
}
static void WINAPI ess_test_free(void *p)
{
    g_ess_frees++;
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

typedef HRESULT (WINAPI *pfn_HrSaveAttachToFile)(void *, HANDLE, LPWSTR *);
typedef BOOL (WINAPI *pfn_EssEncode)(DWORD, LPCSTR, const void *, DWORD, const ESS_PARA *, void *, DWORD *);
typedef BOOL (WINAPI *pfn_EssDecode)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, const ESS_PARA *, void *, DWORD *);
typedef HRESULT (WINAPI *pfn_MimeEditCreate)(IUnknown *, IUnknown *, DWORD, void **);
typedef HRESULT (WINAPI *pfn_MimeEditFromStm)(void *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_GetDemux)(IUnknown *, BOOL, IUnknown **);

struct save_att_arg { pfn_HrSaveAttachToFile fn; void *tree; LPWSTR out; HRESULT hr; };
static void call_save_att(void *p)
{
    struct save_att_arg *a = (struct save_att_arg *)p;
    a->hr = a->fn(a->tree, (HANDLE)(uintptr_t)1, &a->out);
}

static void test_p4_tail_w4(void)
{
    for (int i = 0; i < 40; i++) g_mw4b_vtbl[i] = (void *)mw4s_stub;
    g_mw4b_vtbl[0] = (void *)mw4b_qi;
    g_mw4b_vtbl[1] = (void *)mw4b_addref;
    g_mw4b_vtbl[2] = (void *)mw4b_release;
    g_mw4b_vtbl[30] = (void *)mw4b_get_disp;
    g_mw4b_vtbl[36] = (void *)mw4b_get_data;

    for (int i = 0; i < 20; i++) g_mw4t_vtbl[i] = (void *)mw4s_stub;
    g_mw4t_vtbl[0] = (void *)mw4t_qi;
    g_mw4t_vtbl[1] = (void *)mw4t_addref;
    g_mw4t_vtbl[2] = (void *)mw4t_release;
    g_mw4t_vtbl[16] = (void *)mw4t_bind;

    HMODULE hic = LoadLibraryA("inetcomm.dll");
    HMODULE hwm = LoadLibraryA("wminet_utils.dll");
    CHECK(hic != NULL && hwm != NULL, "load inetcomm.dll & wminet_utils.dll");
    if (!hic || !hwm) return;

    pfn_HrSaveAttachToFile fn_save = (pfn_HrSaveAttachToFile)(void *)GetProcAddress(hic, "HrSaveAttachToFile");
    pfn_EssEncode fn_enc = (pfn_EssEncode)(void *)GetProcAddress(hic, "EssSignCertificateEncodeEx");
    pfn_EssDecode fn_dec = (pfn_EssDecode)(void *)GetProcAddress(hic, "EssSignCertificateDecodeEx");
    pfn_MimeEditCreate fn_mec = (pfn_MimeEditCreate)(void *)GetProcAddress(hic, "MimeEditCreateMimeDocument");
    pfn_MimeEditFromStm fn_mfs = (pfn_MimeEditFromStm)(void *)GetProcAddress(hic, "MimeEditDocumentFromStream");
    pfn_GetDemux fn_demux = (pfn_GetDemux)(void *)GetProcAddress(hwm, "GetDemultiplexedStub");
    CHECK(fn_save && fn_enc && fn_dec && fn_mec && fn_mfs && fn_demux, "resolve p4_tail_w4 exports");
    if (!fn_save || !fn_enc || !fn_dec || !fn_mec || !fn_mfs || !fn_demux) return;

    /* 4a: HrSaveAttachToFile happy path + guest-range ptrs + post-AppCall PAGE_NOACCESS + SEH unwind */
    static const BYTE kAttData[16] = "H17-ATTACH-DATA";
    MockW4Stream ms;
    MockW4Body mb;
    MockW4Tree mt;
    memset(&ms, 0, sizeof(ms)); memset(&mb, 0, sizeof(mb)); memset(&mt, 0, sizeof(mt));
    ms.vtbl = g_mw4s_vtbl; ms.refs = 1; ms.data = kAttData; ms.len = sizeof(kAttData);
    mb.vtbl = g_mw4b_vtbl; mb.refs = 1; mb.stm = &ms; mb.disp = "h17_ibtail_att_1440.bin";
    mt.vtbl = g_mw4t_vtbl; mt.refs = 1; mt.body = &mb;

    LPWSTR saved_path = NULL;
    HRESULT hr = fn_save(&mt, (HANDLE)(uintptr_t)1, &saved_path);
    CHECK(SUCCEEDED(hr) && saved_path != NULL, "HrSaveAttachToFile happy hr=0x%08lx", (unsigned long)hr);
    CHECK(mt.bind_calls == 1 && mt.bad_ptr == 0,
          "H17H-9: HrSaveAttachToFile BindToObject riid/ppv in guest range (calls=%d bad=%d)", mt.bind_calls, mt.bad_ptr);
    CHECK(ms.read_calls >= 1 && ms.bad_ptr == 0,
          "H17H-9: HrSaveAttachToFile IStream::Read buf/got in guest range (calls=%d bad=%d)", ms.read_calls, ms.bad_ptr);
    CHECK(mb.refs == 1 && ms.refs == 1, "HrSaveAttachToFile released body/stm (b=%ld s=%ld)", (long)mb.refs, (long)ms.refs);
    if (saved_path) {
        DeleteFileW(saved_path);
        CoTaskMemFree(saved_path);
    }

    void *pg = alloc_page();
    void *pg2 = alloc_page();
    CHECK(pg != NULL && pg2 != NULL, "alloc pages for p4_tail_w4");
    if (pg && pg2) {
        /* Post-AppCall PAGE_NOACCESS on *ppszFileName */
        ms.pos = 0; ms.read_calls = 0; ms.bad_ptr = 0; ms.protect_page = pg;
        hr = fn_save(&mt, (HANDLE)(uintptr_t)1, (LPWSTR *)pg);
        CHECK(hr == E_POINTER && mb.refs == 1 && ms.refs == 1,
              "H17H-9: HrSaveAttachToFile PAGE_NOACCESS -> E_POINTER (hr=0x%08lx b=%ld s=%ld)",
              (unsigned long)hr, (long)mb.refs, (long)ms.refs);
        make_rw(pg);

        /* SEH unwind mid-Read (H16P-24) */
        ms.pos = 0; ms.read_calls = 0; ms.raise_on_read = 1;
        struct save_att_arg sarg = { fn_save, &mt, NULL, S_OK };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(call_save_att, &sarg, &sctx);
        CHECK(caught == 1 && sctx.code == H17_SEH_CODE && mb.refs == 1 && ms.refs == 1,
              "H16P-24: HrSaveAttachToFile SEH unwind caught=%d b=%ld s=%ld", caught, (long)mb.refs, (long)ms.refs);
        ms.raise_on_read = 0;

        /* 4b: EssSignCertificateEncodeEx / DecodeEx (H16P-12) */
        static const BYTE kEssIn[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
        ESS_PARA para = { sizeof(ESS_PARA), ess_test_alloc, ess_test_free };
        DWORD enc_cb = 0;
        g_ess_allocs = g_ess_frees = 0;
        g_ess_prot_page = pg;
        BOOL ok = fn_enc(1, NULL, kEssIn, 0x00008000u, &para, pg, &enc_cb);
        CHECK(!ok && g_ess_allocs == 1 && g_ess_frees == 1,
              "H16P-12: EssEncode PAGE_NOACCESS -> FALSE + pfnFree (ok=%d a=%d f=%d)", ok, g_ess_allocs, g_ess_frees);
        make_rw(pg);

        /* Valid encode into pg2 so we can test Decode with pbEncoded unmapped during pfnAlloc */
        BYTE *enc_buf = (BYTE *)pg2;
        enc_cb = 256;
        ok = fn_enc(1, NULL, kEssIn, 0, NULL, enc_buf, &enc_cb);
        CHECK(ok && enc_cb >= 7, "EssEncode valid DER (ok=%d cb=%lu)", ok, (unsigned long)enc_cb);
        if (ok && enc_cb >= 7) {
            /* Decode case 1: pfnAlloc marks pbEncoded (pg2) PAGE_NOACCESS -> must still succeed via pre-AppCall snapshot */
            void *dec_out = NULL;
            DWORD dec_cb = 0;
            g_ess_allocs = g_ess_frees = 0;
            g_ess_prot_page = pg2;
            ok = fn_dec(1, NULL, enc_buf, enc_cb, 0x00008000u, &para, &dec_out, &dec_cb);
            CHECK(ok && dec_out != NULL && dec_cb > 0,
                  "H16P-12: EssDecode snapshot survives pbEncoded PAGE_NOACCESS (ok=%d cb=%lu)",
                  ok, (unsigned long)dec_cb);
            if (dec_out) HeapFree(GetProcessHeap(), 0, dec_out);
            make_rw(pg2);

            /* Decode case 2: pfnAlloc marks pvStructInfo (pg) PAGE_NOACCESS -> FALSE + pfnFree */
            g_ess_allocs = g_ess_frees = 0;
            g_ess_prot_page = pg;
            dec_cb = 0;
            ok = fn_dec(1, NULL, enc_buf, enc_cb, 0x00008000u, &para, pg, &dec_cb);
            CHECK(!ok && g_ess_allocs == 1 && g_ess_frees == 1,
                  "H16P-12: EssDecode pvStructInfo PAGE_NOACCESS -> FALSE + pfnFree (ok=%d a=%d f=%d)",
                  ok, g_ess_allocs, g_ess_frees);
            make_rw(pg);
        }

        /* 4c: MimeEditCreateMimeDocument post-AddRef PAGE_NOACCESS */
        MockProtUnk mpu = { { &g_mpu_vtbl }, 1, pg };
        hr = fn_mec(NULL, &mpu.iface, 0, (void **)pg);
        CHECK(hr == E_POINTER && mpu.refs == 1,
              "H16P-12: MimeEditCreateMimeDocument PAGE_NOACCESS -> E_POINTER + Release (hr=0x%08lx refs=%ld)",
              (unsigned long)hr, (long)mpu.refs);
        make_rw(pg);

        /* 4c2: MimeEditDocumentFromStream post-Load PAGE_NOACCESS on riid */
        static const char kMime[] = "From: a@b\r\nSubject: x\r\n\r\nhi\r\n";
        memcpy(pg, &IID_IUnknown, sizeof(GUID));
        MockW4Stream mst;
        memset(&mst, 0, sizeof(mst));
        mst.vtbl = g_mw4s_vtbl; mst.refs = 1;
        mst.data = (const BYTE *)kMime; mst.len = (ULONG)(sizeof(kMime) - 1);
        mst.protect_page = pg;
        void *doc_out = NULL;
        hr = fn_mfs(&mst, (REFIID)pg, &doc_out);
        CHECK(SUCCEEDED(hr) && doc_out != NULL,
              "H16P-12: MimeEditDocumentFromStream snapshotted riid survives PAGE_NOACCESS (hr=0x%08lx)",
              (unsigned long)hr);
        if (doc_out) IUnknown_Release((IUnknown *)doc_out);
        make_rw(pg);

        /* 4d: wminet_utils!GetDemultiplexedStub post-AddRef PAGE_NOACCESS */
        mpu.refs = 1;
        mpu.protect_page = pg;
        hr = fn_demux(&mpu.iface, FALSE, (IUnknown **)pg);
        CHECK(hr == E_POINTER && mpu.refs == 1,
              "H16P-12: GetDemultiplexedStub PAGE_NOACCESS -> E_POINTER + Release (hr=0x%08lx refs=%ld)",
              (unsigned long)hr, (long)mpu.refs);

        VirtualFree(pg, 0, MEM_RELEASE);
        VirtualFree(pg2, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 5. SIB-H17AE-20 (src/kernel32_ext.cpp): K32EnumPageFiles{W,A} at_end=false
 * ============================================================================ */

typedef BOOL (WINAPI *pfn_EpfW)(PENUM_PAGE_FILE_CALLBACKW, void *);
typedef BOOL (WINAPI *pfn_EpfA)(PENUM_PAGE_FILE_CALLBACKA, void *);

struct epf_state {
    int hits;
    int bad_ptr;
    int raise_seh;
    HANDLE ev_in;
    HANDLE ev_wait;
};

static BOOL WINAPI epf_cb_w(void *ctx, PENUM_PAGE_FILE_INFORMATION info, LPCWSTR name)
{
    struct epf_state *st = (struct epf_state *)ctx;
    st->hits++;
    if (!is_guest_addr(info) || !is_guest_addr(name)) st->bad_ptr++;
    if (st->raise_seh) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (st->ev_in) SetEvent(st->ev_in);
    if (st->ev_wait) WaitForSingleObject(st->ev_wait, 5000);
    return TRUE;
}

static BOOL WINAPI epf_cb_a(void *ctx, PENUM_PAGE_FILE_INFORMATION info, LPCSTR name)
{
    struct epf_state *st = (struct epf_state *)ctx;
    st->hits++;
    if (!is_guest_addr(info) || !is_guest_addr(name)) st->bad_ptr++;
    if (st->raise_seh) RaiseException(H17_SEH_CODE, 0, 0, NULL);
    if (st->ev_in) SetEvent(st->ev_in);
    if (st->ev_wait) WaitForSingleObject(st->ev_wait, 5000);
    return TRUE;
}

struct epf_call_arg { pfn_EpfW fnW; pfn_EpfA fnA; struct epf_state *st; BOOL ok; };
static void call_epf_w(void *p) { struct epf_call_arg *a = (struct epf_call_arg *)p; a->ok = a->fnW(epf_cb_w, a->st); }
static void call_epf_a(void *p) { struct epf_call_arg *a = (struct epf_call_arg *)p; a->ok = a->fnA(epf_cb_a, a->st); }

static DWORD WINAPI epf_term_worker_w(void *p)
{
    struct epf_call_arg *a = (struct epf_call_arg *)p;
    a->fnW(epf_cb_w, a->st);
    return 0;
}
static DWORD WINAPI epf_term_worker_a(void *p)
{
    struct epf_call_arg *a = (struct epf_call_arg *)p;
    a->fnA(epf_cb_a, a->st);
    return 0;
}

static void test_k32_enum_page_files(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    pfn_EpfW fnW = (pfn_EpfW)(void *)GetProcAddress(hk32, "K32EnumPageFilesW");
    pfn_EpfA fnA = (pfn_EpfA)(void *)GetProcAddress(hk32, "K32EnumPageFilesA");
    CHECK(fnW != NULL && fnA != NULL, "resolve K32EnumPageFilesW/A");
    if (!fnW || !fnA) return;

    struct epf_state stW = { 0 }, stA = { 0 };
    CHECK(fnW(epf_cb_w, &stW) != FALSE && stW.bad_ptr == 0,
          "K32EnumPageFilesW normal (hits=%d bad=%d)", stW.hits, stW.bad_ptr);
    CHECK(fnA(epf_cb_a, &stA) != FALSE && stA.bad_ptr == 0,
          "K32EnumPageFilesA normal (hits=%d bad=%d)", stA.hits, stA.bad_ptr);

    if (stW.hits > 0) {
        /* SEH unwind */
        struct epf_state sehW = { 0 }; sehW.raise_seh = 1;
        struct epf_call_arg aW = { fnW, fnA, &sehW, FALSE };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(call_epf_w, &aW, &sctx);
        CHECK(caught == 1 && sctx.code == H17_SEH_CODE, "K32EnumPageFilesW SEH unwind caught=%d", caught);

        struct epf_state sehA = { 0 }; sehA.raise_seh = 1;
        struct epf_call_arg aA = { fnW, fnA, &sehA, FALSE };
        sctx.code = 0;
        caught = seh_call(call_epf_a, &aA, &sctx);
        CHECK(caught == 1 && sctx.code == H17_SEH_CODE, "K32EnumPageFilesA SEH unwind caught=%d", caught);

        /* TerminateThread inside callback (at_end=false must not touch tt_heap_free/heap locks) */
        for (int pass = 0; pass < 2; pass++) {
            HANDLE ev_in = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ev_wait = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct epf_state tst = { 0 };
            tst.ev_in = ev_in;
            tst.ev_wait = ev_wait;
            struct epf_call_arg ta = { fnW, fnA, &tst, FALSE };
            HANDLE th = CreateThread(NULL, 0, pass == 0 ? epf_term_worker_w : epf_term_worker_a, &ta, 0, NULL);
            CHECK(th != NULL, "CreateThread epf pass=%d", pass);
            if (th) {
                DWORD wr = WaitForSingleObject(ev_in, 2000);
                CHECK(wr == WAIT_OBJECT_0, "epf worker entered callback pass=%d wr=%lu", pass, (unsigned long)wr);
                BOOL term_ok = TerminateThread(th, 0x55);
                CHECK(term_ok != FALSE, "TerminateThread epf worker pass=%d", pass);
                DWORD jw = WaitForSingleObject(th, 2000);
                CHECK(jw == WAIT_OBJECT_0, "epf worker terminated cleanly pass=%d jw=%lu", pass, (unsigned long)jw);
                CloseHandle(th);
            }
            /* Heap remains uncorrupted and unlocked */
            void *p = HeapAlloc(GetProcessHeap(), 0, 128);
            CHECK(p != NULL, "HeapAlloc after TerminateThread epf pass=%d", pass);
            if (p) HeapFree(GetProcessHeap(), 0, p);
            CloseHandle(ev_in);
            CloseHandle(ev_wait);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_dshow_base_try_connect();
    test_wmi_refresher();
    test_wic_meta();
    test_p4_tail_w4();
    test_k32_enum_page_files();

    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H17_IBTAIL_1440 FAILED (%ld failures, %ld passes)\n", (long)g_fail, (long)g_pass);
        return 1;
    }
    printf("TEST_H17_IBTAIL_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
