/*
 * Regression tests for Hunt-11 Wave 2E (WMI / WBEM / Crypt32 / Schannel):
 *   H11S-8:  WMI/WBEM async sink SEH refcount leaks (Enumerator::NextAsync,
 *            Services::Put/DeleteClassAsync, CreateClassEnumAsync, Put/DeleteInstanceAsync,
 *            ExecMethodAsync, SWbemSinkBridge::Indicate & SetStatus).
 *   H11S-11: Unprobed guest pointers in CertGetNameStringW/A, CertGetValidUsages,
 *            and WMI Enumerator/Services COM methods.
 *   H11S-12: CryptDecodeObjectEx guest TOCTOU (snapshot *len and input bytes before pass 1).
 *   H11S-13: EINTR-safe open() in wmi.cpp (ACPI firmware table / DMI memory devices).
 *   H11S-14: Schannel MakeSignature/VerifySignature SecHandle TOCTOU &
 *            SslGetServerIdentity record-length bound + snapshot.
 */
#define COBJMACROS
#define INITGUID
#define SECURITY_WIN32
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <wbemdisp.h>
#include <wincrypt.h>
#include <sspi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

static const CLSID CLSID_SWbemLocator_t = {
    0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 }
};

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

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
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static LONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return (LONG)IUnknown_Release(u);
}

/* ================================================================== H11S-8: WMI/WBEM SEH refcount leaks */

typedef struct {
    IWbemObjectSink iface;
    volatile LONG refs;
    int throw_indicate;
    int throw_status;
    int indicate_calls;
    int status_calls;
    HRESULT last_hr;
    HANDLE rel_ev;
} ThrowSink;

static HRESULT WINAPI ts_qi(IWbemObjectSink *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemObjectSink)) {
        *out = self;
        IWbemObjectSink_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IWbemObjectSink *self)
{
    return (ULONG)InterlockedIncrement(&((ThrowSink *)self)->refs);
}
static ULONG WINAPI ts_release(IWbemObjectSink *self)
{
    ThrowSink *s = (ThrowSink *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->rel_ev) SetEvent(s->rel_ev);
    return (ULONG)r;
}
static HRESULT WINAPI ts_indicate(IWbemObjectSink *self, LONG count, IWbemClassObject **objs)
{
    ThrowSink *s = (ThrowSink *)self;
    (void)count; (void)objs;
    s->indicate_calls++;
    if (s->throw_indicate) RaiseException(0xE0001440u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ts_status(IWbemObjectSink *self, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj)
{
    ThrowSink *s = (ThrowSink *)self;
    (void)flags; (void)hr; (void)param; (void)obj;
    s->status_calls++;
    s->last_hr = hr;
    if (s->throw_status) RaiseException(0xE0001441u, 0, 0, NULL);
    return S_OK;
}
static IWbemObjectSinkVtbl g_ts_vtbl = { ts_qi, ts_addref, ts_release, ts_indicate, ts_status };

typedef struct {
    IDispatch iface;
    volatile LONG refs;
    int throw_ready;
    int throw_complete;
    int ready_calls;
    int complete_calls;
    HANDLE rel_ev;
} ThrowDispSink;

static HRESULT WINAPI td_qi(IDispatch *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *out = self;
        IDispatch_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDispatch *self)
{
    return (ULONG)InterlockedIncrement(&((ThrowDispSink *)self)->refs);
}
static ULONG WINAPI td_release(IDispatch *self)
{
    ThrowDispSink *s = (ThrowDispSink *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->rel_ev) SetEvent(s->rel_ev);
    return (ULONG)r;
}
static HRESULT WINAPI td_gti_cnt(IDispatch *self, UINT *n) { (void)self; *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI td_gid(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI td_invoke(IDispatch *self, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    ThrowDispSink *s = (ThrowDispSink *)self;
    (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    if (id == 1) {
        s->ready_calls++;
        if (s->throw_ready) RaiseException(0xE0001442u, 0, 0, NULL);
    } else if (id == 2) {
        s->complete_calls++;
        if (s->throw_complete) RaiseException(0xE0001443u, 0, 0, NULL);
    }
    return S_OK;
}
static IDispatchVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_gti_cnt, td_gti, td_gid, td_invoke };

struct wmi_async_call {
    IEnumWbemClassObject *en;
    IWbemServices *svc;
    IWbemObjectSink *sink;
    BSTR b1, b2;
    int kind;
};

static void run_wmi_async_call(void *arg)
{
    struct wmi_async_call *c = (struct wmi_async_call *)arg;
    switch (c->kind) {
    case 0: IEnumWbemClassObject_NextAsync(c->en, 1, c->sink); break;
    case 1: IWbemServices_PutClassAsync(c->svc, NULL, 0, NULL, c->sink); break;
    case 2: IWbemServices_DeleteClassAsync(c->svc, c->b1, 0, NULL, c->sink); break;
    case 3: IWbemServices_CreateClassEnumAsync(c->svc, NULL, 0, NULL, c->sink); break;
    case 4: IWbemServices_PutInstanceAsync(c->svc, NULL, 0, NULL, c->sink); break;
    case 5: IWbemServices_DeleteInstanceAsync(c->svc, c->b1, 0, NULL, c->sink); break;
    case 6: IWbemServices_ExecMethodAsync(c->svc, c->b1, c->b2, 0, NULL, NULL, c->sink); break;
    }
}

static void test_h11s_8_wmi_wbem_seh(IWbemServices *svc, IWbemServices *svc_def)
{
    BSTR wql = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT Name FROM Win32_OperatingSystem");
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "ExecQuery hr=0x%08lx", (unsigned long)hr);
    if (en) {
        LONG en_rc0 = com_refcount((IUnknown *)en);
        ThrowSink ts = { { &g_ts_vtbl }, 1, 1, 0, 0, 0 };
        struct seh_ctx sc = { 0 };
        struct wmi_async_call ac = { en, svc, &ts.iface, NULL, NULL, 0 };

        /* NextAsync throw in Indicate */
        seh_call(run_wmi_async_call, &ac, &sc);
        CHECK(ts.indicate_calls == 1, "NextAsync Indicate called=%d", ts.indicate_calls);
        CHECK(ts.refs == 1, "NextAsync(Indicate throw) leaked sink refs=%ld", (long)ts.refs);
        CHECK(com_refcount((IUnknown *)en) == en_rc0, "NextAsync(Indicate throw) leaked en refs=%ld vs %ld",
              (long)com_refcount((IUnknown *)en), (long)en_rc0);

        /* NextAsync throw in SetStatus */
        IEnumWbemClassObject_Reset(en);
        ts.refs = 1; ts.throw_indicate = 0; ts.throw_status = 1; ts.status_calls = 0;
        seh_call(run_wmi_async_call, &ac, &sc);
        CHECK(ts.status_calls == 1, "NextAsync SetStatus called=%d", ts.status_calls);
        CHECK(ts.refs == 1, "NextAsync(SetStatus throw) leaked sink refs=%ld", (long)ts.refs);
        CHECK(com_refcount((IUnknown *)en) == en_rc0, "NextAsync(SetStatus throw) leaked en refs=%ld vs %ld",
              (long)com_refcount((IUnknown *)en), (long)en_rc0);
        IEnumWbemClassObject_Release(en);
    }

    /* PutClassAsync, DeleteClassAsync, CreateClassEnumAsync, PutInstanceAsync, DeleteInstanceAsync */
    BSTR cls = SysAllocString(L"Win32_OperatingSystem");
    for (int k = 1; k <= 5; k++) {
        ThrowSink ts = { { &g_ts_vtbl }, 1, 0, 1, 0, 0, S_OK, CreateEventW(NULL, TRUE, FALSE, NULL) };
        struct seh_ctx sc = { 0 };
        struct wmi_async_call ac = { NULL, svc, &ts.iface, cls, NULL, k };
        seh_call(run_wmi_async_call, &ac, &sc);
        if (k == 3 && ts.rel_ev) WaitForSingleObject(ts.rel_ev, 5000);
        if (ts.rel_ev) CloseHandle(ts.rel_ev);
        CHECK(ts.status_calls == 1, "Services *Async kind=%d SetStatus called=%d", k, ts.status_calls);
        CHECK(ts.refs == 1, "Services *Async kind=%d leaked sink refs=%ld", k, (long)ts.refs);
    }
    SysFreeString(cls);

    /* Sibling: ExecMethodAsync (StdRegProv::EnumKey on ROOT\DEFAULT) */
    if (svc_def) {
        BSTR rp = SysAllocString(L"StdRegProv");
        BSTR rm = SysAllocString(L"EnumKey");
        LONG svc_rc0 = com_refcount((IUnknown *)svc_def);
        ThrowSink ts = { { &g_ts_vtbl }, 1, 1, 0, 0, 0 };
        struct seh_ctx sc = { 0 };
        struct wmi_async_call ac = { NULL, svc_def, &ts.iface, rp, rm, 6 };
        seh_call(run_wmi_async_call, &ac, &sc);
        CHECK(ts.indicate_calls == 1, "ExecMethodAsync Indicate called=%d", ts.indicate_calls);
        CHECK(ts.refs == 1, "ExecMethodAsync(Indicate throw) leaked sink refs=%ld", (long)ts.refs);
        CHECK(com_refcount((IUnknown *)svc_def) == svc_rc0, "ExecMethodAsync(Indicate) leaked svc refs");

        ts.refs = 1; ts.throw_indicate = 0; ts.throw_status = 1; ts.status_calls = 0;
        seh_call(run_wmi_async_call, &ac, &sc);
        CHECK(ts.status_calls == 1, "ExecMethodAsync SetStatus called=%d", ts.status_calls);
        CHECK(ts.refs == 1, "ExecMethodAsync(SetStatus throw) leaked sink refs=%ld", (long)ts.refs);
        SysFreeString(rp);
        SysFreeString(rm);
    }

    /* SWbemSinkBridge::Indicate and SetStatus via WbemScripting.SWbemLocator */
    ISWbemLocator *swloc = NULL;
    hr = CoCreateInstance(&CLSID_SWbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemLocator, (void **)&swloc);
    CHECK(hr == S_OK && swloc != NULL, "CoCreateInstance SWbemLocator hr=0x%08lx", (unsigned long)hr);
    if (swloc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        ISWbemServices *swsvc = NULL;
        hr = ISWbemLocator_ConnectServer(swloc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &swsvc);
        CHECK(hr == S_OK && swsvc != NULL, "SWbemLocator ConnectServer hr=0x%08lx", (unsigned long)hr);
        if (swsvc) {
            HANDLE ds_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            ThrowDispSink ds = { { &g_td_vtbl }, 1, 1, 0, 0, 0, ds_ev };
            hr = ISWbemServices_ExecQueryAsync(swsvc, &ds.iface, q, wql, 0, NULL, NULL);
            if (hr == S_OK && ds_ev) WaitForSingleObject(ds_ev, 5000);
            CHECK(hr == S_OK, "SWbemServices ExecQueryAsync(Indicate throw) hr=0x%08lx", (unsigned long)hr);
            CHECK(ds.ready_calls >= 1, "SWbemSinkBridge Indicate invoked=%d", ds.ready_calls);
            CHECK(ds.refs == 1, "SWbemSinkBridge::Indicate leaked disp sink refs=%ld", (long)ds.refs);

            if (ds_ev) ResetEvent(ds_ev);
            ds.refs = 1; ds.throw_ready = 0; ds.throw_complete = 1; ds.complete_calls = 0;
            hr = ISWbemServices_ExecQueryAsync(swsvc, &ds.iface, q, wql, 0, NULL, NULL);
            if (hr == S_OK && ds_ev) WaitForSingleObject(ds_ev, 5000);
            if (ds_ev) CloseHandle(ds_ev);
            CHECK(hr == S_OK, "SWbemServices ExecQueryAsync(SetStatus throw) hr=0x%08lx", (unsigned long)hr);
            CHECK(ds.complete_calls == 1, "SWbemSinkBridge SetStatus invoked=%d", ds.complete_calls);
            CHECK(ds.refs == 1, "SWbemSinkBridge::SetStatus leaked disp sink refs=%ld", (long)ds.refs);

            ISWbemServices_Release(swsvc);
        }
        SysFreeString(ns);
        ISWbemLocator_Release(swloc);
    }

    SysFreeString(wql);
    SysFreeString(q);
}

/* ================================================================== H11S-14: Schannel TOCTOU & SNI rec_len bound */

typedef SECURITY_STATUS (WINAPI *pfn_SslGetServerIdentity)(
    const BYTE *, DWORD, BYTE **, DWORD *, DWORD);

static size_t build_client_hello_record(BYTE *out, const char *host, WORD override_rec_len, int with_record_hdr)
{
    size_t hlen = strlen(host);
    /* SNI extension: type(2) + elen(2) + list_len(2) + name_type(1) + name_len(2) + host */
    size_t sni_ext_data = 2 + 1 + 2 + hlen;
    size_t exts_len = 4 + sni_ext_data;
    /* ClientHello body: ver(2) + random(32) + sid_len(1) + cs_len(2)+cs(2) + comp_len(1)+comp(1) + exts_len(2) + exts */
    size_t ch_body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
    size_t hs_total = 4 + ch_body;
    size_t p = 0;
    if (with_record_hdr) {
        WORD rl = override_rec_len ? override_rec_len : (WORD)hs_total;
        out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
        out[p++] = (BYTE)(rl >> 8); out[p++] = (BYTE)(rl & 0xFF);
    }
    out[p++] = 0x01; /* ClientHello */
    out[p++] = (BYTE)((ch_body >> 16) & 0xFF);
    out[p++] = (BYTE)((ch_body >> 8) & 0xFF);
    out[p++] = (BYTE)(ch_body & 0xFF);
    out[p++] = 0x03; out[p++] = 0x03; /* TLS 1.2 */
    memset(out + p, 0xAB, 32); p += 32;
    out[p++] = 0; /* session_id_len */
    out[p++] = 0; out[p++] = 2; out[p++] = 0x13; out[p++] = 0x01; /* cipher suite */
    out[p++] = 1; out[p++] = 0; /* compression */
    out[p++] = (BYTE)(exts_len >> 8); out[p++] = (BYTE)(exts_len & 0xFF);
    out[p++] = 0x00; out[p++] = 0x00; /* SNI ext type */
    out[p++] = (BYTE)(sni_ext_data >> 8); out[p++] = (BYTE)(sni_ext_data & 0xFF);
    size_t list_len = 1 + 2 + hlen;
    out[p++] = (BYTE)(list_len >> 8); out[p++] = (BYTE)(list_len & 0xFF);
    out[p++] = 0x00; /* host_name */
    out[p++] = (BYTE)(hlen >> 8); out[p++] = (BYTE)(hlen & 0xFF);
    memcpy(out + p, host, hlen); p += hlen;
    return p;
}

struct sni_race_ctx {
    volatile LONG stop;
    BYTE *buf;
    size_t total;
    size_t sni_nlen_off;
    WORD orig_rec_len;
};

static DWORD WINAPI sni_racer(void *arg)
{
    struct sni_race_ctx *rc = (struct sni_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        if (++i & 1) {
            rc->buf[3] = 0; rc->buf[4] = 44; /* truncated record */
            rc->buf[rc->sni_nlen_off] = 0xFF; rc->buf[rc->sni_nlen_off + 1] = 0xFF;
        } else {
            rc->buf[3] = (BYTE)(rc->orig_rec_len >> 8);
            rc->buf[4] = (BYTE)(rc->orig_rec_len & 0xFF);
            rc->buf[rc->sni_nlen_off] = 0; rc->buf[rc->sni_nlen_off + 1] = 11;
        }
    }
    return 0;
}

struct sig_race_ctx {
    volatile LONG stop;
    SecHandle *shared;
    SecHandle good;
    SecHandle bad;
};

static DWORD WINAPI sig_racer(void *arg)
{
    struct sig_race_ctx *rc = (struct sig_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        *rc->shared = (++i & 1) ? rc->bad : rc->good;
    }
    return 0;
}

static void test_h11s_14_schannel(void)
{
    HMODULE hsch = LoadLibraryA("schannel.dll");
    pfn_SslGetServerIdentity pSslGetId = hsch ? (pfn_SslGetServerIdentity)GetProcAddress(hsch, "SslGetServerIdentity") : NULL;
    CHECK(pSslGetId != NULL, "SslGetServerIdentity export present");
    if (pSslGetId) {
        BYTE buf[256];
        size_t total = build_client_hello_record(buf, "example.com", 0, 1);
        BYTE *sni = NULL;
        DWORD sni_len = 0;

        /* Valid TLS record */
        SECURITY_STATUS st = pSslGetId(buf, (DWORD)total, &sni, &sni_len, 0);
        CHECK(st == SEC_E_OK && sni_len == 11 && sni && memcmp(sni, "example.com", 11) == 0,
              "valid record st=0x%08lx len=%lu", (unsigned long)st, (unsigned long)sni_len);

        /* H11S-14: TLS record rec_len smaller than ClientHello (SNI lies past 5 + rec_len) */
        BYTE trunc[256];
        size_t trunc_total = build_client_hello_record(trunc, "example.com", 48, 1);
        sni = (BYTE *)0x1234; sni_len = 99;
        st = pSslGetId(trunc, (DWORD)trunc_total, &sni, &sni_len, 0);
        CHECK(st == SEC_E_INCOMPLETE_MESSAGE && sni == NULL && sni_len == 0,
              "record-bounded ClientHello must fail with SEC_E_INCOMPLETE_MESSAGE, got st=0x%08lx len=%lu",
              (unsigned long)st, (unsigned long)sni_len);

        /* Raw ClientHello without record header still works */
        BYTE raw[256];
        size_t raw_total = build_client_hello_record(raw, "example.com", 0, 0);
        sni = NULL; sni_len = 0;
        st = pSslGetId(raw, (DWORD)raw_total, &sni, &sni_len, 0);
        CHECK(st == SEC_E_OK && sni_len == 11 && sni && memcmp(sni, "example.com", 11) == 0,
              "raw ClientHello st=0x%08lx len=%lu", (unsigned long)st, (unsigned long)sni_len);

        /* Concurrent ClientHello mutation race: returned slice must ALWAYS stay inside [buf, buf + total) */
        struct sni_race_ctx rc = { 0, buf, total, total - 11 - 2, (WORD)(total - 5) };
        HANDLE th = CreateThread(NULL, 0, sni_racer, &rc, 0, NULL);
        for (int i = 0; i < 3000; i++) {
            BYTE *p = NULL; DWORD l = 0;
            SECURITY_STATUS r = pSslGetId(buf, (DWORD)total, &p, &l, 0);
            if (r == SEC_E_OK) {
                CHECK(p >= buf && (size_t)(p - buf) <= total && l <= total - (size_t)(p - buf),
                      "SslGetServerIdentity OOB slice off=%ld len=%lu total=%lu",
                      (long)(p - buf), (unsigned long)l, (unsigned long)total);
            }
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* MakeSignature / VerifySignature NTLM round-trip + concurrent SecHandle swap */
    CredHandle ccred = { 0, 0 }, scred = { 0, 0 };
    TimeStamp ts;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, "NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ccred, &ts);
    SECURITY_STATUS st2 = AcquireCredentialsHandleA(NULL, "NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &scred, &ts);
    if (st == SEC_E_OK && st2 == SEC_E_OK) {
        CtxtHandle cctx = { 0, 0 }, sctx = { 0, 0 }, incomplete = { 0, 0 };
        BYTE tok1[4096], tok2[4096], tok3[4096];
        SecBuffer sb1 = { sizeof tok1, SECBUFFER_TOKEN, tok1 };
        SecBufferDesc sd1 = { SECBUFFER_VERSION, 1, &sb1 };
        ULONG attr = 0;
        /* Create an incomplete NTLM context too */
        BYTE itok[4096];
        SecBuffer isb = { sizeof itok, SECBUFFER_TOKEN, itok };
        SecBufferDesc isd = { SECBUFFER_VERSION, 1, &isb };
        SECURITY_STATUS ist = InitializeSecurityContextA(&ccred, NULL, "localhost", ISC_REQ_INTEGRITY, 0,
                                                         SECURITY_NATIVE_DREP, NULL, 0, &incomplete, &isd, &attr, &ts);

        st = InitializeSecurityContextA(&ccred, NULL, "localhost", ISC_REQ_INTEGRITY, 0,
                                        SECURITY_NATIVE_DREP, NULL, 0, &cctx, &sd1, &attr, &ts);
        if (st == SEC_I_CONTINUE_NEEDED) {
            SecBuffer sb2 = { sizeof tok2, SECBUFFER_TOKEN, tok2 };
            SecBufferDesc sd2 = { SECBUFFER_VERSION, 1, &sb2 };
            st = AcceptSecurityContext(&scred, NULL, &sd1, ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP,
                                       &sctx, &sd2, &attr, &ts);
            if (st == SEC_I_CONTINUE_NEEDED) {
                SecBuffer sb3 = { sizeof tok3, SECBUFFER_TOKEN, tok3 };
                SecBufferDesc sd3 = { SECBUFFER_VERSION, 1, &sb3 };
                st = InitializeSecurityContextA(&ccred, &cctx, "localhost", ISC_REQ_INTEGRITY, 0,
                                                SECURITY_NATIVE_DREP, &sd2, 0, &cctx, &sd3, &attr, &ts);
                if (st == SEC_E_OK) {
                    st = AcceptSecurityContext(&scred, &sctx, &sd3, ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP,
                                               &sctx, NULL, &attr, &ts);
                }
            }
        }
        CHECK(st == SEC_E_OK, "NTLM handshake st=0x%08lx", (unsigned long)st);
        if (st == SEC_E_OK) {
            BYTE msg[] = "hunt11-sig-test";
            BYTE sig[64];
            SecBuffer bufs[2] = {
                { sizeof(msg) - 1, SECBUFFER_DATA, msg },
                { sizeof(sig), SECBUFFER_TOKEN, sig }
            };
            SecBufferDesc sbd = { SECBUFFER_VERSION, 2, bufs };
            st = MakeSignature(&cctx, 0, &sbd, 1);
            CHECK(st == SEC_E_OK, "MakeSignature st=0x%08lx", (unsigned long)st);
            ULONG qop = 0;
            st = VerifySignature(&sctx, &sbd, 1, &qop);
            CHECK(st == SEC_E_OK, "VerifySignature st=0x%08lx", (unsigned long)st);

            /* Race SecHandle swap between completed & incomplete NTLM context */
            if (ist == SEC_I_CONTINUE_NEEDED) {
                SecHandle shared = cctx;
                struct sig_race_ctx src = { 0, &shared, cctx, incomplete };
                HANDLE th = CreateThread(NULL, 0, sig_racer, &src, 0, NULL);
                for (int i = 0; i < 1000; i++) {
                    bufs[1].cbBuffer = sizeof(sig);
                    SECURITY_STATUS r1 = MakeSignature(&shared, 0, &sbd, (ULONG)(i + 2));
                    CHECK(r1 == SEC_E_OK || r1 == SEC_E_INVALID_HANDLE, "MakeSignature race st=0x%08lx", (unsigned long)r1);
                    SECURITY_STATUS r2 = VerifySignature(&shared, &sbd, (ULONG)(i + 2), &qop);
                    CHECK(r2 == SEC_E_OK || r2 == SEC_E_INVALID_HANDLE || r2 == SEC_E_MESSAGE_ALTERED,
                          "VerifySignature race st=0x%08lx", (unsigned long)r2);
                }
                InterlockedExchange(&src.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
        }
        if (incomplete.dwLower || incomplete.dwUpper) DeleteSecurityContext(&incomplete);
        if (cctx.dwLower || cctx.dwUpper) DeleteSecurityContext(&cctx);
        if (sctx.dwLower || sctx.dwUpper) DeleteSecurityContext(&sctx);
    }
    if (ccred.dwLower || ccred.dwUpper) FreeCredentialsHandle(&ccred);
    if (scred.dwLower || scred.dwUpper) FreeCredentialsHandle(&scred);
}

/* ================================================================== H11S-12: CryptDecodeObjectEx TOCTOU */

struct dec_race_ctx {
    volatile LONG stop;
    BYTE *der;
    DWORD *len_ptr;
    DWORD small_need;
    BYTE small_der[16];
    BYTE big_der[2060];
};

static DWORD WINAPI dec_racer(void *arg)
{
    struct dec_race_ctx *rc = (struct dec_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        if (++i & 1) {
            memcpy(rc->der, rc->big_der, 6);
            *rc->len_ptr = 4096;
        } else {
            memcpy(rc->der, rc->small_der, 6);
            *rc->len_ptr = rc->small_need;
        }
    }
    return 0;
}

static void test_h11s_12_crypt_decode_toctou(void)
{
    /* Build small & big DER OCTET STRING:
     * small: 04 08 'A'*8
     * big:   04 82 07 F0 'B'*2032 */
    BYTE small_der[16];
    small_der[0] = 0x04; small_der[1] = 0x08;
    memset(small_der + 2, 'A', 8);
    memset(small_der + 10, 0, 6);

    BYTE big_der[2060];
    big_der[0] = 0x04; big_der[1] = 0x82; big_der[2] = 0x07; big_der[3] = 0xF0;
    memset(big_der + 4, 'B', 2032);

    /* Query exact small decoded size */
    DWORD small_need = 0;
    BOOL ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, small_der, 10, 0, NULL, NULL, &small_need);
    CHECK(ok && small_need > 0 && small_need < 256, "small_need=%lu", (unsigned long)small_need);

    /* Sanity: non-NOCOPY copies bytes out; NOCOPY points directly into input */
    BYTE sbuf[256];
    DWORD slen = sizeof sbuf;
    ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, small_der, 10, 0, NULL, sbuf, &slen);
    CHECK(ok, "decode copy ok");
    if (ok) {
        CRYPT_DATA_BLOB *bl = (CRYPT_DATA_BLOB *)sbuf;
        CHECK(bl->cbData == 8 && bl->pbData != small_der + 2 && memcmp(bl->pbData, "AAAAAAAA", 8) == 0,
              "non-NOCOPY copied");
    }
    slen = sizeof sbuf;
    ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, small_der, 10, CRYPT_DECODE_NOCOPY_FLAG, NULL, sbuf, &slen);
    CHECK(ok, "decode nocopy ok");
    if (ok) {
        CRYPT_DATA_BLOB *bl = (CRYPT_DATA_BLOB *)sbuf;
        CHECK(bl->cbData == 8 && bl->pbData == small_der + 2, "NOCOPY points into input");
    }

    /* Place output buffer immediately before a PAGE_NOACCESS guard page:
     * writing even 1 byte past small_need triggers an instant access violation! */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc pages");
    if (!pages) return;
    DWORD old_prot = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_prot);
    BYTE *exact_out = pages + 4096 - small_need;

    BYTE shared_der[2060];
    memcpy(shared_der, big_der, sizeof big_der);
    memcpy(shared_der, small_der, 10);
    DWORD shared_len = small_need;

    struct dec_race_ctx rc;
    rc.stop = 0;
    rc.der = shared_der;
    rc.len_ptr = &shared_len;
    rc.small_need = small_need;
    memcpy(rc.small_der, small_der, sizeof small_der);
    memcpy(rc.big_der, big_der, sizeof big_der);

    HANDLE th = CreateThread(NULL, 0, dec_racer, &rc, 0, NULL);
    for (int i = 0; i < 4000; i++) {
        shared_len = small_need;
        ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, shared_der, 2036, 0, NULL, exact_out, &shared_len);
        if (ok) {
            CRYPT_DATA_BLOB *bl = (CRYPT_DATA_BLOB *)exact_out;
            CHECK(bl->cbData == 8, "decoded cbData=%lu expected 8", (unsigned long)bl->cbData);
        }
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== H11S-13: wmi.cpp EINTR open() paths */

static void test_h11s_13_wmi_open_paths(IWbemServices *svc)
{
    /* Exercise acpi_table() via GetSystemFirmwareTable('ACPI', 'TDSX', ...) */
    UINT sz = GetSystemFirmwareTable(0x41435049u /* 'ACPI' */, 0x54445358u /* 'XSDT' */, NULL, 0);
    CHECK(sz > 0, "GetSystemFirmwareTable(ACPI, XSDT) sz=%u", sz);

    /* Exercise memory_devices() via Win32_PhysicalMemory */
    BSTR wql = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT * FROM Win32_PhysicalMemory");
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "Win32_PhysicalMemory query hr=0x%08lx", (unsigned long)hr);
    if (en) IEnumWbemClassObject_Release(en);
    SysFreeString(wql);
    SysFreeString(q);
}

/* ================================================================== H11S-11: Unprobed pointers */

static void test_h11s_11_unprobed_ptrs(IWbemServices *svc)
{
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc && ro, "guard pages allocated");
    if (!noacc || !ro) return;

    /* Create a self-signed cert with CN=Hunt11Cert */
    BYTE name_blob_buf[256];
    DWORD name_blob_len = sizeof name_blob_buf;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Hunt11Cert", CERT_X500_NAME_STR, NULL, name_blob_buf, &name_blob_len, NULL),
          "CertStrToNameW");
    CERT_NAME_BLOB subj = { name_blob_len, name_blob_buf };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");
    if (cert) {
        /* 1. CertGetNameStringW/A with unreadable pvTypePara */
        WCHAR wbuf[64];
        char abuf[64];
        DWORD st_rdn = CERT_SIMPLE_NAME_STR;
        DWORD n = CertGetNameStringW(cert, CERT_NAME_RDN_TYPE, 0, &st_rdn, wbuf, 64);
        CHECK(n > 1 && wcsstr(wbuf, L"Hunt11Cert") != NULL, "valid CertGetNameStringW RDN");

        wbuf[0] = L'X';
        n = CertGetNameStringW(cert, CERT_NAME_RDN_TYPE, 0, noacc, wbuf, 64);
        CHECK(n == 1 && wbuf[0] == 0, "CertGetNameStringW RDN bad para n=%lu", (unsigned long)n);
        abuf[0] = 'X';
        n = CertGetNameStringA(cert, CERT_NAME_RDN_TYPE, 0, noacc, abuf, 64);
        CHECK(n == 1 && abuf[0] == 0, "CertGetNameStringA RDN bad para n=%lu", (unsigned long)n);
        wbuf[0] = L'X';
        n = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, noacc, wbuf, 64);
        CHECK(n == 1 && wbuf[0] == 0, "CertGetNameStringW ATTR bad para n=%lu", (unsigned long)n);
        abuf[0] = 'X';
        n = CertGetNameStringA(cert, CERT_NAME_ATTR_TYPE, 0, noacc, abuf, 64);
        CHECK(n == 1 && abuf[0] == 0, "CertGetNameStringA ATTR bad para n=%lu", (unsigned long)n);

        /* 2. CertGetValidUsages with unwritable count/len/oids + bad EKU oid */
        CHECK(!CertAddEnhancedKeyUsageIdentifier(cert, (const char *)noacc), "AddEKU bad oid");
        CHECK(CertAddEnhancedKeyUsageIdentifier(cert, "1.3.6.1.5.5.7.3.1"), "AddEKU serverAuth");
        int cnt = 0;
        DWORD ulen = 256;
        CHECK(!CertGetValidUsages(1, &cert, (int *)ro, NULL, &ulen), "CertGetValidUsages ro count");
        CHECK(!CertGetValidUsages(1, &cert, &cnt, NULL, (DWORD *)ro), "CertGetValidUsages ro len");
        ulen = 256;
        CHECK(!CertGetValidUsages(1, &cert, &cnt, (char **)ro, &ulen), "CertGetValidUsages ro oids");
        BYTE obuf[256];
        ulen = sizeof obuf;
        CHECK(CertGetValidUsages(1, &cert, &cnt, (char **)obuf, &ulen) && cnt == 1,
              "CertGetValidUsages valid cnt=%d", cnt);

        CertFreeCertificateContext(cert);
    }

    /* 3. WMI Enumerator::Next/Clone & Services::OpenNamespace/GetObject + siblings */
    BSTR wql = SysAllocString(L"WQL");
    BSTR q = SysAllocString(L"SELECT Name FROM Win32_OperatingSystem");
    IEnumWbemClassObject *en = NULL;
    HRESULT hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "ExecQuery for H11S-11");
    if (en) {
        ULONG ret = 99;
        IWbemClassObject *obj = NULL;
        hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, (IWbemClassObject **)ro, &ret);
        CHECK(hr == WBEM_E_INVALID_PARAMETER, "Enumerator::Next ro objs hr=0x%08lx", (unsigned long)hr);
        hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, (ULONG *)ro);
        CHECK(hr == WBEM_E_INVALID_PARAMETER, "Enumerator::Next ro returned hr=0x%08lx", (unsigned long)hr);
        hr = IEnumWbemClassObject_Clone(en, (IEnumWbemClassObject **)ro);
        CHECK(hr == WBEM_E_INVALID_PARAMETER, "Enumerator::Clone ro out hr=0x%08lx", (unsigned long)hr);
        /* Verify failed Next calls did NOT consume the item */
        ret = 0; obj = NULL;
        hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret);
        CHECK(hr == S_OK && ret == 1 && obj != NULL, "Enumerator::Next valid after failed probes");
        if (obj) IWbemClassObject_Release(obj);
        IEnumWbemClassObject_Release(en);
    }

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    BSTR os = SysAllocString(L"Win32_OperatingSystem");
    IWbemServices *svc2 = NULL;
    IWbemClassObject *co = NULL;
    hr = IWbemServices_OpenNamespace(svc, ns, 0, NULL, (IWbemServices **)ro, NULL);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "OpenNamespace ro out hr=0x%08lx", (unsigned long)hr);
    hr = IWbemServices_OpenNamespace(svc, ns, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, NULL, (IWbemCallResult **)ro);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "OpenNamespace ro res hr=0x%08lx", (unsigned long)hr);
    hr = IWbemServices_OpenNamespace(svc, (BSTR)noacc, 0, NULL, &svc2, NULL);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "OpenNamespace bad ns hr=0x%08lx", (unsigned long)hr);

    hr = IWbemServices_GetObject(svc, os, 0, NULL, (IWbemClassObject **)ro, NULL);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "GetObject ro obj hr=0x%08lx", (unsigned long)hr);
    hr = IWbemServices_GetObject(svc, os, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, NULL, (IWbemCallResult **)ro);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "GetObject ro res hr=0x%08lx", (unsigned long)hr);
    hr = IWbemServices_GetObject(svc, (BSTR)noacc, 0, NULL, &co, NULL);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "GetObject bad path hr=0x%08lx", (unsigned long)hr);

    /* Siblings: ExecQuery, PutClass */
    hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, (IEnumWbemClassObject **)ro);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "ExecQuery ro out hr=0x%08lx", (unsigned long)hr);
    hr = IWbemServices_ExecQuery(svc, (BSTR)noacc, q, 0, NULL, &en);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "ExecQuery bad lang hr=0x%08lx", (unsigned long)hr);
    hr = IWbemServices_ExecQuery(svc, wql, (BSTR)noacc, 0, NULL, &en);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "ExecQuery bad text hr=0x%08lx", (unsigned long)hr);
    hr = IWbemServices_PutClass(svc, NULL, WBEM_FLAG_RETURN_IMMEDIATELY, NULL, (IWbemCallResult **)ro);
    CHECK(hr == WBEM_E_INVALID_PARAMETER, "PutClass ro res hr=0x%08lx", (unsigned long)hr);

    /* Large / overlong / page-straddling WQL queries across ExecQuery, ExecQueryAsync,
     * ExecNotificationQueryAsync, and ISWbemServices::ExecQuery */
    {
        /* 1. Readable prefix straddling into PAGE_NOACCESS -> WBEM_E_INVALID_PARAMETER (no AV) */
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc two pages");
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *strad = (WCHAR *)(two + 4096 - 16);
            memcpy(strad, L"SELECT *", 16); /* no NUL before guard page */
            en = NULL;
            hr = IWbemServices_ExecQuery(svc, wql, (BSTR)strad, 0, NULL, &en);
            CHECK(hr == WBEM_E_INVALID_PARAMETER && en == NULL, "ExecQuery straddling text hr=0x%08lx", (unsigned long)hr);
            ThrowSink ts = { { &g_ts_vtbl }, 1, 0, 0, 0, 0, S_OK };
            hr = IWbemServices_ExecQueryAsync(svc, wql, (BSTR)strad, 0, NULL, &ts.iface);
            CHECK(hr == WBEM_E_INVALID_PARAMETER && ts.status_calls == 0,
                  "ExecQueryAsync straddling text hr=0x%08lx status=%d", (unsigned long)hr, ts.status_calls);
            VirtualFree(two, 0, MEM_RELEASE);
        }

        /* 2. Valid >65536-WCHAR WQL query (70K string literal, 3 AST nodes) -> S_OK + C: row */
        const wchar_t *vpfx = L"SELECT * FROM Win32_LogicalDisk WHERE DeviceID='C:' OR Name='";
        size_t vpfx_len = wcslen(vpfx);
        size_t pad = 70000;
        WCHAR *vbuf = (WCHAR *)malloc((vpfx_len + pad + 2) * sizeof(WCHAR));
        CHECK(vbuf != NULL, "malloc valid >65K WQL");
        if (vbuf) {
            memcpy(vbuf, vpfx, vpfx_len * sizeof(WCHAR));
            for (size_t i = 0; i < pad; i++) vbuf[vpfx_len + i] = L'A';
            vbuf[vpfx_len + pad] = L'\'';
            vbuf[vpfx_len + pad + 1] = 0;
            BSTR vq = SysAllocString(vbuf);
            en = NULL;
            hr = IWbemServices_ExecQuery(svc, wql, vq, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "ExecQuery valid >65K WQL hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *row = NULL;
                ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got);
                CHECK(hr == S_OK && got == 1 && row != NULL, "ExecQuery valid >65K Next hr=0x%08lx got=%lu",
                      (unsigned long)hr, (unsigned long)got);
                if (row) IWbemClassObject_Release(row);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(vq);
            free(vbuf);
        }

        /* 3. Valid 5000-clause AND (~90K WCHARs) -> S_OK + C: row (no artificial MAX_WQL_NODES cap) */
        const wchar_t *cpfx = L"SELECT * FROM Win32_LogicalDisk WHERE DeviceID='C:'";
        const wchar_t *ccls = L" AND DeviceID='C:'";
        size_t clen = wcslen(ccls);
        size_t qlen = wcslen(cpfx) + 5000 * clen + 1;
        WCHAR *qbuf = (WCHAR *)malloc(qlen * sizeof(WCHAR));
        CHECK(qbuf != NULL, "malloc 5000-clause WQL");
        if (qbuf) {
            wcscpy(qbuf, cpfx);
            WCHAR *p = qbuf + wcslen(cpfx);
            for (int i = 0; i < 5000; i++) { memcpy(p, ccls, clen * sizeof(WCHAR)); p += clen; }
            *p = 0;
            BSTR q5k = SysAllocString(qbuf);

            en = NULL;
            hr = IWbemServices_ExecQuery(svc, wql, q5k, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "ExecQuery 5000-clause hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *row = NULL;
                ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got);
                CHECK(hr == S_OK && got == 1 && row != NULL, "ExecQuery 5000-clause Next hr=0x%08lx got=%lu",
                      (unsigned long)hr, (unsigned long)got);
                if (row) IWbemClassObject_Release(row);
                IEnumWbemClassObject_Release(en);
            }

            ThrowSink ts = { { &g_ts_vtbl }, 1, 0, 0, 0, 0, S_OK, CreateEventW(NULL, TRUE, FALSE, NULL) };
            hr = IWbemServices_ExecQueryAsync(svc, wql, q5k, 0, NULL, &ts.iface);
            if (hr == S_OK && ts.rel_ev) WaitForSingleObject(ts.rel_ev, 5000);
            if (ts.rel_ev) { CloseHandle(ts.rel_ev); ts.rel_ev = NULL; }
            CHECK(hr == S_OK && ts.status_calls == 1 && ts.last_hr == S_OK,
                  "ExecQueryAsync 5000-clause hr=0x%08lx status=%d last=0x%08lx",
                  (unsigned long)hr, ts.status_calls, (unsigned long)ts.last_hr);

            ts.status_calls = 0; ts.last_hr = S_OK;
            hr = IWbemServices_ExecNotificationQueryAsync(svc, wql, q5k, 0, NULL, &ts.iface);
            CHECK(hr == S_OK, "ExecNotificationQueryAsync 5000-clause hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) IWbemServices_CancelAsyncCall(svc, &ts.iface);

            /* 4. Overlong (>1M WCHARs) readable WQL -> WBEM_E_INVALID_QUERY (WQL) / INVALID_QUERY_TYPE (non-WQL) */
            const size_t huge_n = 1024u * 1024u + 64u;
            WCHAR *hbuf = (WCHAR *)malloc((huge_n + 1) * sizeof(WCHAR));
            CHECK(hbuf != NULL, "malloc >1M WQL");
            if (hbuf) {
                for (size_t i = 0; i < huge_n; i++) hbuf[i] = L' ';
                hbuf[huge_n] = 0;
                BSTR qhuge = SysAllocString(hbuf);
                BSTR badlang = SysAllocString(L"NOTWQL");
                en = NULL;
                hr = IWbemServices_ExecQuery(svc, wql, qhuge, 0, NULL, &en);
                CHECK(hr == WBEM_E_INVALID_QUERY && en == NULL, "ExecQuery >1M WQL hr=0x%08lx", (unsigned long)hr);
                hr = IWbemServices_ExecQuery(svc, badlang, qhuge, 0, NULL, &en);
                CHECK(hr == WBEM_E_INVALID_QUERY_TYPE && en == NULL, "ExecQuery >1M badlang hr=0x%08lx", (unsigned long)hr);

                /* 5. ISWbemServices::ExecQuery (wbemdisp.cpp) sibling checks */
                ISWbemLocator *swloc = NULL;
                if (CoCreateInstance(&CLSID_SWbemLocator_t, NULL, CLSCTX_INPROC_SERVER,
                                     &IID_ISWbemLocator, (void **)&swloc) == S_OK && swloc) {
                    ISWbemServices *swsvc = NULL;
                    if (ISWbemLocator_ConnectServer(swloc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &swsvc) == S_OK && swsvc) {
                        ISWbemObjectSet *set = NULL;
                        hr = ISWbemServices_ExecQuery(swsvc, q5k, wql, 0, NULL, &set);
                        CHECK(hr == S_OK && set != NULL,
                              "SWbemServices ExecQuery 5000-clause hr=0x%08lx", (unsigned long)hr);
                        if (set) ISWbemObjectSet_Release(set);
                        set = NULL;
                        hr = ISWbemServices_ExecQuery(swsvc, qhuge, wql, 0, NULL, &set);
                        CHECK(hr == WBEM_E_INVALID_QUERY && set == NULL,
                              "SWbemServices ExecQuery >1M WQL hr=0x%08lx", (unsigned long)hr);
                        if (set) ISWbemObjectSet_Release(set);
                        set = NULL;
                        hr = ISWbemServices_ExecQuery(swsvc, (BSTR)noacc, wql, 0, NULL, &set);
                        CHECK(hr == WBEM_E_INVALID_PARAMETER && set == NULL,
                              "SWbemServices ExecQuery bad ptr hr=0x%08lx", (unsigned long)hr);
                        if (set) ISWbemObjectSet_Release(set);
                        ISWbemServices_Release(swsvc);
                    }
                    ISWbemLocator_Release(swloc);
                }

                SysFreeString(badlang);
                SysFreeString(qhuge);
                free(hbuf);
            }

            SysFreeString(q5k);
            free(qbuf);
        }
    }

    SysFreeString(ns);
    SysFreeString(os);
    SysFreeString(wql);
    SysFreeString(q);
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);

    IWbemServices *svc = NULL, *svc_def = NULL;
    if (loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        BSTR ns_def = SysAllocString(L"ROOT\\DEFAULT");
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        CHECK(hr == S_OK && svc != NULL, "ConnectServer CIMV2 hr=0x%08lx", (unsigned long)hr);
        hr = IWbemLocator_ConnectServer(loc, ns_def, NULL, NULL, NULL, 0, NULL, NULL, &svc_def);
        CHECK(hr == S_OK && svc_def != NULL, "ConnectServer DEFAULT hr=0x%08lx", (unsigned long)hr);
        SysFreeString(ns);
        SysFreeString(ns_def);
    }

    if (svc) test_h11s_8_wmi_wbem_seh(svc, svc_def);
    test_h11s_14_schannel();
    test_h11s_12_crypt_decode_toctou();
    if (svc) test_h11s_13_wmi_open_paths(svc);
    if (svc) test_h11s_11_unprobed_ptrs(svc);

    if (svc_def) IWbemServices_Release(svc_def);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H11_W2E_WMI_CERT_1440 OK\n");
        return 0;
    }
    printf("TEST_H11_W2E_WMI_CERT_1440 FAILED (%ld)\n", (long)g_fails);
    return 1;
}
