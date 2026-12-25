/*
 * Regression tests for Hunt-13 Wave 9B-3 (Web Script Classes, IEFrame WebBrowser & MSXML):
 *   H13W-5:  ActiveScript (JScript/VBScript) guest COM calls & EXCEPINFO::pfnDeferredFillIn
 *            wrapped in tt::AppCall + probe_com_vtable + tt::CallRefs/UnwindUndo (no
 *            tt_host_fault_fatal on guest AV, no jump into unmapped pfnDeferredFillIn,
 *            no leaked dex/disp refs on SEH unwind).
 *   H13W-9:  ieframe WebBrowser SEH unwind safety: busy_ / nav_pending_ /
 *            IOleInPlaceFrame::EnableModeless(TRUE) restored and SharedGuest / SelfPin /
 *            IPersistStorage stream refs released on guest callback SEH unwind.
 *   H13W-13: msxml SEH unwind safety in Document::load, Document::save, PersistTearOff::Save,
 *            XSLProcessor::transform, tt_msxml_read_stream + XSLProcessor::get_readyState
 *            out-pointer probe & locking.
 *   H13W-14: nothrow allocations in msxml and p2_web_script_classes factory paths.
 *   H13W-16: ITSProtocolObj::Seek signed 64-bit addition overflow check.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <oleauto.h>
#include <oaidl.h>
#include <dispex.h>
#include <activscp.h>
#include <exdisp.h>
#include <exdispid.h>
#include <docobj.h>
#include <servprov.h>
#include <mshtml.h>
#include <mshtmhst.h>
#include <urlmon.h>
#include <initguid.h>
#include <msxml6.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
static LONG g_pass = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0001440u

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

static BYTE *g_noaccess = NULL;
static BYTE *g_readonly = NULL;

static void trigger_guest_av(void)
{
    volatile BYTE *p = (volatile BYTE *)g_noaccess;
    (void)*p;
}

/* ---- Local GUIDs ---- */
static const CLSID kCLSID_ITSProtocol   = { 0x9D148291, 0xB9C8, 0x11D0, { 0xA4,0xCC,0x00,0x00,0xF8,0x01,0x49,0xF6 } };
static const CLSID kCLSID_WebBrowser    = { 0x8856F961, 0x340A, 0x11D0, { 0xA9,0x6B,0x00,0xC0,0x4F,0xD7,0x05,0xA2 } };
static const CLSID kCLSID_JScript       = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const CLSID kCLSID_VBScript      = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const CLSID kCLSID_FSO           = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89,0x40,0x00,0xA0,0xC9,0x05,0x42,0x28 } };
static const IID   kIID_IActiveScript   = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const IID   kIID_IActiveScriptParse = {
#ifdef _WIN64
    0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 }
#else
    0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 }
#endif
};
static const IID kIID_IActiveScriptSite = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const IID kIID_IDispatchEx       = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
static const IID kIID_IXTLRuntime       = { 0x3EFAA425, 0x272F, 0x11D2, { 0x83,0x6F,0x00,0x00,0xF8,0x7A,0x77,0x82 } };

/* ================================================================== 1. H13W-16: ITSProtocolObj::Seek overflow */

static int write_minimal_chm(const WCHAR *path)
{
    /* Minimal valid CHM (version 3, section 0 uncompressed "/a.htm" = "hello") */
    BYTE buf[249];
    memset(buf, 0, sizeof(buf));
    /* ITSF header (96 bytes) */
    memcpy(buf + 0, "ITSF", 4);
    *(DWORD *)(buf + 4) = 3;
    *(DWORD *)(buf + 8) = 96;
    *(uint64_t *)(buf + 72) = 96;          /* sec1_off */
    *(uint64_t *)(buf + 80) = 84 + 64;     /* sec1_len */
    *(uint64_t *)(buf + 88) = 244;         /* content_off */
    /* ITSP directory header (84 bytes at offset 96) */
    memcpy(buf + 96, "ITSP", 4);
    *(DWORD *)(buf + 96 + 8) = 84;         /* dir_hdr_len */
    *(DWORD *)(buf + 96 + 16) = 64;        /* chunk_sz */
    /* PMGL chunk (64 bytes at offset 180) */
    BYTE *pmgl = buf + 180;
    memcpy(pmgl, "PMGL", 4);
    /* Entry at pmgl + 20: len=6, "/a.htm", sec=0, off=0, sz=5 -> 10 bytes */
    pmgl[20] = 6;
    memcpy(pmgl + 21, "/a.htm", 6);
    pmgl[27] = 0; /* sec 0 */
    pmgl[28] = 0; /* off 0 */
    pmgl[29] = 5; /* sz 5 */
    *(DWORD *)(pmgl + 4) = 64 - 30;        /* free_sp */
    /* Content at offset 244 */
    memcpy(buf + 244, "hello", 5);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, sizeof(buf), &wr, NULL) && wr == sizeof(buf);
    CloseHandle(hf);
    return ok ? 1 : 0;
}

static void test_h13w16_itss_seek(void)
{
    WCHAR dir[MAX_PATH], chm_path[MAX_PATH], url[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, dir);
    swprintf(chm_path, MAX_PATH, L"%sh13_w9b3_%lu.chm", dir, (unsigned long)GetCurrentProcessId());
    CHECK(write_minimal_chm(chm_path), "write minimal CHM");
    swprintf(url, MAX_PATH + 32, L"its:%s::/a.htm", chm_path);

    IInternetProtocol *proto = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ITSProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&proto);
    CHECK(hr == S_OK && proto != NULL, "CoCreateInstance(CLSID_ITSProtocol) hr=0x%08lx", (unsigned long)hr);
    if (proto) {
        hr = IInternetProtocol_Start(proto, url, NULL, NULL, 0, 0);
        CHECK(hr == S_OK, "ITSProtocol::Start hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            LARGE_INTEGER mv;
            ULARGE_INTEGER pos;

            /* Positive overflow from STREAM_SEEK_END (base=5 + INT64_MAX) -> clamp to size (5), S_OK */
            mv.QuadPart = INT64_MAX;
            pos.QuadPart = 999;
            hr = IInternetProtocol_Seek(proto, mv, STREAM_SEEK_END, &pos);
            CHECK(hr == S_OK && pos.QuadPart == 5,
                  "Seek(INT64_MAX, END) hr=0x%08lx pos=%llu", (unsigned long)hr, (unsigned long long)pos.QuadPart);

            /* Positive overflow from STREAM_SEEK_CUR (base=5 + INT64_MAX) -> clamp to size (5), S_OK */
            mv.QuadPart = INT64_MAX;
            pos.QuadPart = 999;
            hr = IInternetProtocol_Seek(proto, mv, STREAM_SEEK_CUR, &pos);
            CHECK(hr == S_OK && pos.QuadPart == 5,
                  "Seek(INT64_MAX, CUR) hr=0x%08lx pos=%llu", (unsigned long)hr, (unsigned long long)pos.QuadPart);

            /* Negative seek from STREAM_SEEK_CUR (base=5 + INT64_MIN) -> STG_E_SEEKERROR, pos unchanged */
            mv.QuadPart = INT64_MIN;
            pos.QuadPart = 999;
            hr = IInternetProtocol_Seek(proto, mv, STREAM_SEEK_CUR, &pos);
            CHECK(hr == STG_E_SEEKERROR, "Seek(INT64_MIN, CUR) hr=0x%08lx", (unsigned long)hr);

            mv.QuadPart = 0;
            pos.QuadPart = 999;
            hr = IInternetProtocol_Seek(proto, mv, STREAM_SEEK_CUR, &pos);
            CHECK(hr == S_OK && pos.QuadPart == 5, "pos unchanged after error: %llu", (unsigned long long)pos.QuadPart);

            /* Negative seek from STREAM_SEEK_SET (0 + INT64_MIN) -> STG_E_SEEKERROR */
            mv.QuadPart = INT64_MIN;
            hr = IInternetProtocol_Seek(proto, mv, STREAM_SEEK_SET, &pos);
            CHECK(hr == STG_E_SEEKERROR, "Seek(INT64_MIN, SET) hr=0x%08lx", (unsigned long)hr);

            /* Normal seek to 2 and read "llo" */
            mv.QuadPart = 2;
            pos.QuadPart = 0;
            hr = IInternetProtocol_Seek(proto, mv, STREAM_SEEK_SET, &pos);
            CHECK(hr == S_OK && pos.QuadPart == 2, "Seek(2, SET) hr=0x%08lx pos=%llu", (unsigned long)hr, (unsigned long long)pos.QuadPart);
            char rbuf[8] = {0};
            ULONG got = 0;
            hr = IInternetProtocol_Read(proto, rbuf, 3, &got);
            CHECK(hr == S_OK && got == 3 && memcmp(rbuf, "llo", 3) == 0, "Read after Seek");
        }
        IInternetProtocol_Release(proto);
    }
    DeleteFileW(chm_path);
}

/* ================================================================== 2. H13W-13: MSXML SEH unwind & get_readyState */

typedef struct MockUnwindStream {
    IStream iface;
    LONG refs;
    int throw_on_read;
    int throw_on_write;
} MockUnwindStream;

static HRESULT STDMETHODCALLTYPE mus_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(s);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mus_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((MockUnwindStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mus_rl(IStream *s) { return (ULONG)InterlockedDecrement(&((MockUnwindStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mus_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockUnwindStream *m = (MockUnwindStream *)s;
    (void)pv; (void)cb;
    if (m->throw_on_read) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE mus_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockUnwindStream *m = (MockUnwindStream *)s;
    (void)pv;
    if (m->throw_on_write) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mus_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np)
{
    (void)s; (void)d; (void)o;
    if (np) np->QuadPart = 0;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE mus_setsize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mus_copyto(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mus_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mus_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mus_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mus_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mus_stat(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)f; if (st) memset(st, 0, sizeof(*st)); return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mus_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static IStreamVtbl g_mus_vtbl = {
    mus_qi, mus_ar, mus_rl, mus_read, mus_write, mus_seek, mus_setsize,
    mus_copyto, mus_commit, mus_revert, mus_lock, mus_unlock, mus_stat, mus_clone
};

struct msxml_load_arg { IXMLDOMDocument2 *doc; IStream *stm; };
static void do_msxml_load(void *p)
{
    struct msxml_load_arg *a = (struct msxml_load_arg *)p;
    VARIANT v; VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)a->stm;
    VARIANT_BOOL ok = VARIANT_TRUE;
    (void)IXMLDOMDocument2_load(a->doc, v, &ok);
}
static void do_msxml_save(void *p)
{
    struct msxml_load_arg *a = (struct msxml_load_arg *)p;
    VARIANT v; VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)a->stm;
    (void)IXMLDOMDocument2_save(a->doc, v);
}
struct msxml_psave_arg { IPersistStreamInit *psi; IStream *stm; };
static void do_msxml_psave(void *p)
{
    struct msxml_psave_arg *a = (struct msxml_psave_arg *)p;
    (void)IPersistStreamInit_Save(a->psi, a->stm, TRUE);
}
static void do_xsl_transform(void *p)
{
    IXSLProcessor *proc = (IXSLProcessor *)p;
    VARIANT_BOOL ok = VARIANT_FALSE;
    (void)IXSLProcessor_transform(proc, &ok);
}

static void test_h13w13_msxml(void)
{
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;
    IXMLDOMDocument2_put_async(doc, VARIANT_FALSE);

    /* 1. Document::load SEH unwind in IStream::Read -> zero ref leak */
    MockUnwindStream st = { { &g_mus_vtbl }, 1, 1, 0 };
    struct msxml_load_arg la = { doc, &st.iface };
    struct seh_ctx ctx = {0};
    int caught = seh_call(do_msxml_load, &la, &ctx);
    CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "Document::load caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    CHECK(st.refs == 1, "Document::load unwind stream refs=%ld (want 1)", (long)st.refs);

    /* Populate doc so save()/PersistStreamInit::Save write bytes */
    BSTR xml = SysAllocString(L"<root><a/></root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(IXMLDOMDocument2_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "loadXML");
    SysFreeString(xml);

    /* 2. Document::save SEH unwind in IStream::Write -> zero ref leak */
    st.refs = 1; st.throw_on_read = 0; st.throw_on_write = 1;
    ctx.code = 0;
    caught = seh_call(do_msxml_save, &la, &ctx);
    CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "Document::save caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    CHECK(st.refs == 1, "Document::save unwind stream refs=%ld (want 1)", (long)st.refs);

    /* 3. IPersistStreamInit::Save SEH unwind in IStream::Write -> zero ref leak */
    IPersistStreamInit *psi = NULL;
    CHECK(IXMLDOMDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi, "QI IPersistStreamInit");
    if (psi) {
        st.refs = 1; st.throw_on_write = 1;
        struct msxml_psave_arg pa = { psi, &st.iface };
        ctx.code = 0;
        caught = seh_call(do_msxml_psave, &pa, &ctx);
        CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "PersistStreamInit::Save caught=%d", caught);
        CHECK(st.refs == 1, "PersistStreamInit::Save unwind stream refs=%ld (want 1)", (long)st.refs);
        IPersistStreamInit_Release(psi);
    }

    /* 4. XSLProcessor::get_readyState bad pointer + transform SEH unwind in IStream::Write */
    IXMLDOMDocument2 *xsl_doc = NULL;
    hr = CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xsl_doc);
    CHECK(hr == S_OK && xsl_doc != NULL, "CoCreateInstance(FreeThreadedDOMDocument60)");
    IXSLTemplate *tpl = NULL;
    hr = CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl);
    CHECK(hr == S_OK && tpl != NULL, "CoCreateInstance(XSLTemplate60)");
    if (xsl_doc && tpl) {
        IXMLDOMDocument2_put_async(xsl_doc, VARIANT_FALSE);
        BSTR xsl = SysAllocString(
            L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>"
            L"<xsl:template match='/'><out>ok</out></xsl:template></xsl:stylesheet>");
        ok = VARIANT_FALSE;
        CHECK(IXMLDOMDocument2_loadXML(xsl_doc, xsl, &ok) == S_OK && ok == VARIANT_TRUE, "load xsl");
        SysFreeString(xsl);
        CHECK(IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl_doc) == S_OK, "putref_stylesheet");
        IXSLProcessor *proc = NULL;
        CHECK(IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc, "createProcessor");
        if (proc) {
            /* Unwritable pointer to get_readyState must fail cleanly with E_INVALIDARG (no fault) */
            hr = IXSLProcessor_get_readyState(proc, (LONG *)g_readonly);
            CHECK(hr == E_INVALIDARG, "get_readyState(readonly) hr=0x%08lx", (unsigned long)hr);
            LONG rs = -1;
            hr = IXSLProcessor_get_readyState(proc, &rs);
            CHECK(hr == S_OK && rs == 0, "get_readyState(valid) hr=0x%08lx rs=%ld", (unsigned long)hr, (long)rs);

            VARIANT vin; VariantInit(&vin);
            vin.vt = VT_UNKNOWN; vin.punkVal = (IUnknown *)doc;
            CHECK(IXSLProcessor_put_input(proc, vin) == S_OK, "put_input");

            st.refs = 1; st.throw_on_read = 0; st.throw_on_write = 1;
            VARIANT vout; VariantInit(&vout);
            vout.vt = VT_UNKNOWN; vout.punkVal = (IUnknown *)&st.iface;
            CHECK(IXSLProcessor_put_output(proc, vout) == S_OK, "put_output");

            ctx.code = 0;
            caught = seh_call(do_xsl_transform, proc, &ctx);
            CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "XSLProcessor::transform caught=%d", caught);

            VARIANT vempty; VariantInit(&vempty);
            CHECK(IXSLProcessor_put_output(proc, vempty) == S_OK, "clear output");
            IXSLProcessor_Release(proc);
            CHECK(st.refs == 1, "XSLProcessor::transform unwind stream refs=%ld (want 1)", (long)st.refs);
        }
    }
    if (tpl) IXSLTemplate_Release(tpl);
    if (xsl_doc) IXMLDOMDocument2_Release(xsl_doc);
    IXMLDOMDocument2_Release(doc);
}

/* ================================================================== 3. H13W-9: ieframe WebBrowser SEH unwind */

typedef struct MockWbHost {
    IOleClientSite site;
    IOleInPlaceSite ips;
    IOleInPlaceFrame frame;
    IOleContainer cont;
    IOleCommandTarget cmd;
    LONG refs;
    HWND hwnd;
    int modeless_false_cnt;
    int modeless_true_cnt;
    int throw_on_cmd_exec;
    int throw_on_ips_release;
} MockWbHost;

static MockWbHost *host_from_site(IOleClientSite *p)   { return (MockWbHost *)p; }
static MockWbHost *host_from_ips(IOleInPlaceSite *p)   { return (MockWbHost *)((BYTE *)p - offsetof(MockWbHost, ips)); }
static MockWbHost *host_from_frame(IOleInPlaceFrame *p){ return (MockWbHost *)((BYTE *)p - offsetof(MockWbHost, frame)); }
static MockWbHost *host_from_cont(IOleContainer *p)    { return (MockWbHost *)((BYTE *)p - offsetof(MockWbHost, cont)); }
static MockWbHost *host_from_cmd(IOleCommandTarget *p) { return (MockWbHost *)((BYTE *)p - offsetof(MockWbHost, cmd)); }

static HRESULT host_qi_impl(MockWbHost *h, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IOleClientSite)) {
        InterlockedIncrement(&h->refs); *out = &h->site; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleWindow) || IsEqualIID(riid, &IID_IOleInPlaceSite)) {
        InterlockedIncrement(&h->refs); *out = &h->ips; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleInPlaceUIWindow) || IsEqualIID(riid, &IID_IOleInPlaceFrame)) {
        InterlockedIncrement(&h->refs); *out = &h->frame; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleContainer)) {
        InterlockedIncrement(&h->refs); *out = &h->cont; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IOleCommandTarget)) {
        InterlockedIncrement(&h->refs); *out = &h->cmd; return S_OK;
    }
    return E_NOINTERFACE;
}

static HRESULT STDMETHODCALLTYPE hcs_qi(IOleClientSite *p, REFIID r, void **o) { return host_qi_impl(host_from_site(p), r, o); }
static ULONG   STDMETHODCALLTYPE hcs_ar(IOleClientSite *p) { return (ULONG)InterlockedIncrement(&host_from_site(p)->refs); }
static ULONG   STDMETHODCALLTYPE hcs_rl(IOleClientSite *p) { return (ULONG)InterlockedDecrement(&host_from_site(p)->refs); }
static HRESULT STDMETHODCALLTYPE hcs_save(IOleClientSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hcs_mon(IOleClientSite *p, DWORD a, DWORD b, IMoniker **m) { (void)p;(void)a;(void)b; if (m) *m = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hcs_cont(IOleClientSite *p, IOleContainer **c)
{
    MockWbHost *h = host_from_site(p);
    if (!c) return E_POINTER;
    InterlockedIncrement(&h->refs);
    *c = &h->cont;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hcs_show(IOleClientSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hcs_onshow(IOleClientSite *p, BOOL f) { (void)p;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE hcs_req(IOleClientSite *p) { (void)p; return E_NOTIMPL; }
static IOleClientSiteVtbl g_hcs_vtbl = { hcs_qi, hcs_ar, hcs_rl, hcs_save, hcs_mon, hcs_cont, hcs_show, hcs_onshow, hcs_req };

static HRESULT STDMETHODCALLTYPE hcnt_qi(IOleContainer *p, REFIID r, void **o) { return host_qi_impl(host_from_cont(p), r, o); }
static ULONG   STDMETHODCALLTYPE hcnt_ar(IOleContainer *p) { return (ULONG)InterlockedIncrement(&host_from_cont(p)->refs); }
static ULONG   STDMETHODCALLTYPE hcnt_rl(IOleContainer *p) { return (ULONG)InterlockedDecrement(&host_from_cont(p)->refs); }
static HRESULT STDMETHODCALLTYPE hcnt_pdn(IOleContainer *p, IBindCtx *b, LPOLESTR d, ULONG *e, IMoniker **m) { (void)p;(void)b;(void)d;(void)e; if (m) *m = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hcnt_eo(IOleContainer *p, DWORD f, IEnumUnknown **e) { (void)p;(void)f; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hcnt_lc(IOleContainer *p, BOOL f) { (void)p;(void)f; return S_OK; }
static IOleContainerVtbl g_hcnt_vtbl = { hcnt_qi, hcnt_ar, hcnt_rl, hcnt_pdn, hcnt_eo, hcnt_lc };

static HRESULT STDMETHODCALLTYPE hcmd_qi(IOleCommandTarget *p, REFIID r, void **o) { return host_qi_impl(host_from_cmd(p), r, o); }
static ULONG   STDMETHODCALLTYPE hcmd_ar(IOleCommandTarget *p) { return (ULONG)InterlockedIncrement(&host_from_cmd(p)->refs); }
static ULONG   STDMETHODCALLTYPE hcmd_rl(IOleCommandTarget *p) { return (ULONG)InterlockedDecrement(&host_from_cmd(p)->refs); }
static HRESULT STDMETHODCALLTYPE hcmd_qs(IOleCommandTarget *p, const GUID *g, ULONG c, OLECMD *cm, OLECMDTEXT *t)
{ (void)p;(void)g;(void)c;(void)cm;(void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE hcmd_ex(IOleCommandTarget *p, const GUID *g, DWORD id, DWORD opt, VARIANT *in, VARIANT *out)
{
    MockWbHost *h = host_from_cmd(p);
    (void)g;(void)id;(void)opt;(void)in;(void)out;
    if (h->throw_on_cmd_exec) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static IOleCommandTargetVtbl g_hcmd_vtbl = { hcmd_qi, hcmd_ar, hcmd_rl, hcmd_qs, hcmd_ex };

static HRESULT STDMETHODCALLTYPE hips_qi(IOleInPlaceSite *p, REFIID r, void **o) { return host_qi_impl(host_from_ips(p), r, o); }
static ULONG   STDMETHODCALLTYPE hips_ar(IOleInPlaceSite *p) { return (ULONG)InterlockedIncrement(&host_from_ips(p)->refs); }
static ULONG   STDMETHODCALLTYPE hips_rl(IOleInPlaceSite *p)
{
    MockWbHost *h = host_from_ips(p);
    ULONG r = (ULONG)InterlockedDecrement(&h->refs);
    if (h->throw_on_ips_release) {
        h->throw_on_ips_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE hips_win(IOleInPlaceSite *p, HWND *hw) { if (hw) *hw = host_from_ips(p)->hwnd; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_csh(IOleInPlaceSite *p, BOOL f) { (void)p;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hips_can(IOleInPlaceSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_onact(IOleInPlaceSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_onui(IOleInPlaceSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_getctx(IOleInPlaceSite *p, IOleInPlaceFrame **ppFrame, IOleInPlaceUIWindow **ppDoc,
                                             LPRECT lprcPos, LPRECT lprcClip, LPOLEINPLACEFRAMEINFO lpInfo)
{
    MockWbHost *h = host_from_ips(p);
    if (ppFrame) { InterlockedIncrement(&h->refs); *ppFrame = &h->frame; }
    if (ppDoc) *ppDoc = NULL;
    if (lprcPos) { lprcPos->left = 0; lprcPos->top = 0; lprcPos->right = 320; lprcPos->bottom = 240; }
    if (lprcClip) { lprcClip->left = 0; lprcClip->top = 0; lprcClip->right = 320; lprcClip->bottom = 240; }
    if (lpInfo) { memset(lpInfo, 0, sizeof(*lpInfo)); lpInfo->cb = sizeof(*lpInfo); lpInfo->hwndFrame = h->hwnd; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hips_scroll(IOleInPlaceSite *p, SIZE s) { (void)p;(void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hips_onuideact(IOleInPlaceSite *p, BOOL f) { (void)p;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_ondeact(IOleInPlaceSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_discard(IOleInPlaceSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_deactundo(IOleInPlaceSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE hips_pos(IOleInPlaceSite *p, LPCRECT r) { (void)p;(void)r; return S_OK; }
static IOleInPlaceSiteVtbl g_hips_vtbl = {
    hips_qi, hips_ar, hips_rl, hips_win, hips_csh, hips_can, hips_onact, hips_onui,
    hips_getctx, hips_scroll, hips_onuideact, hips_ondeact, hips_discard, hips_deactundo, hips_pos
};

static HRESULT STDMETHODCALLTYPE hfr_qi(IOleInPlaceFrame *p, REFIID r, void **o) { return host_qi_impl(host_from_frame(p), r, o); }
static ULONG   STDMETHODCALLTYPE hfr_ar(IOleInPlaceFrame *p) { return (ULONG)InterlockedIncrement(&host_from_frame(p)->refs); }
static ULONG   STDMETHODCALLTYPE hfr_rl(IOleInPlaceFrame *p) { return (ULONG)InterlockedDecrement(&host_from_frame(p)->refs); }
static HRESULT STDMETHODCALLTYPE hfr_win(IOleInPlaceFrame *p, HWND *hw) { if (hw) *hw = host_from_frame(p)->hwnd; return S_OK; }
static HRESULT STDMETHODCALLTYPE hfr_csh(IOleInPlaceFrame *p, BOOL f) { (void)p;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hfr_getb(IOleInPlaceFrame *p, LPRECT r) { (void)p;(void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hfr_reqb(IOleInPlaceFrame *p, LPCBORDERWIDTHS b) { (void)p;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hfr_setb(IOleInPlaceFrame *p, LPCBORDERWIDTHS b) { (void)p;(void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE hfr_setao(IOleInPlaceFrame *p, IOleInPlaceActiveObject *a, LPCOLESTR n) { (void)p;(void)a;(void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE hfr_insm(IOleInPlaceFrame *p, HMENU m, LPOLEMENUGROUPWIDTHS w) { (void)p;(void)m;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE hfr_setm(IOleInPlaceFrame *p, HMENU m, HOLEMENU h, HWND hw) { (void)p;(void)m;(void)h;(void)hw; return S_OK; }
static HRESULT STDMETHODCALLTYPE hfr_remm(IOleInPlaceFrame *p, HMENU m) { (void)p;(void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE hfr_stat(IOleInPlaceFrame *p, LPCOLESTR s) { (void)p;(void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE hfr_enmod(IOleInPlaceFrame *p, BOOL f)
{
    MockWbHost *h = host_from_frame(p);
    if (f) h->modeless_true_cnt++;
    else h->modeless_false_cnt++;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE hfr_ta(IOleInPlaceFrame *p, LPMSG m, WORD id) { (void)p;(void)m;(void)id; return S_FALSE; }
static IOleInPlaceFrameVtbl g_hfr_vtbl = {
    hfr_qi, hfr_ar, hfr_rl, hfr_win, hfr_csh, hfr_getb, hfr_reqb, hfr_setb,
    hfr_setao, hfr_insm, hfr_setm, hfr_remm, hfr_stat, hfr_enmod, hfr_ta
};

typedef struct MockWbEvSink {
    IDispatch disp;
    LONG refs;
    int throw_on_filedownload;
} MockWbEvSink;

static HRESULT STDMETHODCALLTYPE mwes_qi(IDispatch *d, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &DIID_DWebBrowserEvents2)) {
        IDispatch_AddRef(d); *o = d; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG   STDMETHODCALLTYPE mwes_ar(IDispatch *d) { return (ULONG)InterlockedIncrement(&((MockWbEvSink *)d)->refs); }
static ULONG   STDMETHODCALLTYPE mwes_rl(IDispatch *d) { return (ULONG)InterlockedDecrement(&((MockWbEvSink *)d)->refs); }
static HRESULT STDMETHODCALLTYPE mwes_gtic(IDispatch *d, UINT *n) { (void)d; if (n) *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mwes_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mwes_gid(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)d;(void)r;(void)n;(void)c;(void)l;(void)ids; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mwes_inv(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    MockWbEvSink *s = (MockWbEvSink *)d;
    (void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae;
    if (id == DISPID_FILEDOWNLOAD && s->throw_on_filedownload) {
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static IDispatchVtbl g_mwes_vtbl = { mwes_qi, mwes_ar, mwes_rl, mwes_gtic, mwes_gti, mwes_gid, mwes_inv };

typedef struct MockUnwindStorage {
    IStorage stg;
    LONG refs;
    MockUnwindStream *child;
} MockUnwindStorage;

static HRESULT STDMETHODCALLTYPE mstg_qi(IStorage *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStorage)) { IStorage_AddRef(s); *o = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mstg_ar(IStorage *s) { return (ULONG)InterlockedIncrement(&((MockUnwindStorage *)s)->refs); }
static ULONG STDMETHODCALLTYPE mstg_rl(IStorage *s) { return (ULONG)InterlockedDecrement(&((MockUnwindStorage *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mstg_cstm(IStorage *s, const OLECHAR *n, DWORD gm, DWORD r1, DWORD r2, IStream **pp)
{
    MockUnwindStorage *m = (MockUnwindStorage *)s;
    (void)n;(void)gm;(void)r1;(void)r2;
    if (!pp) return E_POINTER;
    IStream_AddRef(&m->child->iface);
    *pp = &m->child->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mstg_ostm(IStorage *s, const OLECHAR *n, void *r1, DWORD gm, DWORD r2, IStream **pp) { (void)s;(void)n;(void)r1;(void)gm;(void)r2; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_cstg(IStorage *s, const OLECHAR *n, DWORD gm, DWORD r1, DWORD r2, IStorage **pp) { (void)s;(void)n;(void)gm;(void)r1;(void)r2; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_ostg(IStorage *s, const OLECHAR *n, IStorage *p, DWORD gm, SNB snb, DWORD r, IStorage **pp) { (void)s;(void)n;(void)p;(void)gm;(void)snb;(void)r; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_copy(IStorage *s, DWORD c, const IID *r, SNB snb, IStorage *d) { (void)s;(void)c;(void)r;(void)snb;(void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_move(IStorage *s, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)s;(void)n;(void)d;(void)nn;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_comm(IStorage *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mstg_rev(IStorage *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_enum(IStorage *s, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **pp) { (void)s;(void)r1;(void)r2;(void)r3; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_dest(IStorage *s, const OLECHAR *n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_ren(IStorage *s, const OLECHAR *o, const OLECHAR *n) { (void)s;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_time(IStorage *s, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { (void)s;(void)n;(void)c;(void)a;(void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mstg_cls(IStorage *s, REFCLSID c) { (void)s;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mstg_bits(IStorage *s, DWORD a, DWORD b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE mstg_stat(IStorage *s, STATSTG *st, DWORD f) { (void)s;(void)f; if (st) memset(st, 0, sizeof(*st)); return E_NOTIMPL; }
static IStorageVtbl g_mstg_vtbl = {
    mstg_qi, mstg_ar, mstg_rl, mstg_cstm, mstg_ostm, mstg_cstg, mstg_ostg, mstg_copy,
    mstg_move, mstg_comm, mstg_rev, mstg_enum, mstg_dest, mstg_ren, mstg_time, mstg_cls, mstg_bits, mstg_stat
};

static void do_wb_nav(void *p)
{
    IWebBrowser2 *wb = (IWebBrowser2 *)p;
    VARIANT u; VariantInit(&u);
    u.vt = VT_BSTR; u.bstrVal = SysAllocString(L"about:blank");
    (void)IWebBrowser2_Navigate2(wb, &u, NULL, NULL, NULL, NULL);
    SysFreeString(u.bstrVal);
}
struct wb_pstg_arg { IPersistStorage *ps; IStorage *stg; };
static void do_wb_pstg_save(void *p)
{
    struct wb_pstg_arg *a = (struct wb_pstg_arg *)p;
    (void)IPersistStorage_Save(a->ps, a->stg, TRUE);
}
static void do_wb_execwb(void *p)
{
    IWebBrowser2 *wb = (IWebBrowser2 *)p;
    (void)IWebBrowser2_ExecWB(wb, OLECMDID_COPY, OLECMDEXECOPT_DONTPROMPTUSER, NULL, NULL);
}
static void do_wb_detach_site(void *p)
{
    IOleObject *oo = (IOleObject *)p;
    (void)IOleObject_SetClientSite(oo, NULL);
}

static void test_h13w9_ieframe(void)
{
    HWND parent = CreateWindowExW(0, L"STATIC", L"wb_host", WS_OVERLAPPEDWINDOW, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
    IWebBrowser2 *wb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance(CLSID_WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (!wb) { if (parent) DestroyWindow(parent); return; }

    MockWbHost host;
    memset(&host, 0, sizeof(host));
    host.site.lpVtbl = &g_hcs_vtbl;
    host.ips.lpVtbl = &g_hips_vtbl;
    host.frame.lpVtbl = &g_hfr_vtbl;
    host.cont.lpVtbl = &g_hcnt_vtbl;
    host.cmd.lpVtbl = &g_hcmd_vtbl;
    host.refs = 1;
    host.hwnd = parent;

    IOleObject *oo = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IOleObject, (void **)&oo) == S_OK && oo, "QI IOleObject");
    if (oo) {
        RECT rc = { 0, 0, 320, 240 };
        CHECK(IOleObject_SetClientSite(oo, &host.site) == S_OK, "SetClientSite");
        CHECK(IOleObject_DoVerb(oo, OLEIVERB_INPLACEACTIVATE, NULL, &host.site, 0, parent, &rc) == S_OK, "DoVerb INPLACEACTIVATE");
    }

    MockWbEvSink sink = { { &g_mwes_vtbl }, 1, 1 };
    IConnectionPointContainer *cpc = NULL;
    IConnectionPoint *cp = NULL;
    DWORD cookie = 0;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "QI CPC");
    if (cpc) {
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_DWebBrowserEvents2, &cp) == S_OK && cp, "FindCP");
        if (cp) CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink.disp, &cookie) == S_OK && cookie != 0, "Advise");
        IConnectionPointContainer_Release(cpc);
    }

    struct seh_ctx ctx = {0};
    int caught = seh_call(do_wb_nav, wb, &ctx);
    CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "WB Navigate2 caught=%d code=0x%lx", caught, (unsigned long)ctx.code);

    /* Busy must NOT be wedged VARIANT_TRUE, and EnableModeless(TRUE) must have been restored */
    VARIANT_BOOL busy = VARIANT_TRUE;
    CHECK(IWebBrowser2_get_Busy(wb, &busy) == S_OK && busy == VARIANT_FALSE,
          "WB get_Busy after unwind=%d (want VARIANT_FALSE=0)", (int)busy);
    CHECK(host.modeless_false_cnt >= 1 && host.modeless_true_cnt == host.modeless_false_cnt,
          "WB EnableModeless balanced false=%d true=%d", host.modeless_false_cnt, host.modeless_true_cnt);

    /* IPersistStorage::Save SEH unwind in child IStream::Write -> child stream must not leak */
    IPersistStorage *ps = NULL;
    CHECK(IWebBrowser2_QueryInterface(wb, &IID_IPersistStorage, (void **)&ps) == S_OK && ps, "QI IPersistStorage");
    if (ps) {
        MockUnwindStream child = { { &g_mus_vtbl }, 1, 0, 1 };
        MockUnwindStorage stg = { { &g_mstg_vtbl }, 1, &child };
        struct wb_pstg_arg psa = { ps, &stg.stg };
        ctx.code = 0;
        caught = seh_call(do_wb_pstg_save, &psa, &ctx);
        CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "WB PersistStorage::Save caught=%d", caught);
        CHECK(child.refs == 1, "WB PersistStorage::Save unwind child stream refs=%ld (want 1)", (long)child.refs);
        IPersistStorage_Release(ps);
    }

    /* ExecWB unwinding in guest IOleCommandTarget::Exec must not leak container_olecmd_ or SelfPin */
    {
        LONG before_exec = host.refs;
        host.throw_on_cmd_exec = 1;
        ctx.code = 0;
        caught = seh_call(do_wb_execwb, wb, &ctx);
        host.throw_on_cmd_exec = 0;
        CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "WB ExecWB caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
        CHECK(host.refs == before_exec, "WB ExecWB unwind host refs=%ld (want %ld)", (long)host.refs, (long)before_exec);
    }

    /* Teardown: SetClientSite(NULL) where a sub-interface Release() unwinds must still drop all remaining refs */
    if (cp) {
        if (cookie) IConnectionPoint_Unadvise(cp, cookie);
        IConnectionPoint_Release(cp);
    }
    if (oo) {
        host.throw_on_ips_release = 1;
        ctx.code = 0;
        caught = seh_call(do_wb_detach_site, oo, &ctx);
        host.throw_on_ips_release = 0;
        CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "WB SetClientSite(NULL) release unwind caught=%d", caught);
        CHECK(host.refs == 1, "WB host refs after SetClientSite(NULL) unwind=%ld (want 1)", (long)host.refs);
        IOleObject_Close(oo, OLECLOSE_NOSAVE);
        IOleObject_Release(oo);
    }
    ULONG rem = IWebBrowser2_Release(wb);
    CHECK(rem == 0, "WB final Release=%lu (want 0, checks SelfPin unwind)", (unsigned long)rem);
    CHECK(host.refs == 1, "WB host site/frame refs after teardown=%ld (want 1)", (long)host.refs);
    CHECK(sink.refs == 1, "WB event sink refs after teardown=%ld (want 1)", (long)sink.refs);
    if (parent) DestroyWindow(parent);
}

/* ================================================================== 4. H13W-5: ActiveScript guest COM AppCall/probe/unwind */

/* Minimal IServiceProvider to verify ScriptCallerGuard releases pspCaller on SEH unwind */
typedef struct MockCallerSP {
    IServiceProvider sp;
    LONG refs;
} MockCallerSP;
static HRESULT STDMETHODCALLTYPE mcsp_qi(IServiceProvider *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IServiceProvider)) {
        InterlockedIncrement(&((MockCallerSP *)p)->refs); *o = p; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mcsp_ar(IServiceProvider *p) { return (ULONG)InterlockedIncrement(&((MockCallerSP *)p)->refs); }
static ULONG STDMETHODCALLTYPE mcsp_rl(IServiceProvider *p) { return (ULONG)InterlockedDecrement(&((MockCallerSP *)p)->refs); }
static HRESULT STDMETHODCALLTYPE mcsp_qs(IServiceProvider *p, REFGUID s, REFIID r, void **o)
{ (void)p;(void)s;(void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static IServiceProviderVtbl g_mcsp_vtbl = { mcsp_qi, mcsp_ar, mcsp_rl, mcsp_qs };

/* Minimal IEnumVARIANT that unwinds in Next() to pin VBScript For Each unwind cleanup */
typedef struct MockUnwindEnum {
    IEnumVARIANT ev;
    LONG refs;
} MockUnwindEnum;
static HRESULT STDMETHODCALLTYPE mue_qi(IEnumVARIANT *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumVARIANT)) {
        InterlockedIncrement(&((MockUnwindEnum *)p)->refs); *o = p; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mue_ar(IEnumVARIANT *p) { return (ULONG)InterlockedIncrement(&((MockUnwindEnum *)p)->refs); }
static ULONG STDMETHODCALLTYPE mue_rl(IEnumVARIANT *p) { return (ULONG)InterlockedDecrement(&((MockUnwindEnum *)p)->refs); }
static HRESULT STDMETHODCALLTYPE mue_next(IEnumVARIANT *p, ULONG c, VARIANT *rg, ULONG *f)
{ (void)p;(void)c;(void)rg;(void)f; RaiseException(TEST_EXC_CODE, 0, 0, NULL); return S_FALSE; }
static HRESULT STDMETHODCALLTYPE mue_skip(IEnumVARIANT *p, ULONG c) { (void)p;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mue_reset(IEnumVARIANT *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE mue_clone(IEnumVARIANT *p, IEnumVARIANT **o) { (void)p; if (o) *o = NULL; return E_NOTIMPL; }
static IEnumVARIANTVtbl g_mue_vtbl = { mue_qi, mue_ar, mue_rl, mue_next, mue_skip, mue_reset, mue_clone };

/* Minimal IDispatch value object returned by host.mkobj() to pin property-put vcopy unwind cleanup */
typedef struct MockValDisp {
    IDispatch disp;
    LONG refs;
} MockValDisp;
static HRESULT STDMETHODCALLTYPE mvd_qi(IDispatch *d, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((MockValDisp *)d)->refs); *o = d; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mvd_ar(IDispatch *d) { return (ULONG)InterlockedIncrement(&((MockValDisp *)d)->refs); }
static ULONG STDMETHODCALLTYPE mvd_rl(IDispatch *d) { return (ULONG)InterlockedDecrement(&((MockValDisp *)d)->refs); }
static HRESULT STDMETHODCALLTYPE mvd_gtic(IDispatch *d, UINT *n) { (void)d; if (n) *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mvd_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mvd_gid(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)d;(void)r;(void)n;(void)c;(void)l;(void)ids; return DISP_E_UNKNOWNNAME; }
static HRESULT STDMETHODCALLTYPE mvd_inv(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)d;(void)id;(void)r;(void)l;(void)f;(void)dp;(void)res;(void)ei;(void)ae; return DISP_E_MEMBERNOTFOUND; }
static IDispatchVtbl g_mvd_vtbl = { mvd_qi, mvd_ar, mvd_rl, mvd_gtic, mvd_gti, mvd_gid, mvd_inv };

typedef struct MockHostDispEx {
    IDispatchEx dex;
    LONG refs;
    MockValDisp *val_obj;
    MockUnwindEnum *enum_obj;
} MockHostDispEx;

static HRESULT STDMETHODCALLTYPE mhd_qi(IDispatchEx *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &kIID_IDispatchEx)) {
        IDispatchEx_AddRef(p); *o = p; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG   STDMETHODCALLTYPE mhd_ar(IDispatchEx *p) { return (ULONG)InterlockedIncrement(&((MockHostDispEx *)p)->refs); }
static ULONG   STDMETHODCALLTYPE mhd_rl(IDispatchEx *p) { return (ULONG)InterlockedDecrement(&((MockHostDispEx *)p)->refs); }
static HRESULT STDMETHODCALLTYPE mhd_gtic(IDispatchEx *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mhd_gti(IDispatchEx *p, UINT i, LCID l, ITypeInfo **t) { (void)p;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mhd_gid(IDispatchEx *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids)
{
    (void)p;(void)r;(void)l;
    if (!n || c < 1 || !ids) return E_INVALIDARG;
    if (_wcsicmp(n[0], L"av") == 0) { ids[0] = 101; return S_OK; }
    if (_wcsicmp(n[0], L"baddefer") == 0) { ids[0] = 102; return S_OK; }
    if (_wcsicmp(n[0], L"unwind") == 0) { ids[0] = 103; return S_OK; }
    if (_wcsicmp(n[0], L"okfn") == 0) { ids[0] = 104; return S_OK; }
    if (_wcsicmp(n[0], L"p") == 0) { ids[0] = 105; return S_OK; }
    if (_wcsicmp(n[0], L"mkobj") == 0) { ids[0] = 106; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT mhd_invoke_common(MockHostDispEx *h, DISPID id, WORD f, VARIANT *res, EXCEPINFO *ei)
{
    if (id == 101) trigger_guest_av();
    if (id == 102) {
        if (ei) {
            memset(ei, 0, sizeof(*ei));
            ei->scode = (HRESULT)0x800A0005u;
            ei->pfnDeferredFillIn = (HRESULT (STDAPICALLTYPE *)(struct tagEXCEPINFO *))(void *)g_noaccess;
        }
        return DISP_E_EXCEPTION;
    }
    if (id == 103) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (id == 104) {
        if (res) { VariantInit(res); res->vt = VT_I4; res->lVal = 42; }
        return S_OK;
    }
    if (id == 105 && (f & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF))) {
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    if (id == 106 && h->val_obj) {
        if (res) {
            VariantInit(res);
            InterlockedIncrement(&h->val_obj->refs);
            res->vt = VT_DISPATCH;
            res->pdispVal = &h->val_obj->disp;
        }
        return S_OK;
    }
    if (id == DISPID_NEWENUM && h->enum_obj) {
        if (res) {
            VariantInit(res);
            InterlockedIncrement(&h->enum_obj->refs);
            res->vt = VT_UNKNOWN;
            res->punkVal = (IUnknown *)&h->enum_obj->ev;
        }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static HRESULT STDMETHODCALLTYPE mhd_inv(IDispatchEx *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r;(void)l;(void)dp;(void)ae;
    return mhd_invoke_common((MockHostDispEx *)p, id, f, res, ei);
}
static HRESULT STDMETHODCALLTYPE mhd_gdex(IDispatchEx *p, BSTR name, DWORD grf, DISPID *pid)
{
    (void)p;(void)grf;
    if (!name || !pid) return E_INVALIDARG;
    if (_wcsicmp(name, L"av") == 0) { *pid = 101; return S_OK; }
    if (_wcsicmp(name, L"baddefer") == 0) { *pid = 102; return S_OK; }
    if (_wcsicmp(name, L"unwind") == 0) { *pid = 103; return S_OK; }
    if (_wcsicmp(name, L"okfn") == 0) { *pid = 104; return S_OK; }
    if (_wcsicmp(name, L"p") == 0) { *pid = 105; return S_OK; }
    if (_wcsicmp(name, L"mkobj") == 0) { *pid = 106; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT STDMETHODCALLTYPE mhd_invex(IDispatchEx *p, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)l;(void)dp;(void)sp;
    return mhd_invoke_common((MockHostDispEx *)p, id, f, res, ei);
}
static HRESULT STDMETHODCALLTYPE mhd_deln(IDispatchEx *p, BSTR n, DWORD g) { (void)p;(void)n;(void)g; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mhd_deli(IDispatchEx *p, DISPID i) { (void)p;(void)i; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mhd_gmp(IDispatchEx *p, DISPID i, DWORD f, DWORD *o) { (void)p;(void)i;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mhd_gmn(IDispatchEx *p, DISPID i, BSTR *o) { (void)p;(void)i;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mhd_gnid(IDispatchEx *p, DWORD f, DISPID i, DISPID *o) { (void)p;(void)f;(void)i;(void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mhd_gnsp(IDispatchEx *p, IUnknown **o) { (void)p; if (o) *o = NULL; return E_NOTIMPL; }
static IDispatchExVtbl g_mhd_vtbl = {
    mhd_qi, mhd_ar, mhd_rl, mhd_gtic, mhd_gti, mhd_gid, mhd_inv,
    mhd_gdex, mhd_invex, mhd_deln, mhd_deli, mhd_gmp, mhd_gmn, mhd_gnid, mhd_gnsp
};

/* Bad host whose QI(IID_IDispatch) returns an object with a truncated 3-slot vtable right before a NOACCESS page */
typedef struct MockBadHost {
    IUnknown unk;
    LONG refs;
    void *bad_disp;
} MockBadHost;

static HRESULT STDMETHODCALLTYPE mbh_qi(IUnknown *p, REFIID r, void **o)
{
    MockBadHost *m = (MockBadHost *)p;
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&m->refs); *o = p; return S_OK; }
    if (IsEqualIID(r, &IID_IDispatch)) { InterlockedIncrement(&m->refs); *o = m->bad_disp; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbh_ar(IUnknown *p) { return (ULONG)InterlockedIncrement(&((MockBadHost *)p)->refs); }
static ULONG STDMETHODCALLTYPE mbh_rl(IUnknown *p) { return (ULONG)InterlockedDecrement(&((MockBadHost *)p)->refs); }
static IUnknownVtbl g_mbh_vtbl = { mbh_qi, mbh_ar, mbh_rl };

typedef struct MockScriptSite {
    IActiveScriptSite site;
    LONG refs;
    IUnknown *host_item;
    IUnknown *bad_item;
} MockScriptSite;

static HRESULT STDMETHODCALLTYPE mss_qi(IActiveScriptSite *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IActiveScriptSite)) { IActiveScriptSite_AddRef(p); *o = p; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG   STDMETHODCALLTYPE mss_ar(IActiveScriptSite *p) { return (ULONG)InterlockedIncrement(&((MockScriptSite *)p)->refs); }
static ULONG   STDMETHODCALLTYPE mss_rl(IActiveScriptSite *p) { return (ULONG)InterlockedDecrement(&((MockScriptSite *)p)->refs); }
static HRESULT STDMETHODCALLTYPE mss_lcid(IActiveScriptSite *p, LCID *l) { (void)p; if (l) *l = 0x0409; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_item(IActiveScriptSite *p, LPCOLESTR name, DWORD mask, IUnknown **ppunk, ITypeInfo **ppti)
{
    MockScriptSite *s = (MockScriptSite *)p;
    if (ppti) *ppti = NULL;
    if (ppunk) *ppunk = NULL;
    if ((mask & SCRIPTINFO_IUNKNOWN) && ppunk && name) {
        if (_wcsicmp(name, L"host") == 0 && s->host_item) {
            IUnknown_AddRef(s->host_item); *ppunk = s->host_item; return S_OK;
        }
        if (_wcsicmp(name, L"badhost") == 0 && s->bad_item) {
            IUnknown_AddRef(s->bad_item); *ppunk = s->bad_item; return S_OK;
        }
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT STDMETHODCALLTYPE mss_ver(IActiveScriptSite *p, BSTR *v) { (void)p; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mss_term(IActiveScriptSite *p, const VARIANT *r, const EXCEPINFO *e) { (void)p;(void)r;(void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_sc(IActiveScriptSite *p, SCRIPTSTATE ss) { (void)p;(void)ss; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_err(IActiveScriptSite *p, IActiveScriptError *e) { (void)p;(void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_enter(IActiveScriptSite *p) { (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_leave(IActiveScriptSite *p) { (void)p; return S_OK; }
static IActiveScriptSiteVtbl g_mss_vtbl = {
    mss_qi, mss_ar, mss_rl, mss_lcid, mss_item, mss_ver, mss_term, mss_sc, mss_err, mss_enter, mss_leave
};

struct script_parse_arg {
    IActiveScriptParse *parse;
    const WCHAR *code;
    DWORD flags;
    HRESULT hr;
    VARIANT res;
};
static void do_script_parse(void *p)
{
    struct script_parse_arg *a = (struct script_parse_arg *)p;
    VariantInit(&a->res);
    a->hr = a->parse->lpVtbl->ParseScriptText(a->parse, a->code, NULL, NULL, NULL, 0, 0, a->flags,
                                              (a->flags & SCRIPTTEXT_ISEXPRESSION) ? &a->res : NULL, NULL);
}

struct script_invex_arg {
    IDispatchEx *dex;
    DISPID id;
    IServiceProvider *sp;
};
static void do_script_invex(void *p)
{
    struct script_invex_arg *a = (struct script_invex_arg *)p;
    DISPPARAMS dp = {0};
    VARIANT res; VariantInit(&res);
    (void)IDispatchEx_InvokeEx(a->dex, a->id, 0, DISPATCH_METHOD, &dp, &res, NULL, a->sp);
    VariantClear(&res);
}

static void run_script_engine_tests(const CLSID *clsid, const char *label, int is_vbs)
{
    /* Allocate a 2-page region: page 0 RW (truncated 3-slot vtable right at page boundary), page 1 NOACCESS */
    BYTE *guard_buf = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard_buf != NULL, "%s VirtualAlloc guard_buf", label);
    DWORD oldp = 0;
    VirtualProtect(guard_buf + 4096, 4096, PAGE_NOACCESS, &oldp);
    void **trunc_vtbl = (void **)(guard_buf + 4096 - 3 * sizeof(void *));
    trunc_vtbl[0] = (void *)mbh_qi;
    trunc_vtbl[1] = (void *)mbh_ar;
    trunc_vtbl[2] = (void *)mbh_rl;
    struct { void **vtbl; LONG refs; } bad_disp_obj = { trunc_vtbl, 1 };

    MockValDisp val_obj = { { &g_mvd_vtbl }, 1 };
    MockUnwindEnum enum_obj = { { &g_mue_vtbl }, 1 };
    MockHostDispEx host = { { &g_mhd_vtbl }, 1, &val_obj, &enum_obj };
    MockBadHost badhost = { { &g_mbh_vtbl }, 1, &bad_disp_obj };
    MockScriptSite site = { { &g_mss_vtbl }, 1, (IUnknown *)&host.dex, &badhost.unk };

    IActiveScript *eng = NULL;
    IActiveScriptParse *parse = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, (void **)&eng);
    CHECK(hr == S_OK && eng != NULL, "%s CoCreateInstance hr=0x%08lx", label, (unsigned long)hr);
    if (!eng) { VirtualFree(guard_buf, 0, MEM_RELEASE); return; }
    CHECK(IActiveScript_QueryInterface(eng, &kIID_IActiveScriptParse, (void **)&parse) == S_OK && parse, "%s QI Parse", label);
    CHECK(parse->lpVtbl->InitNew(parse) == S_OK, "%s InitNew", label);
    CHECK(IActiveScript_SetScriptSite(eng, &site.site) == S_OK, "%s SetScriptSite", label);
    CHECK(IActiveScript_AddNamedItem(eng, L"host", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS) == S_OK, "%s AddNamedItem host", label);
    CHECK(IActiveScript_AddNamedItem(eng, L"badhost", SCRIPTITEM_ISVISIBLE) == S_OK, "%s AddNamedItem badhost", label);
    CHECK(IActiveScript_SetScriptState(eng, SCRIPTSTATE_STARTED) == S_OK, "%s STARTED", label);

    /* Sanity: normal call works */
    struct script_parse_arg pa;
    memset(&pa, 0, sizeof(pa));
    pa.parse = parse;
    pa.code = is_vbs ? L"okfn()" : L"okfn()";
    pa.flags = SCRIPTTEXT_ISEXPRESSION;
    do_script_parse(&pa);
    CHECK(SUCCEEDED(pa.hr) && pa.res.vt == VT_I4 && pa.res.lVal == 42, "%s okfn hr=0x%08lx vt=%d val=%ld",
          label, (unsigned long)pa.hr, (int)pa.res.vt, (long)pa.res.lVal);
    VariantClear(&pa.res);

    LONG base_host_refs = host.refs;

    /* 1. Guest AV inside IDispatchEx::InvokeEx -> must be catchable guest SEH (NOT tt_host_fault_fatal) & no dex leak */
    struct seh_ctx ctx = {0};
    pa.code = is_vbs ? L"Call av()" : L"av();";
    pa.flags = 0;
    int caught = seh_call(do_script_parse, &pa, &ctx);
    CHECK(caught == 1 && ctx.code == EXCEPTION_ACCESS_VIOLATION, "%s av() caught=%d code=0x%lx", label, caught, (unsigned long)ctx.code);
    CHECK(host.refs == base_host_refs, "%s av() unwind host refs=%ld (want %ld)", label, (long)host.refs, (long)base_host_refs);

    /* 2. Guest AV via dotted member call host.av() -> catchable & no dex leak */
    ctx.code = 0;
    pa.code = is_vbs ? L"Call host.av()" : L"host.av();";
    pa.flags = 0;
    caught = seh_call(do_script_parse, &pa, &ctx);
    CHECK(caught == 1 && ctx.code == EXCEPTION_ACCESS_VIOLATION, "%s host.av() caught=%d code=0x%lx", label, caught, (unsigned long)ctx.code);
    CHECK(host.refs == base_host_refs, "%s host.av() unwind host refs=%ld (want %ld)", label, (long)host.refs, (long)base_host_refs);

    /* 3. Guest SEH unwind via RaiseException -> no leaked dex/disp ref */
    ctx.code = 0;
    pa.code = is_vbs ? L"Call unwind()" : L"unwind();";
    pa.flags = 0;
    caught = seh_call(do_script_parse, &pa, &ctx);
    CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "%s unwind() caught=%d code=0x%lx", label, caught, (unsigned long)ctx.code);
    CHECK(host.refs == base_host_refs, "%s unwind() host refs=%ld (want %ld)", label, (long)host.refs, (long)base_host_refs);

    /* 4. DISP_E_EXCEPTION with unmapped EXCEPINFO::pfnDeferredFillIn -> must NOT crash */
    pa.code = is_vbs ? L"Call baddefer()" : L"baddefer();";
    pa.flags = 0;
    do_script_parse(&pa);
    CHECK(FAILED(pa.hr), "%s baddefer() failed cleanly hr=0x%08lx", label, (unsigned long)pa.hr);
    CHECK(host.refs == base_host_refs, "%s baddefer() host refs=%ld (want %ld)", label, (long)host.refs, (long)base_host_refs);

    /* 5. Sparse/corrupt IDispatch returned by QI(IID_IDispatch) on named item -> must NOT crash */
    pa.code = is_vbs ? L"x = badhost" : L"var x = badhost;";
    pa.flags = 0;
    do_script_parse(&pa);
    CHECK(1, "%s badhost sparse IDispatch survived", label);

    /* 6. ScriptCallerGuard pspCaller unwind via IDispatchEx::InvokeEx */
    pa.code = is_vbs ? L"Sub boom()\r\nCall unwind()\r\nEnd Sub" : L"function boom() { unwind(); }";
    pa.flags = 0;
    do_script_parse(&pa);
    CHECK(SUCCEEDED(pa.hr), "%s define boom() hr=0x%08lx", label, (unsigned long)pa.hr);
    {
        IDispatch *sdisp = NULL;
        IDispatchEx *sdex = NULL;
        if (SUCCEEDED(IActiveScript_GetScriptDispatch(eng, NULL, &sdisp)) && sdisp) {
            if (SUCCEEDED(IDispatch_QueryInterface(sdisp, &kIID_IDispatchEx, (void **)&sdex)) && sdex) {
                BSTR bnm = SysAllocString(L"boom");
                DISPID bid = -1;
                if (SUCCEEDED(IDispatchEx_GetDispID(sdex, bnm, 0, &bid))) {
                    MockCallerSP csp = { { &g_mcsp_vtbl }, 1 };
                    struct script_invex_arg ia = { sdex, bid, &csp.sp };
                    ctx.code = 0;
                    caught = seh_call(do_script_invex, &ia, &ctx);
                    CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "%s InvokeEx(boom, pspCaller) caught=%d", label, caught);
                    CHECK(csp.refs == 1, "%s InvokeEx unwind pspCaller refs=%ld (want 1)", label, (long)csp.refs);
                }
                SysFreeString(bnm);
                IDispatchEx_Release(sdex);
            }
            IDispatch_Release(sdisp);
        }
    }

    /* 7. Property assignment host.p = mkobj() unwind -> vcopy must not leak val_obj */
    ctx.code = 0;
    pa.code = is_vbs ? L"Set host.p = host.mkobj()" : L"host.p = host.mkobj();";
    pa.flags = 0;
    caught = seh_call(do_script_parse, &pa, &ctx);
    CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "%s host.p = mkobj() caught=%d code=0x%lx", label, caught, (unsigned long)ctx.code);
    CHECK(val_obj.refs == 1, "%s host.p unwind val_obj refs=%ld (want 1)", label, (long)val_obj.refs);
    CHECK(host.refs == base_host_refs, "%s host.p unwind host refs=%ld (want %ld)", label, (long)host.refs, (long)base_host_refs);

    /* 8. VBScript For Each unwind in IEnumVARIANT::Next -> collection and enum must not leak */
    if (is_vbs) {
        ctx.code = 0;
        pa.code = L"Dim x\r\nFor Each x In host\r\nNext";
        pa.flags = 0;
        caught = seh_call(do_script_parse, &pa, &ctx);
        CHECK(caught == 1 && ctx.code == TEST_EXC_CODE, "%s For Each unwind caught=%d code=0x%lx", label, caught, (unsigned long)ctx.code);
        CHECK(enum_obj.refs == 1, "%s For Each unwind enum refs=%ld (want 1)", label, (long)enum_obj.refs);
        CHECK(host.refs == base_host_refs, "%s For Each unwind host refs=%ld (want %ld)", label, (long)host.refs, (long)base_host_refs);
    }

    IActiveScript_Close(eng);
    parse->lpVtbl->Release(parse);
    IActiveScript_Release(eng);
    CHECK(host.refs == 1, "%s final host refs=%ld (want 1)", label, (long)host.refs);
    CHECK(site.refs == 1, "%s final site refs=%ld (want 1)", label, (long)site.refs);
    VirtualFree(guard_buf, 0, MEM_RELEASE);
}

static void test_h13w5_script(void)
{
    run_script_engine_tests(&kCLSID_JScript, "JScript", 0);
    run_script_engine_tests(&kCLSID_VBScript, "VBScript", 1);
}

/* ================================================================== 5. H13W-14: Factory smoke checks */

static void test_h13w14_factories(void)
{
    /* SAXXMLReader60 */
    IUnknown *sax = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&sax);
    CHECK(hr == S_OK && sax != NULL, "CoCreateInstance(SAXXMLReader60) hr=0x%08lx", (unsigned long)hr);
    if (sax) IUnknown_Release(sax);

    /* MSXML IXTLRuntime tear-off */
    IXMLDOMDocument2 *doc = NULL;
    hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument60) for IXTLRuntime");
    if (doc) {
        IUnknown *xtl = NULL;
        hr = IXMLDOMDocument2_QueryInterface(doc, &kIID_IXTLRuntime, (void **)&xtl);
        CHECK(hr == S_OK && xtl != NULL, "QI IXTLRuntime hr=0x%08lx", (unsigned long)hr);
        if (xtl) IUnknown_Release(xtl);
        IXMLDOMDocument2_Release(doc);
    }

    /* Scripting.FileSystemObject drives/folder/file factories */
    IDispatch *fso = NULL;
    hr = CoCreateInstance(&kCLSID_FSO, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&fso);
    CHECK(hr == S_OK && fso != NULL, "CoCreateInstance(FSO) hr=0x%08lx", (unsigned long)hr);
    if (fso) {
        LPOLESTR nm = L"Drives";
        DISPID id = -1;
        hr = IDispatch_GetIDsOfNames(fso, &IID_NULL, &nm, 1, 0, &id);
        CHECK(hr == S_OK, "FSO GetIDsOfNames(Drives)");
        if (SUCCEEDED(hr)) {
            DISPPARAMS dp = {0};
            VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(fso, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL, "FSO.Drives hr=0x%08lx vt=%d", (unsigned long)hr, (int)res.vt);
            VariantClear(&res);
        }
        IDispatch_Release(fso);
    }
}

int main(int argc, char **argv)
{
    const char *only = (argc > 1) ? argv[1] : NULL;
    g_noaccess = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (!g_noaccess || !g_readonly) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 1;
    }

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    if (!only || strcmp(only, "itss") == 0)      test_h13w16_itss_seek();
    if (!only || strcmp(only, "msxml") == 0)     test_h13w13_msxml();
    if (!only || strcmp(only, "ieframe") == 0)   test_h13w9_ieframe();
    if (!only || strcmp(only, "script") == 0)    test_h13w5_script();
    if (!only || strcmp(only, "factory") == 0)   test_h13w14_factories();

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H13_W9B3_WEB_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H13_W9B3_WEB_1440 FAILED (%ld fails, %ld passed)\n", (long)g_fails, (long)g_pass);
    return 1;
}
