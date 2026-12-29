#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static int is_guest_mem(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* ==================================================================
 * 1. H18E-3 + H18E-11: COM mock checking stack-local IID & SEH release
 * ================================================================== */

typedef struct MockUnk {
    const void *lpVtbl;
    LONG refs;
    int qi_calls;
    int qi_guest_ok;
    int qi_iunk_calls;
    int qi_iunk_guest_ok;
    int sub_refs;
    int seh_throw;
    GUID want_iid;
    const void *sub_vtbl;
    struct MockUnk *sub_obj;
} MockUnk;

static HRESULT STDMETHODCALLTYPE mock_qi(void *This, REFIID riid, void **ppv)
{
    MockUnk *m = (MockUnk *)This;
    m->qi_calls++;
    if (is_guest_mem(riid)) m->qi_guest_ok++;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        m->qi_iunk_calls++;
        if (is_guest_mem(riid)) m->qi_iunk_guest_ok++;
    }
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (m->sub_obj && IsEqualGUID(riid, &m->want_iid)) {
        m->sub_obj->refs++;
        *ppv = m->sub_obj;
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        m->refs++;
        *ppv = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_addref(void *This)
{
    return (ULONG)InterlockedIncrement(&((MockUnk *)This)->refs);
}
static ULONG STDMETHODCALLTYPE mock_release(void *This)
{
    return (ULONG)InterlockedDecrement(&((MockUnk *)This)->refs);
}

/* IRunnableObject::IsRunning (slot 5) */
static HRESULT STDMETHODCALLTYPE mock_ro_getcl(void *This, LPCLSID clsid) { (void)This; (void)clsid; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mock_ro_run(void *This, LPBINDCTX bc) { (void)This; (void)bc; return S_OK; }
static BOOL STDMETHODCALLTYPE mock_ro_isrunning(void *This)
{
    MockUnk *m = (MockUnk *)This;
    if (m->seh_throw) RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}
static HRESULT STDMETHODCALLTYPE mock_ro_lock(void *This, BOOL f, BOOL l) { (void)This; (void)f; (void)l; return S_OK; }
static HRESULT STDMETHODCALLTYPE mock_ro_setcont(void *This, BOOL f) { (void)This; (void)f; return S_OK; }

static const void *g_ro_vtbl[] = {
    (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
    (void *)mock_ro_getcl, (void *)mock_ro_run, (void *)mock_ro_isrunning,
    (void *)mock_ro_lock, (void *)mock_ro_setcont
};

/* IViewObject::Draw (slot 3) */
static HRESULT STDMETHODCALLTYPE mock_vo_draw(
    void *This, DWORD aspect, LONG lindex, void *pva, DVTARGETDEVICE *ptd,
    HDC hictd, HDC hdc, LPCRECTL bounds, LPCRECTL wbounds,
    BOOL (CALLBACK *pfn)(ULONG_PTR), ULONG_PTR dw)
{
    MockUnk *m = (MockUnk *)This;
    (void)aspect; (void)lindex; (void)pva; (void)ptd; (void)hictd;
    (void)hdc; (void)bounds; (void)wbounds; (void)pfn; (void)dw;
    if (m->seh_throw) RaiseException(0xE0001441u, 0, 0, NULL);
    return S_OK;
}
static const void *g_vo_vtbl[] = {
    (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
    (void *)mock_vo_draw
};

/* Minimal ITypeInfo mock for CreateTypeInfo2::AddRefTypeInfo */
static HRESULT STDMETHODCALLTYPE mock_ti_stub(void *This) { (void)This; return E_NOTIMPL; }
static const void *g_ti_vtbl[] = {
    (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
    (void *)mock_ti_stub, (void *)mock_ti_stub, (void *)mock_ti_stub,
    (void *)mock_ti_stub, (void *)mock_ti_stub, (void *)mock_ti_stub,
    (void *)mock_ti_stub, (void *)mock_ti_stub, (void *)mock_ti_stub,
    (void *)mock_ti_stub, (void *)mock_ti_stub, (void *)mock_ti_stub,
    (void *)mock_ti_stub, (void *)mock_ti_stub, (void *)mock_ti_stub,
    (void *)mock_ti_stub, (void *)mock_ti_stub, (void *)mock_ti_stub,
    (void *)mock_ti_stub
};

static const void *g_unk_vtbl[] = {
    (void *)mock_qi, (void *)mock_addref, (void *)mock_release
};

/* Portable x64/i386 real-SEH unwind test helper (runs RtlUnwindEx / RtlUnwind) */
#include <setjmp.h>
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
    volatile int caught = 0;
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

/* Mock IStream + IStorage for DefaultHandler::ole_stream SEH leak check (R1 #3) */
static HRESULT STDMETHODCALLTYPE mock_stm_read(void *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)This; (void)pv; (void)cb; if (pcbRead) *pcbRead = 0; return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE mock_stm_write(void *This, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockUnk *m = (MockUnk *)This;
    (void)pv; (void)cb; (void)pcbWritten;
    if (m->seh_throw) RaiseException(0xE0001442u, 0, 0, NULL);
    return S_OK;
}
static const void *g_stm_throw_vtbl[] = {
    (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
    (void *)mock_stm_read, (void *)mock_stm_write
};
static HRESULT STDMETHODCALLTYPE mock_stg_create_stream(
    void *This, const OLECHAR *pwcsName, DWORD grfMode, DWORD r1, DWORD r2, IStream **ppstm)
{
    MockUnk *m = (MockUnk *)This;
    (void)pwcsName; (void)grfMode; (void)r1; (void)r2;
    if (!ppstm || !m->sub_obj) return E_FAIL;
    m->sub_obj->refs++;
    *ppstm = (IStream *)m->sub_obj;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mock_stg_stub(void *This) { (void)This; return S_OK; }
static const void *g_stg_create_vtbl[] = {
    (void *)mock_qi, (void *)mock_addref, (void *)mock_release,
    (void *)mock_stg_create_stream,
    (void *)mock_stg_stub, (void *)mock_stg_stub, (void *)mock_stg_stub, (void *)mock_stg_stub,
    (void *)mock_stg_stub, (void *)mock_stg_stub, (void *)mock_stg_stub, (void *)mock_stg_stub,
    (void *)mock_stg_stub, (void *)mock_stg_stub, (void *)mock_stg_stub, (void *)mock_stg_stub,
    (void *)mock_stg_stub, (void *)mock_stg_stub
};
typedef struct InitNewArg { IPersistStorage *ps; IStorage *stg; } InitNewArg;
static void call_ps_initnew(void *arg)
{
    InitNewArg *a = (InitNewArg *)arg;
    a->ps->lpVtbl->InitNew(a->ps, a->stg);
}

static void call_is_handler_connected(void *arg)
{
    CoIsHandlerConnected((IUnknown *)arg);
}
typedef struct DrawArg { IUnknown *u; HDC hdc; } DrawArg;
static void call_ole_draw(void *arg)
{
    DrawArg *da = (DrawArg *)arg;
    OleDraw(da->u, DVASPECT_CONTENT, da->hdc, NULL);
}

static void test_h18e3_and_h18e11(void)
{
    /* ole32_ext: CoCopyProxy -> QI(IID_IClientSecurity) */
    MockUnk u;
    memset(&u, 0, sizeof(u));
    u.lpVtbl = g_unk_vtbl;
    u.refs = 1;
    IUnknown *cp = NULL;
    HRESULT hr = CoCopyProxy((IUnknown *)&u, &cp);
    CHECK(hr == S_OK && cp == (IUnknown *)&u, "CoCopyProxy hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_ext CoCopyProxy IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);
    if (cp) cp->lpVtbl->Release(cp);

    /* ole32_ext: CoQueryProxyBlanket -> QI(IID_IClientSecurity) */
    u.qi_calls = 0; u.qi_guest_ok = 0;
    DWORD authn = 0;
    hr = CoQueryProxyBlanket((IUnknown *)&u, &authn, NULL, NULL, NULL, NULL, NULL, NULL);
    CHECK(hr == S_OK, "CoQueryProxyBlanket hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_ext CoQueryProxyBlanket IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    /* ole32_ext: CoIsHandlerConnected -> QI(IID_IRunnableObject) */
    u.qi_calls = 0; u.qi_guest_ok = 0;
    BOOL conn = CoIsHandlerConnected((IUnknown *)&u);
    CHECK(conn == TRUE, "CoIsHandlerConnected default TRUE");
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_ext CoIsHandlerConnected IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    /* ole32_ext: CoRegisterMallocSpy -> QI(IID_IMallocSpy) */
    u.qi_calls = 0; u.qi_guest_ok = 0;
    hr = CoRegisterMallocSpy((LPMALLOCSPY)&u);
    CHECK(hr == E_INVALIDARG, "CoRegisterMallocSpy E_NOINTERFACE -> E_INVALIDARG hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_ext CoRegisterMallocSpy IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    /* ole32_ext: OleDraw -> QI(IID_IViewObject) */
    u.qi_calls = 0; u.qi_guest_ok = 0;
    HDC hdc = CreateCompatibleDC(NULL);
    hr = OleDraw((IUnknown *)&u, DVASPECT_CONTENT, hdc, NULL);
    CHECK(hr == E_NOINTERFACE, "OleDraw E_NOINTERFACE hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_ext OleDraw IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    /* H18E-11: CoIsHandlerConnected & OleDraw SEH unwind releases ro / vo */
    MockUnk ro, vo;
    memset(&ro, 0, sizeof(ro));
    ro.lpVtbl = g_ro_vtbl;
    ro.refs = 1;
    ro.seh_throw = 1;
    u.sub_obj = &ro;
    u.want_iid = IID_IRunnableObject;

    struct seh_ctx sctx = { 0 };
    int caught = seh_call(call_is_handler_connected, &u, &sctx);
    CHECK(caught == 1 && sctx.code == 0xE0001440u, "H18E-11 CoIsHandlerConnected SEH caught=%d code=%#lx", caught, (unsigned long)sctx.code);
    CHECK(ro.refs == 1, "H18E-11 CoIsHandlerConnected ro released on SEH unwind (refs=%ld want 1)", (long)ro.refs);

    memset(&vo, 0, sizeof(vo));
    vo.lpVtbl = g_vo_vtbl;
    vo.refs = 1;
    vo.seh_throw = 1;
    u.sub_obj = &vo;
    u.want_iid = IID_IViewObject;
    sctx.code = 0;
    DrawArg da = { (IUnknown *)&u, hdc };
    caught = seh_call(call_ole_draw, &da, &sctx);
    CHECK(caught == 1 && sctx.code == 0xE0001441u, "H18E-11 OleDraw SEH caught=%d code=%#lx", caught, (unsigned long)sctx.code);
    CHECK(vo.refs == 1, "H18E-11 OleDraw vo released on SEH unwind (refs=%ld want 1)", (long)vo.refs);
    if (hdc) DeleteDC(hdc);
    u.sub_obj = NULL;

    /* R1 #3: DefaultHandler::ole_stream SEH unwind releases IStream */
    {
        IPersistStorage *dps = NULL;
        hr = OleCreateDefaultHandler(&CLSID_NULL, NULL, &IID_IPersistStorage, (void **)&dps);
        CHECK(hr == S_OK && dps != NULL, "R1 #3 OleCreateDefaultHandler hr=%#lx", (unsigned long)hr);
        if (dps) {
            MockUnk mstm_obj, mstg_obj;
            memset(&mstm_obj, 0, sizeof(mstm_obj));
            memset(&mstg_obj, 0, sizeof(mstg_obj));
            mstm_obj.lpVtbl = g_stm_throw_vtbl;
            mstm_obj.refs = 1;
            mstm_obj.seh_throw = 1;
            mstg_obj.lpVtbl = g_stg_create_vtbl;
            mstg_obj.refs = 1;
            mstg_obj.sub_obj = &mstm_obj;
            sctx.code = 0;
            InitNewArg ina = { dps, (IStorage *)&mstg_obj };
            caught = seh_call(call_ps_initnew, &ina, &sctx);
            CHECK(caught == 1 && sctx.code == 0xE0001442u, "R1 #3 DefaultHandler::ole_stream SEH caught=%d code=%#lx", caught, (unsigned long)sctx.code);
            CHECK(mstm_obj.refs == 1, "R1 #3 DefaultHandler::ole_stream IStream released on SEH unwind (refs=%ld want 1)", (long)mstm_obj.refs);
            dps->lpVtbl->Release(dps);
        }
    }

    /* R1 #2: FontPoint::Advise passes stack-local IID (not host .rodata) to sink->QueryInterface */
    {
        FONTDESC fdesc;
        memset(&fdesc, 0, sizeof(fdesc));
        fdesc.cbSizeofstruct = sizeof(fdesc);
        fdesc.lpstrName = L"Arial";
        fdesc.cySize.int64 = 100000;
        IFont *font = NULL;
        hr = OleCreateFontIndirect(&fdesc, &IID_IFont, (void **)&font);
        CHECK(hr == S_OK && font != NULL, "R1 #2 OleCreateFontIndirect hr=%#lx", (unsigned long)hr);
        if (font) {
            IConnectionPointContainer *cpc = NULL;
            if (font->lpVtbl->QueryInterface(font, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc) {
                IConnectionPoint *cp = NULL;
                if (cpc->lpVtbl->FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp) == S_OK && cp) {
                    u.qi_calls = 0; u.qi_guest_ok = 0;
                    DWORD cookie = 0;
                    cp->lpVtbl->Advise(cp, (IUnknown *)&u, &cookie);
                    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
                          "R1 #2 FontPoint::Advise IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);
                    cp->lpVtbl->Release(cp);
                }
                cpc->lpVtbl->Release(cpc);
            }
            font->lpVtbl->Release(font);
        }
    }

    /* R1 #6: ClassMoniker::Load > 64 KiB round-trip & 0xFFFFFFFE header clean E_FAIL */
    {
        IMoniker *cm = NULL;
        hr = CreateClassMoniker(&IID_IUnknown, &cm);
        CHECK(hr == S_OK && cm != NULL, "R1 #6 CreateClassMoniker hr=%#lx", (unsigned long)hr);
        if (cm) {
            IStream *cs = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &cs) == S_OK && cs) {
                const ULONG wcnt = 35000; /* 70000 bytes > old 0x10000 cap */
                ULONG hdr_bytes = wcnt * sizeof(WCHAR);
                WCHAR *big_txt = (WCHAR *)malloc(hdr_bytes);
                for (ULONG i = 0; i < wcnt - 1; i++) big_txt[i] = (WCHAR)(L'A' + (i % 26));
                big_txt[wcnt - 1] = 0;
                cs->lpVtbl->Write(cs, &IID_IUnknown, sizeof(GUID), NULL);
                cs->lpVtbl->Write(cs, &hdr_bytes, sizeof(ULONG), NULL);
                cs->lpVtbl->Write(cs, big_txt, hdr_bytes, NULL);
                LARGE_INTEGER z = {{0, 0}};
                cs->lpVtbl->Seek(cs, z, STREAM_SEEK_SET, NULL);
                hr = cm->lpVtbl->Load(cm, cs);
                CHECK(hr == S_OK, "R1 #6 ClassMoniker::Load(70000B) hr=%#lx", (unsigned long)hr);
                LPOLESTR dn = NULL;
                if (hr == S_OK && cm->lpVtbl->GetDisplayName(cm, NULL, NULL, &dn) == S_OK && dn) {
                    CHECK(wcslen(dn) > 35000, "R1 #6 ClassMoniker::GetDisplayName len=%zu", wcslen(dn));
                    CoTaskMemFree(dn);
                }
                free(big_txt);
                cs->lpVtbl->Release(cs);
            }
            /* Short stream claiming 0xFFFFFFFE bytes fails cleanly with E_FAIL */
            IStream *cs2 = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &cs2) == S_OK && cs2) {
                ULONG bad_bytes = 0xFFFFFFFEu;
                cs2->lpVtbl->Write(cs2, &IID_IUnknown, sizeof(GUID), NULL);
                cs2->lpVtbl->Write(cs2, &bad_bytes, sizeof(ULONG), NULL);
                LARGE_INTEGER z = {{0, 0}};
                cs2->lpVtbl->Seek(cs2, z, STREAM_SEEK_SET, NULL);
                hr = cm->lpVtbl->Load(cm, cs2);
                CHECK(hr == E_FAIL, "R1 #6 ClassMoniker::Load(0xFFFFFFFE short) hr=%#lx", (unsigned long)hr);
                cs2->lpVtbl->Release(cs2);
            }
            cm->lpVtbl->Release(cm);
        }
    }

    /* ole32_propset: StgCreatePropSetStg -> QI(IID_IPropertySetStorage) */
    u.qi_calls = 0; u.qi_guest_ok = 0;
    IPropertySetStorage *pss = NULL;
    hr = StgCreatePropSetStg((IStorage *)&u, 0, &pss);
    CHECK(hr == E_NOINTERFACE, "StgCreatePropSetStg hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_propset StgCreatePropSetStg IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    /* ole32_propset: StgOpenPropStg -> QI(IID_IStorage) and QI(IID_IStream) */
    IPropertyStorage *ps = NULL;
    u.qi_calls = 0; u.qi_guest_ok = 0;
    hr = StgOpenPropStg((IUnknown *)&u, &FMTID_SummaryInformation, PROPSETFLAG_NONSIMPLE, 0, &ps);
    CHECK(hr == E_NOINTERFACE, "StgOpenPropStg NONSIMPLE hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_propset StgOpenPropStg(NONSIMPLE) IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    u.qi_calls = 0; u.qi_guest_ok = 0;
    hr = StgOpenPropStg((IUnknown *)&u, &FMTID_SummaryInformation, PROPSETFLAG_DEFAULT, 0, &ps);
    CHECK(hr == E_NOINTERFACE, "StgOpenPropStg DEFAULT hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 ole32_propset StgOpenPropStg(DEFAULT) IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    /* oleaut32_ext: OleSavePictureFile -> QI(IID_IPicture) */
    u.qi_calls = 0; u.qi_guest_ok = 0;
    BSTR dummy_path = SysAllocString(L"C:\\nonexistent_pic_1440.bmp");
    hr = OleSavePictureFile((IDispatch *)&u, dummy_path);
    SysFreeString(dummy_path);
    CHECK(hr == E_NOINTERFACE, "OleSavePictureFile hr=%#lx", (unsigned long)hr);
    CHECK(u.qi_calls >= 1 && u.qi_guest_ok == u.qi_calls,
          "H18E-3 oleaut32_ext OleSavePictureFile IID in guest mem: ok=%d/%d", u.qi_guest_ok, u.qi_calls);

    /* oleaut32_ext: CreateTypeInfo2::AddRefTypeInfo -> QI(IID_ICreateTypeInfo) */
    ICreateTypeLib2 *ctl = NULL;
    ICreateTypeInfo *cti = NULL;
    hr = CreateTypeLib2(SYS_WIN64, L"test_p135_1440.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=%#lx", (unsigned long)hr);
    if (ctl) {
        hr = ctl->lpVtbl->CreateTypeInfo(ctl, L"ITest1440", TKIND_INTERFACE, &cti);
        CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=%#lx", (unsigned long)hr);
        if (cti) {
            MockUnk ti_mock;
            memset(&ti_mock, 0, sizeof(ti_mock));
            ti_mock.lpVtbl = g_ti_vtbl;
            ti_mock.refs = 1;
            HREFTYPE href = 0;
            cti->lpVtbl->AddRefTypeInfo(cti, (ITypeInfo *)&ti_mock, &href);
            CHECK(ti_mock.qi_calls >= 1 && ti_mock.qi_guest_ok == ti_mock.qi_calls,
                  "H18E-3 oleaut32_ext AddRefTypeInfo IID in guest mem: ok=%d/%d",
                  ti_mock.qi_guest_ok, ti_mock.qi_calls);
            cti->lpVtbl->Release(cti);
        }
        ctl->lpVtbl->Release(ctl);
    }

    /* orpc: CoMarshalInterface -> export_obj -> QI(IID_IUnknown) */
    IStream *mstm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &mstm);
    if (hr == S_OK && mstm) {
        u.qi_calls = 0; u.qi_guest_ok = 0;
        u.qi_iunk_calls = 0; u.qi_iunk_guest_ok = 0;
        hr = CoMarshalInterface(mstm, &IID_IUnknown, (IUnknown *)&u, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        CHECK(u.qi_iunk_calls >= 1 && u.qi_iunk_guest_ok == u.qi_iunk_calls,
              "H18E-3 orpc CoMarshalInterface IID_IUnknown in guest mem: ok=%d/%d (hr=%#lx)",
              u.qi_iunk_guest_ok, u.qi_iunk_calls, (unsigned long)hr);
        if (hr == S_OK) {
            LARGE_INTEGER z = {{0, 0}};
            mstm->lpVtbl->Seek(mstm, z, STREAM_SEEK_SET, NULL);
            CoReleaseMarshalData(mstm);
        }
        mstm->lpVtbl->Release(mstm);
    }
}

/* ==================================================================
 * 2. H18E-10 & H18E-12 in oleaut32_ext.cpp
 * ================================================================== */

typedef struct FakePicStream {
    const void *lpVtbl;
    LONG refs;
    BYTE hdr[8];
    size_t pos;
    size_t len;
} FakePicStream;

static HRESULT STDMETHODCALLTYPE fps_qi(void *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IStream) || IsEqualGUID(riid, &IID_ISequentialStream)) {
        ((FakePicStream *)This)->refs++;
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fps_addref(void *This) { return (ULONG)InterlockedIncrement(&((FakePicStream *)This)->refs); }
static ULONG STDMETHODCALLTYPE fps_release(void *This) { return (ULONG)InterlockedDecrement(&((FakePicStream *)This)->refs); }
static HRESULT STDMETHODCALLTYPE fps_read(void *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    FakePicStream *s = (FakePicStream *)This;
    ULONG avail = (s->pos < s->len) ? (ULONG)(s->len - s->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) memcpy(pv, s->hdr + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static const void *g_fps_vtbl[] = {
    (void *)fps_qi, (void *)fps_addref, (void *)fps_release, (void *)fps_read
};

static void test_h18e10_and_oleaut_caps(void)
{
    ICreateTypeLib2 *ctl = NULL;
    ICreateTypeInfo *cti = NULL;
    ITypeInfo *ti = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN64, L"test_h18e10_1440.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL, "H18E-10 CreateTypeLib2 hr=%#lx", (unsigned long)hr);
    if (!ctl) return;
    hr = ctl->lpVtbl->CreateTypeInfo(ctl, L"IGetIds1440", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "H18E-10 CreateTypeInfo hr=%#lx", (unsigned long)hr);
    if (cti) {
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 0x42;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        hr = cti->lpVtbl->AddFuncDesc(cti, 0, &fd);
        CHECK(hr == S_OK, "H18E-10 AddFuncDesc hr=%#lx", (unsigned long)hr);
        LPOLESTR fn_nm = L"MyMethod";
        hr = cti->lpVtbl->SetFuncAndParamNames(cti, 0, &fn_nm, 1);
        CHECK(hr == S_OK, "H18E-10 SetFuncAndParamNames hr=%#lx", (unsigned long)hr);

        /* H18E-12: AddFuncDesc with cParams = 1025 (> old 1024 artificial cap) */
        ELEMDESC *many_p = (ELEMDESC *)calloc(1025, sizeof(ELEMDESC));
        if (many_p) {
            for (int i = 0; i < 1025; i++) many_p[i].tdesc.vt = VT_I4;
            FUNCDESC fd2 = fd;
            fd2.memid = 0x43;
            fd2.cParams = 1025;
            fd2.lprgelemdescParam = many_p;
            hr = cti->lpVtbl->AddFuncDesc(cti, 1, &fd2);
            CHECK(hr == S_OK, "H18E-12 AddFuncDesc(cParams=1025) hr=%#lx", (unsigned long)hr);
            free(many_p);
        }

        hr = cti->lpVtbl->QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
        CHECK(hr == S_OK && ti != NULL, "H18E-10 QI(ITypeInfo) hr=%#lx", (unsigned long)hr);
        if (ti) {
            void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
            CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
            if (noacc) {
                MEMBERID mid = 0;
                LPOLESTR good_nm = L"MyMethod";
                hr = ti->lpVtbl->GetIDsOfNames(ti, &good_nm, 1, (MEMBERID *)noacc);
                CHECK(hr == E_POINTER, "H18E-10 GetIDsOfNames(unprobed pMemId) hr=%#lx", (unsigned long)hr);
                hr = ti->lpVtbl->GetIDsOfNames(ti, (LPOLESTR *)noacc, 1, &mid);
                CHECK(hr == E_POINTER, "H18E-10 GetIDsOfNames(unprobed rgszNames) hr=%#lx", (unsigned long)hr);
                LPOLESTR bad_nm = (LPOLESTR)noacc;
                hr = ti->lpVtbl->GetIDsOfNames(ti, &bad_nm, 1, &mid);
                CHECK(hr == E_POINTER, "H18E-10 GetIDsOfNames(unprobed rgszNames[0]) hr=%#lx", (unsigned long)hr);
                LPOLESTR arr2[2] = { good_nm, (LPOLESTR)noacc };
                MEMBERID mids2[2] = { 0, 0 };
                hr = ti->lpVtbl->GetIDsOfNames(ti, arr2, 2, mids2);
                CHECK(hr == E_POINTER, "H18E-10 GetIDsOfNames(unprobed rgszNames[1]) hr=%#lx", (unsigned long)hr);
                VirtualFree(noacc, 0, MEM_RELEASE);
            }

            /* cNames = 65537 (> old 65536 artificial cap) */
            const UINT N = 65537;
            LPOLESTR *names = (LPOLESTR *)calloc(N, sizeof(LPOLESTR));
            MEMBERID *mids = (MEMBERID *)calloc(N, sizeof(MEMBERID));
            if (names && mids) {
                names[0] = L"MyMethod";
                for (UINT i = 1; i < N; i++) names[i] = L"p";
                hr = ti->lpVtbl->GetIDsOfNames(ti, names, N, mids);
                CHECK(hr == DISP_E_UNKNOWNNAME && mids[0] == 0x42 && mids[N - 1] == -1,
                      "H18E-10 GetIDsOfNames(cNames=65537) hr=%#lx m0=%ld mlast=%ld",
                      (unsigned long)hr, (long)mids[0], (long)mids[N - 1]);
            }
            free(names);
            free(mids);

            /* Overflow cNames must not abort */
            LPOLESTR dummy = L"MyMethod";
            MEMBERID dummy_id = 0;
            hr = ti->lpVtbl->GetIDsOfNames(ti, &dummy, 0x40000001u, &dummy_id);
            CHECK(hr == E_POINTER || hr == E_OUTOFMEMORY || hr == E_INVALIDARG,
                  "H18E-10 GetIDsOfNames(overflow cNames) hr=%#lx", (unsigned long)hr);

            ti->lpVtbl->Release(ti);
        }
        cti->lpVtbl->Release(cti);
    }
    ctl->lpVtbl->Release(ctl);

    /* H18E-12: read_picture_stream with "lt\0\0" header > 64 MiB (on short EOF stream -> E_FAIL, NOT E_OUTOFMEMORY) */
    FakePicStream fps;
    memset(&fps, 0, sizeof(fps));
    fps.lpVtbl = g_fps_vtbl;
    fps.refs = 1;
    memcpy(fps.hdr, "lt\0\0", 4);
    DWORD big_sz = (64u << 20) + 16u;
    memcpy(fps.hdr + 4, &big_sz, 4);
    fps.len = 8;
    IPicture *pic = NULL;
    hr = OleLoadPicture((IStream *)&fps, 0, FALSE, &IID_IPicture, (void **)&pic);
    CHECK(hr != E_OUTOFMEMORY, "H18E-12 OleLoadPicture(>64 MiB header on short stream) must not hit MAX_PIC_BYTES E_OUTOFMEMORY (got hr=%#lx)", (unsigned long)hr);
    if (pic) pic->lpVtbl->Release(pic);

    /* H18E-12: OleCreatePropertyFrameIndirect with cPages = 1025 (> old 1024 artificial cap) */
    GUID *pages = (GUID *)calloc(1025, sizeof(GUID));
    if (pages) {
        OCPFIPARAMS p;
        memset(&p, 0, sizeof(p));
        p.cbStructSize = sizeof(p);
        p.cPages = 1025;
        p.lpPages = pages;
        hr = OleCreatePropertyFrameIndirect(&p);
        CHECK(hr == E_FAIL, "H18E-12 OleCreatePropertyFrameIndirect(cPages=1025) hr=%#lx (want E_FAIL, not E_INVALIDARG)", (unsigned long)hr);
        free(pages);
    }
}

/* ==================================================================
 * 3. H18E-1: CertEnumSystemStore at_end=true tt_heap_free under HeapLock
 * ================================================================== */

static HANDLE g_enum_in_cb = NULL;
static HANDLE g_enum_hold = NULL;

static BOOL WINAPI enum_sys_park_cb(const void *pvSys, DWORD flags, PCERT_SYSTEM_STORE_INFO info, void *res, void *arg)
{
    (void)pvSys; (void)flags; (void)info; (void)res; (void)arg;
    SetEvent(g_enum_in_cb);
    WaitForSingleObject(g_enum_hold, 5000);
    return TRUE;
}

static DWORD WINAPI enum_sys_thread(void *arg)
{
    (void)arg;
    CertEnumSystemStore(CERT_SYSTEM_STORE_CURRENT_USER, NULL, NULL, enum_sys_park_cb);
    return 0;
}

static void test_h18e1_cert_enum_terminate(void)
{
    g_enum_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_enum_hold = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, enum_sys_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H18E-1 CreateThread");
    if (th) {
        DWORD w = WaitForSingleObject(g_enum_in_cb, 3000);
        CHECK(w == WAIT_OBJECT_0, "H18E-1 worker entered CertEnumSystemStore cb");
        if (w == WAIT_OBJECT_0) {
            HANDLE heap = GetProcessHeap();
            BOOL locked = HeapLock(heap);
            CHECK(locked, "H18E-1 HeapLock");
            BOOL term_ok = TerminateThread(th, 0x42);
            DWORD tw = WaitForSingleObject(th, 1500);
            if (locked) HeapUnlock(heap);
            CHECK(term_ok && tw == WAIT_OBJECT_0,
                  "H18E-1 TerminateThread inside CertEnumSystemStore while HeapLock held must not deadlock (term=%d tw=%lu)",
                  term_ok, (unsigned long)tw);
            if (tw != WAIT_OBJECT_0) WaitForSingleObject(th, 2000);
        }
        CloseHandle(th);
    }
    SetEvent(g_enum_hold);
    CloseHandle(g_enum_in_cb);
    CloseHandle(g_enum_hold);
}

/* ==================================================================
 * 4. H18E-4: crypt32_ext host pointer leaks -> guest heap/stack staging
 * ================================================================== */

static int g_phys_calls = 0, g_phys_ok = 0;
static BOOL WINAPI phys_cb(const void *pvSys, DWORD flags, LPCWSTR pwszStore,
                           PCERT_PHYSICAL_STORE_INFO pInfo, void *res, void *arg)
{
    (void)pvSys; (void)flags; (void)res; (void)arg;
    g_phys_calls++;
    int ok = is_guest_mem(pwszStore) && is_guest_mem(pInfo);
    if (pInfo && (ULONG_PTR)pInfo->pszOpenStoreProvider > 0xFFFFu)
        ok = ok && is_guest_mem(pInfo->pszOpenStoreProvider);
    if (pInfo && pInfo->OpenParameters.cbData > 0)
        ok = ok && is_guest_mem(pInfo->OpenParameters.pbData);
    if (ok) g_phys_ok++;
    return TRUE;
}

static int g_async_free_calls = 0, g_async_free_ok = 0;
static void WINAPI async_free_cb(LPSTR pszParamOid, LPVOID pvParam)
{
    (void)pvParam;
    g_async_free_calls++;
    if (is_guest_mem(pszParamOid) && strcmp(pszParamOid, "1.2.3.4.5.1440") == 0)
        g_async_free_ok++;
}

static int g_kid_calls = 0, g_kid_ok = 0;
static BOOL WINAPI kid_enum_cb(const CRYPT_HASH_BLOB *pKeyId, DWORD dwFlags, void *pvRes, void *pvArg,
                               DWORD cProp, DWORD *rgdwPropId, void **rgpvData, DWORD *rgcbData)
{
    (void)dwFlags; (void)pvRes; (void)pvArg;
    g_kid_calls++;
    int ok = is_guest_mem(pKeyId) && (pKeyId->cbData == 0 || is_guest_mem(pKeyId->pbData));
    if (cProp > 0) {
        ok = ok && is_guest_mem(rgdwPropId) && is_guest_mem(rgpvData) && is_guest_mem(rgcbData);
        for (DWORD i = 0; ok && i < cProp; i++) {
            if (rgcbData[i] > 0) ok = ok && is_guest_mem(rgpvData[i]);
            if (rgdwPropId[i] == CERT_KEY_PROV_INFO_PROP_ID && rgpvData[i]) {
                CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)rgpvData[i];
                if (kpi->pwszContainerName) ok = ok && is_guest_mem(kpi->pwszContainerName);
                if (kpi->pwszProvName) ok = ok && is_guest_mem(kpi->pwszProvName);
            }
        }
    }
    if (ok) g_kid_ok++;
    return TRUE;
}

static int g_loc_calls = 0, g_loc_ok = 0;
static BOOL WINAPI loc_enum_cb(LPCWSTR pwszLoc, DWORD dwFlags, void *pvRes, void *pvArg)
{
    (void)dwFlags; (void)pvRes; (void)pvArg;
    g_loc_calls++;
    if (is_guest_mem(pwszLoc)) g_loc_ok++;
    return TRUE;
}

static void test_h18e4_crypt32_ext(void)
{
    /* CertEnumPhysicalStore */
    g_phys_calls = g_phys_ok = 0;
    BOOL ok = CertEnumPhysicalStore(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, NULL, phys_cb);
    CHECK(ok && g_phys_calls >= 1 && g_phys_ok == g_phys_calls,
          "H18E-4 CertEnumPhysicalStore guest pointers ok=%d/%d (ret=%d)", g_phys_ok, g_phys_calls, ok);

    /* CryptCloseAsyncHandle & CryptSetAsyncParam replacement with string OID */
    typedef BOOL (WINAPI *pCreateAsync)(DWORD, HCRYPTASYNC *);
    typedef BOOL (WINAPI *pSetAsync)(HCRYPTASYNC, LPCSTR, LPVOID, PFN_CRYPT_ASYNC_PARAM_FREE_FUNC);
    typedef BOOL (WINAPI *pCloseAsync)(HCRYPTASYNC);
    HMODULE hcr = GetModuleHandleW(L"crypt32.dll");
    pCreateAsync fnCreate = (pCreateAsync)GetProcAddress(hcr, "CryptCreateAsyncHandle");
    pSetAsync fnSet = (pSetAsync)GetProcAddress(hcr, "CryptSetAsyncParam");
    pCloseAsync fnClose = (pCloseAsync)GetProcAddress(hcr, "CryptCloseAsyncHandle");
    if (fnCreate && fnSet && fnClose) {
        HCRYPTASYNC ha = NULL;
        g_async_free_calls = g_async_free_ok = 0;
        CHECK(fnCreate(0, &ha) && ha != NULL, "CryptCreateAsyncHandle");
        if (ha) {
            CHECK(fnSet(ha, "1.2.3.4.5.1440", (void *)(uintptr_t)0x1111, async_free_cb), "CryptSetAsyncParam 1");
            CHECK(fnSet(ha, "1.2.3.4.5.1440", (void *)(uintptr_t)0x2222, async_free_cb), "CryptSetAsyncParam replace");
            CHECK(fnClose(ha), "CryptCloseAsyncHandle");
            CHECK(g_async_free_calls == 2 && g_async_free_ok == 2,
                  "H18E-4 CryptSetAsyncParam/CryptCloseAsyncHandle string OID in guest mem ok=%d/%d",
                  g_async_free_ok, g_async_free_calls);
        }
    }

    /* CryptEnumKeyIdentifierProperties (including prop 2 CRYPT_KEY_PROV_INFO) + >1024-byte key_id cap */
    BYTE kid_bytes[20] = { 0x14, 0x40, 0xAA, 0xBB, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    CRYPT_HASH_BLOB kid = { sizeof(kid_bytes), kid_bytes };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = (LPWSTR)L"Cont1440";
    kpi.pwszProvName = (LPWSTR)L"Prov1440";
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    CHECK(CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, &kpi),
          "CryptSetKeyIdentifierProperty(prop 2)");
    g_kid_calls = g_kid_ok = 0;
    CHECK(CryptEnumKeyIdentifierProperties(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, NULL, kid_enum_cb),
          "CryptEnumKeyIdentifierProperties");
    CHECK(g_kid_calls == 1 && g_kid_ok == 1,
          "H18E-4 CryptEnumKeyIdentifierProperties guest pointers ok=%d/%d", g_kid_ok, g_kid_calls);
    CryptSetKeyIdentifierProperty(&kid, 0, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL);

    /* H18E-12: CryptSetKeyIdentifierProperty(prop 2) with 1200-WCHAR container name (> old 1024 cap) */
    WCHAR long_cont[1201];
    for (int i = 0; i < 1200; i++) long_cont[i] = L'C';
    long_cont[1200] = 0;
    CRYPT_KEY_PROV_INFO kpi_long = kpi;
    kpi_long.pwszContainerName = long_cont;
    BOOL big_set = CryptSetKeyIdentifierProperty(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, &kpi_long);
    CHECK(big_set, "H18E-12 CryptSetKeyIdentifierProperty(1200-WCHAR container) gle=%lu", (unsigned long)GetLastError());
    if (big_set) {
        g_kid_calls = g_kid_ok = 0;
        CHECK(CryptEnumKeyIdentifierProperties(&kid, CERT_KEY_PROV_INFO_PROP_ID, 0, NULL, NULL, NULL, kid_enum_cb) &&
              g_kid_calls == 1 && g_kid_ok == 1,
              "H18E-4+12 CryptEnumKeyIdentifierProperties(1200-WCHAR container) guest ptrs ok=%d/%d", g_kid_ok, g_kid_calls);
        CryptSetKeyIdentifierProperty(&kid, 0, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL);
    }

    /* H18E-4 sibling: CertEnumSystemStoreLocation .rodata -> guest stack */
    g_loc_calls = g_loc_ok = 0;
    CHECK(CertEnumSystemStoreLocation(0, NULL, loc_enum_cb), "CertEnumSystemStoreLocation");
    CHECK(g_loc_calls >= 1 && g_loc_ok == g_loc_calls,
          "H18E-4 CertEnumSystemStoreLocation guest pointers ok=%d/%d", g_loc_ok, g_loc_calls);
}

/* ==================================================================
 * 5. SIB-H18B-7-WTCAT & wintrust_cat.cpp artificial caps
 * ================================================================== */

/* R1 #1: CryptCATCDFOpen invoke_cdf_error at_end=false under HeapLock */
static HANDLE g_cdf_in_cb = NULL;
static HANDLE g_cdf_hold = NULL;
static WCHAR g_cdf_path[MAX_PATH];

static void WINAPI cdf_err_park_cb(DWORD area, DWORD code, WCHAR *line)
{
    (void)area; (void)code; (void)line;
    SetEvent(g_cdf_in_cb);
    WaitForSingleObject(g_cdf_hold, 5000);
}

static DWORD WINAPI cdf_err_thread(void *arg)
{
    (void)arg;
    CRYPTCATCDF *c = CryptCATCDFOpen(g_cdf_path, cdf_err_park_cb);
    if (c) CryptCATCDFClose(c);
    return 0;
}

static void test_wintrust_cat_caps(void)
{
    WCHAR tmpdir[MAX_PATH], catpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(catpath, L"%s\\p135_cat_%lu.cat", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hcat = CryptCATOpen(catpath, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_1, 0);
    CHECK(hcat != INVALID_HANDLE_VALUE, "CryptCATOpen gle=%lu", (unsigned long)GetLastError());
    if (hcat != INVALID_HANDLE_VALUE) {
        WCHAR *long_tag = (WCHAR *)malloc(5001 * sizeof(WCHAR));
        WCHAR *long_fn = (WCHAR *)malloc(5001 * sizeof(WCHAR));
        for (int i = 0; i < 5000; i++) { long_tag[i] = L'T'; long_fn[i] = L'F'; }
        long_tag[5000] = 0;
        long_fn[5000] = 0;
        GUID subj = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
        CRYPTCATMEMBER *m = CryptCATPutMemberInfo(hcat, long_fn, long_tag, &subj, 0x200, 0, NULL);
        CHECK(m != NULL, "SIB-H18B-7-WTCAT CryptCATPutMemberInfo(5000-WCHAR tag & filename) gle=%lu", (unsigned long)GetLastError());
        if (m) {
            CRYPTCATMEMBER *gm = CryptCATGetMemberInfo(hcat, long_tag);
            CHECK(gm == m, "SIB-H18B-7-WTCAT CryptCATGetMemberInfo(5000-WCHAR tag)");
            BYTE aval[4] = { 1, 2, 3, 4 };
            CRYPTCATATTRIBUTE *a = CryptCATPutAttrInfo(hcat, m, long_tag, CRYPTCAT_ATTR_AUTHENTICATED | CRYPTCAT_ATTR_DATAASCII, 4, aval);
            CHECK(a != NULL, "SIB-H18B-7-WTCAT CryptCATPutAttrInfo(5000-WCHAR tag) gle=%lu", (unsigned long)GetLastError());
            if (a) {
                CRYPTCATATTRIBUTE *ga = CryptCATGetAttrInfo(hcat, m, long_tag);
                CHECK(ga == a, "SIB-H18B-7-WTCAT CryptCATGetAttrInfo(5000-WCHAR tag)");
            }
            CRYPTCATATTRIBUTE *ca = CryptCATPutCatAttrInfo(hcat, long_tag, CRYPTCAT_ATTR_AUTHENTICATED | CRYPTCAT_ATTR_DATAASCII, 4, aval);
            CHECK(ca != NULL, "SIB-H18B-7-WTCAT CryptCATPutCatAttrInfo(5000-WCHAR tag) gle=%lu", (unsigned long)GetLastError());
            if (ca) {
                CRYPTCATATTRIBUTE *gca = CryptCATGetCatAttrInfo(hcat, long_tag);
                CHECK(gca == ca, "SIB-H18B-7-WTCAT CryptCATGetCatAttrInfo(5000-WCHAR tag)");
            }
        }
        free(long_tag);
        free(long_fn);
        CryptCATClose(hcat);
        DeleteFileW(catpath);
    }

    /* MsCatConstructHashTag > 4096 bytes */
    HMODULE hwt = LoadLibraryW(L"wintrust.dll");
    typedef BOOL (WINAPI *pConstruct)(DWORD, BYTE *, LPWSTR *);
    typedef void (WINAPI *pFreeTag)(LPWSTR);
    pConstruct fnConstruct = (pConstruct)GetProcAddress(hwt, "MsCatConstructHashTag");
    pFreeTag fnFreeTag = (pFreeTag)GetProcAddress(hwt, "MsCatFreeHashTag");
    if (fnConstruct && fnFreeTag) {
        BYTE dig[5000];
        memset(dig, 0xAB, sizeof(dig));
        LPWSTR tag = NULL;
        BOOL ok = fnConstruct(sizeof(dig), dig, &tag);
        CHECK(ok && tag != NULL && wcslen(tag) == 10000,
              "wintrust_cat MsCatConstructHashTag(5000) ok=%d len=%zu", ok, tag ? wcslen(tag) : (size_t)0);
        if (tag) fnFreeTag(tag);
    }

    /* R1 #1: TerminateThread during invoke_cdf_error while HeapLock is held must not deadlock */
    wsprintfW(g_cdf_path, L"%s\\p135_err_%lu.cdf", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(g_cdf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *bad_cdf = "[CatalogHeader]\r\nMalformedHeaderLineWithoutEquals\r\n";
        DWORD wr = 0;
        WriteFile(hf, bad_cdf, (DWORD)strlen(bad_cdf), &wr, NULL);
        CloseHandle(hf);
        g_cdf_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_cdf_hold = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, cdf_err_thread, NULL, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(g_cdf_in_cb, 3000);
            CHECK(w == WAIT_OBJECT_0, "R1 #1 worker entered invoke_cdf_error cb");
            if (w == WAIT_OBJECT_0) {
                HANDLE heap = GetProcessHeap();
                BOOL locked = HeapLock(heap);
                BOOL term_ok = TerminateThread(th, 0x43);
                DWORD tw = WaitForSingleObject(th, 1500);
                if (locked) HeapUnlock(heap);
                CHECK(term_ok && tw == WAIT_OBJECT_0,
                      "R1 #1 TerminateThread in invoke_cdf_error under HeapLock must not deadlock (term=%d tw=%lu)",
                      term_ok, (unsigned long)tw);
                if (tw != WAIT_OBJECT_0) WaitForSingleObject(th, 2000);
            }
            CloseHandle(th);
        }
        SetEvent(g_cdf_hold);
        CloseHandle(g_cdf_in_cb);
        CloseHandle(g_cdf_hold);
        DeleteFileW(g_cdf_path);
    }
}

/* ==================================================================
 * 6. H18E-12-SAT-AUDIT & eat_grouped_sat.cpp artificial caps
 * ================================================================== */

typedef struct {
    GUID AuditSubCategoryGuid;
    ULONG AuditingInformation;
    GUID AuditCategoryGuid;
} AUDIT_POL_INFO_;

/* R2 #1: EncodeAttributeName Pass-1 -> Pass-2 concurrent TOCTOU flipper */
static volatile LONG g_enc_flip_stop = 0;
static WCHAR g_enc_flip_buf[1024];
static DWORD WINAPI enc_flip_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_enc_flip_stop, 0, 0)) {
        for (int i = 0; i < 1024; i++) g_enc_flip_buf[i] = L'!';
        for (int i = 0; i < 1024; i++) g_enc_flip_buf[i] = L'A';
    }
    return 0;
}

static void test_eat_grouped_sat_caps(void)
{
    HMODULE hsec = LoadLibraryW(L"sechost.dll");
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    CHECK(hsec != NULL && hadv != NULL, "LoadLibrary sechost/advapi32");

    typedef BOOLEAN (WINAPI *pAuditSetSys)(const AUDIT_POL_INFO_ *, ULONG);
    typedef BOOLEAN (WINAPI *pAuditQPU)(PSID, const GUID *, ULONG, AUDIT_POL_INFO_ **);
    typedef BOOLEAN (WINAPI *pAuditSPU)(PSID, const AUDIT_POL_INFO_ *, ULONG);
    typedef BOOLEAN (WINAPI *pAuditEffSid)(PSID, const GUID *, ULONG, AUDIT_POL_INFO_ **);
    typedef void (WINAPI *pAuditFree)(PVOID);
    pAuditSetSys fnSetSys = (pAuditSetSys)GetProcAddress(hsec, "AuditSetSystemPolicy");
    pAuditQPU fnQPU = (pAuditQPU)GetProcAddress(hsec, "AuditQueryPerUserPolicy");
    pAuditSPU fnSPU = (pAuditSPU)GetProcAddress(hsec, "AuditSetPerUserPolicy");
    pAuditEffSid fnEffSid = (pAuditEffSid)GetProcAddress(hsec, "AuditComputeEffectivePolicyBySid");
    pAuditFree fnFree = (pAuditFree)GetProcAddress(hsec, "AuditFree");
    if (!fnFree) fnFree = (pAuditFree)GetProcAddress(hadv, "AuditFree");

    /* Build a valid World SID (S-1-1-0) */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
          "AllocateAndInitializeSid");

    const ULONG N = 1025;
    GUID *subs = (GUID *)calloc(N, sizeof(GUID));
    AUDIT_POL_INFO_ *pols = (AUDIT_POL_INFO_ *)calloc(N, sizeof(AUDIT_POL_INFO_));
    if (subs && pols && world_sid) {
        if (fnSetSys) {
            CHECK(fnSetSys(pols, N), "H18E-12-SAT-AUDIT AuditSetSystemPolicy(1025) gle=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!fnSetSys(pols, 0x10000001u) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "AuditSetSystemPolicy(overflow) gle=%lu", (unsigned long)GetLastError());
        }
        if (fnSPU) {
            CHECK(fnSPU(world_sid, pols, N), "H18E-12-SAT-AUDIT AuditSetPerUserPolicy(1025) gle=%lu", (unsigned long)GetLastError());
        }
        if (fnQPU && fnFree) {
            AUDIT_POL_INFO_ *out = NULL;
            CHECK(fnQPU(world_sid, subs, N, &out) && out != NULL,
                  "H18E-12-SAT-AUDIT AuditQueryPerUserPolicy(1025) gle=%lu", (unsigned long)GetLastError());
            if (out) fnFree(out);
        }
        if (fnEffSid && fnFree) {
            AUDIT_POL_INFO_ *out = NULL;
            CHECK(fnEffSid(world_sid, subs, N, &out) && out != NULL,
                  "H18E-12-SAT-AUDIT AuditComputeEffectivePolicyBySid(1025) gle=%lu", (unsigned long)GetLastError());
            if (out) fnFree(out);
            SetLastError(0);
            CHECK(!fnEffSid(world_sid, subs, 0x10000001u, &out) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "AuditComputeEffectivePolicyBySid(overflow) gle=%lu", (unsigned long)GetLastError());
        }
    }
    free(subs);
    free(pols);
    if (world_sid) FreeSid(world_sid);

    /* CredProtectW / CredUnprotectW > 32768 / > 65536 */
    typedef BOOL (WINAPI *pCredProtW)(BOOL, LPWSTR, DWORD, LPWSTR, DWORD *, DWORD *);
    typedef BOOL (WINAPI *pCredUnprotW)(BOOL, LPWSTR, DWORD, LPWSTR, DWORD *);
    pCredProtW fnProt = (pCredProtW)GetProcAddress(hadv, "CredProtectW");
    pCredUnprotW fnUnprot = (pCredUnprotW)GetProcAddress(hadv, "CredUnprotectW");
    if (!fnProt) fnProt = (pCredProtW)GetProcAddress(hsec, "CredProtectW");
    if (!fnUnprot) fnUnprot = (pCredUnprotW)GetProcAddress(hsec, "CredUnprotectW");
    if (fnProt && fnUnprot) {
        const DWORD CN = 32770;
        WCHAR *in_w = (WCHAR *)malloc(CN * sizeof(WCHAR));
        for (DWORD i = 0; i < CN - 1; i++) in_w[i] = (WCHAR)(L'A' + (i % 26));
        in_w[CN - 1] = 0;
        DWORD prot_len = 0, ptype = 0;
        SetLastError(0);
        BOOL r1 = fnProt(FALSE, in_w, CN, NULL, &prot_len, &ptype);
        CHECK(!r1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && prot_len > 65536,
              "eat_grouped_sat CredProtectW(32770) size query r=%d gle=%lu len=%lu",
              r1, (unsigned long)GetLastError(), (unsigned long)prot_len);
        if (prot_len > 65536) {
            WCHAR *prot_w = (WCHAR *)malloc(prot_len * sizeof(WCHAR));
            DWORD pl2 = prot_len;
            CHECK(fnProt(FALSE, in_w, CN, prot_w, &pl2, &ptype),
                  "eat_grouped_sat CredProtectW(32770) seal gle=%lu", (unsigned long)GetLastError());
            DWORD un_len = CN;
            WCHAR *out_w = (WCHAR *)malloc(CN * sizeof(WCHAR));
            CHECK(fnUnprot(FALSE, prot_w, pl2, out_w, &un_len) && un_len == CN && memcmp(in_w, out_w, CN * sizeof(WCHAR)) == 0,
                  "eat_grouped_sat CredUnprotectW(>65536) roundtrip gle=%lu un_len=%lu",
                  (unsigned long)GetLastError(), (unsigned long)un_len);
            free(prot_w);
            free(out_w);
        }
        free(in_w);
    }

    /* mshtml!MatchExactGetIDsOfNames with c_names = 4097 (> old 4096 cap) */
    HMODULE hms = LoadLibraryW(L"mshtml.dll");
    if (hms) {
        typedef HRESULT (WINAPI *pMatch)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *, BOOL);
        pMatch fnMatch = (pMatch)GetProcAddress(hms, "MatchExactGetIDsOfNames");
        if (fnMatch) {
            LONG *ids = (LONG *)calloc(4097, sizeof(LONG));
            HRESULT hr = fnMatch(NULL, NULL, NULL, 4097, 0, ids, FALSE);
            CHECK(hr == DISP_E_UNKNOWNNAME && ids[0] == -1 && ids[4096] == -1,
                  "eat_grouped_sat MatchExactGetIDsOfNames(4097) hr=%#lx", (unsigned long)hr);
            free(ids);
        }
    }

    /* R1 #5: sechost!EncodeAttributeName (>4096) & DecodeAttributeName (>16384) direct single-buffer round-trip */
    typedef DWORD (WINAPI *pAttrEncDec)(const WCHAR *, DWORD, WCHAR **);
    pAttrEncDec fnEnc = (pAttrEncDec)GetProcAddress(hsec, "EncodeAttributeName");
    pAttrEncDec fnDec = (pAttrEncDec)GetProcAddress(hsec, "DecodeAttributeName");
    if (fnEnc && fnDec) {
        const DWORD AN = 5000;
        WCHAR *src = (WCHAR *)malloc(AN * sizeof(WCHAR));
        for (DWORD i = 0; i < AN; i++) src[i] = L'!';
        WCHAR *enc = NULL, *dec = NULL;
        DWORD rc1 = fnEnc(src, AN, &enc);
        DWORD enc_len = enc ? (DWORD)wcslen(enc) : 0;
        CHECK(rc1 == 0 && enc != NULL && enc_len == AN * 5u,
              "R1 #5 EncodeAttributeName(5000) rc=%lu len=%lu", (unsigned long)rc1, (unsigned long)enc_len);
        if (enc) {
            DWORD rc2 = fnDec(enc, enc_len, &dec);
            DWORD dec_len = dec ? (DWORD)wcslen(dec) : 0;
            CHECK(rc2 == 0 && dec != NULL && dec_len == AN && memcmp(dec, src, AN * sizeof(WCHAR)) == 0,
                  "R1 #5 DecodeAttributeName(25000) rc=%lu len=%lu", (unsigned long)rc2, (unsigned long)dec_len);
            if (dec) LocalFree(dec);
            LocalFree(enc);
        }
        free(src);

        /* R2 #1: Concurrent mutation during EncodeAttributeName must never overflow LocalAlloc */
        for (int i = 0; i < 1024; i++) g_enc_flip_buf[i] = L'A';
        InterlockedExchange(&g_enc_flip_stop, 0);
        HANDLE fth = CreateThread(NULL, 0, enc_flip_thread, NULL, 0, NULL);
        if (fth) {
            int ok_toctou = 1;
            for (int iter = 0; iter < 200; iter++) {
                WCHAR *e2 = NULL;
                DWORD r2 = fnEnc(g_enc_flip_buf, 1024, &e2);
                if (r2 == 0) {
                    if (!e2 || wcslen(e2) < 1024) ok_toctou = 0;
                    if (e2) LocalFree(e2);
                } else if (r2 != ERROR_INVALID_PARAMETER || e2 != NULL) {
                    ok_toctou = 0;
                }
            }
            InterlockedExchange(&g_enc_flip_stop, 1);
            WaitForSingleObject(fth, 3000);
            CloseHandle(fth);
            CHECK(ok_toctou, "R2 #1 EncodeAttributeName concurrent TOCTOU bounds check");
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_h18e3_and_h18e11();
    test_h18e10_and_oleaut_caps();
    test_h18e1_cert_enum_terminate();
    test_h18e4_crypt32_ext();
    test_wintrust_cat_caps();
    test_eat_grouped_sat_caps();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_P135_OLECRY_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P135_OLECRY_1440 OK\n");
    return 0;
}
