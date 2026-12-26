/*
 * Regression test for Hunt-16 H16S-HOST-RODATA-TO-GUEST & sibling findings across 7 satellite files:
 *   1. src/d2d1.cpp          : GdiMetafile::Stream payload + QI IID guest-heap staging;
 *                              Factory::CreateGdiMetafile Read buffer + QI IID + post-AppCall tt_poke;
 *                              color_context_from_wic profile buffer guest-heap staging
 *   2. src/d3dcompiler.cpp   : SIB-H16W-17 D3DCreateBlob guest-heap buffer; guest_include_proxy::Open
 *                              name/out staging; D3DDisassemble10Effect & D3DDisassemble11Trace
 *                              guest-heap desc/step staging & SEH unwind safety
 *   3. src/richedit.cpp      : SIB-H16CB2-20 word_left/word_right EDITWORDBREAKPROC guest-heap buf;
 *                              stream_in/stream_out EDITSTREAMCALLBACK guest-heap buf;
 *                              ole_ImportDataObject GetData FORMATETC/STGMEDIUM guest-heap staging
 *   4. src/t2embed.cpp       : SIB-H16CB2-20 TTEmbedFont/TTEmbedFontFromFileA writer guest-heap buf;
 *                              TTLoadEmbeddedFont/TTGetEmbeddedFontInfo reader guest-heap chunk
 *   5. src/p123_com_classes.cpp : SIB-H16CB2-17 PackageObj::PersistStgTearOff::Load OpenStream kStreamName
 *                              & Read chunk guest-heap staging + SEH unwind balance
 *   6. src/p4_com_classes.cpp   : SIB-H16CB2-17 sp_token_matches_attribs / sp_token_opt_score kAttrs
 *                              guest-heap staging; ADORecordsetObj::attach_rowset kRowsetPropIds
 *                              guest-heap staging; SIB-H16CB-18 field_put_value SelfPin;
 *                              SIB-H16CB-23 ADORecordset MoveNext ComBox SEH unwind balance
 *   7. src/avifil32.cpp      : AVIStreamBeginStreaming / EditStreamClone QI IID guest-heap staging;
 *                              AVISaveVW guest-heap buffers + SEH unwind with at_end=false
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <oleauto.h>
#include <richedit.h>
#include <initguid.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define SLOT(obj, idx) ((*(void ***)((void *)(obj)))[(idx)])

/* ================================================================== VEH / SEH unwind harness */

#define EX_RODSAT_UNWIND 0xE0001280u

static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile DWORD g_exc_code = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK rodsat_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    if (code == EX_RODSAT_UNWIND || code == EXCEPTION_ACCESS_VIOLATION) {
        g_armed = 0;
        g_exc_code = code;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void check_guest_ptr(const void *p, size_t len, int writable, const char *label)
{
    CHECK(p != NULL, "%s: non-NULL", label);
    if (!p) return;
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x80000000u, "%s: i386 non-LAA ptr %p >= 0x80000000", label, p);
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T vq = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(vq >= sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr %p not in guest committed VM (vq=%u state=0x%lx)",
          label, p, (unsigned)vq, (unsigned long)mbi.State);
    if (writable)
        CHECK(!IsBadWritePtr((void *)p, len), "%s: IsBadWritePtr(%p, %u)", label, p, (unsigned)len);
    else
        CHECK(!IsBadReadPtr(p, len), "%s: IsBadReadPtr(%p, %u)", label, p, (unsigned)len);
}

static void check_guest_heap(const void *p, size_t len, int writable, const char *label)
{
    check_guest_ptr(p, len, writable, label);
    if (!p) return;
    CHECK(HeapValidate(GetProcessHeap(), 0, p) != 0,
          "%s: ptr %p failed HeapValidate(GetProcessHeap())", label, p);
}

/* ================================================================== 1. src/d2d1.cpp */

static const GUID IID_ID2D1Factory1_T = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };

static void build_minimal_emf(BYTE *buf, size_t *out_len)
{
    memset(buf, 0, 128);
    DWORD hdr_type = 1, hdr_size = 88, sig = 0x464d4520u;
    int32_t bounds[4] = { 0, 0, 100, 100 };
    int32_t frame[4]  = { 0, 0, 2540, 2540 };
    int32_t dev[2]    = { 960, 960 };
    int32_t mm[2]     = { 254, 254 };
    memcpy(buf + 0, &hdr_type, 4);
    memcpy(buf + 4, &hdr_size, 4);
    memcpy(buf + 8, bounds, 16);
    memcpy(buf + 24, frame, 16);
    memcpy(buf + 40, &sig, 4);
    memcpy(buf + 72, dev, 8);
    memcpy(buf + 80, mm, 8);
    DWORD eof_type = 14, eof_size = 20;
    memcpy(buf + 88, &eof_type, 4);
    memcpy(buf + 92, &eof_size, 4);
    *out_len = 108;
}

typedef struct D2dMockStream {
    void **vtbl;
    LONG refs;
    const BYTE *data;
    size_t len, pos;
    int qi_calls, read_calls;
    void *protect_ro_page;
} D2dMockStream;

static HRESULT WINAPI d2d_stm_qi(D2dMockStream *s, const GUID *riid, void **ppv)
{
    s->qi_calls++;
    check_guest_ptr(riid, sizeof(GUID), 0, "d2d1.CreateGdiMetafile.QI.riid");
    check_guest_ptr(ppv, sizeof(void *), 1, "d2d1.CreateGdiMetafile.QI.ppv");
    s->refs++;
    *ppv = s;
    return S_OK;
}
static ULONG WINAPI d2d_stm_addref(D2dMockStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI d2d_stm_release(D2dMockStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI d2d_stm_read(D2dMockStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    s->read_calls++;
    check_guest_ptr(pv, cb, 1, "d2d1.CreateGdiMetafile.Read.pv");
    check_guest_ptr(pcbRead, sizeof(ULONG), 1, "d2d1.CreateGdiMetafile.Read.pcbRead");
    if (s->protect_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(s->protect_ro_page, 4096, PAGE_READONLY, &oldp);
        s->protect_ro_page = NULL;
    }
    size_t rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    ULONG take = (cb < rem) ? cb : (ULONG)rem;
    if (take) memcpy(pv, s->data + s->pos, take);
    s->pos += take;
    *pcbRead = take;
    return (take == cb) ? S_OK : S_FALSE;
}
static HRESULT WINAPI d2d_stm_write(D2dMockStream *s, const void *pv, ULONG cb, ULONG *pw)
{
    (void)s; (void)pv; (void)cb; if (pw) *pw = 0; return E_NOTIMPL;
}
static void *g_d2d_stm_vtbl[5] = {
    (void *)d2d_stm_qi, (void *)d2d_stm_addref, (void *)d2d_stm_release,
    (void *)d2d_stm_read, (void *)d2d_stm_write
};

typedef struct D2dMockSink {
    void **vtbl;
    LONG refs;
    int qi_calls, rec_calls;
} D2dMockSink;

static HRESULT WINAPI d2d_sink_qi(D2dMockSink *s, const GUID *riid, void **ppv)
{
    s->qi_calls++;
    check_guest_ptr(riid, sizeof(GUID), 0, "d2d1.GdiMetafile.Stream.QI.riid");
    check_guest_ptr(ppv, sizeof(void *), 1, "d2d1.GdiMetafile.Stream.QI.ppv");
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI d2d_sink_addref(D2dMockSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI d2d_sink_release(D2dMockSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI d2d_sink_proc(D2dMockSink *s, DWORD rtype, const void *payload, DWORD payload_sz)
{
    (void)rtype;
    s->rec_calls++;
    if (payload_sz > 0)
        check_guest_heap(payload, payload_sz, 0, "d2d1.GdiMetafile.Stream.payload");
    return S_OK;
}
static void *g_d2d_sink_vtbl[4] = {
    (void *)d2d_sink_qi, (void *)d2d_sink_addref, (void *)d2d_sink_release, (void *)d2d_sink_proc
};

static void test_d2d1(void)
{
    HMODULE h = LoadLibraryW(L"d2d1.dll");
    CHECK(h != NULL, "d2d1: LoadLibrary");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_create_fac)(DWORD, const GUID *, const void *, void **);
    fn_create_fac pCreate = (fn_create_fac)GetProcAddress(h, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "d2d1: D2D1CreateFactory");
    if (!pCreate) return;

    IUnknown *f1 = NULL;
    DWORD opts = 0;
    HRESULT hr = pCreate(1 /* MULTI_THREADED */, &IID_ID2D1Factory1_T, &opts, (void **)&f1);
    CHECK(SUCCEEDED(hr) && f1 != NULL, "d2d1: D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!f1) return;

    typedef HRESULT (WINAPI *fn_create_mf)(IUnknown *, IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *fn_mf_stream)(IUnknown *, void *);
    fn_create_mf create_mf = (fn_create_mf)SLOT(f1, 21);

    BYTE emf[128];
    size_t emf_len = 0;
    build_minimal_emf(emf, &emf_len);

    D2dMockStream st = { g_d2d_stm_vtbl, 1, emf, emf_len, 0, 0, 0, NULL };
    IUnknown *mf = NULL;
    hr = create_mf(f1, (IUnknown *)&st, &mf);
    CHECK(SUCCEEDED(hr) && mf != NULL && st.qi_calls >= 1 && st.read_calls >= 1 && st.refs == 1,
          "d2d1: CreateGdiMetafile hr=0x%08lx mf=%p qi=%d rd=%d refs=%ld",
          (unsigned long)hr, mf, st.qi_calls, st.read_calls, (long)st.refs);

    if (mf) {
        D2dMockSink sink = { g_d2d_sink_vtbl, 1, 0, 0 };
        fn_mf_stream mf_stream = (fn_mf_stream)SLOT(mf, 4);
        hr = mf_stream(mf, &sink);
        CHECK(SUCCEEDED(hr) && sink.qi_calls == 1 && sink.rec_calls >= 2,
              "d2d1: GdiMetafile::Stream hr=0x%08lx qi=%d recs=%d",
              (unsigned long)hr, sink.qi_calls, sink.rec_calls);
        IUnknown_Release(mf);
    }

    /* Post-AppCall PAGE_READONLY *out in CreateGdiMetafile must return E_POINTER without crashing */
    IUnknown **ro_out = (IUnknown **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_out != NULL, "d2d1: VirtualAlloc");
    if (ro_out) {
        D2dMockStream st2 = { g_d2d_stm_vtbl, 1, emf, emf_len, 0, 0, 0, ro_out };
        g_exc_code = 0;
        g_armed = 1;
        hr = E_FAIL;
        if (setjmp(g_jb) == 0) {
            hr = create_mf(f1, (IUnknown *)&st2, ro_out);
        }
        g_armed = 0;
        CHECK(g_exc_code == 0 && hr == E_POINTER && st2.refs == 1,
              "d2d1: CreateGdiMetafile RO out exc=0x%08lx hr=0x%08lx refs=%ld",
              (unsigned long)g_exc_code, (unsigned long)hr, (long)st2.refs);
        VirtualFree(ro_out, 0, MEM_RELEASE);
    }

    IUnknown_Release(f1);
}

/* ================================================================== 2. src/d3dcompiler.cpp */

typedef struct D3dMockInclude {
    void **vtbl;
    int open_calls;
    int close_calls;
} D3dMockInclude;

static const char g_inc_body[] = "#define INC_VAL 42\n";
static HRESULT WINAPI d3dc_inc_open(D3dMockInclude *self, int type, const char *name, const void *parent, const void **data, UINT *bytes)
{
    (void)type; (void)parent;
    self->open_calls++;
    check_guest_heap(name, name ? strlen(name) + 1 : 1, 0, "d3dcompiler.Include.Open.name");
    check_guest_ptr(data, sizeof(void *), 1, "d3dcompiler.Include.Open.data");
    check_guest_ptr(bytes, sizeof(UINT), 1, "d3dcompiler.Include.Open.bytes");
    *data = g_inc_body;
    *bytes = (UINT)(sizeof(g_inc_body) - 1);
    return S_OK;
}
static HRESULT WINAPI d3dc_inc_close(D3dMockInclude *self, const void *data)
{
    (void)data;
    self->close_calls++;
    return S_OK;
}
static void *g_d3dc_inc_vtbl[2] = { (void *)d3dc_inc_open, (void *)d3dc_inc_close };

typedef struct D3dMockEffect {
    void **vtbl;
    int desc_calls;
    int raise_in_desc;
} D3dMockEffect;

static HRESULT WINAPI d3dc_eff_qi(D3dMockEffect *e, const GUID *r, void **p) { (void)e; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d3dc_eff_ar(D3dMockEffect *e) { (void)e; return 1; }
static ULONG WINAPI d3dc_eff_rl(D3dMockEffect *e) { (void)e; return 1; }
static BOOL WINAPI d3dc_eff_valid(D3dMockEffect *e) { (void)e; return TRUE; }
static HRESULT WINAPI d3dc_eff_stub(D3dMockEffect *e) { (void)e; return E_NOTIMPL; }
static HRESULT WINAPI d3dc_eff_desc(D3dMockEffect *e, void *desc)
{
    e->desc_calls++;
    check_guest_heap(desc, 36, 1, "d3dcompiler.Disassemble10Effect.GetDesc");
    memset(desc, 0, 36);
    if (e->raise_in_desc) RaiseException(EX_RODSAT_UNWIND, 0, 0, NULL);
    return S_OK;
}
static void *g_d3dc_eff_vtbl[14] = {
    (void *)d3dc_eff_qi, (void *)d3dc_eff_ar, (void *)d3dc_eff_rl,
    (void *)d3dc_eff_valid, (void *)d3dc_eff_stub, (void *)d3dc_eff_stub,
    (void *)d3dc_eff_desc, (void *)d3dc_eff_stub, (void *)d3dc_eff_stub,
    (void *)d3dc_eff_stub, (void *)d3dc_eff_stub, (void *)d3dc_eff_stub,
    (void *)d3dc_eff_stub, (void *)d3dc_eff_stub
};

static void test_d3dcompiler(void)
{
    HMODULE h = LoadLibraryW(L"d3dcompiler_47.dll");
    CHECK(h != NULL, "d3dcompiler: LoadLibrary");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_create_blob)(SIZE_T, IUnknown **);
    typedef void *(WINAPI *fn_blob_ptr)(IUnknown *);
    typedef SIZE_T (WINAPI *fn_blob_sz)(IUnknown *);
    typedef HRESULT (WINAPI *fn_preproc)(const void *, SIZE_T, const char *, const void *, void *, IUnknown **, IUnknown **);
    typedef HRESULT (WINAPI *fn_dis10)(void *, UINT, IUnknown **);

    fn_create_blob pCreateBlob = (fn_create_blob)GetProcAddress(h, "D3DCreateBlob");
    fn_preproc pPreproc = (fn_preproc)GetProcAddress(h, "D3DPreprocess");
    fn_dis10 pDis10 = (fn_dis10)GetProcAddress(h, "D3DDisassemble10Effect");
    CHECK(pCreateBlob && pDis10, "d3dcompiler: exports");
    if (!pCreateBlob) return;

    /* SIB-H16W-17: D3DCreateBlob buffer must be in guest committed VM (<2GiB on i386) */
    IUnknown *blob = NULL;
    HRESULT hr = pCreateBlob(128, &blob);
    CHECK(SUCCEEDED(hr) && blob != NULL, "d3dcompiler: D3DCreateBlob hr=0x%08lx", (unsigned long)hr);
    if (blob) {
        void *bp = ((fn_blob_ptr)SLOT(blob, 3))(blob);
        SIZE_T bs = ((fn_blob_sz)SLOT(blob, 4))(blob);
        CHECK(bs == 128, "d3dcompiler: blob size=%u", (unsigned)bs);
        check_guest_heap(bp, 128, 1, "d3dcompiler.D3DCreateBlob.GetBufferPointer");
        IUnknown_Release(blob);
    }

    /* guest_include_proxy::Open staging (if libvkd3d-utils is available) */
    if (pPreproc) {
        static const char hlsl[] = "#include \"inc_test.h\"\nint x = INC_VAL;\n";
        D3dMockInclude inc = { g_d3dc_inc_vtbl, 0, 0 };
        IUnknown *out = NULL, *err = NULL;
        hr = pPreproc(hlsl, sizeof(hlsl) - 1, "main.hlsl", NULL, &inc, &out, &err);
        if (SUCCEEDED(hr) && out) {
            CHECK(inc.open_calls >= 1 && inc.close_calls >= 1,
                  "d3dcompiler: D3DPreprocess include open=%d close=%d", inc.open_calls, inc.close_calls);
            void *op = ((fn_blob_ptr)SLOT(out, 3))(out);
            SIZE_T os = ((fn_blob_sz)SLOT(out, 4))(out);
            if (os) check_guest_ptr(op, os, 0, "d3dcompiler.D3DPreprocess.out");
            IUnknown_Release(out);
        }
        if (err) IUnknown_Release(err);
    }

    /* D3DDisassemble10Effect desc pointer + SEH unwind */
    if (pDis10) {
        D3dMockEffect eff = { g_d3dc_eff_vtbl, 0, 0 };
        IUnknown *dis = NULL;
        hr = pDis10(&eff, 0, &dis);
        CHECK(SUCCEEDED(hr) && dis != NULL && eff.desc_calls == 1,
              "d3dcompiler: Disassemble10Effect hr=0x%08lx calls=%d", (unsigned long)hr, eff.desc_calls);
        if (dis) IUnknown_Release(dis);

        D3dMockEffect eff_throw = { g_d3dc_eff_vtbl, 0, 1 };
        g_exc_code = 0;
        g_armed = 1;
        if (setjmp(g_jb) == 0) {
            pDis10(&eff_throw, 0, &dis);
        }
        g_armed = 0;
        CHECK(g_exc_code == EX_RODSAT_UNWIND, "d3dcompiler: Disassemble10Effect SEH code=0x%08lx", (unsigned long)g_exc_code);
    }
}

/* ================================================================== 3. src/richedit.cpp */

static int g_re_wb_calls = 0;
static int CALLBACK re_wordbreak_cb(LPWSTR lpch, int ichCurrent, int cch, int code)
{
    (void)ichCurrent; (void)code;
    g_re_wb_calls++;
    check_guest_heap(lpch, (size_t)(cch > 0 ? cch : 2), 0, "richedit.EDITWORDBREAKPROC.lpch");
    return 0;
}

static int g_re_so_calls = 0;
static DWORD CALLBACK re_stream_out_cb(DWORD_PTR cookie, LPBYTE pbBuff, LONG cb, LONG *pcb)
{
    (void)cookie;
    g_re_so_calls++;
    check_guest_heap(pbBuff, (size_t)(cb > 0 ? cb : 1), 0, "richedit.EM_STREAMOUT.pbBuff");
    check_guest_ptr(pcb, sizeof(LONG), 1, "richedit.EM_STREAMOUT.pcb");
    *pcb = cb;
    return 0;
}

static int g_re_si_calls = 0;
static DWORD CALLBACK re_stream_in_cb(DWORD_PTR cookie, LPBYTE pbBuff, LONG cb, LONG *pcb)
{
    (void)cookie;
    g_re_si_calls++;
    check_guest_heap(pbBuff, (size_t)(cb > 0 ? cb : 1), 1, "richedit.EM_STREAMIN.pbBuff");
    check_guest_ptr(pcb, sizeof(LONG), 1, "richedit.EM_STREAMIN.pcb");
    if (g_re_si_calls == 1) {
        const char *txt = "alpha beta gamma";
        LONG n = (LONG)strlen(txt);
        if (n > cb) n = cb;
        memcpy(pbBuff, txt, (size_t)n);
        *pcb = n;
    } else {
        *pcb = 0;
    }
    return 0;
}

typedef struct ReMockDataObj {
    void **vtbl;
    LONG refs;
    int getdata_calls;
    int raise_in_getdata;
} ReMockDataObj;

static HRESULT WINAPI re_dobj_qi(ReMockDataObj *o, const GUID *r, void **p) { (void)o; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI re_dobj_ar(ReMockDataObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI re_dobj_rl(ReMockDataObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI re_dobj_getdata(ReMockDataObj *o, FORMATETC *fe, STGMEDIUM *stg)
{
    o->getdata_calls++;
    check_guest_heap(fe, sizeof(FORMATETC), 0, "richedit.ImportDataObject.fe");
    check_guest_ptr(stg, sizeof(STGMEDIUM), 1, "richedit.ImportDataObject.stg");
    memset(stg, 0, sizeof(*stg));
    if (o->raise_in_getdata) RaiseException(EX_RODSAT_UNWIND, 0, 0, NULL);
    return DV_E_FORMATETC;
}
static void *g_re_dobj_vtbl[4] = {
    (void *)re_dobj_qi, (void *)re_dobj_ar, (void *)re_dobj_rl, (void *)re_dobj_getdata
};

static void test_richedit(void)
{
    HMODULE hm = LoadLibraryW(L"msftedit.dll");
    CHECK(hm != NULL, "richedit: LoadLibrary msftedit");
    if (!hm) return;

    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"hello world test", WS_POPUP, 0, 0, 120, 60, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "richedit: CreateWindow RICHEDIT50W");
    if (!hw) return;

    /* 3a. EM_STREAMIN */
    g_re_si_calls = 0;
    EDITSTREAM esi = { 0, 0, re_stream_in_cb };
    SendMessageW(hw, EM_STREAMIN, SF_TEXT, (LPARAM)&esi);
    CHECK(g_re_si_calls >= 1, "richedit: EM_STREAMIN calls=%d", g_re_si_calls);

    /* 3b. EM_STREAMOUT */
    g_re_so_calls = 0;
    EDITSTREAM eso = { 0, 0, re_stream_out_cb };
    SendMessageW(hw, EM_STREAMOUT, SF_TEXT, (LPARAM)&eso);
    CHECK(g_re_so_calls >= 1, "richedit: EM_STREAMOUT calls=%d", g_re_so_calls);

    /* 3c. SIB-H16CB2-20: word_left & word_right EDITWORDBREAKPROC */
    g_re_wb_calls = 0;
    SendMessageW(hw, EM_SETWORDBREAKPROC, 0, (LPARAM)re_wordbreak_cb);
    SendMessageW(hw, EM_FINDWORDBREAK, WB_MOVEWORDLEFT, 8);
    SendMessageW(hw, EM_FINDWORDBREAK, WB_MOVEWORDRIGHT, 2);
    CHECK(g_re_wb_calls == 2, "richedit: wordbreak calls=%d (expected 2)", g_re_wb_calls);

    /* 3d. ole_ImportDataObject GetData staging */
    IUnknown *reole = NULL;
    SendMessageW(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&reole);
    CHECK(reole != NULL, "richedit: EM_GETOLEINTERFACE");
    if (reole) {
        typedef HRESULT (WINAPI *fn_import_do)(void *, void *, WORD, HANDLE);
        fn_import_do imp = (fn_import_do)SLOT(reole, 18);
        ReMockDataObj dobj = { g_re_dobj_vtbl, 1, 0, 0 };
        imp(reole, &dobj, CF_UNICODETEXT, NULL);
        CHECK(dobj.getdata_calls >= 1, "richedit: ImportDataObject GetData calls=%d", dobj.getdata_calls);

        ReMockDataObj dobj_throw = { g_re_dobj_vtbl, 1, 0, 1 };
        g_exc_code = 0;
        g_armed = 1;
        if (setjmp(g_jb) == 0) {
            imp(reole, &dobj_throw, CF_UNICODETEXT, NULL);
        }
        g_armed = 0;
        CHECK(g_exc_code == EX_RODSAT_UNWIND, "richedit: ImportDataObject SEH code=0x%08lx", (unsigned long)g_exc_code);
        IUnknown_Release(reole);
    }

    DestroyWindow(hw);
}

/* ================================================================== 4. src/t2embed.cpp */

static void wr_be16(BYTE *p, uint16_t v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void wr_be32(BYTE *p, uint32_t v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }

static size_t build_min_sfnt(BYTE *buf, uint16_t fsType)
{
    memset(buf, 0, 256);
    wr_be32(buf + 0, 0x00010000u);
    wr_be16(buf + 4, 2);
    memcpy(buf + 12, "OS/2", 4);
    wr_be32(buf + 20, 44);
    wr_be32(buf + 24, 96);
    memcpy(buf + 28, "head", 4);
    wr_be32(buf + 36, 140);
    wr_be32(buf + 40, 54);
    wr_be16(buf + 44 + 8, fsType);
    return 194;
}

typedef struct T2WriteCtx {
    int calls;
    ULONG total;
    const char *label;
} T2WriteCtx;

static ULONG __cdecl t2_write_cb(void *ctx_p, void *buf, ULONG cb)
{
    T2WriteCtx *c = (T2WriteCtx *)ctx_p;
    c->calls++;
    check_guest_heap(buf, cb, 0, c->label);
    c->total += cb;
    return cb;
}

typedef struct T2ReadCtx {
    const BYTE *data;
    ULONG len, pos;
    int calls;
} T2ReadCtx;

static ULONG __cdecl t2_read_cb(void *ctx_p, void *dst, ULONG cb)
{
    T2ReadCtx *c = (T2ReadCtx *)ctx_p;
    c->calls++;
    check_guest_heap(dst, cb, 1, "t2embed.reader.chunk");
    if (c->pos >= c->len) return 0;
    ULONG rem = c->len - c->pos;
    ULONG take = cb < rem ? cb : rem;
    memcpy(dst, c->data + c->pos, take);
    c->pos += take;
    return take;
}

static void test_t2embed(void)
{
    HMODULE ht2 = LoadLibraryW(L"t2embed.dll");
    CHECK(ht2 != NULL, "t2embed: LoadLibrary");
    if (!ht2) return;

    typedef LONG (WINAPI *fn_embed_file_a)(HDC, LPCSTR, USHORT, ULONG, ULONG, ULONG *, ULONG *,
                                           void *, void *, USHORT *, USHORT, USHORT, void *);
    typedef LONG (WINAPI *fn_embed_font)(HDC, ULONG, ULONG, ULONG *, ULONG *,
                                         void *, void *, USHORT *, USHORT, USHORT, void *);
    typedef LONG (WINAPI *fn_get_info)(ULONG, ULONG *, ULONG, ULONG *, void *, void *, void *);

    fn_embed_file_a pEmbedFileA = (fn_embed_file_a)GetProcAddress(ht2, "TTEmbedFontFromFileA");
    fn_embed_font pEmbedFont = (fn_embed_font)GetProcAddress(ht2, "TTEmbedFont");
    fn_get_info pGetInfo = (fn_get_info)GetProcAddress(ht2, "TTGetEmbeddedFontInfo");
    CHECK(pEmbedFileA && pEmbedFont && pGetInfo, "t2embed: exports");
    if (!pEmbedFileA || !pGetInfo) return;

    BYTE sfnt[256];
    size_t sfnt_len = build_min_sfnt(sfnt, 0);

    char tdir[MAX_PATH] = { 0 }, tfile[MAX_PATH] = { 0 };
    GetTempPathA(MAX_PATH, tdir);
    GetTempFileNameA(tdir, "t2r", 0, tfile);
    HANDLE hf = CreateFileA(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "t2embed: create temp sfnt");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, sfnt, (DWORD)sfnt_len, &wr, NULL);
        CloseHandle(hf);

        ULONG priv = 0, st = 0;
        T2WriteCtx wctx = { 0, 0, "t2embed.TTEmbedFontFromFileA.buf" };
        LONG r = pEmbedFileA(NULL, tfile, 0, 0, 0, &priv, &st, (void *)t2_write_cb, &wctx, NULL, 0, 0, NULL);
        CHECK(r == 0 && wctx.calls >= 1 && wctx.total == (ULONG)sfnt_len,
              "t2embed: TTEmbedFontFromFileA r=0x%lx calls=%d total=%lu", (unsigned long)r, wctx.calls, (unsigned long)wctx.total);
        DeleteFileA(tfile);
    }

    /* TTEmbedFont with a TrueType font selected in a memory DC */
    HDC hdc = CreateCompatibleDC(NULL);
    if (hdc) {
        HFONT hfont = CreateFontA(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Arial");
        if (hfont) {
            HGDIOBJ old = SelectObject(hdc, hfont);
            DWORD fsz = GetFontData(hdc, 0, 0, NULL, 0);
            if (fsz != GDI_ERROR && fsz >= 12) {
                ULONG priv = 0, st = 0;
                T2WriteCtx wctx = { 0, 0, "t2embed.TTEmbedFont.buf" };
                LONG r = pEmbedFont(hdc, 0, 0, &priv, &st, (void *)t2_write_cb, &wctx, NULL, 0, 0, NULL);
                CHECK(r == 0 && wctx.calls >= 1 && wctx.total == fsz,
                      "t2embed: TTEmbedFont r=0x%lx calls=%d total=%lu/%lu",
                      (unsigned long)r, wctx.calls, (unsigned long)wctx.total, (unsigned long)fsz);
            }
            SelectObject(hdc, old);
            DeleteObject(hfont);
        }
        DeleteDC(hdc);
    }

    /* TTGetEmbeddedFontInfo reader chunk */
    {
        ULONG priv = 0, st = 0;
        T2ReadCtx rctx = { sfnt, (ULONG)sfnt_len, 0, 0 };
        LONG r = pGetInfo(0, &priv, 0, &st, (void *)t2_read_cb, &rctx, NULL);
        CHECK(r == 0 && rctx.calls >= 1, "t2embed: TTGetEmbeddedFontInfo r=0x%lx calls=%d", (unsigned long)r, rctx.calls);
    }
}

/* ================================================================== 5. src/p123_com_classes.cpp */

static const GUID CLSID_Package_T = { 0xF20DA720, 0xC02F, 0x11CE, { 0x92,0x7B,0x08,0x00,0x09,0x5A,0xE3,0x40 } };

typedef struct PkgMockStream {
    void **vtbl;
    LONG refs;
    int read_calls;
    int raise_in_read;
} PkgMockStream;

static HRESULT WINAPI pkg_stm_qi(PkgMockStream *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pkg_stm_ar(PkgMockStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pkg_stm_rl(PkgMockStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pkg_stm_read(PkgMockStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    s->read_calls++;
    check_guest_heap(pv, cb, 1, "p123.Package.Load.Read.pv");
    check_guest_ptr(pcb, sizeof(ULONG), 1, "p123.Package.Load.Read.pcb");
    if (s->raise_in_read) RaiseException(EX_RODSAT_UNWIND, 0, 0, NULL);
    *pcb = 0;
    return S_FALSE;
}
static HRESULT WINAPI pkg_stm_write(PkgMockStream *s, const void *pv, ULONG cb, ULONG *pw)
{
    (void)s; (void)pv; (void)cb; if (pw) *pw = 0; return E_NOTIMPL;
}
static void *g_pkg_stm_vtbl[5] = {
    (void *)pkg_stm_qi, (void *)pkg_stm_ar, (void *)pkg_stm_rl,
    (void *)pkg_stm_read, (void *)pkg_stm_write
};

typedef struct PkgMockStg {
    void **vtbl;
    LONG refs;
    int open_calls;
    PkgMockStream *stm;
} PkgMockStg;

static HRESULT WINAPI pkg_stg_qi(PkgMockStg *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pkg_stg_ar(PkgMockStg *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pkg_stg_rl(PkgMockStg *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pkg_stg_create(PkgMockStg *s, const WCHAR *n, DWORD m, DWORD r1, DWORD r2, void **pp)
{
    (void)s; (void)n; (void)m; (void)r1; (void)r2; if (pp) *pp = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI pkg_stg_open(PkgMockStg *s, const WCHAR *name, void *r1, DWORD m, DWORD r2, void **pp)
{
    (void)r1; (void)m; (void)r2;
    s->open_calls++;
    check_guest_heap(name, name ? (wcslen(name) + 1) * sizeof(WCHAR) : 2, 0, "p123.Package.Load.OpenStream.kStreamName");
    check_guest_ptr(pp, sizeof(void *), 1, "p123.Package.Load.OpenStream.ppstm");
    if (s->stm) {
        InterlockedIncrement(&s->stm->refs);
        *pp = s->stm;
        return S_OK;
    }
    *pp = NULL;
    return STG_E_FILENOTFOUND;
}
static void *g_pkg_stg_vtbl[5] = {
    (void *)pkg_stg_qi, (void *)pkg_stg_ar, (void *)pkg_stg_rl,
    (void *)pkg_stg_create, (void *)pkg_stg_open
};

static void test_p123(void)
{
    IPersistStorage *ps = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Package_T, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStorage, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "p123: CoCreateInstance Package hr=0x%08lx", (unsigned long)hr);
    if (!ps) return;

    PkgMockStream stm = { g_pkg_stm_vtbl, 1, 0, 0 };
    PkgMockStg stg = { g_pkg_stg_vtbl, 1, 0, &stm };
    hr = IPersistStorage_Load(ps, (IStorage *)&stg);
    CHECK(SUCCEEDED(hr) && stg.open_calls == 1 && stm.read_calls == 1 && stm.refs == 1,
          "p123: Package::Load hr=0x%08lx open=%d rd=%d stm.refs=%ld",
          (unsigned long)hr, stg.open_calls, stm.read_calls, (long)stm.refs);

    /* SEH unwind inside Read must release stm cleanly */
    PkgMockStream stm_throw = { g_pkg_stm_vtbl, 1, 0, 1 };
    PkgMockStg stg_throw = { g_pkg_stg_vtbl, 1, 0, &stm_throw };
    g_exc_code = 0;
    g_armed = 1;
    if (setjmp(g_jb) == 0) {
        IPersistStorage_Load(ps, (IStorage *)&stg_throw);
    }
    g_armed = 0;
    CHECK(g_exc_code == EX_RODSAT_UNWIND && stm_throw.refs == 1,
          "p123: Package::Load SEH code=0x%08lx stm.refs=%ld", (unsigned long)g_exc_code, (long)stm_throw.refs);

    IPersistStorage_Release(ps);
}

/* ================================================================== 6. src/p4_com_classes.cpp */

static const GUID CLSID_SpObjectTokenEnum_T        = { 0x3918D75F, 0x0ACB, 0x41F2, { 0xB7,0x33,0x92,0xAA,0x15,0xBC,0xEC,0xF6 } };
static const GUID IID_ISpObjectTokenEnumBuilder_T  = { 0x06B64F9F, 0x7FDA, 0x11D2, { 0xB4,0xF2,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID CLSID_ADORecordset_T             = { 0x00000535, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID IID__Recordset_T                 = { 0x00000556, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID IID_ADORecordsetConstruction_T   = { 0x00000283, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID IID_IRowsetInfo_T                = { 0x0c733a55, 0x2a1c, 0x11ce, { 0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d } };
static const GUID IID_IRowset_T                    = { 0x0c733a7c, 0x2a1c, 0x11ce, { 0xad,0xe5,0x00,0xaa,0x00,0x44,0x77,0x3d } };

typedef struct SpMockToken {
    void **vtbl;
    LONG refs;
    int openkey_calls;
} SpMockToken;

static HRESULT WINAPI sp_tok_qi(SpMockToken *t, const GUID *r, void **p) { (void)t; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sp_tok_ar(SpMockToken *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI sp_tok_rl(SpMockToken *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI sp_tok_stub(SpMockToken *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI sp_tok_openkey(SpMockToken *t, const WCHAR *sub, void **pp)
{
    t->openkey_calls++;
    check_guest_heap(sub, sub ? (wcslen(sub) + 1) * sizeof(WCHAR) : 2, 0, "p4.SAPI.OpenKey.kAttrs");
    check_guest_ptr(pp, sizeof(void *), 1, "p4.SAPI.OpenKey.pp");
    *pp = NULL;
    return (HRESULT)0x8004503Au; /* SPERR_NOT_FOUND */
}
static void *g_sp_tok_vtbl[25] = {
    (void *)sp_tok_qi, (void *)sp_tok_ar, (void *)sp_tok_rl,
    (void *)sp_tok_stub, (void *)sp_tok_stub, (void *)sp_tok_stub, /* SetData, GetData, SetStringValue */
    (void *)sp_tok_stub, (void *)sp_tok_stub, (void *)sp_tok_stub, /* GetStringValue, SetDWORD, GetDWORD */
    (void *)sp_tok_openkey, /* slot 9: OpenKey */
    (void *)sp_tok_stub, (void *)sp_tok_stub, (void *)sp_tok_stub,
    (void *)sp_tok_stub, (void *)sp_tok_stub, (void *)sp_tok_stub,
    (void *)sp_tok_stub, (void *)sp_tok_stub, (void *)sp_tok_stub,
    (void *)sp_tok_stub, (void *)sp_tok_stub, (void *)sp_tok_stub,
    (void *)sp_tok_stub, (void *)sp_tok_stub, (void *)sp_tok_stub
};

/* ADO mock rowset supporting IRowsetInfo + IRowset */
#if !defined(_WIN64)
#pragma pack(push, 2)
#endif
typedef struct DBPROPIDSET_T {
    DWORD *rgPropertyIDs;
    ULONG cPropertyIDs;
    GUID guidPropertySet;
} DBPROPIDSET_T;
#if !defined(_WIN64)
#pragma pack(pop)
#endif

typedef struct AdoMockRowset {
    void **vtbl;
    LONG refs;
    int getprops_calls;
    int getnext_calls;
    int raise_in_getnext;
} AdoMockRowset;

static void *g_ado_ri_vtbl[6];
static void *g_ado_rs_vtbl[8];

typedef struct AdoRowsetSub {
    void **vtbl;
    AdoMockRowset *owner;
} AdoRowsetSub;
static AdoRowsetSub g_ado_ri_sub;
static AdoRowsetSub g_ado_rs_sub;

static HRESULT WINAPI ado_unk_qi(AdoMockRowset *o, const GUID *riid, void **ppv)
{
    check_guest_ptr(riid, sizeof(GUID), 0, "p4.ADO.QI.riid");
    check_guest_ptr(ppv, sizeof(void *), 1, "p4.ADO.QI.ppv");
    if (IsEqualGUID(riid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *ppv = o; return S_OK; }
    if (IsEqualGUID(riid, &IID_IRowsetInfo_T)) { InterlockedIncrement(&o->refs); *ppv = &g_ado_ri_sub; return S_OK; }
    if (IsEqualGUID(riid, &IID_IRowset_T)) { InterlockedIncrement(&o->refs); *ppv = &g_ado_rs_sub; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ado_unk_ar(AdoMockRowset *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI ado_unk_rl(AdoMockRowset *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static void *g_ado_unk_vtbl[3] = { (void *)ado_unk_qi, (void *)ado_unk_ar, (void *)ado_unk_rl };

static HRESULT WINAPI ado_sub_qi(AdoRowsetSub *s, const GUID *r, void **p) { return ado_unk_qi(s->owner, r, p); }
static ULONG WINAPI ado_sub_ar(AdoRowsetSub *s) { return ado_unk_ar(s->owner); }
static ULONG WINAPI ado_sub_rl(AdoRowsetSub *s) { return ado_unk_rl(s->owner); }
static HRESULT WINAPI ado_ri_getprops(AdoRowsetSub *s, ULONG cSets, const DBPROPIDSET_T *rgSets, ULONG *pcOut, void **prgOut)
{
    s->owner->getprops_calls++;
    check_guest_heap(rgSets, cSets * sizeof(DBPROPIDSET_T), 0, "p4.ADO.GetProperties.idsets");
    if (cSets > 0 && rgSets && rgSets[0].cPropertyIDs > 0)
        check_guest_ptr(rgSets[0].rgPropertyIDs, rgSets[0].cPropertyIDs * sizeof(DWORD), 0, "p4.ADO.GetProperties.kRowsetPropIds");
    if (cSets > 1 && rgSets && rgSets[1].cPropertyIDs > 0)
        check_guest_ptr(rgSets[1].rgPropertyIDs, rgSets[1].cPropertyIDs * sizeof(DWORD), 0, "p4.ADO.GetProperties.kProvPropIds");
    if (pcOut) *pcOut = 0;
    if (prgOut) *prgOut = NULL;
    return S_OK;
}
static HRESULT WINAPI ado_sub_stub(AdoRowsetSub *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ado_rs_getnext(AdoRowsetSub *s, ULONG_PTR ch, intptr_t off, intptr_t rows, ULONG_PTR *obt, ULONG_PTR **hrows)
{
    (void)ch; (void)off; (void)rows; (void)hrows;
    s->owner->getnext_calls++;
    if (s->owner->raise_in_getnext) RaiseException(EX_RODSAT_UNWIND, 0, 0, NULL);
    if (obt) *obt = 0;
    return S_OK;
}

/* Re-entrant SelfPin killer for ADOFieldObj::put_Value -> ADORecordsetObj::field_put_value (SIB-H16CB-18) */
typedef struct KillerUnk {
    void **vtbl;
    LONG refs;
    IUnknown *kill_rs;
    IUnknown *kill_fld;
    int fired;
} KillerUnk;

static HRESULT WINAPI killer_qi(KillerUnk *k, const GUID *r, void **p) { (void)k; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI killer_ar(KillerUnk *k)
{
    if (!k->fired) {
        k->fired = 1;
        if (k->kill_fld) { IUnknown_Release(k->kill_fld); k->kill_fld = NULL; }
        if (k->kill_rs)  { IUnknown_Release(k->kill_rs);  k->kill_rs  = NULL; }
    }
    return (ULONG)InterlockedIncrement(&k->refs);
}
static ULONG WINAPI killer_rl(KillerUnk *k) { return (ULONG)InterlockedDecrement(&k->refs); }
static void *g_killer_vtbl[3] = { (void *)killer_qi, (void *)killer_ar, (void *)killer_rl };

static void test_p4(void)
{
    /* 6a. SIB-H16CB2-17: SpObjectTokenEnumBuilder::Sort -> sp_token_opt_score -> tok->OpenKey(kAttrs) */
    IUnknown *eb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SpObjectTokenEnum_T, NULL, CLSCTX_INPROC_SERVER, &IID_ISpObjectTokenEnumBuilder_T, (void **)&eb);
    CHECK(SUCCEEDED(hr) && eb != NULL, "p4: CoCreateInstance SpObjectTokenEnum hr=0x%08lx", (unsigned long)hr);
    if (eb) {
        typedef HRESULT (WINAPI *fn_set_att)(IUnknown *, const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *fn_add_tok)(IUnknown *, ULONG, void **);
        typedef HRESULT (WINAPI *fn_sort)(IUnknown *, const WCHAR *);
        hr = ((fn_set_att)SLOT(eb, 9))(eb, NULL, L"Gender=Female");
        CHECK(SUCCEEDED(hr), "p4: SetAttribs hr=0x%08lx", (unsigned long)hr);
        SpMockToken tok = { g_sp_tok_vtbl, 1, 0 };
        void *tokp = &tok;
        hr = ((fn_add_tok)SLOT(eb, 10))(eb, 1, &tokp);
        CHECK(SUCCEEDED(hr), "p4: AddTokens hr=0x%08lx", (unsigned long)hr);
        hr = ((fn_sort)SLOT(eb, 13))(eb, NULL);
        CHECK(SUCCEEDED(hr) && tok.openkey_calls == 1,
              "p4: Sort hr=0x%08lx openkey_calls=%d", (unsigned long)hr, tok.openkey_calls);
        IUnknown_Release(eb);
        CHECK(tok.refs == 1, "p4: SpMockToken refs=%ld", (long)tok.refs);
    }

    /* 6b. ADORecordset::put_Rowset -> attach_rowset -> IRowsetInfo::GetProperties(kRowsetPropIds) + MoveNext SEH unwind (SIB-H16CB-23) */
    g_ado_ri_vtbl[0] = (void *)ado_sub_qi;
    g_ado_ri_vtbl[1] = (void *)ado_sub_ar;
    g_ado_ri_vtbl[2] = (void *)ado_sub_rl;
    g_ado_ri_vtbl[3] = (void *)ado_ri_getprops;
    g_ado_ri_vtbl[4] = (void *)ado_sub_stub;
    g_ado_ri_vtbl[5] = (void *)ado_sub_stub;
    g_ado_rs_vtbl[0] = (void *)ado_sub_qi;
    g_ado_rs_vtbl[1] = (void *)ado_sub_ar;
    g_ado_rs_vtbl[2] = (void *)ado_sub_rl;
    g_ado_rs_vtbl[3] = (void *)ado_sub_stub; /* AddRefRows */
    g_ado_rs_vtbl[4] = (void *)ado_sub_stub; /* GetData */
    g_ado_rs_vtbl[5] = (void *)ado_rs_getnext; /* GetNextRows */
    g_ado_rs_vtbl[6] = (void *)ado_sub_stub; /* ReleaseRows */
    g_ado_rs_vtbl[7] = (void *)ado_sub_stub; /* RestartPosition */

    IUnknown *rs = NULL;
    hr = CoCreateInstance(&CLSID_ADORecordset_T, NULL, CLSCTX_INPROC_SERVER, &IID__Recordset_T, (void **)&rs);
    CHECK(SUCCEEDED(hr) && rs != NULL, "p4: CoCreateInstance ADORecordset hr=0x%08lx", (unsigned long)hr);
    if (rs) {
        IUnknown *rc = NULL;
        hr = IUnknown_QueryInterface(rs, &IID_ADORecordsetConstruction_T, (void **)&rc);
        CHECK(SUCCEEDED(hr) && rc != NULL, "p4: QI ADORecordsetConstruction hr=0x%08lx", (unsigned long)hr);
        if (rc) {
            AdoMockRowset mr = { g_ado_unk_vtbl, 1, 0, 0, 0 };
            g_ado_ri_sub.vtbl = g_ado_ri_vtbl; g_ado_ri_sub.owner = &mr;
            g_ado_rs_sub.vtbl = g_ado_rs_vtbl; g_ado_rs_sub.owner = &mr;
            typedef HRESULT (WINAPI *fn_put_rowset)(IUnknown *, IUnknown *);
            hr = ((fn_put_rowset)SLOT(rc, 8))(rc, (IUnknown *)&mr);
            CHECK(SUCCEEDED(hr) && mr.getprops_calls == 1,
                  "p4: put_Rowset hr=0x%08lx getprops=%d", (unsigned long)hr, mr.getprops_calls);

            /* SIB-H16CB-23: MoveNext (slot 36) SEH unwind must NOT leak raw_rowset_ ComBox ref */
            LONG refs_before = mr.refs;
            mr.raise_in_getnext = 1;
            typedef HRESULT (WINAPI *fn_movenext)(IUnknown *);
            g_exc_code = 0;
            g_armed = 1;
            if (setjmp(g_jb) == 0) {
                ((fn_movenext)SLOT(rs, 36))(rs);
            }
            g_armed = 0;
            CHECK(g_exc_code == EX_RODSAT_UNWIND && mr.refs == refs_before,
                  "p4: MoveNext SEH unwind code=0x%08lx refs=%ld (before=%ld)",
                  (unsigned long)g_exc_code, (long)mr.refs, (long)refs_before);

            /* Detach rowset */
            mr.raise_in_getnext = 0;
            ((fn_put_rowset)SLOT(rc, 8))(rc, NULL);
            IUnknown_Release(rc);
            CHECK(mr.refs == 1, "p4: AdoMockRowset final refs=%ld", (long)mr.refs);
        }
        IUnknown_Release(rs);
    }

    /* 6c. SIB-H16CB-18: ADORecordsetObj::field_put_value SelfPin against re-entrant Release during safe_copy_variant_ind */
    rs = NULL;
    hr = CoCreateInstance(&CLSID_ADORecordset_T, NULL, CLSCTX_INPROC_SERVER, &IID__Recordset_T, (void **)&rs);
    if (SUCCEEDED(hr) && rs) {
        typedef HRESULT (WINAPI *fn_get_fields)(IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *fn_flds_append)(IUnknown *, BSTR, LONG, LONG_PTR, LONG, VARIANT);
        typedef HRESULT (WINAPI *fn_flds_item)(IUnknown *, VARIANT, IUnknown **);
        typedef HRESULT (WINAPI *fn_rs_open)(IUnknown *, VARIANT, VARIANT, LONG, LONG, LONG);
        typedef HRESULT (WINAPI *fn_rs_addnew)(IUnknown *, VARIANT, VARIANT);
        typedef HRESULT (WINAPI *fn_fld_putval)(IUnknown *, VARIANT);

        IUnknown *flds = NULL;
        hr = ((fn_get_fields)SLOT(rs, 21))(rs, &flds);
        CHECK(SUCCEEDED(hr) && flds != NULL, "p4: SelfPin get_Fields hr=0x%08lx", (unsigned long)hr);
        if (flds) {
            BSTR cname = SysAllocString(L"c1");
            VARIANT miss; VariantInit(&miss); miss.vt = VT_ERROR; miss.scode = DISP_E_PARAMNOTFOUND;
            hr = ((fn_flds_append)SLOT(flds, 13))(flds, cname, 12 /* adVariant */, 0, 0, miss);
            SysFreeString(cname);
            CHECK(SUCCEEDED(hr), "p4: SelfPin Fields::Append hr=0x%08lx", (unsigned long)hr);
            hr = ((fn_rs_open)SLOT(rs, 40))(rs, miss, miss, 3, 3, 0);
            CHECK(SUCCEEDED(hr), "p4: SelfPin Recordset::Open hr=0x%08lx", (unsigned long)hr);
            hr = ((fn_rs_addnew)SLOT(rs, 30))(rs, miss, miss);
            CHECK(SUCCEEDED(hr), "p4: SelfPin Recordset::AddNew hr=0x%08lx", (unsigned long)hr);

            VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
            IUnknown *fld = NULL;
            hr = ((fn_flds_item)SLOT(flds, 10))(flds, idx, &fld);
            IUnknown_Release(flds);
            CHECK(SUCCEEDED(hr) && fld != NULL, "p4: SelfPin Fields::get_Item hr=0x%08lx", (unsigned long)hr);
            if (fld) {
                KillerUnk ku = { g_killer_vtbl, 1, rs, fld, 0 };
                VARIANT kv; VariantInit(&kv); kv.vt = VT_UNKNOWN; kv.punkVal = (IUnknown *)&ku;
                hr = ((fn_fld_putval)SLOT(fld, 14))(fld, kv);
                CHECK(SUCCEEDED(hr) && ku.fired == 1 && ku.refs == 1,
                      "p4: SelfPin field_put_value hr=0x%08lx fired=%d refs=%ld",
                      (unsigned long)hr, ku.fired, (long)ku.refs);
            } else {
                IUnknown_Release(rs);
            }
        } else {
            IUnknown_Release(rs);
        }
    }
}

/* ================================================================== 7. src/avifil32.cpp */

typedef struct AviMockStream {
    void **vtbl;
    LONG refs;
    int qi_calls;
    int info_calls;
    int readfmt_calls;
    int raise_in_readfmt;
} AviMockStream;

static HRESULT WINAPI avi_stm_qi(AviMockStream *s, const GUID *riid, void **ppv)
{
    s->qi_calls++;
    check_guest_heap(riid, sizeof(GUID), 0, "avifil32.QI.riid");
    check_guest_ptr(ppv, sizeof(void *), 1, "avifil32.QI.ppv");
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI avi_stm_ar(AviMockStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI avi_stm_rl(AviMockStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI avi_stm_create(AviMockStream *s, LPARAM a, LPARAM b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI avi_stm_info(AviMockStream *s, void *psi, LONG lSize)
{
    s->info_calls++;
    check_guest_ptr(psi, (size_t)lSize, 1, "avifil32.Info.psi");
    memset(psi, 0, (size_t)lSize);
    DWORD *dw = (DWORD *)psi;
    dw[0] = 0x73646976u; /* 'vids' */
    dw[5] = 1;  /* dwScale */
    dw[6] = 30; /* dwRate */
    dw[8] = 0;  /* dwLength = 0 */
    return 0;
}
static LONG WINAPI avi_stm_find(AviMockStream *s, LONG p, LONG f) { (void)s; (void)p; (void)f; return -1; }
static HRESULT WINAPI avi_stm_readfmt(AviMockStream *s, LONG pos, void *fmt, LONG *pcb)
{
    (void)pos;
    s->readfmt_calls++;
    check_guest_ptr(pcb, sizeof(LONG), 1, "avifil32.ReadFormat.pcb");
    if (!fmt) {
        *pcb = (LONG)sizeof(BITMAPINFOHEADER);
        return 0;
    }
    check_guest_ptr(fmt, (size_t)*pcb, 1, "avifil32.ReadFormat.fmt");
    if (s->raise_in_readfmt) RaiseException(EX_RODSAT_UNWIND, 0, 0, NULL);
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 4;
    bih.biHeight = 4;
    bih.biPlanes = 1;
    bih.biBitCount = 24;
    memcpy(fmt, &bih, sizeof(bih));
    *pcb = (LONG)sizeof(bih);
    return 0;
}
static HRESULT WINAPI avi_stm_stub(AviMockStream *s) { (void)s; return E_NOTIMPL; }
static void *g_avi_stm_vtbl[14] = {
    (void *)avi_stm_qi, (void *)avi_stm_ar, (void *)avi_stm_rl,
    (void *)avi_stm_create, (void *)avi_stm_info, (void *)avi_stm_find,
    (void *)avi_stm_readfmt, (void *)avi_stm_stub, (void *)avi_stm_stub,
    (void *)avi_stm_stub, (void *)avi_stm_stub, (void *)avi_stm_stub,
    (void *)avi_stm_stub, (void *)avi_stm_stub
};

static void test_avifil32(void)
{
    HMODULE h = LoadLibraryW(L"avifil32.dll");
    CHECK(h != NULL, "avifil32: LoadLibrary");
    if (!h) return;

    typedef void    (WINAPI *fn_init)(void);
    typedef void    (WINAPI *fn_exit)(void);
    typedef HRESULT (WINAPI *fn_begin_str)(void *, LONG, LONG, LONG);
    typedef HRESULT (WINAPI *fn_edit_clone)(void *, void **);
    typedef HRESULT (WINAPI *fn_save_vw)(const WCHAR *, const GUID *, void *, int, void **, void **);

    fn_init pInit = (fn_init)GetProcAddress(h, "AVIFileInit");
    fn_exit pExit = (fn_exit)GetProcAddress(h, "AVIFileExit");
    fn_begin_str pBegin = (fn_begin_str)GetProcAddress(h, "AVIStreamBeginStreaming");
    fn_edit_clone pClone = (fn_edit_clone)GetProcAddress(h, "EditStreamClone");
    fn_save_vw pSaveVW = (fn_save_vw)GetProcAddress(h, "AVISaveVW");
    CHECK(pInit && pExit && pBegin && pClone && pSaveVW, "avifil32: exports");
    if (!pInit || !pBegin || !pClone || !pSaveVW) return;

    pInit();

    /* 7a. AVIStreamBeginStreaming & EditStreamClone QI IID must be guest-committed */
    AviMockStream ms = { g_avi_stm_vtbl, 1, 0, 0, 0, 0 };
    pBegin(&ms, 0, 10, 1000);
    void *cloned = NULL;
    pClone(&ms, &cloned);
    CHECK(ms.qi_calls == 2 && ms.refs == 1, "avifil32: QI calls=%d refs=%ld", ms.qi_calls, (long)ms.refs);

    /* 7b. AVISaveVW guest-heap buffers + SEH unwind in ReadFormat */
    WCHAR tdir[MAX_PATH] = { 0 }, tfile[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"av", 0, tfile);
    void *streams[1] = { &ms };
    HRESULT hr = pSaveVW(tfile, NULL, NULL, 1, streams, NULL);
    CHECK(hr == 0 && ms.info_calls >= 1 && ms.readfmt_calls >= 2 && ms.refs == 1,
          "avifil32: AVISaveVW hr=0x%08lx info=%d fmt=%d refs=%ld",
          (unsigned long)hr, ms.info_calls, ms.readfmt_calls, (long)ms.refs);
    DeleteFileW(tfile);

    /* SEH unwind inside ReadFormat must release src_streams & fmt cleanly */
    ms.raise_in_readfmt = 1;
    GetTempFileNameW(tdir, L"au", 0, tfile);
    g_exc_code = 0;
    g_armed = 1;
    if (setjmp(g_jb) == 0) {
        pSaveVW(tfile, NULL, NULL, 1, streams, NULL);
    }
    g_armed = 0;
    CHECK(g_exc_code == EX_RODSAT_UNWIND && ms.refs == 1,
          "avifil32: AVISaveVW SEH code=0x%08lx refs=%ld", (unsigned long)g_exc_code, (long)ms.refs);
    DeleteFileW(tfile);

    pExit();
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, rodsat_veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_d2d1();
    test_d3dcompiler();
    test_richedit();
    test_t2embed();
    test_p123();
    test_p4();
    test_avifil32();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("test_p128_rodsat_1440: %d checks, %d failed\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_P128_RODSAT_1440 OK\n");
        return 0;
    }
    return 1;
}
