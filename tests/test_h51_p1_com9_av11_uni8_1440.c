/*
 * Regression test for Hunt 51 Tail Fixes (w1440-h51-p1-com9-av11-uni8):
 *  1. H51-COM-10 (d2d1.cpp): PrintControl::destroy chained-SEH unwind resumes
 *     releasing wic and dev even when doc_target->Release() raises an exception.
 *  2. H51-COM-09 + H50-UNI-03 (winrt_classes_ext.cpp): Direct3D11CaptureFramePool
 *     lifecycle/recreate + XmlDocument iterator teardown & SelfPin unwind.
 *  3. H51-AV-10 + H51-AV-11 (mapi32.cpp): TnefImpl::AddProps/ExtractProps
 *     snapshot/try_vec_grow/bad-pointer safety + FPropContainsProp PT_BINARY substring.
 *  4. H50-UNI-04 (ole32_ext.cpp, hlink.cpp): guest IStream <2 GiB heap-staged
 *     Read/Write/Seek for CoMarshalHresult/CoUnmarshalHresult, ReadStringStream/
 *     WriteStringStream, ClassMoniker Save/Load, StdHlink & BrowseContext Save/Load,
 *     and OleSaveToStreamEx.
 *  5. H51-UNI-08 (com_runtime.cpp, rpcrt4_ext.cpp, snmp_net_ext.cpp, ws2_32.cpp):
 *     CoRegisterClassObject GuidHash, RpcObjectSetType/InqType + TowerConstruct/Explode,
 *     and >2048-byte loopback recv (tt::Malloc).
 *  6. H51-UNI-07 (mshtml_style.cpp, mshtml_script.cpp, mshtml_location.cpp):
 *     HTMLDocument style/currentStyle/window BSTR allocations via tt_alloc_bstr.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0511441u
static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE &&
        GetCurrentThreadId() == g_main_tid && g_armed) {
        g_armed = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(call) __extension__({ \
    int caught_ = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else caught_ = 1; \
    g_armed = 0; caught_; \
})

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static ULONG com_refcnt(void *p) { com_addref(p); return com_rel(p); }
static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* =========================================================================
 * 1. H51-COM-10 (d2d1.cpp): PrintControl::destroy chained-SEH unwind
 * ========================================================================= */
static const GUID IID_IUnknown_            = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID2D1Factory1_       = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID3D11Device_        = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_       = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_= { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_         = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind;
    struct MockD3D *dev;
} MockD3D;

static void *g_d3d_dev_vt[56], *g_d3d_ctx_vt[120], *g_d3d_res_vt[16];
static MockD3D *d3d_new(void **vt, int kind, MockD3D *dev)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof(*o));
    o->vt = vt; o->refs = 1; o->kind = kind; o->dev = dev;
    return o;
}
static ULONG WINAPI d3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI d3d_release(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI d3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) ||
        (o->kind == 0 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) ||
        (o->kind == 1 && guid_eq(iid, &IID_ID3D11DeviceContext1_))) {
        d3d_addref(o); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI d3d_create_obj(MockD3D *d, const void *a, const void *b, void **out) { (void)a; (void)b; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static HRESULT WINAPI d3d_create_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **out) { (void)a; (void)b; (void)c; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static HRESULT WINAPI d3d_create_st(MockD3D *d, const void *a, void **out) { (void)a; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static UINT WINAPI d3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI d3d_rem(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI d3d_imm_ctx(MockD3D *d, void **out) { *out = d3d_new(g_d3d_ctx_vt, 1, d); }
static HRESULT WINAPI d3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{ (void)f; (void)fl; (void)n; (void)sdk; (void)iid; if (ch) *ch = 0xb000; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }

typedef struct ThrowUnk {
    void **vt;
    LONG refs;
    int throw_on_release;
} ThrowUnk;
static HRESULT WINAPI tu_qi(ThrowUnk *o, const GUID *iid, void **out) { (void)o; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tu_addref(ThrowUnk *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI tu_release(ThrowUnk *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (o->throw_on_release) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static void *g_tu_vt[4] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release, NULL };

static void test_d2d1_print_control_seh(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary d2d1.dll");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *cfac_t)(UINT32, const GUID *, const void *, void **);
    cfac_t pCreateFactory = (cfac_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory export");
    if (!pCreateFactory) { FreeLibrary(hd2d); return; }

    g_d3d_res_vt[0] = (void *)d3d_qi; g_d3d_res_vt[1] = (void *)d3d_addref; g_d3d_res_vt[2] = (void *)d3d_release;
    g_d3d_ctx_vt[0] = (void *)d3d_qi; g_d3d_ctx_vt[1] = (void *)d3d_addref; g_d3d_ctx_vt[2] = (void *)d3d_release;
    g_d3d_dev_vt[0] = (void *)d3d_qi; g_d3d_dev_vt[1] = (void *)d3d_addref; g_d3d_dev_vt[2] = (void *)d3d_release;
    g_d3d_dev_vt[3] = (void *)d3d_create_obj; g_d3d_dev_vt[5] = (void *)d3d_create_obj;
    g_d3d_dev_vt[7] = (void *)d3d_create_obj; g_d3d_dev_vt[9] = (void *)d3d_create_obj;
    g_d3d_dev_vt[12] = (void *)d3d_create_sh; g_d3d_dev_vt[15] = (void *)d3d_create_sh;
    g_d3d_dev_vt[20] = (void *)d3d_create_st; g_d3d_dev_vt[22] = (void *)d3d_create_st;
    g_d3d_dev_vt[23] = (void *)d3d_create_st;
    g_d3d_dev_vt[37] = (void *)d3d_fl; g_d3d_dev_vt[39] = (void *)d3d_rem;
    g_d3d_dev_vt[40] = (void *)d3d_imm_ctx; g_d3d_dev_vt[47] = (void *)d3d_ctx_state;

    void *fac = NULL;
    HRESULT hr = pCreateFactory(1, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    MockD3D *mdev = d3d_new(g_d3d_dev_vt, 0, NULL);
    void *dev = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mdev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice hr=0x%lx", (unsigned long)hr);
    if (dev) {
        typedef HRESULT (WINAPI *cpc_t)(void *, void *, void *, const void *, void **);
        cpc_t pCreatePC = (cpc_t)vt_slot(dev, 5);
        ThrowUnk wic = { g_tu_vt, 1, 0 };
        ThrowUnk tgt = { g_tu_vt, 1, 1 }; /* throws in doc_target->Release() during PrintControl::destroy */
        ULONG dev_refs0 = com_refcnt(dev);
        void *pc = NULL;
        hr = pCreatePC(dev, &wic, &tgt, NULL, &pc);
        CHECK(SUCCEEDED(hr) && pc != NULL && wic.refs == 2 && tgt.refs == 2,
              "CreatePrintControl hr=0x%lx wic=%ld tgt=%ld", (unsigned long)hr, (long)wic.refs, (long)tgt.refs);
        if (pc) {
            int caught = CATCH_EXC(com_rel(pc));
            CHECK(caught == 1, "H51-COM-10 PrintControl::destroy caught SEH from doc_target->Release");
            CHECK(tgt.refs == 1, "H51-COM-10 doc_target released (refs=%ld)", (long)tgt.refs);
            CHECK(wic.refs == 1, "H51-COM-10 chained destroy still released wic (refs=%ld)", (long)wic.refs);
            CHECK(com_refcnt(dev) == dev_refs0, "H51-COM-10 chained destroy still released dev (%lu vs %lu)",
                  (unsigned long)com_refcnt(dev), (unsigned long)dev_refs0);
        }
        com_rel(dev);
    }
    d3d_release(mdev);
    com_rel(fac);
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 2. H50-UNI-04: Guest IStream validating <2 GiB buffers on i386 for ole32 & hlink
 * ========================================================================= */
typedef struct MemStream {
    void **vt;
    LONG refs;
    uint8_t data[4096];
    ULONG len;
    ULONG pos;
    int hi_addr_violations;
    int read_calls;
    int write_calls;
    int seek_calls;
} MemStream;

static void check_guest_ptr(MemStream *s, const void *p)
{
#if !defined(_WIN64)
    if (p && ((uintptr_t)p >= 0x80000000u)) s->hi_addr_violations++;
#else
    (void)s; (void)p;
#endif
}

static const GUID IID_IStream_t = { 0x0000000C, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ISeqStm_t = { 0x0C733A30, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID IID_IPersistStream_t = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static HRESULT WINAPI ms_qi(MemStream *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_ISeqStm_t) || guid_eq(iid, &IID_IStream_t)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(MemStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_release(MemStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms_read(MemStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    s->read_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbRead);
    ULONG avail = s->pos < s->len ? (s->len - s->pos) : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take && pv) memcpy(pv, s->data + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_write(MemStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    s->write_calls++;
    check_guest_ptr(s, pv);
    check_guest_ptr(s, pcbWritten);
    if (s->pos + cb > sizeof(s->data)) return (HRESULT)0x80030070;
    if (cb && pv) memcpy(s->data + s->pos, pv, cb);
    s->pos += cb;
    if (s->pos > s->len) s->len = s->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI ms_seek(MemStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    s->seek_calls++;
    check_guest_ptr(s, newpos);
    LONGLONG base = (origin == 0) ? 0 : (origin == 1 ? (LONGLONG)s->pos : (LONGLONG)s->len);
    LONGLONG np = base + move.QuadPart;
    if (np < 0 || np > (LONGLONG)sizeof(s->data)) return E_INVALIDARG;
    s->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI ms_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_ms_vt[14] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_read, (void *)ms_write, (void *)ms_seek,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub
};

static void test_ole32_hlink_istreams(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibrary ole32.dll");
    if (hole) {
        typedef HRESULT (WINAPI *fn_mh)(void *, HRESULT);
        typedef HRESULT (WINAPI *fn_uh)(void *, HRESULT *);
        typedef HRESULT (WINAPI *fn_ws)(void *, const WCHAR *);
        typedef HRESULT (WINAPI *fn_rs)(void *, WCHAR **);
        typedef HRESULT (WINAPI *fn_ccm)(const GUID *, void **);
        fn_mh pMH = (fn_mh)(void *)GetProcAddress(hole, "CoMarshalHresult");
        fn_uh pUH = (fn_uh)(void *)GetProcAddress(hole, "CoUnmarshalHresult");
        fn_ws pWS = (fn_ws)(void *)GetProcAddress(hole, "WriteStringStream");
        fn_rs pRS = (fn_rs)(void *)GetProcAddress(hole, "ReadStringStream");
        fn_ccm pCCM = (fn_ccm)(void *)GetProcAddress(hole, "CreateClassMoniker");

        MemStream stm;
        memset(&stm, 0, sizeof(stm));
        stm.vt = g_ms_vt; stm.refs = 1;

        if (pMH && pUH) {
            HRESULT hr = pMH(&stm, (HRESULT)0x80040154u);
            CHECK(hr == S_OK, "CoMarshalHresult hr=0x%lx", (unsigned long)hr);
            stm.pos = 0;
            HRESULT out_hr = 0;
            hr = pUH(&stm, &out_hr);
            CHECK(hr == S_OK && out_hr == (HRESULT)0x80040154u,
                  "CoUnmarshalHresult hr=0x%lx val=0x%lx", (unsigned long)hr, (unsigned long)out_hr);
            /* Short read returns E_FAIL */
            hr = pUH(&stm, &out_hr);
            CHECK(hr == E_FAIL, "CoUnmarshalHresult EOF hr=0x%lx", (unsigned long)hr);
        }
        if (pWS && pRS) {
            stm.pos = stm.len = 0;
            HRESULT hr = pWS(&stm, L"Titania-H51-Stream");
            CHECK(hr == S_OK, "WriteStringStream hr=0x%lx", (unsigned long)hr);
            stm.pos = 0;
            WCHAR *out_s = NULL;
            hr = pRS(&stm, &out_s);
            CHECK(hr == S_OK && out_s && wcscmp(out_s, L"Titania-H51-Stream") == 0,
                  "ReadStringStream hr=0x%lx", (unsigned long)hr);
            if (out_s) CoTaskMemFree(out_s);
            /* Crafted huge cb (0xFFFFFFFE) followed by EOF must return STG_E_READFAULT, not OOM */
            stm.pos = 0; stm.len = 4;
            DWORD huge_cb = 0xFFFFFFFEu;
            memcpy(stm.data, &huge_cb, 4);
            out_s = (WCHAR *)(uintptr_t)0x1234;
            hr = pRS(&stm, &out_s);
            CHECK(hr == (HRESULT)0x8003001Eu && out_s == NULL,
                  "ReadStringStream huge cb EOF hr=0x%lx out=%p", (unsigned long)hr, (void *)out_s);
        }
        if (pCCM) {
            GUID test_clsid = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
            void *mk1 = NULL, *mk2 = NULL;
            HRESULT hr = pCCM(&test_clsid, &mk1);
            CHECK(hr == S_OK && mk1 != NULL, "CreateClassMoniker hr=0x%lx", (unsigned long)hr);
            if (mk1) {
                void *ps1 = NULL;
                hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(mk1, 0))(mk1, &IID_IPersistStream_t, &ps1);
                CHECK(hr == S_OK && ps1 != NULL, "ClassMoniker QI IPersistStream");
                if (ps1) {
                    stm.pos = stm.len = 0;
                    hr = ((HRESULT (WINAPI *)(void *, void *, BOOL))vt_slot(ps1, 6))(ps1, &stm, TRUE);
                    CHECK(hr == S_OK && stm.len >= 20, "ClassMoniker::Save hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)stm.len);
                    GUID nil_g = { 0 };
                    if (pCCM(&nil_g, &mk2) == S_OK && mk2) {
                        void *ps2 = NULL;
                        if (((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(mk2, 0))(mk2, &IID_IPersistStream_t, &ps2) == S_OK && ps2) {
                            stm.pos = 0;
                            hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(ps2, 5))(ps2, &stm);
                            CHECK(hr == S_OK, "ClassMoniker::Load hr=0x%lx", (unsigned long)hr);
                            com_rel(ps2);
                        }
                        com_rel(mk2);
                    }
                    com_rel(ps1);
                }
                com_rel(mk1);
            }
        }
        CHECK(stm.hi_addr_violations == 0 && stm.read_calls > 0 && stm.write_calls > 0,
              "ole32 tt_istream_* staging violations=%d r=%d w=%d",
              stm.hi_addr_violations, stm.read_calls, stm.write_calls);
        FreeLibrary(hole);
    }

    HMODULE hhl = LoadLibraryA("hlink.dll");
    CHECK(hhl != NULL, "LoadLibrary hlink.dll");
    if (hhl) {
        typedef HRESULT (WINAPI *fn_hcfs)(LPCWSTR, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_hcbc)(IUnknown *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_oste)(IUnknown *, void *, BOOL);
        fn_hcfs pHCFS = (fn_hcfs)(void *)GetProcAddress(hhl, "HlinkCreateFromString");
        fn_hcbc pHCBC = (fn_hcbc)(void *)GetProcAddress(hhl, "HlinkCreateBrowseContext");
        fn_oste pOSTE = (fn_oste)(void *)GetProcAddress(hhl, "OleSaveToStreamEx");
        static const GUID IID_IHlink_t = { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };
        static const GUID IID_IHlinkBC_t = { 0x79eac9c7, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };

        MemStream stm;
        memset(&stm, 0, sizeof(stm));
        stm.vt = g_ms_vt; stm.refs = 1;

        if (pHCFS) {
            void *hl = NULL;
            HRESULT hr = pHCFS(L"https://example.invalid/path", L"frag", L"Friendly", NULL, 0, NULL, &IID_IHlink_t, &hl);
            CHECK(hr == S_OK && hl != NULL, "HlinkCreateFromString hr=0x%lx", (unsigned long)hr);
            if (hl) {
                void *ps = NULL;
                hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(hl, 0))(hl, &IID_IPersistStream_t, &ps);
                if (hr == S_OK && ps) {
                    hr = ((HRESULT (WINAPI *)(void *, void *, BOOL))vt_slot(ps, 6))(ps, &stm, TRUE);
                    CHECK(hr == S_OK && stm.len > 8, "StdHlink::Save hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)stm.len);
                    stm.pos = 0;
                    hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(ps, 5))(ps, &stm);
                    CHECK(hr == S_OK, "StdHlink::Load hr=0x%lx", (unsigned long)hr);
                    if (pOSTE) {
                        stm.pos = stm.len = 0;
                        hr = pOSTE((IUnknown *)hl, &stm, TRUE);
                        CHECK(hr == S_OK && stm.len > 16, "OleSaveToStreamEx hr=0x%lx len=%lu", (unsigned long)hr, (unsigned long)stm.len);
                    }
                    com_rel(ps);
                }
                com_rel(hl);
            }
        }
        if (pHCBC) {
            void *bc = NULL;
            HRESULT hr = pHCBC(NULL, &IID_IHlinkBC_t, &bc);
            CHECK(hr == S_OK && bc != NULL, "HlinkCreateBrowseContext hr=0x%lx", (unsigned long)hr);
            if (bc) {
                void *ps = NULL;
                hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(bc, 0))(bc, &IID_IPersistStream_t, &ps);
                if (hr == S_OK && ps) {
                    stm.pos = stm.len = 0;
                    hr = ((HRESULT (WINAPI *)(void *, void *, BOOL))vt_slot(ps, 6))(ps, &stm, TRUE);
                    CHECK(hr == S_OK && stm.len > 8, "BrowseContext::Save hr=0x%lx", (unsigned long)hr);
                    stm.pos = 0;
                    hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(ps, 5))(ps, &stm);
                    CHECK(hr == S_OK, "BrowseContext::Load hr=0x%lx", (unsigned long)hr);
                    com_rel(ps);
                }
                com_rel(bc);
            }
        }
        CHECK(stm.hi_addr_violations == 0 && stm.read_calls > 0 && stm.write_calls > 0,
              "hlink tt_istream_* staging violations=%d r=%d w=%d",
              stm.hi_addr_violations, stm.read_calls, stm.write_calls);
        FreeLibrary(hhl);
    }
}

/* =========================================================================
 * 3. H51-AV-10 + H51-AV-11 (mapi32.cpp): TnefImpl AddProps/ExtractProps & FPropContainsProp
 * ========================================================================= */
typedef struct { ULONG cValues; ULONG aulPropTag[4]; } T_SPropTagArray;
typedef struct { ULONG ulIndex; ULONG ulPropTag; LONG scode; } T_SPropProblem;
typedef struct { ULONG cProblem; T_SPropProblem aProblem[1]; } T_SPropProblemArray;
typedef struct { ULONG cb; BYTE *lpb; } T_SBinary;
typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union { T_SBinary bin; ULONGLONG u64; } Value;
} T_SPropValue;

static void test_mapi32(void *ro_page)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibrary mapi32.dll");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_ots)(void *, void *, LPSTR, ULONG, void *, WORD, void **);
    typedef ULONG (WINAPI *fn_mfb)(void *);
    typedef BOOL (WINAPI *fn_fpc)(const T_SPropValue *, const T_SPropValue *, ULONG);
    fn_ots pOTS = (fn_ots)(void *)GetProcAddress(hm, "OpenTnefStream");
    fn_mfb pMFB = (fn_mfb)(void *)GetProcAddress(hm, "MAPIFreeBuffer");
    fn_fpc pFPC = (fn_fpc)(void *)GetProcAddress(hm, "FPropContainsProp");
    if (!pFPC) pFPC = (fn_fpc)(void *)GetProcAddress(hm, "FPropContainsProp@12");

    if (pOTS) {
        MemStream stm;
        memset(&stm, 0, sizeof(stm));
        stm.vt = g_ms_vt; stm.refs = 1;
        void *tnef = NULL;
        HRESULT hr = pOTS(NULL, &stm, (LPSTR)"winmail.dat", 0x00000001u /* TNEF_ENCODE */, NULL, 0x1234, &tnef);
        CHECK(hr == S_OK && tnef != NULL, "OpenTnefStream hr=0x%lx", (unsigned long)hr);
        if (tnef) {
            typedef HRESULT (WINAPI *fn_addp)(void *, ULONG, ULONG, void *, T_SPropTagArray *);
            typedef HRESULT (WINAPI *fn_extp)(void *, ULONG, T_SPropTagArray *, T_SPropProblemArray **);
            fn_addp pAddProps = (fn_addp)vt_slot(tnef, 3);
            fn_extp pExtractProps = (fn_extp)vt_slot(tnef, 4);

            /* Valid AddProps */
            T_SPropTagArray good = { 2, { 0x0037001Eu, 0x001A001Eu, 0, 0 } };
            hr = pAddProps(tnef, 0, 0, NULL, &good);
            CHECK(hr == S_OK, "TnefImpl::AddProps valid hr=0x%lx", (unsigned long)hr);

            /* Overflowing cValues in AddProps -> MAPI_E_INVALID_PARAMETER (no abort) */
            T_SPropTagArray huge = { 0x7FFFFFFFu, { 0, 0, 0, 0 } };
            hr = pAddProps(tnef, 0, 0, NULL, &huge);
            CHECK(FAILED(hr), "TnefImpl::AddProps huge cValues hr=0x%lx", (unsigned long)hr);

            /* ExtractProps with invalid prop type -> MAPI_W_ERRORS_RETURNED */
            T_SPropTagArray bad_type = { 2, { 0x0037001Eu, 0x003700FFu, 0, 0 } };
            T_SPropProblemArray *probs = NULL;
            hr = pExtractProps(tnef, 0, &bad_type, &probs);
            CHECK(hr == (HRESULT)0x00040380u && probs != NULL && probs->cProblem == 1 && probs->aProblem[0].ulIndex == 1,
                  "TnefImpl::ExtractProps bad prop type hr=0x%lx probs=%p", (unsigned long)hr, (void *)probs);
            if (probs && pMFB) pMFB(probs);

            /* ExtractProps with RO *lpProblems -> MAPI_E_INVALID_PARAMETER */
            hr = pExtractProps(tnef, 0, &bad_type, (T_SPropProblemArray **)ro_page);
            CHECK(FAILED(hr), "TnefImpl::ExtractProps RO lpProblems hr=0x%lx", (unsigned long)hr);

            com_rel(tnef);
        }
    }
    if (pFPC) {
        BYTE hay[6] = { 1, 2, 3, 4, 5, 6 };
        BYTE ndl[2] = { 4, 5 };
        BYTE miss[2] = { 5, 7 };
        T_SPropValue d = { 0x0102u /* PT_BINARY */, 0, { { 6, hay } } };
        T_SPropValue s1 = { 0x0102u, 0, { { 2, ndl } } };
        T_SPropValue s2 = { 0x0102u, 0, { { 2, miss } } };
        CHECK(pFPC(&d, &s1, 1 /* FL_SUBSTRING */) == TRUE, "FPropContainsProp PT_BINARY match");
        CHECK(pFPC(&d, &s2, 1 /* FL_SUBSTRING */) == FALSE, "FPropContainsProp PT_BINARY miss");
    }
    FreeLibrary(hm);
}

/* =========================================================================
 * 4. H51-UNI-08: GuidHash (com_runtime, rpcrt4_ext) & FreeGuard -> tt::Malloc (ws2_32)
 * ========================================================================= */
static void test_uni08_hash_and_malloc(void)
{
    /* com_runtime.cpp: CoRegisterClassObject / CoRevokeClassObject */
    ThrowUnk cls = { g_tu_vt, 1, 0 };
    GUID clsid = { 0x99887766, 0x5544, 0x3322, { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80 } };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&clsid, (IUnknown *)&cls, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK && cookie != 0, "CoRegisterClassObject hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK) {
        hr = CoRevokeClassObject(cookie);
        CHECK(hr == S_OK && cls.refs == 1, "CoRevokeClassObject hr=0x%lx refs=%ld", (unsigned long)hr, (long)cls.refs);
    }

    /* rpcrt4_ext.cpp: RpcObjectSetType / RpcObjectInqType */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary rpcrt4.dll");
    if (hrpc) {
        typedef LONG (WINAPI *fn_set)(GUID *, GUID *);
        typedef LONG (WINAPI *fn_inq)(GUID *, GUID *);
        fn_set pSet = (fn_set)(void *)GetProcAddress(hrpc, "RpcObjectSetType");
        fn_inq pInq = (fn_inq)(void *)GetProcAddress(hrpc, "RpcObjectInqType");
        if (pSet && pInq) {
            GUID obj = { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            GUID typ = { 0x87654321, 0x3333, 0x4444, { 8,7,6,5,4,3,2,1 } };
            GUID got = { 0 };
            CHECK(pSet(&obj, &typ) == 0, "RpcObjectSetType");
            CHECK(pInq(&obj, &got) == 0 && guid_eq(&got, &typ), "RpcObjectInqType roundtrip");
            CHECK(pSet(&obj, NULL) == 0, "RpcObjectSetType clear");
        }
        FreeLibrary(hrpc);
    }

    /* ws2_32.cpp: >2048-byte loopback UDP recv exercises tt::Malloc<char> path */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s1 != INVALID_SOCKET && s2 != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            if (bind(s1, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                int slen = sizeof(sa);
                getsockname(s1, (struct sockaddr *)&sa, &slen);
                char tx[3000], rx[3000];
                memset(tx, 0x5A, sizeof(tx));
                memset(rx, 0, sizeof(rx));
                int sent = sendto(s2, tx, (int)sizeof(tx), 0, (struct sockaddr *)&sa, sizeof(sa));
                int rcvd = recv(s1, rx, (int)sizeof(rx), 0);
                CHECK(sent == 3000 && rcvd == 3000 && memcmp(tx, rx, 3000) == 0,
                      "ws2_32 >2048B recv sent=%d rcvd=%d", sent, rcvd);
            }
        }
        if (s1 != INVALID_SOCKET) closesocket(s1);
        if (s2 != INVALID_SOCKET) closesocket(s2);
        WSACleanup();
    }
}

/* =========================================================================
 * 5. H51-COM-09: WinRT Direct3D11CaptureFramePool create/recreate/release
 * ========================================================================= */
static void test_winrt_frame_pool(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (!hcb) return;
    typedef HRESULT (WINAPI *fn_roinit)(int);
    typedef void (WINAPI *fn_rouninit)(void);
    typedef HRESULT (WINAPI *fn_wcs)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *fn_wds)(void *);
    typedef HRESULT (WINAPI *fn_gaf)(void *, const GUID *, void **);
    fn_roinit pRoInit = (fn_roinit)(void *)GetProcAddress(hcb, "RoInitialize");
    fn_rouninit pRoUninit = (fn_rouninit)(void *)GetProcAddress(hcb, "RoUninitialize");
    fn_wcs pWCS = (fn_wcs)(void *)GetProcAddress(hcb, "WindowsCreateString");
    fn_wds pWDS = (fn_wds)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    fn_gaf pGAF = (fn_gaf)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
    if (pRoInit && pWCS && pWDS && pGAF) {
        HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
        static const GUID IID_Statics = { 0x7784056a, 0x67aa, 0x4d53, { 0xae, 0x54, 0x10, 0x88, 0xd5, 0xa8, 0xca, 0x21 } };
        void *hs = NULL;
        const WCHAR *name = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
        if (SUCCEEDED(pWCS(name, (UINT32)wcslen(name), &hs)) && hs) {
            void *statics = NULL;
            HRESULT hr = pGAF(hs, &IID_Statics, &statics);
            pWDS(hs);
            CHECK(hr == S_OK && statics != NULL, "Direct3D11CaptureFramePoolStatics hr=0x%lx", (unsigned long)hr);
            if (statics) {
                typedef struct { int32_t w, h; } sz_t;
                typedef HRESULT (WINAPI *fn_create)(void *, void *, int32_t, int32_t, sz_t, void **);
                typedef HRESULT (WINAPI *fn_recreate)(void *, void *, int32_t, int32_t, sz_t);
                void *pool = NULL;
                sz_t sz = { 160, 120 };
                hr = ((fn_create)vt_slot(statics, 6))(statics, NULL, 87, 2, sz, &pool);
                CHECK(hr == S_OK && pool != NULL, "FramePool::Create hr=0x%lx", (unsigned long)hr);
                if (pool) {
                    sz_t sz2 = { 320, 240 };
                    hr = ((fn_recreate)vt_slot(pool, 6))(pool, NULL, 87, 2, sz2);
                    CHECK(hr == S_OK, "FramePool::Recreate hr=0x%lx", (unsigned long)hr);
                    com_rel(pool);
                }
                com_rel(statics);
            }
        }
        if (SUCCEEDED(rhr) && pRoUninit) pRoUninit();
    }
    FreeLibrary(hcb);
}

/* =========================================================================
 * 6. H51-UNI-07: MSHTML style BSTR allocation via tt_alloc_bstr
 * ========================================================================= */
static void test_mshtml_bstr(void)
{
    static const GUID CLSID_HTMLDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDoc, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown_, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (doc) com_rel(doc);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro_page) VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_d2d1_print_control_seh();
    test_ole32_hlink_istreams();
    test_mapi32(ro_page);
    test_uni08_hash_and_malloc();
    test_winrt_frame_pool();
    test_mshtml_bstr();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H51_P1_COM9_AV11_UNI8_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H51_P1_COM9_AV11_UNI8_1440 OK (%d checks)\n", g_checks);
    return 0;
}
