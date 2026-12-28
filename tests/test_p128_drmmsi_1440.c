/*
 * Regression tests for Push-128 sibling fixes across d3drm, dmusic, msi, and mshtml:
 *   1. src/d3drm.cpp:
 *      - SIB-H16CB-1: D3DRMMeshBuilder::I2::{SetTexture, SetMaterial} missing D3drmSelfPin,
 *        plus D3DRMPickedArray::GetPick SelfPin.
 *      - SIB-H16CB-21: D3DRMMeshBuilder::GetFaces / D3DRMFrame::GetVisuals stack vector<ComBox>
 *        SEH unwind leaks across com_addref_safe loops.
 *      - SIB-H16CB2-19: D3DRMMeshBuilder::load_xnode host strdup(tname) passed to guest tex_cb,
 *        and d3drm_qi_safe host .rodata GUID passed to guest QueryInterface.
 *   2. src/dmusic.cpp:
 *      - SIB-H16CB-2: DirectMusicPortObj::{Activate, SetDirectSound} self-pin regression check.
 *      - SIB-H16CB2-19: host .rodata GUID pointers passed to guest QueryInterface in
 *        DirectMusicPerformanceObj::StopEx / PlaySegmentEx.
 *   3. src/msi_product.cpp + src/msi_package.cpp:
 *      - SIB-H16CB2-7: MsiSetExternalUI{W,A,Record} rejecting non-callable NX pointers +
 *        send_ui_raw re-checking tt_code_callable after VirtualProtect(PAGE_READWRITE).
 *      - SIB-H16CB2-17: send_ui_raw W/A staging strings in guest VM (not host STL) and
 *        run_script_ca staging "Session", script code, entry name, and GUIDs in guest VM.
 *   4. src/mshtml_activex.cpp + src/mshtml_events.cpp:
 *      - SIB-H16CB-30: AxEventSink::Invoke unwrapped stack ComBox SEH unwind leak, and
 *        DispatchGuard::unwind_drop unwrapped stack ComBox/EventData SEH unwind leak.
 *      - SIB-H16CB2-17: mshtml_activex host .rodata GUIDs (IID_*_ax, kNull) and host-heap
 *        EXCEPINFO (&fh->local_ei) passed to guest ActiveX COM methods.
 *      - SIB-H16CB-14: tt_mshtml_ev_attach / addEventListener / set_on dangling EventTargetStore
 *        reference when guest AddRef destroys the owning DOM element.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <objsafe.h>
#include <mshtml.h>
#include <msi.h>
#include <msiquery.h>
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
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define EX_P128_UNWIND 0xE0001280u

/* ================================================================== Dual-arch SEH helper */
struct seh_node {
    volatile DWORD code;
    volatile LONG asked;
};

#ifdef __x86_64__
int seh_run(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_run_land[];
__asm__(
    ".text\n.globl seh_run\n.def seh_run; .scl 2; .type 32; .endef\n.seh_proc seh_run\nseh_run:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_run_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_run_land\nseh_run_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_run_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_run_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_run_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_run(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_run_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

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

typedef HRESULT (WINAPI *fn_qi_t)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *fn_ul_t)(void *);

static ULONG com_rel(void *obj)
{
    return ((fn_ul_t)(*(void ***)obj)[2])(obj);
}

/* ================================================================== Generic mock IUnknown */
typedef struct MockUnk {
    void **vtbl;
    LONG addrefs;
    LONG releases;
    void *reent_rel_target;
    ULONG reent_rel_ret;
    int   reent_fired;
    int   throw_on_addref_at;
    int   check_qi_riid;
    int   qi_hits;
    const char *qi_label;
} MockUnk;

static HRESULT WINAPI mu_qi(void *self, const GUID *riid, void **ppv)
{
    MockUnk *m = (MockUnk *)self;
    m->qi_hits++;
    if (m->check_qi_riid)
        check_guest_ptr(riid, sizeof(GUID), 0, m->qi_label ? m->qi_label : "mock QI riid");
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI mu_addref(void *self)
{
    MockUnk *m = (MockUnk *)self;
    if (m->throw_on_addref_at > 0 && m->addrefs + 1 == m->throw_on_addref_at) {
        m->throw_on_addref_at = 0;
        RaiseException(EX_P128_UNWIND, 0, 0, NULL);
    }
    LONG n = InterlockedIncrement(&m->addrefs);
    if (m->reent_rel_target) {
        void *tgt = m->reent_rel_target;
        m->reent_rel_target = NULL;
        m->reent_fired = 1;
        m->reent_rel_ret = com_rel(tgt);
        /* If target was NOT self-pinned (reent_rel_ret == 0), unwind immediately to avoid UAF crash. */
        if (m->reent_rel_ret == 0)
            RaiseException(EX_P128_UNWIND, 0, 0, NULL);
    }
    return (ULONG)n;
}

static ULONG WINAPI mu_release(void *self)
{
    MockUnk *m = (MockUnk *)self;
    return (ULONG)InterlockedIncrement(&m->releases);
}

static void *g_mu_vtbl[3] = { (void *)mu_qi, (void *)mu_addref, (void *)mu_release };

static void mu_init(MockUnk *m)
{
    memset(m, 0, sizeof(*m));
    m->vtbl = g_mu_vtbl;
}

/* ================================================================== 1. D3DRM tests */
struct mb_call_ctx {
    void *obj;
    void *arg;
    int slot;
    HRESULT hr;
};

struct raypick_ctx {
    void *fr;
    void *arr;
    HRESULT hr;
};

static void call_raypick(void *p)
{
    struct raypick_ctx *c = (struct raypick_ctx *)p;
    float ray[6] = { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f };
    typedef HRESULT (WINAPI *fn_rp)(void *, void *, void *, DWORD, void **);
    c->hr = ((fn_rp)(*(void ***)c->fr)[82])(c->fr, NULL, ray, 0, &c->arr);
}

static void call_hr_1p(void *p)
{
    struct mb_call_ctx *c = (struct mb_call_ctx *)p;
    typedef HRESULT (WINAPI *fn_t)(void *, void *);
    c->hr = ((fn_t)(*(void ***)c->obj)[c->slot])(c->obj, c->arg);
}

static int g_tex_cb_hits = 0;
static HRESULT __cdecl p128_tex_cb(char *name, void *arg, IUnknown **tex)
{
    (void)arg;
    g_tex_cb_hits++;
    check_guest_ptr(name, name ? strlen(name) + 1 : 1, 0, "d3drm load_xnode tex_cb tname");
    if (name)
        CHECK(strcmp(name, "p128_tex.bmp") == 0, "d3drm tex_cb name=%s", name);
    if (tex) *tex = NULL;
    return S_OK;
}

static void test_d3drm(void)
{
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hrm != NULL && hdd != NULL, "d3drm: LoadLibrary d3drm/ddraw");
    if (!hrm || !hdd) return;

    typedef HRESULT (WINAPI *fn_rmc)(void **);
    typedef HRESULT (WINAPI *fn_ddc)(GUID *, void **, void *);
    fn_rmc pRMC = (fn_rmc)GetProcAddress(hrm, "Direct3DRMCreate");
    fn_ddc pDDC = (fn_ddc)GetProcAddress(hdd, "DirectDrawCreate");
    CHECK(pRMC != NULL && pDDC != NULL, "d3drm: exports");
    if (!pRMC || !pDDC) return;

    void *rm = NULL;
    CHECK(pRMC(&rm) == S_OK && rm != NULL, "d3drm: Direct3DRMCreate");
    if (!rm) return;

    typedef HRESULT (WINAPI *fn_1out)(void *, void **);
    typedef HRESULT (WINAPI *fn_2p)(void *, void *, void **);

    /* 1a. SIB-H16CB-1: D3DRMMeshBuilder2::SetTexture (slot 27) and SetMaterial (slot 28) SelfPin */
    for (int which = 0; which < 2; which++) {
        void *mb = NULL;
        HRESULT hr = ((fn_1out)(*(void ***)rm)[6])(rm, &mb); /* CreateMeshBuilder */
        CHECK(hr == S_OK && mb != NULL, "d3drm: CreateMeshBuilder[%d] hr=%#lx", which, (unsigned long)hr);
        if (!mb) continue;
        MockUnk m;
        mu_init(&m);
        m.reent_rel_target = mb;
        struct mb_call_ctx ctx = { mb, &m, which == 0 ? 27 : 28, E_FAIL };
        struct seh_node sn = { 0, 0 };
        int caught = seh_run(call_hr_1p, &ctx, &sn);
        CHECK(m.reent_fired == 1, "d3drm MeshBuilder::%s reent fired", which == 0 ? "SetTexture" : "SetMaterial");
        CHECK(caught == 0 && m.reent_rel_ret >= 1,
              "SIB-H16CB-1: D3DRMMeshBuilder::%s missing SelfPin (caught=%d ret=%lu)",
              which == 0 ? "SetTexture" : "SetMaterial", caught, (unsigned long)m.reent_rel_ret);
        CHECK(m.addrefs == m.releases, "d3drm MeshBuilder::%s balanced refs (%ld vs %ld)",
              which == 0 ? "SetTexture" : "SetMaterial", (long)m.addrefs, (long)m.releases);
    }

    /* 1b. SIB-H16CB-21: D3DRMMeshBuilder2::GetFaces (slot 37) stack vector<ComBox> SEH unwind */
    {
        void *mb = NULL;
        if (((fn_1out)(*(void ***)rm)[6])(rm, &mb) == S_OK && mb) {
            MockUnk f1, f2;
            mu_init(&f1);
            mu_init(&f2);
            typedef HRESULT (WINAPI *fn_hr1)(void *, void *);
            CHECK(((fn_hr1)(*(void ***)mb)[22])(mb, &f1) == S_OK, "d3drm AddFace f1");
            CHECK(((fn_hr1)(*(void ***)mb)[22])(mb, &f2) == S_OK, "d3drm AddFace f2");
            f2.throw_on_addref_at = f2.addrefs + 1;
            void *arr = NULL;
            struct mb_call_ctx ctx = { mb, &arr, 37, E_FAIL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(call_hr_1p, &ctx, &sn);
            CHECK(caught == 1 && sn.code == EX_P128_UNWIND, "d3drm GetFaces SEH caught=%d", caught);
            com_rel(mb);
            CHECK(f1.addrefs == f1.releases && f2.addrefs == f2.releases,
                  "SIB-H16CB-21: GetFaces leaked ComBox on SEH (f1=%ld/%ld f2=%ld/%ld)",
                  (long)f1.addrefs, (long)f1.releases, (long)f2.addrefs, (long)f2.releases);
        }
    }

    /* 1c. SIB-H16CB-21: D3DRMFrame2::GetVisuals (slot 32) stack vector<ComBox> SEH unwind */
    {
        void *fr = NULL;
        if (((fn_2p)(*(void ***)rm)[4])(rm, NULL, &fr) == S_OK && fr) {
            MockUnk v1, v2;
            mu_init(&v1);
            mu_init(&v2);
            typedef HRESULT (WINAPI *fn_hr1)(void *, void *);
            CHECK(((fn_hr1)(*(void ***)fr)[18])(fr, &v1) == S_OK, "d3drm AddVisual v1");
            CHECK(((fn_hr1)(*(void ***)fr)[18])(fr, &v2) == S_OK, "d3drm AddVisual v2");
            v2.throw_on_addref_at = v2.addrefs + 1;
            void *arr = NULL;
            struct mb_call_ctx ctx = { fr, &arr, 32, E_FAIL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(call_hr_1p, &ctx, &sn);
            CHECK(caught == 1 && sn.code == EX_P128_UNWIND, "d3drm GetVisuals SEH caught=%d", caught);
            com_rel(fr);
            CHECK(v1.addrefs == v1.releases && v2.addrefs == v2.releases,
                  "SIB-H16CB-21: GetVisuals leaked ComBox on SEH (v1=%ld/%ld v2=%ld/%ld)",
                  (long)v1.addrefs, (long)v1.releases, (long)v2.addrefs, (long)v2.releases);
        }
    }

    /* 1c2. Review R1 #1: D3DRMFrame2::RayPick (slot 82) SelfPin across visual AddRef() */
    {
        void *fr = NULL;
        if (((fn_2p)(*(void ***)rm)[4])(rm, NULL, &fr) == S_OK && fr) {
            MockUnk vis;
            mu_init(&vis);
            typedef HRESULT (WINAPI *fn_hr1)(void *, void *);
            CHECK(((fn_hr1)(*(void ***)fr)[18])(fr, &vis) == S_OK, "d3drm RayPick AddVisual");
            vis.reent_rel_target = fr;
            struct raypick_ctx rctx = { fr, NULL, E_FAIL };
            struct seh_node sn = { 0, 0 };
            int caught = seh_run(call_raypick, &rctx, &sn);
            CHECK(vis.reent_fired == 1, "d3drm RayPick reent fired");
            CHECK(caught == 0 && vis.reent_rel_ret >= 1 && rctx.hr == S_OK && rctx.arr != NULL,
                  "R1 #1: D3DRMFrame2::RayPick missing SelfPin (caught=%d ret=%lu hr=%#lx)",
                  caught, (unsigned long)vis.reent_rel_ret, (unsigned long)rctx.hr);
            if (rctx.arr) com_rel(rctx.arr);
            CHECK(vis.addrefs == vis.releases, "d3drm RayPick balanced vis refs (%ld vs %ld)",
                  (long)vis.addrefs, (long)vis.releases);
        }
    }

    /* 1d. SIB-H16CB2-19: D3DRMMeshBuilder2::Load (slot 11) tex_cb tname guest-heap staging */
    {
        static const char xdata[] =
            "xof 0302txt 0064\r\n"
            "Mesh M {\r\n"
            " 3; 0.0;0.0;0.0;, 1.0;0.0;0.0;, 0.0;1.0;0.0;;\r\n"
            " 1; 3;0,1,2;;\r\n"
            " MeshMaterialList {\r\n"
            "  1; 1; 0;\r\n"
            "  Material {\r\n"
            "   1.0;1.0;1.0;1.0;; 0.0; 0.0;0.0;0.0;; 0.0;0.0;0.0;;\r\n"
            "   TextureFilename { \"p128_tex.bmp\"; }\r\n"
            "  }\r\n"
            " }\r\n"
            "}\r\n";
        struct { void *lpMemory; DWORD dSize; } lm = { (void *)xdata, (DWORD)(sizeof(xdata) - 1) };
        void *mb = NULL;
        if (((fn_1out)(*(void ***)rm)[6])(rm, &mb) == S_OK && mb) {
            typedef HRESULT (WINAPI *fn_load)(void *, void *, void *, DWORD, void *, void *);
            g_tex_cb_hits = 0;
            HRESULT hr = ((fn_load)(*(void ***)mb)[11])(mb, &lm, NULL, 0x002u /* D3DRMLOAD_FROMMEMORY */,
                                                        (void *)p128_tex_cb, NULL);
            CHECK(hr == S_OK && g_tex_cb_hits == 1,
                  "d3drm Load tex_cb hr=%#lx hits=%d", (unsigned long)hr, g_tex_cb_hits);
            com_rel(mb);
        }
    }

    /* 1e. SIB-H16CB2-19: d3drm_qi_safe (D3DRMViewport::GetCamera) .rodata GUID passed to guest QI */
    {
        void *dd = NULL;
        if (pDDC(NULL, &dd, NULL) == S_OK && dd) {
            MockUnk cam, dev;
            mu_init(&cam);
            mu_init(&dev);
            cam.check_qi_riid = 1;
            cam.qi_label = "d3drm d3drm_qi_safe GetCamera riid";
            typedef HRESULT (WINAPI *fn_cvp)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);
            void *vp = NULL;
            HRESULT hr = ((fn_cvp)(*(void ***)rm)[20])(rm, &dev, &cam, 0, 0, 64, 64, &vp);
            CHECK(hr == S_OK && vp != NULL, "d3drm CreateViewport hr=%#lx", (unsigned long)hr);
            if (vp) {
                void *out_cam = NULL;
                /* ID3DRMViewport::GetCamera is slot 25 (ID3DRMObject=11 + 14) */
                typedef HRESULT (WINAPI *fn_getcam)(void *, void **);
                hr = ((fn_getcam)(*(void ***)vp)[25])(vp, &out_cam);
                CHECK(hr == S_OK && cam.qi_hits >= 1,
                      "d3drm Viewport::GetCamera hr=%#lx qi_hits=%d", (unsigned long)hr, cam.qi_hits);
                if (out_cam) com_rel(out_cam);
                com_rel(vp);
            }
            com_rel(dd);
        }
    }

    com_rel(rm);
}

/* ================================================================== 2. DirectMusic tests */
static const GUID kCLSID_DirectMusicLoader      = { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicLoader8      = { 0x19e7c08c, 0x0a44, 0x4e6a, { 0xa1,0x16,0x59,0x5a,0x7c,0xd5,0xde,0x8c } };
static const GUID kCLSID_DirectMusicPerformance = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicPerformance8 = { 0x679c4137, 0xc62e, 0x4147, { 0xb2,0xb4,0x9d,0x56,0x9a,0xcb,0x25,0x4c } };

static void test_dmusic(void)
{
    /* SIB-H16CB2-19 (both arches): DirectMusicLoaderObj::ReleaseObjectByUnknown (slot 13) passes IID_IDirectMusicObject_ to guest QI */
    void *ldr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IDirectMusicLoader8, &ldr);
    CHECK(hr == S_OK && ldr != NULL, "dmusic: CoCreateInstance Loader8 hr=%#lx", (unsigned long)hr);
    if (ldr) {
        MockUnk target;
        mu_init(&target);
        target.check_qi_riid = 1;
        target.qi_label = "dmusic Loader::ReleaseObjectByUnknown QI riid";
        typedef HRESULT (WINAPI *fn_rel_unk)(void *, void *);
        (void)((fn_rel_unk)(*(void ***)ldr)[13])(ldr, &target);
        CHECK(target.qi_hits >= 1, "dmusic Loader::ReleaseObjectByUnknown QI hits=%d", target.qi_hits);
        com_rel(ldr);
    }

    /* On i386 (where dmime.dll exists), also test Performance8::StopEx (slot 46) */
#if !defined(_WIN64)
    void *perf = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IDirectMusicPerformance8, &perf);
    CHECK(hr == S_OK && perf != NULL, "dmusic: CoCreateInstance Performance8 hr=%#lx", (unsigned long)hr);
    if (perf) {
        MockUnk target;
        mu_init(&target);
        target.check_qi_riid = 1;
        target.qi_label = "dmusic StopEx QI riid";
        typedef HRESULT (WINAPI *fn_stopex)(void *, void *, INT64, DWORD);
        (void)((fn_stopex)(*(void ***)perf)[46])(perf, &target, 0, 0);
        CHECK(target.qi_hits >= 2, "dmusic StopEx QI hits=%d (want >=2)", target.qi_hits);
        com_rel(perf);
    }
#endif
}

/* ================================================================== 3. MSI tests */
static int g_msi_ui_w_hits = 0;
static int g_msi_ui_a_hits = 0;
static int g_msi_ui_rec_hits = 0;

static INT WINAPI msi_ui_w_cb(LPVOID ctx, UINT type, LPCWSTR msg)
{
    (void)ctx; (void)type;
    g_msi_ui_w_hits++;
    check_guest_ptr(msg, msg ? (wcslen(msg) + 1) * sizeof(WCHAR) : 2, 0, "msi send_ui_raw W msg");
    return 0;
}

static INT WINAPI msi_ui_a_cb(LPVOID ctx, UINT type, LPCSTR msg)
{
    (void)ctx; (void)type;
    g_msi_ui_a_hits++;
    check_guest_ptr(msg, msg ? strlen(msg) + 1 : 1, 0, "msi send_ui_raw A msg");
    return 0;
}

static INT WINAPI msi_ui_rec_cb(LPVOID ctx, UINT type, MSIHANDLE hrec)
{
    (void)ctx; (void)type; (void)hrec;
    g_msi_ui_rec_hits++;
    return 0;
}

/* Mock IActiveScript + IActiveScriptParse + IActiveScriptParseProcedure2 + IDispatch */
static const GUID kCLSID_VBScript_p128        = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID kIID_IActiveScript_p128     = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
static const GUID kIID_IActiveScriptParse_p128 = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
static const GUID kIID_IActiveScriptParseProc2 = { 0xFE7C4271, 0x210C, 0x448D, { 0x9F,0x54,0x76,0xDA,0xB7,0x04,0x7B,0x28 } };
#else
static const GUID kIID_IActiveScriptParse_p128 = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IActiveScriptParseProc2 = { 0x71EE5B20, 0xFB04, 0x11D1, { 0xB3,0xA8,0x00,0xA0,0xC9,0x11,0xE8,0xB2 } };
#endif

static int g_scr_check_msi = 0;
static int g_scr_qi_hits = 0;
static int g_scr_addnamed_hits = 0;
static int g_scr_parse_hits = 0;
static int g_scr_getids_hits = 0;
static int g_scr_invoke_hits = 0;
static IDispatch *g_scr_proc_ret = NULL;

typedef struct MockScrDisp { void **vtbl; } MockScrDisp;
typedef struct MockScrEngine {
    void **as_vtbl;
    void **asp_vtbl;
    void **aspp_vtbl;
    LONG refs;
} MockScrEngine;

static HRESULT WINAPI msd_qi(void *s, const GUID *r, void **p)
{
    if (g_scr_check_msi) check_guest_ptr(r, sizeof(GUID), 0, "msi script disp QI riid");
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) { *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msd_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI msd_rl(void *s) { (void)s; return 1; }
static HRESULT WINAPI msd_gtic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI msd_gti(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI msd_gids(void *s, const GUID *riid, LPOLESTR *names, UINT cNames, LCID l, DISPID *ids)
{
    (void)s; (void)l;
    g_scr_getids_hits++;
    check_guest_ptr(riid, sizeof(GUID), 0, "msi run_script GetIDsOfNames riid");
    if (cNames >= 1 && names && names[0]) {
        check_guest_ptr(names[0], (wcslen(names[0]) + 1) * sizeof(WCHAR), 0, "msi run_script GetIDsOfNames entry");
        CHECK(wcscmp(names[0], L"RunEntry") == 0, "msi run_script entry=%ls", names[0]);
        /* R1 #3: Clobber guest-writable rgszNames[0] to ensure runtime frees its original allocation. */
        names[0] = (LPOLESTR)(uintptr_t)0xDEAD;
        ids[0] = 42;
        return S_OK;
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI msd_inv(void *s, DISPID id, const GUID *riid, LCID l, WORD w, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)s; (void)id; (void)l; (void)w; (void)dp; (void)ei; (void)ae;
    g_scr_invoke_hits++;
    check_guest_ptr(riid, sizeof(GUID), 0, "msi run_script Invoke riid");
    if (vr) { VariantInit(vr); vr->vt = VT_I4; vr->lVal = 1; }
    return S_OK;
}
static void *g_msd_vtbl[7] = { (void *)msd_qi, (void *)msd_ar, (void *)msd_rl, (void *)msd_gtic, (void *)msd_gti, (void *)msd_gids, (void *)msd_inv };
static MockScrDisp g_msd = { g_msd_vtbl };

static HRESULT WINAPI mse_qi(void *self, const GUID *riid, void **ppv)
{
    MockScrEngine *e = (MockScrEngine *)self;
    g_scr_qi_hits++;
    if (g_scr_check_msi) check_guest_ptr(riid, sizeof(GUID), 0, "msi run_script ActiveScript QI riid");
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IActiveScript_p128)) {
        InterlockedIncrement(&e->refs); *ppv = &e->as_vtbl; return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IActiveScriptParse_p128)) {
        InterlockedIncrement(&e->refs); *ppv = &e->asp_vtbl; return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IActiveScriptParseProc2)) {
        InterlockedIncrement(&e->refs); *ppv = &e->aspp_vtbl; return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mse_ar(void *self) { MockScrEngine *e = (MockScrEngine *)self; return (ULONG)InterlockedIncrement(&e->refs); }
static ULONG WINAPI mse_rl(void *self)
{
    MockScrEngine *e = (MockScrEngine *)self;
    LONG r = InterlockedDecrement(&e->refs);
    if (r == 0) free(e);
    return (ULONG)r;
}
static HRESULT WINAPI mse_setsite(void *s, void *site) { (void)s; (void)site; return S_OK; }
static HRESULT WINAPI mse_getsite(void *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mse_setstate(void *s, DWORD st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI mse_getstate(void *s, DWORD *st) { (void)s; if (st) *st = 2; return S_OK; }
static HRESULT WINAPI mse_close(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mse_addnamed(void *s, LPCOLESTR name, DWORD fl)
{
    (void)s; (void)fl;
    g_scr_addnamed_hits++;
    if (g_scr_check_msi) {
        check_guest_ptr(name, name ? (wcslen(name) + 1) * sizeof(WCHAR) : 2, 0, "msi run_script AddNamedItem Session");
        if (name) CHECK(wcscmp(name, L"Session") == 0, "msi AddNamedItem name=%ls", name);
    }
    return S_OK;
}
static HRESULT WINAPI mse_addtl(void *s, const GUID *a, DWORD b, DWORD c, DWORD d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI mse_getdisp(void *s, LPCOLESTR n, IDispatch **ppd) { (void)s; (void)n; *ppd = (IDispatch *)&g_msd; return S_OK; }
static HRESULT WINAPI mse_dummy(void *s) { (void)s; return S_OK; }

static MockScrEngine *asp_to_e(void *self) { return (MockScrEngine *)((char *)self - offsetof(MockScrEngine, asp_vtbl)); }
static HRESULT WINAPI masp_qi(void *s, const GUID *r, void **p) { return mse_qi(asp_to_e(s), r, p); }
static ULONG WINAPI masp_ar(void *s) { return mse_ar(asp_to_e(s)); }
static ULONG WINAPI masp_rl(void *s) { return mse_rl(asp_to_e(s)); }
static HRESULT WINAPI masp_initnew(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI masp_addscriptlet(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI masp_parsetext(void *s, LPCOLESTR code, LPCOLESTR item, IUnknown *ctx, LPCOLESTR delim,
                                     DWORD_PTR src_ctx, ULONG line, DWORD fl, VARIANT *res, EXCEPINFO *ei)
{
    (void)s; (void)item; (void)ctx; (void)delim; (void)src_ctx; (void)line; (void)fl; (void)res; (void)ei;
    g_scr_parse_hits++;
    check_guest_ptr(code, code ? (wcslen(code) + 1) * sizeof(WCHAR) : 2, 0, "msi run_script ParseScriptText code");
    return S_OK;
}

static MockScrEngine *aspp_to_e(void *self) { return (MockScrEngine *)((char *)self - offsetof(MockScrEngine, aspp_vtbl)); }
static HRESULT WINAPI maspp_qi(void *s, const GUID *r, void **p) { return mse_qi(aspp_to_e(s), r, p); }
static ULONG WINAPI maspp_ar(void *s) { return mse_ar(aspp_to_e(s)); }
static ULONG WINAPI maspp_rl(void *s) { return mse_rl(aspp_to_e(s)); }
static HRESULT WINAPI maspp_parseproc(void *s, LPCOLESTR code, LPCOLESTR formal, LPCOLESTR proc, LPCOLESTR item,
                                      IUnknown *ctx, LPCOLESTR delim, DWORD_PTR src_ctx, ULONG line, DWORD fl, IDispatch **ppd)
{
    (void)s; (void)code; (void)formal; (void)proc; (void)item; (void)ctx; (void)delim; (void)src_ctx; (void)line; (void)fl;
    if (!g_scr_proc_ret || !ppd) return E_FAIL;
    IDispatch_AddRef(g_scr_proc_ret);
    *ppd = g_scr_proc_ret;
    return S_OK;
}

static void *g_mse_as_vtbl[14] = {
    (void *)mse_qi, (void *)mse_ar, (void *)mse_rl,
    (void *)mse_setsite, (void *)mse_getsite, (void *)mse_setstate, (void *)mse_getstate,
    (void *)mse_close, (void *)mse_addnamed, (void *)mse_addtl, (void *)mse_getdisp,
    (void *)mse_dummy, (void *)mse_dummy, (void *)mse_dummy
};
static void *g_mse_asp_vtbl[6] = {
    (void *)masp_qi, (void *)masp_ar, (void *)masp_rl,
    (void *)masp_initnew, (void *)masp_addscriptlet, (void *)masp_parsetext
};
static void *g_mse_aspp_vtbl[4] = {
    (void *)maspp_qi, (void *)maspp_ar, (void *)maspp_rl, (void *)maspp_parseproc
};

typedef struct MockCF { void **vtbl; HRESULT (WINAPI *create)(const GUID *, void **); } MockCF;
static HRESULT WINAPI mcf_qi(void *s, const GUID *r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI mcf_rl(void *s) { (void)s; return 1; }
static HRESULT WINAPI mcf_ci(void *s, IUnknown *outer, const GUID *riid, void **ppv)
{
    MockCF *cf = (MockCF *)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return cf->create(riid, ppv);
}
static HRESULT WINAPI mcf_ls(void *s, BOOL lock) { (void)s; (void)lock; return S_OK; }
static void *g_mcf_vtbl[5] = { (void *)mcf_qi, (void *)mcf_ar, (void *)mcf_rl, (void *)mcf_ci, (void *)mcf_ls };

static HRESULT WINAPI create_mock_scr(const GUID *riid, void **ppv)
{
    MockScrEngine *e = (MockScrEngine *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->as_vtbl = g_mse_as_vtbl;
    e->asp_vtbl = g_mse_asp_vtbl;
    e->aspp_vtbl = g_mse_aspp_vtbl;
    e->refs = 1;
    HRESULT hr = mse_qi(e, riid, ppv);
    mse_rl(e);
    return hr;
}

static void exec_sql(MSIHANDLE hdb, LPCWSTR sql)
{
    MSIHANDLE hv = 0;
    UINT u = MsiDatabaseOpenViewW(hdb, sql, &hv);
    CHECK(u == ERROR_SUCCESS, "msi sql open %u", u);
    if (u == ERROR_SUCCESS) {
        u = MsiViewExecute(hv, 0);
        CHECK(u == ERROR_SUCCESS, "msi sql exec %u", u);
        MsiCloseHandle(hv);
    }
}

static void test_msi(void)
{
    /* 3a. SIB-H16CB2-7: MsiSetExternalUI{W,A,Record} reject NX callbacks + send_ui_raw re-checks callable */
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "msi VirtualAlloc nx");
    if (!nx) return;
    nx[0] = 0xC3; /* ret */

    MsiSetExternalUIW(NULL, 0, NULL);
    MsiSetExternalUIRecord(NULL, 0, NULL, NULL);

    void *prev_r = (void *)(uintptr_t)0xDEAD;
    UINT ur = MsiSetExternalUIRecord((INSTALLUI_HANDLER_RECORD)nx, INSTALLLOGMODE_INFO, NULL, (INSTALLUI_HANDLER_RECORD *)&prev_r);
    CHECK(ur == ERROR_INVALID_PARAMETER, "SIB-H16CB2-7: MsiSetExternalUIRecord accepted NX ptr (ur=%u)", ur);

    /* Register valid W handler, then attempt to overwrite with NX via W and A -> must be rejected & preserve valid handler */
    MsiSetExternalUIW(msi_ui_w_cb, INSTALLLOGMODE_INFO, NULL);
    INSTALLUI_HANDLERW pw = MsiSetExternalUIW((INSTALLUI_HANDLERW)nx, INSTALLLOGMODE_INFO, NULL);
    CHECK(pw == NULL, "SIB-H16CB2-7: MsiSetExternalUIW accepted NX ptr (prev=%p)", (void *)pw);
    INSTALLUI_HANDLERA pa = MsiSetExternalUIA((INSTALLUI_HANDLERA)nx, INSTALLLOGMODE_INFO, NULL);
    CHECK(pa == NULL, "SIB-H16CB2-7: MsiSetExternalUIA accepted NX ptr (prev=%p)", (void *)pa);
    /* Removing valid W handler must still return msi_ui_w_cb */
    pw = MsiSetExternalUIW(NULL, 0, NULL);
    CHECK(pw == msi_ui_w_cb, "SIB-H16CB2-7: NX rejection clobbered valid handler (%p)", (void *)pw);

    /* Defensive re-check in send_ui_raw: register RWX stub, then VirtualProtect to PAGE_READWRITE (NX) */
    MSIHANDLE hpkg = 0;
    CHECK(MsiOpenPackageW(L"", &hpkg) == ERROR_SUCCESS && hpkg != 0, "msi MsiOpenPackageW empty");
    MSIHANDLE hrec = MsiCreateRecord(1);
    MsiRecordSetStringW(hrec, 0, L"p128 msi msg");

    BYTE *stub = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "msi VirtualAlloc stub");
    if (stub && hpkg && hrec) {
#ifdef _WIN64
        /* xor eax, eax; ret */
        stub[0] = 0x31; stub[1] = 0xC0; stub[2] = 0xC3;
#else
        /* xor eax, eax; ret 12 (__stdcall 3 args) */
        stub[0] = 0x31; stub[1] = 0xC0; stub[2] = 0xC2; stub[3] = 0x0C; stub[4] = 0x00;
#endif
        DWORD oldp = 0;
        MsiSetExternalUIW((INSTALLUI_HANDLERW)stub, INSTALLLOGMODE_INFO, NULL);
        MsiSetExternalUIRecord((INSTALLUI_HANDLER_RECORD)stub, INSTALLLOGMODE_INFO, NULL, NULL);
        VirtualProtect(stub, 4096, PAGE_READWRITE, &oldp);
        /* Must NOT fault when send_ui_raw checks tt_code_callable */
        int r = MsiProcessMessage(hpkg, INSTALLMESSAGE_INFO, hrec);
        CHECK(r == 0, "SIB-H16CB2-7: send_ui_raw with now-NX stub returned %d", r);
        MsiSetExternalUIW(NULL, 0, NULL);
        MsiSetExternalUIRecord(NULL, 0, NULL, NULL);
        VirtualFree(stub, 0, MEM_RELEASE);
    }

    /* 3b. SIB-H16CB2-17: send_ui_raw W and A pass guest-VM strings */
    if (hpkg && hrec) {
        g_msi_ui_w_hits = 0;
        g_msi_ui_a_hits = 0;
        g_msi_ui_rec_hits = 0;
        MsiSetExternalUIRecord(msi_ui_rec_cb, INSTALLLOGMODE_INFO, NULL, NULL);
        MsiSetExternalUIW(msi_ui_w_cb, INSTALLLOGMODE_INFO, NULL);
        MsiProcessMessage(hpkg, INSTALLMESSAGE_INFO, hrec);
        CHECK(g_msi_ui_rec_hits == 1 && g_msi_ui_w_hits == 1,
              "msi send_ui_raw W hits rec=%d w=%d", g_msi_ui_rec_hits, g_msi_ui_w_hits);
        MsiSetExternalUIRecord(NULL, 0, NULL, NULL);
        MsiSetExternalUIA(msi_ui_a_cb, INSTALLLOGMODE_INFO, NULL);
        MsiProcessMessage(hpkg, INSTALLMESSAGE_INFO, hrec);
        CHECK(g_msi_ui_a_hits == 1, "msi send_ui_raw A hits=%d", g_msi_ui_a_hits);
        MsiSetExternalUIA(NULL, 0, NULL);
    }
    if (hrec) MsiCloseHandle(hrec);
    if (hpkg) MsiCloseHandle(hpkg);
    VirtualFree(nx, 0, MEM_RELEASE);

    /* 3c. SIB-H16CB2-17: run_script_ca stages "Session", code, entry, and GUIDs in guest VM */
    {
        WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(dbpath, MAX_PATH, L"%sp128_scr_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(dbpath);

        MSIHANDLE hdb = 0;
        UINT u = MsiOpenDatabaseW(dbpath, (LPCWSTR)MSIDBOPEN_CREATE, &hdb);
        CHECK(u == ERROR_SUCCESS && hdb != 0, "msi create script db u=%u", u);
        if (u == ERROR_SUCCESS && hdb) {
            exec_sql(hdb, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
            exec_sql(hdb, L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
            exec_sql(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')");
            exec_sql(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
            exec_sql(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'P128')");
            exec_sql(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
            exec_sql(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
            exec_sql(hdb, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('SCRCODE', 'Function RunEntry()\r\nRunEntry = 1\r\nEnd Function')");
            /* Type 54 = VBScript (6) | Property (48) -> reads code from Property 'SCRCODE', invokes entry 'RunEntry' */
            exec_sql(hdb, L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('P128Scr', 54, 'SCRCODE', 'RunEntry')");
            {
                MSIHANDLE si = 0;
                if (MsiGetSummaryInformationW(hdb, NULL, 4, &si) == ERROR_SUCCESS && si) {
                    MsiSummaryInfoSetPropertyW(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, L"{11111111-2222-3333-4444-555555550128}");
                    MsiSummaryInfoSetPropertyW(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
                    MsiSummaryInfoPersist(si);
                    MsiCloseHandle(si);
                }
            }
            CHECK(MsiDatabaseCommit(hdb) == ERROR_SUCCESS, "msi commit db");
            MsiCloseHandle(hdb);

            MockCF cf = { g_mcf_vtbl, create_mock_scr };
            DWORD reg = 0;
            HRESULT chr = CoRegisterClassObject(&kCLSID_VBScript_p128, (IUnknown *)&cf,
                                                CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
            CHECK(chr == S_OK, "msi CoRegisterClassObject VBScript hr=%#lx", (unsigned long)chr);
            if (SUCCEEDED(chr)) {
                g_scr_check_msi = 1;
                g_scr_qi_hits = g_scr_addnamed_hits = g_scr_parse_hits = g_scr_getids_hits = g_scr_invoke_hits = 0;
                MSIHANDLE hp = 0;
                u = MsiOpenPackageW(dbpath, &hp);
                CHECK(u == ERROR_SUCCESS && hp != 0, "msi MsiOpenPackageW script db u=%u", u);
                if (u == ERROR_SUCCESS && hp) {
                    u = MsiDoActionW(hp, L"P128Scr");
                    CHECK(u == ERROR_SUCCESS, "msi MsiDoActionW P128Scr u=%u", u);
                    CHECK(g_scr_qi_hits >= 1 && g_scr_addnamed_hits == 1 &&
                          g_scr_parse_hits == 1 && g_scr_getids_hits == 1 && g_scr_invoke_hits == 1,
                          "msi script CA hits qi=%d named=%d parse=%d ids=%d inv=%d",
                          g_scr_qi_hits, g_scr_addnamed_hits, g_scr_parse_hits, g_scr_getids_hits, g_scr_invoke_hits);
                    MsiCloseHandle(hp);
                }
                g_scr_check_msi = 0;
                CoRevokeClassObject(reg);
            }
        }
        DeleteFileW(dbpath);
    }
}

/* ================================================================== 4. MSHTML ActiveX & Events tests */
static const GUID kCLSID_HTMLDocument_p128 = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_P128AxCtrl        = { 0x12801280, 0x1440, 0x4A1B, { 0x9C,0x2D,0x11,0x22,0x33,0x44,0x55,0x66 } };
static const GUID kIID_P128AxEvents        = { 0x12801281, 0x1440, 0x4A1B, { 0x9C,0x2D,0x11,0x22,0x33,0x44,0x55,0x66 } };
static const GUID kIID_IHTMLElement2_p128  = { 0x3050F434, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IEventTarget_p128   = { 0x305104B9, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
#define P128_AX_CLSID_STR "12801280-1440-4A1B-9C2D-112233445566"

/* Minimal mock ITypeInfo for coclass -> source dispinterface with method "onping" (memid 1) */
typedef struct MockTI { void **vtbl; int is_src; } MockTI;
static HRESULT WINAPI mti_qi(void *s, const GUID *r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITypeInfo)) { *p = s; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mti_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI mti_rl(void *s) { (void)s; return 1; }
static HRESULT WINAPI mti_getta(void *s, TYPEATTR **pp)
{
    MockTI *t = (MockTI *)s;
    TYPEATTR *ta = (TYPEATTR *)calloc(1, sizeof(*ta));
    if (!ta) return E_OUTOFMEMORY;
    if (!t->is_src) {
        ta->guid = kCLSID_P128AxCtrl;
        ta->cImplTypes = 1;
    } else {
        ta->guid = kIID_P128AxEvents;
        ta->cFuncs = 1;
    }
    *pp = ta;
    return S_OK;
}
static HRESULT WINAPI mti_getfd(void *s, UINT idx, FUNCDESC **pp)
{
    (void)s;
    if (idx != 0) return TYPE_E_ELEMENTNOTFOUND;
    FUNCDESC *fd = (FUNCDESC *)calloc(1, sizeof(*fd));
    if (!fd) return E_OUTOFMEMORY;
    fd->memid = 1;
    *pp = fd;
    return S_OK;
}
static HRESULT WINAPI mti_getnames(void *s, MEMBERID id, BSTR *rg, UINT cMax, UINT *pc)
{
    (void)s;
    if (id == 1 && cMax >= 1) {
        rg[0] = SysAllocString(L"onping");
        *pc = 1;
        return S_OK;
    }
    *pc = 0;
    return S_OK;
}
static HRESULT WINAPI mti_getreftype(void *s, UINT i, HREFTYPE *hr) { (void)s; (void)i; *hr = 1; return S_OK; }
static HRESULT WINAPI mti_getimplfl(void *s, UINT i, INT *fl) { (void)s; (void)i; *fl = IMPLTYPEFLAG_FDEFAULT | IMPLTYPEFLAG_FSOURCE; return S_OK; }
static MockTI g_mti_src;
static HRESULT WINAPI mti_getrefti(void *s, HREFTYPE hr, ITypeInfo **pp) { (void)s; (void)hr; *pp = (ITypeInfo *)&g_mti_src; return S_OK; }
static void WINAPI mti_relta(void *s, TYPEATTR *ta) { (void)s; free(ta); }
static void WINAPI mti_relfd(void *s, FUNCDESC *fd) { (void)s; free(fd); }
static HRESULT WINAPI mti_ni(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mti_vtbl[22] = {
    (void *)mti_qi, (void *)mti_ar, (void *)mti_rl,
    (void *)mti_getta, (void *)mti_ni, (void *)mti_getfd, (void *)mti_ni,
    (void *)mti_getnames, (void *)mti_getreftype, (void *)mti_getimplfl, (void *)mti_ni,
    (void *)mti_ni, (void *)mti_ni, (void *)mti_ni, (void *)mti_getrefti,
    (void *)mti_ni, (void *)mti_ni, (void *)mti_ni, (void *)mti_ni,
    (void *)mti_relta, (void *)mti_relfd, (void *)mti_ni
};
static MockTI g_mti_co  = { g_mti_vtbl, 0 };
static MockTI g_mti_src = { g_mti_vtbl, 1 };

/* Mock ActiveX control implementing IUnknown, IDispatch, IObjectSafety, IProvideClassInfo, IConnectionPointContainer, IConnectionPoint */
static IDispatch *g_captured_ax_sink = NULL;
static int g_ax_qi_hits = 0;
static int g_ax_safety_hits = 0;
static int g_ax_getids_hits = 0;
static int g_ax_inv_hits = 0;

typedef struct MockAxCtrl {
    void **disp_vtbl;
    void **safe_vtbl;
    void **pci_vtbl;
    void **cpc_vtbl;
    void **cp_vtbl;
    LONG refs;
} MockAxCtrl;

static HRESULT WINAPI max_qi(void *self, const GUID *riid, void **ppv)
{
    MockAxCtrl *c = (MockAxCtrl *)self;
    g_ax_qi_hits++;
    check_guest_ptr(riid, sizeof(GUID), 0, "mshtml_activex QI riid");
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&c->refs); *ppv = &c->disp_vtbl; return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IObjectSafety)) {
        InterlockedIncrement(&c->refs); *ppv = &c->safe_vtbl; return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IProvideClassInfo)) {
        InterlockedIncrement(&c->refs); *ppv = &c->pci_vtbl; return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IConnectionPointContainer)) {
        InterlockedIncrement(&c->refs); *ppv = &c->cpc_vtbl; return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI max_ar(void *self) { MockAxCtrl *c = (MockAxCtrl *)self; return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI max_rl(void *self)
{
    MockAxCtrl *c = (MockAxCtrl *)self;
    LONG r = InterlockedDecrement(&c->refs);
    if (r == 0) free(c);
    return (ULONG)r;
}
static HRESULT WINAPI max_gtic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI max_gti(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI max_gids(void *s, const GUID *riid, LPOLESTR *names, UINT cNames, LCID l, DISPID *ids)
{
    (void)s; (void)l;
    g_ax_getids_hits++;
    check_guest_ptr(riid, sizeof(GUID), 0, "mshtml_activex GetIDsOfNames riid");
    if (cNames >= 1 && names && names[0] && _wcsicmp(names[0], L"ping") == 0) {
        ids[0] = 77;
        return S_OK;
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI max_inv(void *s, DISPID id, const GUID *riid, LCID l, WORD w, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    (void)s; (void)l; (void)w; (void)dp; (void)ae;
    g_ax_inv_hits++;
    check_guest_ptr(riid, sizeof(GUID), 0, "mshtml_activex Invoke riid");
    if (ei) check_guest_ptr(ei, sizeof(EXCEPINFO), 1, "mshtml_activex Invoke pExcepInfo");
    if (id == 77 && vr) { VariantInit(vr); vr->vt = VT_I4; vr->lVal = 1234; return S_OK; }
    return DISP_E_MEMBERNOTFOUND;
}

static MockAxCtrl *safe_to_c(void *s) { return (MockAxCtrl *)((char *)s - offsetof(MockAxCtrl, safe_vtbl)); }
static HRESULT WINAPI msafe_qi(void *s, const GUID *r, void **p) { return max_qi(safe_to_c(s), r, p); }
static ULONG WINAPI msafe_ar(void *s) { return max_ar(safe_to_c(s)); }
static ULONG WINAPI msafe_rl(void *s) { return max_rl(safe_to_c(s)); }
static HRESULT WINAPI msafe_get(void *s, const GUID *riid, DWORD *sup, DWORD *ena)
{
    (void)s;
    g_ax_safety_hits++;
    check_guest_ptr(riid, sizeof(GUID), 0, "mshtml_activex GetInterfaceSafetyOptions riid");
    if (sup) *sup = 3;
    if (ena) *ena = 0;
    return S_OK;
}
static HRESULT WINAPI msafe_set(void *s, const GUID *riid, DWORD mask, DWORD ena)
{
    (void)s; (void)mask; (void)ena;
    g_ax_safety_hits++;
    check_guest_ptr(riid, sizeof(GUID), 0, "mshtml_activex SetInterfaceSafetyOptions riid");
    return S_OK;
}

static MockAxCtrl *pci_to_c(void *s) { return (MockAxCtrl *)((char *)s - offsetof(MockAxCtrl, pci_vtbl)); }
static HRESULT WINAPI mpci_qi(void *s, const GUID *r, void **p) { return max_qi(pci_to_c(s), r, p); }
static ULONG WINAPI mpci_ar(void *s) { return max_ar(pci_to_c(s)); }
static ULONG WINAPI mpci_rl(void *s) { return max_rl(pci_to_c(s)); }
static HRESULT WINAPI mpci_getci(void *s, ITypeInfo **pp) { (void)s; *pp = (ITypeInfo *)&g_mti_co; return S_OK; }

static MockAxCtrl *cpc_to_c(void *s) { return (MockAxCtrl *)((char *)s - offsetof(MockAxCtrl, cpc_vtbl)); }
static HRESULT WINAPI mcpc_qi(void *s, const GUID *r, void **p) { return max_qi(cpc_to_c(s), r, p); }
static ULONG WINAPI mcpc_ar(void *s) { return max_ar(cpc_to_c(s)); }
static ULONG WINAPI mcpc_rl(void *s) { return max_rl(cpc_to_c(s)); }
static HRESULT WINAPI mcpc_enum(void *s, void **pp) { (void)s; (void)pp; return E_NOTIMPL; }
static HRESULT WINAPI mcpc_find(void *s, const GUID *riid, void **pp)
{
    MockAxCtrl *c = cpc_to_c(s);
    check_guest_ptr(riid, sizeof(GUID), 0, "mshtml_activex FindConnectionPoint riid");
    if (IsEqualGUID(riid, &kIID_P128AxEvents)) {
        InterlockedIncrement(&c->refs);
        *pp = &c->cp_vtbl;
        return S_OK;
    }
    *pp = NULL;
    return CONNECT_E_NOCONNECTION;
}

static MockAxCtrl *cp_to_c(void *s) { return (MockAxCtrl *)((char *)s - offsetof(MockAxCtrl, cp_vtbl)); }
static HRESULT WINAPI mcp_qi(void *s, const GUID *r, void **p) { return max_qi(cp_to_c(s), r, p); }
static ULONG WINAPI mcp_ar(void *s) { return max_ar(cp_to_c(s)); }
static ULONG WINAPI mcp_rl(void *s) { return max_rl(cp_to_c(s)); }
static HRESULT WINAPI mcp_ni(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mcp_advise(void *s, IUnknown *sink, DWORD *cookie)
{
    (void)s;
    if (g_captured_ax_sink) { IDispatch_Release(g_captured_ax_sink); g_captured_ax_sink = NULL; }
    HRESULT hr = IUnknown_QueryInterface(sink, &IID_IDispatch, (void **)&g_captured_ax_sink);
    if (SUCCEEDED(hr) && cookie) *cookie = 1;
    return hr;
}
static HRESULT WINAPI mcp_unadvise(void *s, DWORD cookie)
{
    (void)s; (void)cookie;
    if (g_captured_ax_sink) { IDispatch_Release(g_captured_ax_sink); g_captured_ax_sink = NULL; }
    return S_OK;
}

static void *g_max_disp_vtbl[7] = { (void *)max_qi, (void *)max_ar, (void *)max_rl, (void *)max_gtic, (void *)max_gti, (void *)max_gids, (void *)max_inv };
static void *g_max_safe_vtbl[5] = { (void *)msafe_qi, (void *)msafe_ar, (void *)msafe_rl, (void *)msafe_get, (void *)msafe_set };
static void *g_max_pci_vtbl[4]  = { (void *)mpci_qi, (void *)mpci_ar, (void *)mpci_rl, (void *)mpci_getci };
static void *g_max_cpc_vtbl[5]  = { (void *)mcpc_qi, (void *)mcpc_ar, (void *)mcpc_rl, (void *)mcpc_enum, (void *)mcpc_find };
static void *g_max_cp_vtbl[8]   = { (void *)mcp_qi, (void *)mcp_ar, (void *)mcp_rl, (void *)mcp_ni, (void *)mcp_ni, (void *)mcp_advise, (void *)mcp_unadvise, (void *)mcp_ni };

static HRESULT WINAPI create_mock_ax(const GUID *riid, void **ppv)
{
    MockAxCtrl *c = (MockAxCtrl *)calloc(1, sizeof(*c));
    if (!c) return E_OUTOFMEMORY;
    c->disp_vtbl = g_max_disp_vtbl;
    c->safe_vtbl = g_max_safe_vtbl;
    c->pci_vtbl = g_max_pci_vtbl;
    c->cpc_vtbl = g_max_cpc_vtbl;
    c->cp_vtbl = g_max_cp_vtbl;
    c->refs = 1;
    HRESULT hr = max_qi(c, riid, ppv);
    max_rl(c);
    return hr;
}

/* Mock IDispatch event handler with ref tracking + optional SEH throw in Invoke / Release / re-entrant AddRef */
static void *g_blj_buf[5];
static int g_blj_armed = 0;

typedef struct MockDispH {
    void **vtbl;
    LONG addrefs;
    LONG releases;
    int  throw_on_invoke;
    int  blj_on_invoke;
    IHTMLElement2 *detach_e2;
    BSTR           detach_ev;
    IDispatch     *detach_disp;
    int  throw_on_release_at;
    int  check_inv_riid;
    int  inv_hits;
    IUnknown *reent_rel_on_addref;
    void *ro_page_on_addref;
} MockDispH;

static HRESULT WINAPI mdh_qi(void *s, const GUID *r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((MockDispH *)s)->addrefs);
        *p = s;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdh_ar(void *s)
{
    MockDispH *m = (MockDispH *)s;
    LONG n = InterlockedIncrement(&m->addrefs);
    if (m->ro_page_on_addref) {
        void *pg = m->ro_page_on_addref;
        m->ro_page_on_addref = NULL;
        DWORD oldp = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &oldp);
    }
    if (m->reent_rel_on_addref) {
        IUnknown *u = m->reent_rel_on_addref;
        m->reent_rel_on_addref = NULL;
        IUnknown_Release(u);
    }
    return (ULONG)n;
}
static ULONG WINAPI mdh_rl(void *s)
{
    MockDispH *m = (MockDispH *)s;
    LONG n = InterlockedIncrement(&m->releases);
    if (m->throw_on_release_at > 0 && n == m->throw_on_release_at) {
        m->throw_on_release_at = 0;
        RaiseException(EX_P128_UNWIND, 0, 0, NULL);
    }
    return (ULONG)n;
}
static HRESULT WINAPI mdh_gtic(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mdh_gti(void *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mdh_gids(void *s, const GUID *r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)ids; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI mdh_inv(void *s, DISPID id, const GUID *riid, LCID l, WORD w, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{
    MockDispH *m = (MockDispH *)s;
    (void)id; (void)l; (void)w; (void)dp; (void)vr; (void)ei; (void)ae;
    m->inv_hits++;
    if (m->check_inv_riid)
        check_guest_ptr(riid, sizeof(GUID), 0, "AxEventSink::Invoke kNull riid");
    if (m->blj_on_invoke && g_blj_armed) {
        m->blj_on_invoke = 0;
        g_blj_armed = 0;
        if (m->detach_e2 && m->detach_disp) {
            IHTMLElement2_detachEvent(m->detach_e2, m->detach_ev, m->detach_disp);
            m->detach_e2 = NULL;
            m->detach_disp = NULL;
        }
        __builtin_longjmp(g_blj_buf, 1);
    }
    if (m->throw_on_invoke) {
        m->throw_on_invoke = 0;
        RaiseException(EX_P128_UNWIND, 0, 0, NULL);
    }
    return S_OK;
}
static void *g_mdh_vtbl[7] = { (void *)mdh_qi, (void *)mdh_ar, (void *)mdh_rl, (void *)mdh_gtic, (void *)mdh_gti, (void *)mdh_gids, (void *)mdh_inv };

static HRESULT load_html_doc(IHTMLDocument2 *doc, const char *html)
{
    IPersistStreamInit *psi = NULL;
    HRESULT hr = IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
    if (FAILED(hr) || !psi) return hr;
    IPersistStreamInit_InitNew(psi);
    size_t n = strlen(html);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, n);
    if (!hg) { IPersistStreamInit_Release(psi); return E_OUTOFMEMORY; }
    void *p = GlobalLock(hg);
    memcpy(p, html, n);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
    if (SUCCEEDED(hr) && stm) {
        hr = IPersistStreamInit_Load(psi, stm);
        IStream_Release(stm);
    }
    IPersistStreamInit_Release(psi);
    return hr;
}

static const GUID kNullGuid = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };

static void call_ax_sink_invoke(void *p)
{
    IDispatch *sink = (IDispatch *)p;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VARIANT res;
    VariantInit(&res);
    IDispatch_Invoke(sink, 1, &kNullGuid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    VariantClear(&res);
}

struct fire_ev_ctx {
    IHTMLElement3 *e3;
    BSTR ev;
};
struct attach_ev_ctx {
    IHTMLElement2 *e2;
    BSTR ev;
    IDispatch *disp;
    VARIANT_BOOL *pf;
    HRESULT hr;
};
static void call_attach_ev(void *p)
{
    struct attach_ev_ctx *c = (struct attach_ev_ctx *)p;
    c->hr = IHTMLElement2_attachEvent(c->e2, c->ev, c->disp, c->pf);
}

static void call_fire_ev(void *p)
{
    struct fire_ev_ctx *c = (struct fire_ev_ctx *)p;
    VARIANT empty;
    VariantInit(&empty);
    VARIANT_BOOL cancel = VARIANT_FALSE;
    IHTMLElement3_fireEvent(c->e3, c->ev, &empty, &cancel);
}

static __attribute__((noinline)) void call_fire_ev_deep(void *p)
{
    volatile char pad[512];
    pad[0] = (char)(uintptr_t)p;
    (void)pad[0];
    call_fire_ev(p);
}

static void test_mshtml(void)
{
    /* 4a. SIB-H16CB-30 + SIB-H16CB2-17: mshtml_activex */
    {
        MockCF cf_ax = { g_mcf_vtbl, create_mock_ax };
        MockCF cf_scr = { g_mcf_vtbl, create_mock_scr };
        DWORD reg_ax = 0, reg_scr = 0;
        HRESULT hr1 = CoRegisterClassObject(&kCLSID_P128AxCtrl, (IUnknown *)&cf_ax, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_ax);
        HRESULT hr2 = CoRegisterClassObject(&kCLSID_VBScript_p128, (IUnknown *)&cf_scr, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_scr);
        CHECK(hr1 == S_OK && hr2 == S_OK, "mshtml CoRegisterClassObject ax=%#lx scr=%#lx", (unsigned long)hr1, (unsigned long)hr2);

        MockDispH ax_handler;
        memset(&ax_handler, 0, sizeof(ax_handler));
        ax_handler.vtbl = g_mdh_vtbl;
        ax_handler.check_inv_riid = 1;
        ax_handler.throw_on_invoke = 1;
        g_scr_proc_ret = (IDispatch *)&ax_handler;
        g_captured_ax_sink = NULL;
        g_ax_qi_hits = g_ax_safety_hits = g_ax_getids_hits = g_ax_inv_hits = 0;

        IHTMLDocument2 *doc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument_p128, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "mshtml CoCreateInstance HTMLDocument2 hr=%#lx", (unsigned long)hr);
        if (doc) {
            static const char html[] =
                "<html><body>"
                "<object id=\"x\" classid=\"clsid:" P128_AX_CLSID_STR "\"></object>"
                "<script for=\"x\" event=\"onping\" language=\"VBScript\">ping</script>"
                "</body></html>";
            hr = load_html_doc(doc, html);
            CHECK(SUCCEEDED(hr), "mshtml load ActiveX html hr=%#lx", (unsigned long)hr);
            CHECK(g_ax_qi_hits >= 5 && g_ax_safety_hits >= 2,
                  "mshtml ActiveX init hits qi=%d safety=%d", g_ax_qi_hits, g_ax_safety_hits);

            /* Exercise forward_get_dispid + forward_invoke (with ei == NULL -> uses FwdHold::local_ei) */
            IHTMLDocument3 *doc3 = NULL;
            if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) && doc3) {
                BSTR bid = SysAllocString(L"x");
                IHTMLElement *el = NULL;
                if (SUCCEEDED(IHTMLDocument3_getElementById(doc3, bid, &el)) && el) {
                    IDispatch *ed = NULL;
                    if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IDispatch, (void **)&ed)) && ed) {
                        LPOLESTR nm = L"ping";
                        DISPID did = -1;
                        HRESULT ghr = IDispatch_GetIDsOfNames(ed, &kNullGuid, &nm, 1, 0, &did);
                        CHECK(SUCCEEDED(ghr) && did != -1, "mshtml ActiveX forward_get_dispid hr=%#lx did=%ld", (unsigned long)ghr, (long)did);
                        if (SUCCEEDED(ghr)) {
                            DISPPARAMS dp = { NULL, NULL, 0, 0 };
                            VARIANT vr;
                            VariantInit(&vr);
                            HRESULT ihr = IDispatch_Invoke(ed, did, &kNullGuid, 0, DISPATCH_METHOD, &dp, &vr, NULL, NULL);
                            CHECK(SUCCEEDED(ihr) && vr.vt == VT_I4 && vr.lVal == 1234,
                                  "mshtml ActiveX forward_invoke hr=%#lx val=%ld", (unsigned long)ihr, (long)vr.lVal);
                            VariantClear(&vr);
                        }
                        IDispatch_Release(ed);
                    }
                    IHTMLElement_Release(el);
                }
                SysFreeString(bid);
                IHTMLDocument3_Release(doc3);
            }
            CHECK(g_ax_getids_hits >= 1 && g_ax_inv_hits >= 1,
                  "mshtml ActiveX dispatch hits ids=%d inv=%d", g_ax_getids_hits, g_ax_inv_hits);

            /* Exercise SIB-H16CB-30: SEH unwind out of AxEventSink::Invoke must NOT leak cb */
            CHECK(g_captured_ax_sink != NULL, "mshtml AxEventSink captured via FindConnectionPoint/Advise");
            if (g_captured_ax_sink) {
                struct seh_node sn = { 0, 0 };
                int caught = seh_run(call_ax_sink_invoke, g_captured_ax_sink, &sn);
                CHECK(caught == 1 && sn.code == EX_P128_UNWIND && ax_handler.inv_hits == 1,
                      "mshtml AxEventSink::Invoke SEH caught=%d hits=%d", caught, ax_handler.inv_hits);
            }
            IHTMLDocument2_Release(doc);
            if (g_captured_ax_sink) { IDispatch_Release(g_captured_ax_sink); g_captured_ax_sink = NULL; }
            CHECK(ax_handler.addrefs > 0 && ax_handler.addrefs == ax_handler.releases,
                  "SIB-H16CB-30: AxEventSink::Invoke leaked ComBox on SEH (addrefs=%ld releases=%ld)",
                  (long)ax_handler.addrefs, (long)ax_handler.releases);
        }
        g_scr_proc_ret = NULL;
        if (reg_scr) CoRevokeClassObject(reg_scr);
        if (reg_ax) CoRevokeClassObject(reg_ax);
    }

    /* 4b. SIB-H16CB-30 (DispatchGuard::unwind_drop) & SIB-H16CB-14 (tt_mshtml_ev_attach dangling store) */
    {
        IHTMLDocument2 *doc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument_p128, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "mshtml events CoCreateInstance hr=%#lx", (unsigned long)hr);
        if (doc) {
            load_html_doc(doc, "<html><body><div id=\"d\">hi</div></body></html>");

            /* Part 1: DispatchGuard::unwind_drop SEH inside delete u (releasing listener #2 throws) ->
             * current_target (div element) refcount must NOT leak! */
            IHTMLDocument3 *doc3 = NULL;
            if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) && doc3) {
                BSTR bd = SysAllocString(L"d");
                IHTMLElement *div = NULL;
                if (SUCCEEDED(IHTMLDocument3_getElementById(doc3, bd, &div)) && div) {
                    IHTMLElement2 *e2 = NULL;
                    IHTMLElement3 *e3 = NULL;
                    IHTMLElement_QueryInterface(div, &kIID_IHTMLElement2_p128, (void **)&e2);
                    IHTMLElement_QueryInterface(div, &IID_IHTMLElement3, (void **)&e3);
                    if (e2 && e3) {
                        MockDispH l1, l2;
                        memset(&l1, 0, sizeof(l1)); l1.vtbl = g_mdh_vtbl; l1.blj_on_invoke = 1;
                        memset(&l2, 0, sizeof(l2)); l2.vtbl = g_mdh_vtbl;
                        BSTR bev = SysAllocString(L"onclick");
                        VARIANT_BOOL ok = VARIANT_FALSE;
                        IHTMLElement2_attachEvent(e2, bev, (IDispatch *)&l1, &ok);
                        IHTMLElement2_attachEvent(e2, bev, (IDispatch *)&l2, &ok);
                        /* Detach l2 from e2 inside l1->Invoke so dguard.st->att_list holds the SOLE
                         * remaining ComBox ref to l2 when unwind_drop deletes u. */
                        l1.detach_e2 = e2;
                        l1.detach_ev = bev;
                        l1.detach_disp = (IDispatch *)&l2;

                        /* Snapshot div refcount before fireEvent. */
                        IHTMLElement_AddRef(div);
                        ULONG refs_before = IHTMLElement_Release(div);

                        /* Step 1: __builtin_longjmp out of l1->Invoke leaves dguard's UnwindUndo pending
                         * without entering RtlUnwindEx. Step 2: next fireEvent runs tt_undo_left() ->
                         * DispatchGuard::unwind_drop() in normal execution inside seh_run, where l2->Release()
                         * raises SEH! Without CallRefs in unwind_drop, stack ComBox ob (div) leaks +1 ref. */
                        struct fire_ev_ctx fctx = { e3, bev };
                        g_blj_armed = 1;
                        if (__builtin_setjmp(g_blj_buf) == 0) {
                            call_fire_ev_deep(&fctx);
                        }
                        g_blj_armed = 0;
                        CHECK(l1.inv_hits == 1, "mshtml unwind_drop blj l1 ran");

                        /* Snapshot div refcount while dguard is pending (holds current_target = div). */
                        IHTMLElement_AddRef(div);
                        ULONG refs_mid = IHTMLElement_Release(div);
                        CHECK(refs_mid > refs_before, "mshtml unwind_drop dguard pending (before=%lu mid=%lu)",
                              (unsigned long)refs_before, (unsigned long)refs_mid);

                        l2.throw_on_release_at = l2.releases + 1;
                        struct seh_node sn = { 0, 0 };
                        int caught = seh_run(call_fire_ev, &fctx, &sn);
                        CHECK(caught == 1 && sn.code == EX_P128_UNWIND,
                              "mshtml unwind_drop nested SEH caught=%d", caught);

                        IHTMLElement_AddRef(div);
                        ULONG refs_after = IHTMLElement_Release(div);
                        CHECK(refs_after == refs_before,
                              "SIB-H16CB-30: DispatchGuard::unwind_drop leaked current_target ref (before=%lu mid=%lu after=%lu)",
                              (unsigned long)refs_before, (unsigned long)refs_mid, (unsigned long)refs_after);

                        IHTMLElement2_detachEvent(e2, bev, (IDispatch *)&l1);
                        SysFreeString(bev);
                    }
                    if (e3) IHTMLElement3_Release(e3);
                    if (e2) IHTMLElement2_Release(e2);
                    IHTMLElement_Release(div);
                }
                SysFreeString(bd);
                IHTMLDocument3_Release(doc3);
            }

            /* Part 2: SIB-H16CB-14: detached element destroyed inside attachEvent's disp->AddRef() */
            {
                BSTR btag = SysAllocString(L"span");
                IHTMLElement *sp = NULL;
                if (SUCCEEDED(IHTMLDocument2_createElement(doc, btag, &sp)) && sp) {
                    IHTMLElement2 *e2 = NULL;
                    if (SUCCEEDED(IHTMLElement_QueryInterface(sp, &kIID_IHTMLElement2_p128, (void **)&e2)) && e2) {
                        /* Drop sp so e2 holds the sole ref (refcount == 1) */
                        IHTMLElement_Release(sp);
                        sp = NULL;
                        MockDispH killer;
                        memset(&killer, 0, sizeof(killer));
                        killer.vtbl = g_mdh_vtbl;
                        killer.reent_rel_on_addref = (IUnknown *)e2;
                        BSTR bev = SysAllocString(L"onclick");
                        VARIANT_BOOL ok = VARIANT_FALSE;
                        HRESULT ahr = IHTMLElement2_attachEvent(e2, bev, (IDispatch *)&killer, &ok);
                        CHECK(SUCCEEDED(ahr) && ok == VARIANT_TRUE,
                              "SIB-H16CB-14: attachEvent after reent element Release hr=%#lx", (unsigned long)ahr);
                        CHECK(killer.addrefs == 1 && killer.releases == 1,
                              "SIB-H16CB-14: killer handler balanced after store drop (%ld vs %ld)",
                              (long)killer.addrefs, (long)killer.releases);
                        SysFreeString(bev);
                    }
                    if (sp) IHTMLElement_Release(sp);
                }
                SysFreeString(btag);
            }

            /* Part 3: Review R1 #2: tt_mshtml_ev_attach error path (tt_poke_copy fails on RO pfResult
             * after AddRef destroys sole element ref, and delete st_pin triggers stored handler Release SEH)
             * must already have released stack ComBox box before delete st_pin! */
            {
                VARIANT_BOOL *ro_pf = (VARIANT_BOOL *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                BSTR btag = SysAllocString(L"span");
                IHTMLElement *sp = NULL;
                if (ro_pf && SUCCEEDED(IHTMLDocument2_createElement(doc, btag, &sp)) && sp) {
                    IHTMLElement2 *e2 = NULL;
                    if (SUCCEEDED(IHTMLElement_QueryInterface(sp, &kIID_IHTMLElement2_p128, (void **)&e2)) && e2) {
                        IHTMLElement_Release(sp);
                        sp = NULL;
                        BSTR bev = SysAllocString(L"onclick");
                        MockDispH existing, killer;
                        memset(&existing, 0, sizeof(existing)); existing.vtbl = g_mdh_vtbl;
                        memset(&killer, 0, sizeof(killer)); killer.vtbl = g_mdh_vtbl;
                        VARIANT_BOOL ok0 = VARIANT_FALSE;
                        CHECK(SUCCEEDED(IHTMLElement2_attachEvent(e2, bev, (IDispatch *)&existing, &ok0)),
                              "R1 #2: attach existing handler");
                        existing.throw_on_release_at = existing.releases + 1;
                        killer.ro_page_on_addref = ro_pf;
                        killer.reent_rel_on_addref = (IUnknown *)e2;
                        struct attach_ev_ctx actx = { e2, bev, (IDispatch *)&killer, ro_pf, S_OK };
                        struct seh_node sn = { 0, 0 };
                        int caught = seh_run(call_attach_ev, &actx, &sn);
                        CHECK(caught == 1 && sn.code == EX_P128_UNWIND,
                              "R1 #2: delete st_pin SEH caught=%d", caught);
                        CHECK(killer.addrefs == 1 && killer.releases == 1,
                              "R1 #2: tt_mshtml_ev_attach leaked stack ComBox across delete st_pin (%ld vs %ld)",
                              (long)killer.addrefs, (long)killer.releases);
                        SysFreeString(bev);
                    }
                    if (sp) IHTMLElement_Release(sp);
                }
                SysFreeString(btag);
                if (ro_pf) VirtualFree(ro_pf, 0, MEM_RELEASE);
            }

            IHTMLDocument2_Release(doc);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_d3drm();
    test_dmusic();
    test_msi();
    test_mshtml();

    CoUninitialize();
    printf("test_p128_drmmsi_1440: checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_P128_DRMMSI_1440 OK\n");
        return 0;
    }
    return 1;
}
