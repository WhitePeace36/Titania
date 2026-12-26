/*
 * Regression test for Hunt-15 P6C Satellites Worker A (16 findings):
 *   H15P-1  (misc.cpp): i386 SetThreadContext self-context via GuestScratch
 *   H15P-2  (hlink.cpp): guest COM vtable probes, AppCall, CallRefs SEH safety
 *   H15P-3  (misc.cpp): ContextCallback probes/NX/STA->MTA OleTls & CoUninitialize,
 *           CoDecrementMTAUsage probe & atomic CAS, CoRegister* probes/order, CoGetObject
 *   H15P-5  (mf_video_classes.cpp): H264EncoderMFT::ProcessOutput max_len bounds,
 *           S_OK+NULL Unlock(), SEH UnwindUndo
 *   H15P-6  (mfformat.cpp): EvrVideoMixer::ProcessOutput S_OK+NULL Unlock() & SEH UnwindUndo
 *   H15P-7  (mf_dxva_ifaces.cpp): SampleOutputStream::BeginWriteSample SEH Unlock+Release
 *   H15P-8  (mf_ext.cpp): MFAppendCollection / MFCombineSamples SEH UnwindUndo
 *   SIB-H15P6-23 (mf_ext.cpp): TwoDOnOneDBuffer::lock_base S_OK+NULL Unlock()
 *   H15P-9  (mfformat.cpp): MFCreateAudioMediaType / MFInitMediaTypeFrom* probes & AppCall
 *   H15P-11 (dialog.cpp): def_dlg_proc dlg_ref SEH unwind & call_dlgproc NX guard
 *   H15P-12 (menu.cpp): GetMenuInfo / GetMenuStringW/A / GetMenuItemInfoW probe & MenuRef safety
 *   H15P-13 (p3_com_sat.cpp): xolehlp / actxprxy / mtxdm pointer probes
 *   H15P-16 (menu.cpp): AppendMenu / InsertMenu / ModifyMenu MF_POPUP invalid HMENU fails
 *   H15P-23 (p3_com_sat.cpp): RoPropertySet::GetView / Split SEH unwind COM ref cleanup
 *   H15P-25 (listview.cpp): LVM_INSERTMARKHITTEST 64-bit distance on tall i386 listviews
 *   H15P-26 (mf_ext.cpp, ntdll_sysadmin_syscalls.cpp): FILE_FLAG_OVERLAPPED handle I/O
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static const char *volatile g_step = "init";
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d (%s): ", __FILE__, __LINE__, g_step); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH __try/__except helper ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int h15pa_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char h15pa_seh_land[];
__asm__(
    ".text\n.globl h15pa_seh_call\n.def h15pa_seh_call; .scl 2; .type 32; .endef\n.seh_proc h15pa_seh_call\nh15pa_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h15pa_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h15pa_seh_land\nh15pa_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h15pa_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, h15pa_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h15pa_seh_frame {
    struct h15pa_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h15pa_seh_handler(
    EXCEPTION_RECORD *r, struct h15pa_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h15pa_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct h15pa_seh_frame f;
    f.prev = (struct h15pa_seh_frame *)__readfsdword(0);
    f.handler = (void *)h15pa_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_nx_page;
static void *g_ro_page;
static void *g_bad_ptr = (void *)(uintptr_t)0x1000;

static HRESULT WINAPI stub_qi_e(void *s, const GUID *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI stub_ar_1(void *s) { (void)s; return 1; }
static ULONG WINAPI stub_rel_1(void *s) { (void)s; return 1; }

/* ---- GUIDs ---- */
static const GUID MY_IID_IContextCallback        = { 0x000001da, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_IID_IInitializeSpy          = { 0x00000034, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID MY_IID_ITransactionDispenser   = { 0x3a6ad9e1, 0x23b9, 0x11cf, { 0xad,0x60,0x00,0xaa,0x00,0xa7,0x4c,0xcd } };
static const GUID MY_CLSID_CMSH264EncoderMFT     = { 0x6ca50344, 0x051a, 0x4ded, { 0x97,0x79,0xa4,0x33,0x05,0x16,0x5e,0x35 } };
static const GUID MY_IID_IMFTransform            = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const GUID MY_IID_IMFMediaBuffer          = { 0x045fa593, 0x8799, 0x42b8, { 0xbc,0x8d,0x89,0x68,0xc6,0x45,0x35,0x07 } };
static const GUID MY_IID_IMFSample               = { 0xc40a00f2, 0xb93a, 0x4d80, { 0xae,0x8c,0x5a,0x1c,0x63,0x4f,0x58,0xe4 } };
static const GUID MY_IID_IMFGetService           = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const GUID MY_IID_IMFSampleOutputStream   = { 0x8feed468, 0x6f7e, 0x440d, { 0x86,0x9a,0x49,0xbd,0xd2,0x83,0xad,0x0d } };
static const GUID MY_IID_IDirect3DDevice9        = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92,0xbd,0xa4,0x3b,0x0d,0x82,0xb9,0xeb } };
static const GUID MY_IID_IDirect3DDeviceManager9 = { 0xa0cade0f, 0x06d5, 0x4cf4, { 0xa1,0xc7,0xf3,0xcd,0xd7,0x25,0xaa,0x75 } };
static const GUID MY_IID_IDirect3DSurface9       = { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b } };
static const GUID MY_MF_MT_MAJOR_TYPE            = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID MY_MF_MT_SUBTYPE               = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID MY_MF_MT_FRAME_SIZE            = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d } };
static const GUID MY_MF_MT_ALL_SAMPLES_INDEP     = { 0xc9173739, 0x5e56, 0x461c, { 0xb7,0x13,0x46,0xfb,0x99,0x5c,0xb9,0x5f } };
static const GUID MY_MFMediaType_Video           = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID MY_MFVideoFormat_NV12          = { 0x3231564e, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID MY_MFVideoFormat_H264          = { 0x34363248, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID MY_MFVideoFormat_RGB32         = { 0x00000016, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID MY_IID_IMap_HSTRING_Object     = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a,0x2c,0x3b,0x95,0x39,0x50,0x6a,0xca } };
static const GUID MY_IID_IHlink                  = { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID MY_IID_IMFMediaSource          = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66 } };
static const GUID MY_MF_TRANSCODE_CONTAINERTYPE  = { 0x150ff23f, 0x4abc, 0x478b, { 0xac,0x4f,0xe1,0x91,0x6f,0xba,0x1c,0xca } };
static const GUID MY_MFTranscodeContainerType_ASF= { 0x430f6f6e, 0xb6bf, 0x4fc1, { 0xa0,0xbd,0x9e,0xe4,0x6e,0xee,0x2a,0xfb } };

/* ============================================================================
 * 1. H15P-1: SetThreadContext self-context sanity (i386 per-thread buf + PIC)
 * ============================================================================ */
static void test_h15p1_self_context(void)
{
    g_step = "H15P-1";
    for (int i = 0; i < 4; i++) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FLOATING_POINT;
        CHECK(GetThreadContext(GetCurrentThread(), &ctx), "GetThreadContext(FP) iter=%d failed err=%lu", i, GetLastError());
        CHECK(SetThreadContext(GetCurrentThread(), &ctx), "SetThreadContext(FP) iter=%d failed err=%lu", i, GetLastError());
    }
}

/* ============================================================================
 * 2. H15P-3: ole32 ContextCallback / CoDecrementMTAUsage / CoRegister* / CoGetObject
 * ============================================================================ */
typedef struct {
    void **vtbl;
} RawCom;

typedef HRESULT (WINAPI *pfn_ContextCallback)(void *self, HRESULT (WINAPI *cb)(void *), void *param, const GUID *iid, int iMethod, IUnknown *punk);

static DWORD read_ole_tls_flags(void)
{
    void *ole_tls = NULL;
#ifdef __x86_64__
    __asm__ volatile("movq %%gs:0x1758, %0" : "=r"(ole_tls));
#else
    __asm__ volatile("movl %%fs:0xf80, %0" : "=r"(ole_tls));
#endif
    if (!ole_tls) return 0;
    DWORD flags = 0;
    memcpy(&flags, (const char *)ole_tls + 2 * sizeof(void *) + 4, sizeof(flags));
    return flags;
}

static DWORD g_cb_ole_flags;
static HRESULT WINAPI sta_to_mta_cb_uninit(void *param)
{
    g_cb_ole_flags = read_ole_tls_flags();
    if (param) CoUninitialize();
    return S_OK;
}

static void *g_mta_ctx_unk;
static DWORD WINAPI mta_ctx_thread(void *ev)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoGetObjectContext(&MY_IID_IContextCallback, &g_mta_ctx_unk);
    SetEvent((HANDLE)ev);
    Sleep(200);
    CoUninitialize();
    return 0;
}

struct mta_race_arg {
    HANDLE go;
    void *cookie;
    HRESULT hr;
};
typedef HRESULT (WINAPI *pfn_CoIncrementMTAUsage)(void **);
typedef HRESULT (WINAPI *pfn_CoDecrementMTAUsage)(void *);
static pfn_CoDecrementMTAUsage g_dec_mta;

static DWORD WINAPI mta_dec_worker(void *p)
{
    struct mta_race_arg *a = (struct mta_race_arg *)p;
    WaitForSingleObject(a->go, 2000);
    a->hr = g_dec_mta(a->cookie);
    return 0;
}

static void test_h15p3_ole32(void)
{
    g_step = "H15P-3";
    HMODULE hole = GetModuleHandleA("ole32.dll");
    pfn_CoIncrementMTAUsage pInc = (pfn_CoIncrementMTAUsage)GetProcAddress(hole, "CoIncrementMTAUsage");
    pfn_CoDecrementMTAUsage pDec = (pfn_CoDecrementMTAUsage)GetProcAddress(hole, "CoDecrementMTAUsage");
    typedef HRESULT (WINAPI *pfn_CoRegSpy)(IUnknown *, ULARGE_INTEGER *);
    typedef HRESULT (WINAPI *pfn_CoRegMF)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pfn_CoGetApt)(int *, int *);
    pfn_CoRegSpy pRegSpy = (pfn_CoRegSpy)GetProcAddress(hole, "CoRegisterInitializeSpy");
    pfn_CoRegMF pRegMF = (pfn_CoRegMF)GetProcAddress(hole, "CoRegisterMessageFilter");
    pfn_CoGetApt pGetApt = (pfn_CoGetApt)GetProcAddress(hole, "CoGetApartmentType");
    g_dec_mta = pDec;

    /* 3a: CoDecrementMTAUsage bad pointer probe */
    HRESULT hr = pDec(g_bad_ptr);
    CHECK(hr == E_INVALIDARG, "CoDecrementMTAUsage(bad) got 0x%08lx", (unsigned long)hr);

    /* 3b: CoDecrementMTAUsage concurrent double-decrement CAS */
    void *keep_alive = NULL;
    CHECK(pInc(&keep_alive) == S_OK, "CoIncrementMTAUsage keep_alive failed");
    for (int iter = 0; iter < 8; iter++) {
        void *c = NULL;
        CHECK(pInc(&c) == S_OK && c != NULL, "CoIncrementMTAUsage iter=%d failed", iter);
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        struct mta_race_arg a1 = { go, c, E_FAIL }, a2 = { go, c, E_FAIL };
        HANDLE t1 = CreateThread(NULL, 0, mta_dec_worker, &a1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, mta_dec_worker, &a2, 0, NULL);
        SetEvent(go);
        WaitForSingleObject(t1, 2000);
        WaitForSingleObject(t2, 2000);
        CloseHandle(t1); CloseHandle(t2); CloseHandle(go);
        int ok_cnt = (a1.hr == S_OK) + (a2.hr == S_OK);
        int bad_cnt = (a1.hr == E_INVALIDARG) + (a2.hr == E_INVALIDARG);
        CHECK(ok_cnt == 1 && bad_cnt == 1, "mta race iter=%d hr1=0x%08lx hr2=0x%08lx",
              iter, (unsigned long)a1.hr, (unsigned long)a2.hr);
    }
    CHECK(pDec(keep_alive) == S_OK, "CoDecrementMTAUsage keep_alive failed");

    /* 3c: ContextCallback bad iid, NX cb, STA->MTA OleTls & CoUninitialize */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_mta_ctx_unk = NULL;
    HANDLE mt = CreateThread(NULL, 0, mta_ctx_thread, ev, 0, NULL);
    WaitForSingleObject(ev, 2000);
    CloseHandle(ev);
    CHECK(g_mta_ctx_unk != NULL, "failed to obtain MTA IContextCallback");

    if (g_mta_ctx_unk) {
        RawCom *cc = (RawCom *)g_mta_ctx_unk;
        pfn_ContextCallback fn_cc = (pfn_ContextCallback)cc->vtbl[3];

        /* Bad iid pointer -> E_INVALIDARG (no SIGSEGV) */
        hr = fn_cc(cc, sta_to_mta_cb_uninit, NULL, (const GUID *)g_bad_ptr, 0, NULL);
        CHECK(hr == E_INVALIDARG, "ContextCallback(bad iid) got 0x%08lx", (unsigned long)hr);

        /* Non-executable callback -> RPC_E_SERVERFAULT (no NX SIGSEGV) */
        hr = fn_cc(cc, (HRESULT (WINAPI *)(void *))g_nx_page, NULL, NULL, 0, NULL);
        CHECK(hr == (HRESULT)0x80010105, "ContextCallback(NX cb) got 0x%08lx", (unsigned long)hr);

        /* STA -> MTA: check OleTls flags inside callback + CoUninitialize inside callback */
        DWORD before_flags = read_ole_tls_flags();
        CHECK((before_flags & 0x80u) != 0, "outer STA flags missing 0x80: 0x%lx", (unsigned long)before_flags);
        g_cb_ole_flags = 0;
        hr = fn_cc(cc, sta_to_mta_cb_uninit, (void *)1, NULL, 0, NULL);
        CHECK(hr == S_OK, "STA->MTA ContextCallback failed: 0x%08lx", (unsigned long)hr);
        CHECK((g_cb_ole_flags & 0x100u) != 0 && (g_cb_ole_flags & 0x80u) == 0,
              "inside STA->MTA callback OleTls flags wrong: 0x%lx", (unsigned long)g_cb_ole_flags);
        DWORD after_flags = read_ole_tls_flags();
        CHECK((after_flags & 0x80u) != 0 && (after_flags & 0x100u) == 0,
              "after STA->MTA CoUninitialize callback outer STA flags corrupted: 0x%lx", (unsigned long)after_flags);
        int apt = -1, qual = -1;
        CHECK(pGetApt(&apt, &qual) == S_OK && (apt == 0 || apt == 3),
              "outer STA apartment broken after callback: apt=%d", apt);

        ((IUnknown *)g_mta_ctx_unk)->lpVtbl->Release((IUnknown *)g_mta_ctx_unk);
    }
    WaitForSingleObject(mt, 2000);
    CloseHandle(mt);

    /* 3d: CoRegisterInitializeSpy & CoRegisterMessageFilter NX vtable & RO output probes */
    void *nx_vtbl[8];
    for (int i = 0; i < 8; i++) nx_vtbl[i] = g_nx_page;
    RawCom nx_obj = { nx_vtbl };
    ULARGE_INTEGER cookie = { 0 };
    hr = pRegSpy((IUnknown *)&nx_obj, &cookie);
    CHECK(hr == E_INVALIDARG, "CoRegisterInitializeSpy(NX) got 0x%08lx", (unsigned long)hr);
    void *ok_vtbl[3] = { (void *)stub_qi_e, (void *)stub_ar_1, (void *)stub_rel_1 };
    RawCom ok_obj = { ok_vtbl };
    hr = pRegSpy((IUnknown *)&ok_obj, (ULARGE_INTEGER *)g_ro_page);
    CHECK(FAILED(hr), "CoRegisterInitializeSpy(RO cookie) should fail, got 0x%08lx", (unsigned long)hr);

    IUnknown *prev_mf = NULL;
    hr = pRegMF((IUnknown *)&nx_obj, &prev_mf);
    CHECK(hr == E_INVALIDARG, "CoRegisterMessageFilter(NX) got 0x%08lx", (unsigned long)hr);
    hr = pRegMF((IUnknown *)&ok_obj, (IUnknown **)g_ro_page);
    CHECK(hr == E_POINTER, "CoRegisterMessageFilter(RO prev) got 0x%08lx", (unsigned long)hr);
    /* Verify filter was NOT mutated when prev failed */
    IUnknown *check_mf = (IUnknown *)(uintptr_t)0x1234;
    CHECK(pRegMF(NULL, &check_mf) == S_OK && check_mf == NULL,
          "CoRegisterMessageFilter mutated filter on bad prev: got %p", (void *)check_mf);

    /* 3e: CoGetObject bad iid probe */
    void *obj = NULL;
    hr = CoGetObject(L"new:{00000000-0000-0000-0000-000000000000}", NULL, (REFIID)g_bad_ptr, &obj);
    CHECK(FAILED(hr), "CoGetObject(bad iid) should fail");
}

/* ============================================================================
 * 3. H15P-2: hlink.dll COM vtable probes, AppCall, CallRefs SEH safety
 * ============================================================================ */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} TrackMk;
static HRESULT WINAPI tmk_qi(TrackMk *m, REFIID r, void **o) { (void)m; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tmk_ar(TrackMk *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI tmk_rel(TrackMk *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static void *g_tmk_vtbl[3] = { (void *)tmk_qi, (void *)tmk_ar, (void *)tmk_rel };

typedef struct {
    void **vtbl;
    TrackMk *mk;
} SehHlink;
static HRESULT WINAPI shl_qi(SehHlink *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI shl_ar(SehHlink *s) { (void)s; return 1; }
static ULONG WINAPI shl_rel(SehHlink *s) { (void)s; return 1; }
static HRESULT WINAPI shl_stub(SehHlink *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI shl_get_mk(SehHlink *s, DWORD w, void **pmk, WCHAR **ploc)
{
    (void)w;
    if (pmk) {
        *pmk = s->mk;
        if (s->mk) ((IUnknown *)s->mk)->lpVtbl->AddRef((IUnknown *)s->mk);
    }
    if (ploc) *ploc = NULL;
    return S_OK;
}
static HRESULT WINAPI shl_get_fn_throw(SehHlink *s, DWORD f, WCHAR **pfn)
{
    (void)s; (void)f; (void)pfn;
    RaiseException(0xE0001502u, 0, 0, NULL);
    return E_FAIL;
}
static void *g_shl_vtbl[17] = {
    (void *)shl_qi, (void *)shl_ar, (void *)shl_rel,
    (void *)shl_stub, (void *)shl_stub, (void *)shl_stub,
    (void *)shl_get_mk, (void *)shl_stub, (void *)shl_stub,
    (void *)shl_stub, (void *)shl_get_fn_throw, (void *)shl_stub,
    (void *)shl_stub, (void *)shl_stub, (void *)shl_stub,
    (void *)shl_stub, (void *)shl_stub
};

typedef HRESULT (WINAPI *pfn_HlinkQueryCreateFromData)(void *);
typedef HRESULT (WINAPI *pfn_HlinkNavigate)(void *, void *, DWORD, void *, void *, void *);
typedef HRESULT (WINAPI *pfn_HlinkOnNavigate)(void *, void *, DWORD, void *, const WCHAR *, const WCHAR *, ULONG *);
typedef HRESULT (WINAPI *pfn_HlinkUpdateStackItem)(void *, void *, ULONG, void *, const WCHAR *, const WCHAR *);
typedef HRESULT (WINAPI *pfn_HlinkCreateShortcut)(DWORD, void *, const WCHAR *, const WCHAR *, WCHAR **, DWORD);
typedef HRESULT (WINAPI *pfn_HlinkClone)(void *, const GUID *, void *, DWORD, void **);

struct hl_clone_arg { pfn_HlinkClone fn; void *hl; };
static void call_hl_clone(void *p)
{
    struct hl_clone_arg *a = (struct hl_clone_arg *)p;
    void *out = NULL;
    a->fn(a->hl, &MY_IID_IHlink, NULL, 0, &out);
}

static void test_h15p2_hlink(void)
{
    g_step = "H15P-2";
    HMODULE hhl = LoadLibraryA("hlink.dll");
    CHECK(hhl != NULL, "LoadLibrary hlink.dll failed");
    if (!hhl) return;

    pfn_HlinkQueryCreateFromData pQ = (pfn_HlinkQueryCreateFromData)GetProcAddress(hhl, "HlinkQueryCreateFromData");
    pfn_HlinkNavigate pNav = (pfn_HlinkNavigate)GetProcAddress(hhl, "HlinkNavigate");
    pfn_HlinkOnNavigate pOnNav = (pfn_HlinkOnNavigate)GetProcAddress(hhl, "HlinkOnNavigate");
    pfn_HlinkUpdateStackItem pUpd = (pfn_HlinkUpdateStackItem)GetProcAddress(hhl, "HlinkUpdateStackItem");
    pfn_HlinkCreateShortcut pSc = (pfn_HlinkCreateShortcut)GetProcAddress(hhl, "HlinkCreateShortcut");
    pfn_HlinkClone pClone = (pfn_HlinkClone)GetProcAddress(hhl, "HlinkClone");

    /* Fake COM object with valid IUnknown slots 0..2, NX slots 3..16 */
    void *bad_vtbl[18];
    bad_vtbl[0] = (void *)stub_qi_e;
    bad_vtbl[1] = (void *)stub_ar_1;
    bad_vtbl[2] = (void *)stub_rel_1;
    for (int i = 3; i < 18; i++) bad_vtbl[i] = g_nx_page;
    RawCom fake = { bad_vtbl };

    CHECK(pQ(&fake) == E_INVALIDARG, "HlinkQueryCreateFromData(NX) failed");
    CHECK(pNav(&fake, NULL, 0, NULL, NULL, NULL) == E_INVALIDARG, "HlinkNavigate(NX hlink) failed");
    CHECK(pNav(NULL, &fake, 0, NULL, NULL, NULL) == E_INVALIDARG, "HlinkNavigate(NX frame) failed");
    ULONG hlid = 0;
    CHECK(pOnNav(NULL, &fake, 0, NULL, NULL, NULL, &hlid) == E_INVALIDARG, "HlinkOnNavigate(NX bc) failed");
    CHECK(pUpd(NULL, &fake, 0, NULL, NULL, NULL) == E_INVALIDARG, "HlinkUpdateStackItem(NX bc) failed");
    WCHAR *sc_out = NULL;
    CHECK(pSc(0, &fake, L"C:\\", L"x.url", &sc_out, 0) == E_INVALIDARG, "HlinkCreateShortcut(NX) failed");

    /* HlinkClone SEH unwind when GetFriendlyName throws -> cloned mk must not leak */
    typedef HRESULT (WINAPI *pfn_CreateFileMoniker)(LPCWSTR, void **);
    pfn_CreateFileMoniker pCfm = (pfn_CreateFileMoniker)GetProcAddress(GetModuleHandleA("ole32.dll"), "CreateFileMoniker");
    void *real_mk = NULL;
    if (pCfm && SUCCEEDED(pCfm(L"C:\\test.txt", &real_mk)) && real_mk) {
        SehHlink shl = { g_shl_vtbl, (TrackMk *)real_mk };
        ((IUnknown *)real_mk)->lpVtbl->AddRef((IUnknown *)real_mk);
        ULONG refs_before = ((IUnknown *)real_mk)->lpVtbl->Release((IUnknown *)real_mk);
        struct seh_node sn = { 0, 0 };
        struct hl_clone_arg ca = { pClone, &shl };
        h15pa_seh_call(call_hl_clone, &ca, &sn);
        CHECK(sn.caught && sn.code == 0xE0001502u, "HlinkClone SEH not caught");
        ((IUnknown *)real_mk)->lpVtbl->AddRef((IUnknown *)real_mk);
        ULONG refs_after = ((IUnknown *)real_mk)->lpVtbl->Release((IUnknown *)real_mk);
        CHECK(refs_after == refs_before, "HlinkClone SEH leaked mk ref: before=%lu after=%lu", refs_before, refs_after);
        ((IUnknown *)real_mk)->lpVtbl->Release((IUnknown *)real_mk);
    }
}

/* ============================================================================
 * 4. H15P-5: H264EncoderMFT::ProcessOutput Lock bounds, NULL Unlock, SEH unwind
 * ============================================================================ */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG lock_cnt;
    volatile LONG unlock_cnt;
    int mode; /* 0 = S_OK+NULL, 1 = small max_len, 2 = throw in SetCurrentLength */
    BYTE data[32];
} MockMfBuf;

static HRESULT WINAPI mb_qi(MockMfBuf *b, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &MY_IID_IMFMediaBuffer)) {
        InterlockedIncrement(&b->refs); *o = b; return S_OK;
    }
    if (o) *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mb_ar(MockMfBuf *b) { return (ULONG)InterlockedIncrement(&b->refs); }
static ULONG WINAPI mb_rel(MockMfBuf *b) { return (ULONG)InterlockedDecrement(&b->refs); }
static HRESULT WINAPI mb_lock(MockMfBuf *b, BYTE **pp, DWORD *pmax, DWORD *pcur)
{
    InterlockedIncrement(&b->lock_cnt);
    if (b->mode == 0) {
        if (pp) *pp = NULL;
        if (pmax) *pmax = 4096;
        if (pcur) *pcur = 0;
        return S_OK;
    }
    if (b->mode == 1) {
        if (pp) *pp = b->data;
        if (pmax) *pmax = 2; /* smaller than 6-byte AUD NAL */
        if (pcur) *pcur = 0;
        return S_OK;
    }
    if (pp) *pp = b->data;
    if (pmax) *pmax = sizeof(b->data);
    if (pcur) *pcur = 0;
    return S_OK;
}
static HRESULT WINAPI mb_unlock(MockMfBuf *b)
{
    InterlockedIncrement(&b->unlock_cnt);
    return S_OK;
}
static HRESULT WINAPI mb_get_cur(MockMfBuf *b, DWORD *p) { (void)b; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI mb_set_cur(MockMfBuf *b, DWORD n)
{
    (void)n;
    if (b->mode == 2) RaiseException(0xE0001505u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mb_get_max(MockMfBuf *b, DWORD *p) { (void)b; if (p) *p = 4096; return S_OK; }

static void *g_mb_vtbl[8] = {
    (void *)mb_qi, (void *)mb_ar, (void *)mb_rel,
    (void *)mb_lock, (void *)mb_unlock, (void *)mb_get_cur, (void *)mb_set_cur, (void *)mb_get_max
};

typedef struct {
    DWORD dwStreamID;
    void *pSample;
    DWORD dwStatus;
    void *pEvents;
} MY_MFT_OUT;

struct mft_po_arg { void *mft; MY_MFT_OUT *odb; DWORD *st; HRESULT hr; };
static void call_mft_po(void *p)
{
    struct mft_po_arg *a = (struct mft_po_arg *)p;
    typedef HRESULT (WINAPI *po_t)(void *, DWORD, DWORD, MY_MFT_OUT *, DWORD *);
    po_t fn = (po_t)((RawCom *)a->mft)->vtbl[25];
    a->hr = fn(a->mft, 0, 1, a->odb, a->st);
}

static void test_h15p5_h264_mft(void)
{
    g_step = "H15P-5";
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary mfplat.dll failed");
    if (!hmf) return;
    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(void **);
    typedef HRESULT (WINAPI *pfn_MFCreateSample)(void **);
    typedef HRESULT (WINAPI *pfn_MFCreateMemoryBuffer)(DWORD, void **);
    pfn_MFStartup pStart = (pfn_MFStartup)GetProcAddress(hmf, "MFStartup");
    pfn_MFCreateMediaType pCmt = (pfn_MFCreateMediaType)GetProcAddress(hmf, "MFCreateMediaType");
    pfn_MFCreateSample pCs = (pfn_MFCreateSample)GetProcAddress(hmf, "MFCreateSample");
    pfn_MFCreateMemoryBuffer pCmb = (pfn_MFCreateMemoryBuffer)GetProcAddress(hmf, "MFCreateMemoryBuffer");
    if (pStart) pStart(0x20070, 0);

    void *mft = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IMFTransform, &mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance CMSH264EncoderMFT failed: 0x%08lx", (unsigned long)hr);
    if (!mft) return;

    void *in_mt = NULL, *out_mt = NULL;
    pCmt(&in_mt); pCmt(&out_mt);
    typedef HRESULT (WINAPI *set_guid_t)(void *, const GUID *, const GUID *);
    typedef HRESULT (WINAPI *set_u64_t)(void *, const GUID *, UINT64);
    ((set_guid_t)((RawCom *)in_mt)->vtbl[24])(in_mt, &MY_MF_MT_MAJOR_TYPE, &MY_MFMediaType_Video);
    ((set_guid_t)((RawCom *)in_mt)->vtbl[24])(in_mt, &MY_MF_MT_SUBTYPE, &MY_MFVideoFormat_NV12);
    ((set_u64_t)((RawCom *)in_mt)->vtbl[22])(in_mt, &MY_MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

    ((set_guid_t)((RawCom *)out_mt)->vtbl[24])(out_mt, &MY_MF_MT_MAJOR_TYPE, &MY_MFMediaType_Video);
    ((set_guid_t)((RawCom *)out_mt)->vtbl[24])(out_mt, &MY_MF_MT_SUBTYPE, &MY_MFVideoFormat_H264);
    ((set_u64_t)((RawCom *)out_mt)->vtbl[22])(out_mt, &MY_MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

    typedef HRESULT (WINAPI *set_type_t)(void *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *proc_in_t)(void *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *add_buf_t)(void *, void *);
    hr = ((set_type_t)((RawCom *)mft)->vtbl[16])(mft, 0, out_mt, 0); /* SetOutputType */
    CHECK(SUCCEEDED(hr), "H264 SetOutputType failed: 0x%08lx", (unsigned long)hr);
    hr = ((set_type_t)((RawCom *)mft)->vtbl[15])(mft, 0, in_mt, 0); /* SetInputType */
    CHECK(SUCCEEDED(hr), "H264 SetInputType failed: 0x%08lx", (unsigned long)hr);

    /* Case A: S_OK + NULL dst -> must call Unlock() and return FAILED(hr) */
    {
        void *in_s = NULL, *out_s = NULL, *in_b = NULL;
        pCs(&in_s); pCmb(64, &in_b);
        ((add_buf_t)((RawCom *)in_s)->vtbl[42])(in_s, in_b);
        hr = ((proc_in_t)((RawCom *)mft)->vtbl[24])(mft, 0, in_s, 0);
        CHECK(SUCCEEDED(hr), "H264 ProcessInput A failed: 0x%08lx", (unsigned long)hr);

        MockMfBuf mb; memset(&mb, 0, sizeof(mb));
        mb.vtbl = g_mb_vtbl; mb.refs = 1; mb.mode = 0;
        pCs(&out_s);
        ((add_buf_t)((RawCom *)out_s)->vtbl[42])(out_s, &mb);

        MY_MFT_OUT odb = { 0, out_s, 0, NULL };
        DWORD st = 0;
        struct mft_po_arg a = { mft, &odb, &st, S_OK };
        call_mft_po(&a);
        CHECK(FAILED(a.hr), "H264 ProcessOutput(S_OK+NULL) must fail, got 0x%08lx", (unsigned long)a.hr);
        CHECK(mb.lock_cnt == 1 && mb.unlock_cnt == 1,
              "H264 ProcessOutput(S_OK+NULL) lock=%ld unlock=%ld", mb.lock_cnt, mb.unlock_cnt);
        ((IUnknown *)out_s)->lpVtbl->Release((IUnknown *)out_s);
        ((IUnknown *)in_b)->lpVtbl->Release((IUnknown *)in_b);
        ((IUnknown *)in_s)->lpVtbl->Release((IUnknown *)in_s);
    }

    /* Case B: Lock returns max_len=2 (< 6 byte payload) -> MF_E_BUFFERTOOSMALL, no overflow, Unlock() called */
    {
        void *in_s = NULL, *out_s = NULL, *in_b = NULL;
        pCs(&in_s); pCmb(64, &in_b);
        ((add_buf_t)((RawCom *)in_s)->vtbl[42])(in_s, in_b);
        ((proc_in_t)((RawCom *)mft)->vtbl[24])(mft, 0, in_s, 0);

        MockMfBuf mb; memset(&mb, 0, sizeof(mb));
        mb.vtbl = g_mb_vtbl; mb.refs = 1; mb.mode = 1;
        memset(mb.data, 0xCC, sizeof(mb.data));
        pCs(&out_s);
        ((add_buf_t)((RawCom *)out_s)->vtbl[42])(out_s, &mb);

        MY_MFT_OUT odb = { 0, out_s, 0, NULL };
        DWORD st = 0;
        struct mft_po_arg a = { mft, &odb, &st, S_OK };
        call_mft_po(&a);
        CHECK(a.hr == (HRESULT)0xC00D36B1u /* MF_E_BUFFERTOOSMALL */,
              "H264 ProcessOutput(small max_len) expected MF_E_BUFFERTOOSMALL got 0x%08lx", (unsigned long)a.hr);
        CHECK(mb.data[2] == 0xCC && mb.data[5] == 0xCC, "H264 ProcessOutput overflowed caller buffer!");
        CHECK(mb.lock_cnt == 1 && mb.unlock_cnt == 1,
              "H264 ProcessOutput(small max_len) lock=%ld unlock=%ld", mb.lock_cnt, mb.unlock_cnt);
        ((IUnknown *)out_s)->lpVtbl->Release((IUnknown *)out_s);
        ((IUnknown *)in_b)->lpVtbl->Release((IUnknown *)in_b);
        ((IUnknown *)in_s)->lpVtbl->Release((IUnknown *)in_s);
    }

    /* Case C: SEH unwind from SetCurrentLength -> buf refcount balanced */
    {
        void *in_s = NULL, *out_s = NULL, *in_b = NULL;
        pCs(&in_s); pCmb(64, &in_b);
        ((add_buf_t)((RawCom *)in_s)->vtbl[42])(in_s, in_b);
        ((proc_in_t)((RawCom *)mft)->vtbl[24])(mft, 0, in_s, 0);

        MockMfBuf mb; memset(&mb, 0, sizeof(mb));
        mb.vtbl = g_mb_vtbl; mb.refs = 1; mb.mode = 2;
        pCs(&out_s);
        ((add_buf_t)((RawCom *)out_s)->vtbl[42])(out_s, &mb);
        LONG refs_before = mb.refs;

        MY_MFT_OUT odb = { 0, out_s, 0, NULL };
        DWORD st = 0;
        struct mft_po_arg a = { mft, &odb, &st, S_OK };
        struct seh_node sn = { 0, 0 };
        h15pa_seh_call(call_mft_po, &a, &sn);
        CHECK(sn.caught && sn.code == 0xE0001505u, "H264 SEH not caught");
        CHECK(mb.refs == refs_before, "H264 ProcessOutput SEH leaked buf ref: before=%ld after=%ld", refs_before, mb.refs);
        ((IUnknown *)out_s)->lpVtbl->Release((IUnknown *)out_s);
        ((IUnknown *)in_b)->lpVtbl->Release((IUnknown *)in_b);
        ((IUnknown *)in_s)->lpVtbl->Release((IUnknown *)in_s);
    }

    ((IUnknown *)in_mt)->lpVtbl->Release((IUnknown *)in_mt);
    ((IUnknown *)out_mt)->lpVtbl->Release((IUnknown *)out_mt);
    ((IUnknown *)mft)->lpVtbl->Release((IUnknown *)mft);
}

/* ============================================================================
 * 5. H15P-6 & H15P-9: mfformat.cpp EvrVideoMixer + MFInit/Create* probes
 * ============================================================================ */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG unlock_rect_cnt;
    BYTE pixels[64];
} MockSurf;
static HRESULT WINAPI ms_qi(MockSurf *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &MY_IID_IDirect3DSurface9)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    if (o) *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(MockSurf *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_rel(MockSurf *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms_stub(MockSurf *s) { (void)s; return E_NOTIMPL; }
typedef struct { DWORD Format, Type, Usage, Pool, MultiSampleType, MultiSampleQuality, Width, Height; } MY_D3DSURF_DESC;
typedef struct { INT Pitch; void *pBits; } MY_D3DLOCKED_RECT;
static HRESULT WINAPI ms_get_desc(MockSurf *s, MY_D3DSURF_DESC *d)
{
    (void)s;
    memset(d, 0, sizeof(*d));
    d->Format = 22; /* X8R8G8B8 */
    d->Width = 2; d->Height = 2;
    return S_OK;
}
static HRESULT WINAPI ms_lock_rect(MockSurf *s, MY_D3DLOCKED_RECT *lr, const RECT *rc, DWORD fl)
{
    (void)rc; (void)fl;
    lr->Pitch = 8; lr->pBits = s->pixels;
    return S_OK;
}
static HRESULT WINAPI ms_unlock_rect(MockSurf *s) { InterlockedIncrement(&s->unlock_rect_cnt); return S_OK; }
static void *g_ms_vtbl[18] = {
    (void *)ms_qi, (void *)ms_ar, (void *)ms_rel,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_get_desc, (void *)ms_lock_rect, (void *)ms_unlock_rect,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub
};

typedef struct {
    void **vtbl;
    volatile LONG refs;
} MockDm9;
static HRESULT WINAPI dm9_qi(MockDm9 *d, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &MY_IID_IDirect3DDeviceManager9)) { InterlockedIncrement(&d->refs); *o = d; return S_OK; }
    if (o) *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dm9_ar(MockDm9 *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG WINAPI dm9_rel(MockDm9 *d) { return (ULONG)InterlockedDecrement(&d->refs); }
static HRESULT WINAPI dm9_stub(MockDm9 *d) { (void)d; return S_OK; }
static HRESULT WINAPI dm9_open(MockDm9 *d, HANDLE *ph) { (void)d; *ph = (HANDLE)(uintptr_t)0x1234; return S_OK; }
static HRESULT WINAPI dm9_close(MockDm9 *d, HANDLE h) { (void)d; (void)h; return S_OK; }
static void *g_dm9_vtbl[11] = {
    (void *)dm9_qi, (void *)dm9_ar, (void *)dm9_rel,
    (void *)dm9_stub, (void *)dm9_open, (void *)dm9_close,
    (void *)dm9_stub, (void *)dm9_stub, (void *)dm9_stub, (void *)dm9_stub, (void *)dm9_stub
};

static void test_h15p6_h15p9_mfformat(void)
{
    g_step = "H15P-9";
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    HMODULE hevr = LoadLibraryA("evr.dll");
    CHECK(hmf != NULL && hevr != NULL, "LoadLibrary mfplat/evr failed");
    if (!hmf || !hevr) return;

    typedef HRESULT (WINAPI *pfn_MFCreateAudioMediaType)(const void *, void **);
    typedef HRESULT (WINAPI *pfn_MFInitFromAM)(void *, const void *);
    typedef HRESULT (WINAPI *pfn_MFInitFromVIH)(void *, const void *, UINT, const GUID *);
    typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(void **);
    pfn_MFCreateAudioMediaType pCamt = (pfn_MFCreateAudioMediaType)GetProcAddress(hmf, "MFCreateAudioMediaType");
    pfn_MFInitFromAM pInitAm = (pfn_MFInitFromAM)GetProcAddress(hmf, "MFInitMediaTypeFromAMMediaType");
    pfn_MFInitFromVIH pInitVih = (pfn_MFInitFromVIH)GetProcAddress(hmf, "MFInitMediaTypeFromVideoInfoHeader");
    pfn_MFCreateMediaType pCmt = (pfn_MFCreateMediaType)GetProcAddress(hmf, "MFCreateMediaType");

    void *mt = NULL;
    HRESULT hr = pCamt(g_bad_ptr, &mt);
    CHECK(hr == E_INVALIDARG, "MFCreateAudioMediaType(bad wfx) got 0x%08lx", (unsigned long)hr);

    pCmt(&mt);
    hr = pInitAm(mt, g_bad_ptr);
    CHECK(hr == E_POINTER, "MFInitMediaTypeFromAMMediaType(bad am) got 0x%08lx", (unsigned long)hr);
    ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);

    void *nx_vtbl[35];
    for (int i = 0; i < 35; i++) nx_vtbl[i] = g_nx_page;
    RawCom nx_mt = { nx_vtbl };
    BYTE vih[88]; memset(vih, 0, sizeof(vih));
    hr = pInitVih(&nx_mt, vih, sizeof(vih), NULL);
    CHECK(hr == E_INVALIDARG, "MFInitMediaTypeFromVideoInfoHeader(NX mt) got 0x%08lx", (unsigned long)hr);

    /* H15P-6: EvrVideoMixer::ProcessOutput S_OK + NULL dst_buf Lock must still call Unlock() */
    g_step = "H15P-6";
    typedef HRESULT (WINAPI *pfn_MFCreateVideoMixer)(IUnknown *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateVideoSampleFromSurface)(IUnknown *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateSample)(void **);
    pfn_MFCreateVideoMixer pCvm = (pfn_MFCreateVideoMixer)GetProcAddress(hevr, "MFCreateVideoMixer");
    pfn_MFCreateVideoSampleFromSurface pCvs = (pfn_MFCreateVideoSampleFromSurface)GetProcAddress(hevr, "MFCreateVideoSampleFromSurface");
    pfn_MFCreateSample pCs = (pfn_MFCreateSample)GetProcAddress(hmf, "MFCreateSample");

    void *mixer = NULL;
    hr = pCvm(NULL, &MY_IID_IDirect3DDevice9, &MY_IID_IMFTransform, &mixer);
    CHECK(SUCCEEDED(hr) && mixer != NULL, "MFCreateVideoMixer failed: 0x%08lx", (unsigned long)hr);
    if (!mixer) return;

    MockDm9 dm9 = { g_dm9_vtbl, 1 };
    typedef HRESULT (WINAPI *proc_msg_t)(void *, DWORD, ULONG_PTR);
    hr = ((proc_msg_t)((RawCom *)mixer)->vtbl[23])(mixer, 2 /* MFT_MESSAGE_SET_D3D_MANAGER */, (ULONG_PTR)&dm9);
    CHECK(SUCCEEDED(hr), "EvrVideoMixer SET_D3D_MANAGER failed: 0x%08lx", (unsigned long)hr);

    void *vmt = NULL;
    pCmt(&vmt);
    typedef HRESULT (WINAPI *set_guid_t)(void *, const GUID *, const GUID *);
    typedef HRESULT (WINAPI *set_u64_t)(void *, const GUID *, UINT64);
    typedef HRESULT (WINAPI *set_u32_t)(void *, const GUID *, UINT32);
    typedef HRESULT (WINAPI *set_type_t)(void *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *proc_in_t)(void *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *add_buf_t)(void *, void *);
    ((set_guid_t)((RawCom *)vmt)->vtbl[24])(vmt, &MY_MF_MT_MAJOR_TYPE, &MY_MFMediaType_Video);
    ((set_guid_t)((RawCom *)vmt)->vtbl[24])(vmt, &MY_MF_MT_SUBTYPE, &MY_MFVideoFormat_RGB32);
    ((set_u64_t)((RawCom *)vmt)->vtbl[22])(vmt, &MY_MF_MT_FRAME_SIZE, ((UINT64)2 << 32) | 2);
    ((set_u32_t)((RawCom *)vmt)->vtbl[21])(vmt, &MY_MF_MT_ALL_SAMPLES_INDEP, 1);

    hr = ((set_type_t)((RawCom *)mixer)->vtbl[15])(mixer, 0, vmt, 0);
    CHECK(SUCCEEDED(hr), "EvrVideoMixer SetInputType failed: 0x%08lx", (unsigned long)hr);
    hr = ((set_type_t)((RawCom *)mixer)->vtbl[16])(mixer, 0, vmt, 0);
    CHECK(SUCCEEDED(hr), "EvrVideoMixer SetOutputType failed: 0x%08lx", (unsigned long)hr);

    MockSurf surf; memset(&surf, 0, sizeof(surf));
    surf.vtbl = g_ms_vtbl; surf.refs = 1;
    void *in_s = NULL;
    hr = pCvs((IUnknown *)&surf, &in_s);
    CHECK(SUCCEEDED(hr) && in_s != NULL, "MFCreateVideoSampleFromSurface failed: 0x%08lx", (unsigned long)hr);
    if (in_s) {
        hr = ((proc_in_t)((RawCom *)mixer)->vtbl[24])(mixer, 0, in_s, 0);
        CHECK(SUCCEEDED(hr), "EvrVideoMixer ProcessInput failed: 0x%08lx", (unsigned long)hr);

        MockMfBuf dst_mb; memset(&dst_mb, 0, sizeof(dst_mb));
        dst_mb.vtbl = g_mb_vtbl; dst_mb.refs = 1; dst_mb.mode = 0; /* S_OK + NULL */
        void *out_s = NULL;
        pCs(&out_s);
        ((add_buf_t)((RawCom *)out_s)->vtbl[42])(out_s, &dst_mb);

        MY_MFT_OUT odb = { 0, out_s, 0, NULL };
        DWORD st = 0;
        struct mft_po_arg a = { mixer, &odb, &st, S_OK };
        call_mft_po(&a);
        CHECK(dst_mb.lock_cnt == 1 && dst_mb.unlock_cnt == 1,
              "EvrVideoMixer ProcessOutput(S_OK+NULL) lock=%ld unlock=%ld", dst_mb.lock_cnt, dst_mb.unlock_cnt);
        CHECK(surf.unlock_rect_cnt == 1, "EvrVideoMixer UnlockRect count=%ld", surf.unlock_rect_cnt);
        ((IUnknown *)out_s)->lpVtbl->Release((IUnknown *)out_s);
        ((IUnknown *)in_s)->lpVtbl->Release((IUnknown *)in_s);
    }

    ((IUnknown *)vmt)->lpVtbl->Release((IUnknown *)vmt);
    ((IUnknown *)mixer)->lpVtbl->Release((IUnknown *)mixer);
}

/* ============================================================================
 * 6. H15P-7: SampleOutputStream::BeginWriteSample SEH unwind unlocks & releases buf
 * ============================================================================ */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} ThrowIStream;
static HRESULT WINAPI tis_qi(ThrowIStream *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStream)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    if (o) *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tis_ar(ThrowIStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tis_rel(ThrowIStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI tis_read(ThrowIStream *s, void *pv, ULONG cb, ULONG *pr) { (void)s; (void)pv; (void)cb; if (pr) *pr = 0; return S_OK; }
static HRESULT WINAPI tis_write(ThrowIStream *s, const void *pv, ULONG cb, ULONG *pw)
{
    (void)s; (void)pv; (void)cb; (void)pw;
    RaiseException(0xE0001507u, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI tis_seek(ThrowIStream *s, LARGE_INTEGER mv, DWORD org, ULARGE_INTEGER *np)
{
    (void)s; (void)mv; (void)org;
    if (np) np->QuadPart = 0;
    return S_OK;
}
static HRESULT WINAPI tis_stub(ThrowIStream *s) { (void)s; return E_NOTIMPL; }
static void *g_tis_vtbl[14] = {
    (void *)tis_qi, (void *)tis_ar, (void *)tis_rel,
    (void *)tis_read, (void *)tis_write,
    (void *)tis_seek, (void *)tis_stub, (void *)tis_stub, (void *)tis_stub,
    (void *)tis_stub, (void *)tis_stub, (void *)tis_stub, (void *)tis_stub, (void *)tis_stub
};

typedef struct { void **vtbl; } DummyCb;
static HRESULT WINAPI dcb_params(DummyCb *c, DWORD *f, DWORD *q) { (void)c; *f = 0; *q = 0; return S_OK; }
static HRESULT WINAPI dcb_invoke(DummyCb *c, void *r) { (void)c; (void)r; return S_OK; }
static void *g_dcb_vtbl[5] = { (void *)stub_qi_e, (void *)stub_ar_1, (void *)stub_rel_1, (void *)dcb_params, (void *)dcb_invoke };

struct sos_arg { void *sos; void *sample; void *cb; };
static void call_sos_write(void *p)
{
    struct sos_arg *a = (struct sos_arg *)p;
    typedef HRESULT (WINAPI *bws_t)(void *, void *, void *, IUnknown *);
    ((bws_t)((RawCom *)a->sos)->vtbl[3])(a->sos, a->sample, a->cb, NULL);
}

/* Override mb_lock2 for H15P-7 (cur=4) */
static HRESULT WINAPI mb_lock_cur4(MockMfBuf *b, BYTE **pp, DWORD *pmax, DWORD *pcur)
{
    InterlockedIncrement(&b->lock_cnt);
    if (pp) *pp = b->data;
    if (pmax) *pmax = sizeof(b->data);
    if (pcur) *pcur = 4;
    return S_OK;
}
static void *g_mb_cur4_vtbl[8] = {
    (void *)mb_qi, (void *)mb_ar, (void *)mb_rel,
    (void *)mb_lock_cur4, (void *)mb_unlock, (void *)mb_get_cur, (void *)mb_set_cur, (void *)mb_get_max
};

static void test_h15p7_dxva_ifaces_run(void)
{
    g_step = "H15P-7";
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *pfn_OnStream)(IStream *, void **);
    typedef HRESULT (WINAPI *pfn_CreateSample)(void **);
    typedef HRESULT (WINAPI *add_buf_t)(void *, void *);
    pfn_OnStream pOnStm = (pfn_OnStream)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream");
    pfn_CreateSample pCs = (pfn_CreateSample)GetProcAddress(hmf, "MFCreateSample");
    if (!pOnStm || !pCs) return;

    ThrowIStream tis = { g_tis_vtbl, 1 };
    void *bs = NULL;
    if (FAILED(pOnStm((IStream *)&tis, &bs)) || !bs) return;
    void *sos = NULL;
    if (SUCCEEDED(((IUnknown *)bs)->lpVtbl->QueryInterface((IUnknown *)bs, &MY_IID_IMFSampleOutputStream, &sos)) && sos) {
        MockMfBuf mb; memset(&mb, 0, sizeof(mb));
        mb.vtbl = g_mb_cur4_vtbl; mb.refs = 1;
        void *sample = NULL;
        pCs(&sample);
        ((add_buf_t)((RawCom *)sample)->vtbl[42])(sample, &mb);
        LONG refs_before = mb.refs;

        DummyCb cb = { g_dcb_vtbl };
        struct sos_arg a = { sos, sample, &cb };
        struct seh_node sn = { 0, 0 };
        h15pa_seh_call(call_sos_write, &a, &sn);
        CHECK(sn.caught && sn.code == 0xE0001507u, "BeginWriteSample SEH not caught");
        CHECK(mb.lock_cnt == 1 && mb.unlock_cnt == 1,
              "BeginWriteSample SEH leaked lock: lock=%ld unlock=%ld", mb.lock_cnt, mb.unlock_cnt);
        CHECK(mb.refs == refs_before,
              "BeginWriteSample SEH leaked buf ref: before=%ld after=%ld", refs_before, mb.refs);
        ((IUnknown *)sample)->lpVtbl->Release((IUnknown *)sample);
        ((IUnknown *)sos)->lpVtbl->Release((IUnknown *)sos);
    }
    ((IUnknown *)bs)->lpVtbl->Release((IUnknown *)bs);
}

/* ============================================================================
 * 7. H15P-8, SIB-H15P6-23, H15P-26: mf_ext.cpp & ntdll_sysadmin_syscalls.cpp
 * ============================================================================ */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} ThrowCol;
static HRESULT WINAPI tc_get_cnt(ThrowCol *c, DWORD *n) { (void)c; *n = 1; return S_OK; }
static HRESULT WINAPI tc_get_el(ThrowCol *c, DWORD i, IUnknown **o) { (void)c; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tc_add_el_throw(ThrowCol *c, IUnknown *u) { (void)c; (void)u; RaiseException(0xE0001508u, 0, 0, NULL); return E_FAIL; }
static void *g_tc_vtbl[6] = {
    (void *)stub_qi_e, (void *)stub_ar_1, (void *)stub_rel_1,
    (void *)tc_get_cnt, (void *)tc_get_el, (void *)tc_add_el_throw
};

typedef HRESULT (WINAPI *pfn_MFAppendCollection)(void *, void *);
struct app_col_arg { pfn_MFAppendCollection fn; void *dst; void *src; };
static void call_app_col(void *p) { struct app_col_arg *a = (struct app_col_arg *)p; a->fn(a->dst, a->src); }

/* Review #3 mocks: MFCreateAggregateSource, copy_attributes, type_from_attributes SEH unwind */
typedef HRESULT (WINAPI *pfn_MFCreatePD)(DWORD, void **, void **);
static pfn_MFCreatePD g_create_pd;
typedef struct {
    void **vtbl;
    volatile LONG refs;
    int throw_pd;
} MockMediaSrc;
static HRESULT WINAPI mms_qi(MockMediaSrc *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &MY_IID_IMFMediaSource)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    if (o) *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mms_ar(MockMediaSrc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mms_rel(MockMediaSrc *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mms_stub(MockMediaSrc *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mms_create_pd(MockMediaSrc *s, void **ppd)
{
    if (s->throw_pd) RaiseException(0xE000158Au, 0, 0, NULL);
    return g_create_pd ? g_create_pd(0, NULL, ppd) : E_FAIL;
}
static void *g_mms_vtbl[13] = {
    (void *)mms_qi, (void *)mms_ar, (void *)mms_rel,
    (void *)mms_stub, (void *)mms_stub, (void *)mms_stub, (void *)mms_stub,
    (void *)mms_stub, (void *)mms_create_pd,
    (void *)mms_stub, (void *)mms_stub, (void *)mms_stub, (void *)mms_stub
};

static IUnknown *g_copy_dest;
static HRESULT WINAPI ta_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ta_copy_throw(void *s, IUnknown *dest)
{
    (void)s;
    if (dest) { dest->lpVtbl->AddRef(dest); g_copy_dest = dest; }
    RaiseException(0xE000158Bu, 0, 0, NULL);
    return E_FAIL;
}
static void *g_ta_vtbl[33];
static void init_ta_vtbl(void)
{
    g_ta_vtbl[0] = (void *)stub_qi_e;
    g_ta_vtbl[1] = (void *)stub_ar_1;
    g_ta_vtbl[2] = (void *)stub_rel_1;
    for (int i = 3; i < 32; i++) g_ta_vtbl[i] = (void *)ta_stub;
    g_ta_vtbl[32] = (void *)ta_copy_throw;
}

typedef struct {
    void **vtbl;
    void *cont_attrs;
    void *audio_attrs;
} MockProfile;
static HRESULT WINAPI mp_stub(MockProfile *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mp_get_audio(MockProfile *p, void **o) { *o = p->audio_attrs; return S_OK; }
static HRESULT WINAPI mp_get_video(MockProfile *p, void **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI mp_get_cont(MockProfile *p, void **o)
{
    *o = p->cont_attrs;
    if (p->cont_attrs) ((IUnknown *)p->cont_attrs)->lpVtbl->AddRef((IUnknown *)p->cont_attrs);
    return S_OK;
}
static void *g_mp_vtbl[9] = {
    (void *)stub_qi_e, (void *)stub_ar_1, (void *)stub_rel_1,
    (void *)mp_stub, (void *)mp_get_audio,
    (void *)mp_stub, (void *)mp_get_video,
    (void *)mp_stub, (void *)mp_get_cont
};

typedef HRESULT (WINAPI *pfn_MFAgg)(void *, void **);
struct agg_arg { pfn_MFAgg fn; void *col; };
static void call_agg(void *p) { struct agg_arg *a = (struct agg_arg *)p; void *o = NULL; a->fn(a->col, &o); }

struct set_aud_arg { void *prof; void *attrs; };
static void call_set_aud(void *p)
{
    struct set_aud_arg *a = (struct set_aud_arg *)p;
    typedef HRESULT (WINAPI *sa_t)(void *, void *);
    ((sa_t)((RawCom *)a->prof)->vtbl[3])(a->prof, a->attrs);
}

typedef HRESULT (WINAPI *pfn_MFTransTopo)(void *, const WCHAR *, void *, void **);
struct ttopo_arg { pfn_MFTransTopo fn; void *src; void *prof; };
static void call_ttopo(void *p)
{
    struct ttopo_arg *a = (struct ttopo_arg *)p;
    void *o = NULL;
    a->fn(a->src, L"C:\\h15_dummy.asf", a->prof, &o);
}

static void test_h15p8_sib23_h15p26(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    HMODULE hmf_dll = LoadLibraryA("mf.dll");
    if (!hmf) return;
    init_ta_vtbl();
    g_create_pd = (pfn_MFCreatePD)GetProcAddress(hmf, "MFCreatePresentationDescriptor");

    /* SIB-H15P6-23: TwoDOnOneDBuffer::lock_base skips Unlock() when inner Lock returns S_OK + NULL */
    g_step = "SIB-H15P6-23";
    typedef HRESULT (WINAPI *pfn_2d_on_1d)(void *, DWORD, DWORD, DWORD, DWORD, BOOL, void **);
    pfn_2d_on_1d p2d = (pfn_2d_on_1d)GetProcAddress(hmf, "MFCreate2DMediaBufferOn1DMediaBuffer");
    CHECK(p2d != NULL, "missing MFCreate2DMediaBufferOn1DMediaBuffer");
    if (p2d) {
        MockMfBuf inner; memset(&inner, 0, sizeof(inner));
        inner.vtbl = g_mb_vtbl; inner.refs = 1; inner.mode = 0; /* S_OK + NULL */
        void *b2d = NULL;
        HRESULT hr = p2d(&inner, 0, 4, 4, 22 /* D3DFMT_X8R8G8B8 */, FALSE, &b2d);
        CHECK(SUCCEEDED(hr) && b2d != NULL, "MFCreate2DMediaBufferOn1DMediaBuffer failed: 0x%08lx", (unsigned long)hr);
        if (b2d) {
            BYTE *p = NULL; DWORD mx = 0, cur = 0;
            typedef HRESULT (WINAPI *lock_t)(void *, BYTE **, DWORD *, DWORD *);
            hr = ((lock_t)((RawCom *)b2d)->vtbl[3])(b2d, &p, &mx, &cur);
            CHECK(FAILED(hr), "TwoDOnOneDBuffer::Lock(S_OK+NULL) must fail, got 0x%08lx", (unsigned long)hr);
            CHECK(inner.lock_cnt == 1 && inner.unlock_cnt == 1,
                  "TwoDOnOneDBuffer::lock_base skipped Unlock(): lock=%ld unlock=%ld",
                  inner.lock_cnt, inner.unlock_cnt);
            ((IUnknown *)b2d)->lpVtbl->Release((IUnknown *)b2d);
        }
    }

    /* H15P-8: MFAppendCollection SEH unwind releases element ref */
    g_step = "H15P-8";
    typedef HRESULT (WINAPI *pfn_CreateCol)(void **);
    pfn_CreateCol pCc = (pfn_CreateCol)GetProcAddress(hmf, "MFCreateCollection");
    pfn_MFAppendCollection pApp = (pfn_MFAppendCollection)GetProcAddress(hmf, "MFAppendCollection");
    if (pCc && pApp) {
        void *src_col = NULL;
        CHECK(SUCCEEDED(pCc(&src_col)) && src_col != NULL, "MFCreateCollection failed");
        if (src_col) {
            TrackMk elem = { g_tmk_vtbl, 1 };
            typedef HRESULT (WINAPI *add_el_t)(void *, void *);
            ((add_el_t)((RawCom *)src_col)->vtbl[5])(src_col, &elem);
            LONG refs_before = elem.refs;
            ThrowCol dst_col = { g_tc_vtbl, 1 };
            struct app_col_arg a = { pApp, &dst_col, src_col };
            struct seh_node sn = { 0, 0 };
            h15pa_seh_call(call_app_col, &a, &sn);
            CHECK(sn.caught && sn.code == 0xE0001508u, "MFAppendCollection SEH not caught");
            CHECK(elem.refs == refs_before, "MFAppendCollection SEH leaked elem ref: before=%ld after=%ld",
                  refs_before, elem.refs);
            ((IUnknown *)src_col)->lpVtbl->Release((IUnknown *)src_col);
        }
    }

    /* H15P-8 review #3: MFCreateAggregateSource, copy_attributes, type_from_attributes SEH unwind */
    if (hmf_dll && pCc && g_create_pd) {
        pfn_MFAgg pAgg = (pfn_MFAgg)GetProcAddress(hmf_dll, "MFCreateAggregateSource");
        if (pAgg) {
            void *col = NULL;
            if (SUCCEEDED(pCc(&col)) && col) {
                MockMediaSrc s1 = { g_mms_vtbl, 1, 0 };
                MockMediaSrc s2 = { g_mms_vtbl, 1, 1 };
                typedef HRESULT (WINAPI *add_el_t)(void *, void *);
                ((add_el_t)((RawCom *)col)->vtbl[5])(col, &s1);
                ((add_el_t)((RawCom *)col)->vtbl[5])(col, &s2);
                LONG refs_before = s1.refs;
                struct agg_arg aa = { pAgg, col };
                struct seh_node sn = { 0, 0 };
                h15pa_seh_call(call_agg, &aa, &sn);
                CHECK(sn.caught && sn.code == 0xE000158Au, "MFCreateAggregateSource SEH not caught");
                CHECK(s1.refs == refs_before, "MFCreateAggregateSource SEH leaked s1 ref: before=%ld after=%ld",
                      refs_before, s1.refs);
                ((IUnknown *)col)->lpVtbl->Release((IUnknown *)col);
            }
        }
        typedef HRESULT (WINAPI *pfn_CreateProf)(void **);
        pfn_CreateProf pCtp = (pfn_CreateProf)GetProcAddress(hmf_dll, "MFCreateTranscodeProfile");
        RawCom throw_attrs = { g_ta_vtbl };
        if (pCtp) {
            void *prof = NULL;
            if (SUCCEEDED(pCtp(&prof)) && prof) {
                g_copy_dest = NULL;
                struct set_aud_arg sa = { prof, &throw_attrs };
                struct seh_node sn = { 0, 0 };
                h15pa_seh_call(call_set_aud, &sa, &sn);
                CHECK(sn.caught && sn.code == 0xE000158Bu, "copy_attributes SEH not caught");
                CHECK(g_copy_dest != NULL, "copy_attributes did not invoke CopyAllItems");
                if (g_copy_dest) {
                    ULONG rem = g_copy_dest->lpVtbl->Release(g_copy_dest);
                    CHECK(rem == 0, "copy_attributes SEH leaked dest attrs: rem=%lu", rem);
                    g_copy_dest = NULL;
                }
                ((IUnknown *)prof)->lpVtbl->Release((IUnknown *)prof);
            }
        }
        pfn_MFTransTopo pTt = (pfn_MFTransTopo)GetProcAddress(hmf_dll, "MFCreateTranscodeTopology");
        typedef HRESULT (WINAPI *pfn_CreateAttrs)(void **, UINT32);
        pfn_CreateAttrs pCa = (pfn_CreateAttrs)GetProcAddress(hmf, "MFCreateAttributes");
        if (pTt && pCa) {
            void *cont = NULL;
            if (SUCCEEDED(pCa(&cont, 1)) && cont) {
                typedef HRESULT (WINAPI *set_guid_t)(void *, const GUID *, const GUID *);
                ((set_guid_t)((RawCom *)cont)->vtbl[24])(cont, &MY_MF_TRANSCODE_CONTAINERTYPE, &MY_MFTranscodeContainerType_ASF);
                MockMediaSrc dummy_src = { g_mms_vtbl, 1, 0 };
                MockProfile mp = { g_mp_vtbl, cont, &throw_attrs };
                g_copy_dest = NULL;
                struct ttopo_arg ta = { pTt, &dummy_src, &mp };
                struct seh_node sn = { 0, 0 };
                h15pa_seh_call(call_ttopo, &ta, &sn);
                CHECK(sn.caught && sn.code == 0xE000158Bu, "type_from_attributes SEH not caught");
                CHECK(g_copy_dest != NULL, "type_from_attributes did not invoke CopyAllItems");
                if (g_copy_dest) {
                    ULONG rem = g_copy_dest->lpVtbl->Release(g_copy_dest);
                    CHECK(rem == 0, "type_from_attributes SEH leaked media type: rem=%lu", rem);
                    g_copy_dest = NULL;
                }
                ((IUnknown *)cont)->lpVtbl->Release((IUnknown *)cont);
            }
        }
    }

    /* H15P-26a: MFCreateFileFromHandle on IOCP-bound FILE_FLAG_OVERLAPPED handle */
    g_step = "H15P-26a";
    typedef HRESULT (WINAPI *pfn_FileFromHandle)(DWORD, DWORD, DWORD, HANDLE, void *, void **);
    pfn_FileFromHandle pFfh = (pfn_FileFromHandle)GetProcAddress(hmf, "MFCreateFileFromHandle");
    CHECK(pFfh != NULL, "missing MFCreateFileFromHandle");
    if (pFfh) {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"h15", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(OVERLAPPED) failed err=%lu", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE iocp = CreateIoCompletionPort(hf, NULL, 0x26Au, 0);
            CHECK(iocp != NULL, "CreateIoCompletionPort(H15P-26a) failed err=%lu", GetLastError());
            void *bs = NULL;
            HRESULT hr = pFfh(3 /* READWRITE */, 0, 0, hf, NULL, &bs);
            CHECK(SUCCEEDED(hr) && bs != NULL, "MFCreateFileFromHandle(OVERLAPPED) failed: 0x%08lx", (unsigned long)hr);
            if (bs) {
                typedef HRESULT (WINAPI *bs_write_t)(void *, const BYTE *, ULONG, ULONG *);
                typedef HRESULT (WINAPI *bs_read_t)(void *, BYTE *, ULONG, ULONG *);
                typedef HRESULT (WINAPI *bs_setpos_t)(void *, UINT64);
                const BYTE payload[] = "HelloOverlappedMF26!";
                ULONG wr = 0, rd = 0;
                hr = ((bs_write_t)((RawCom *)bs)->vtbl[12])(bs, payload, sizeof(payload) - 1, &wr);
                CHECK(SUCCEEDED(hr) && wr == sizeof(payload) - 1,
                      "HandleByteStream::Write(OVERLAPPED) failed hr=0x%08lx wr=%lu", (unsigned long)hr, wr);
                hr = ((bs_setpos_t)((RawCom *)bs)->vtbl[7])(bs, 0);
                CHECK(SUCCEEDED(hr), "HandleByteStream::SetCurrentPosition(0) failed: 0x%08lx", (unsigned long)hr);
                BYTE rbuf[64]; memset(rbuf, 0, sizeof(rbuf));
                hr = ((bs_read_t)((RawCom *)bs)->vtbl[9])(bs, rbuf, sizeof(payload) - 1, &rd);
                CHECK(SUCCEEDED(hr) && rd == sizeof(payload) - 1 && memcmp(rbuf, payload, sizeof(payload) - 1) == 0,
                      "HandleByteStream::Read(OVERLAPPED) failed hr=0x%08lx rd=%lu", (unsigned long)hr, rd);
                ((IUnknown *)bs)->lpVtbl->Release((IUnknown *)bs);
            }
            if (iocp) {
                DWORD cb = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
                BOOL qok = GetQueuedCompletionStatus(iocp, &cb, &key, &pov, 0);
                CHECK(!qok && GetLastError() == WAIT_TIMEOUT,
                      "HandleByteStream posted spurious IOCP packet! qok=%d err=%lu pov=%p",
                      qok, GetLastError(), (void *)pov);
                CloseHandle(iocp);
            }
            CloseHandle(hf);
        }
        DeleteFileW(tmpfile);
    }

    /* H15P-26b: NtSaveMergedKeys to IOCP-bound FILE_FLAG_OVERLAPPED file handle */
    g_step = "H15P-26b";
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *pfn_NtSaveMergedKeys)(HANDLE, HANDLE, HANDLE);
    pfn_NtSaveMergedKeys pSmg = (pfn_NtSaveMergedKeys)GetProcAddress(hnt, "NtSaveMergedKeys");
    if (pSmg) {
        HKEY kh = NULL, kl = NULL;
        RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH15P26_H", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &kh, NULL);
        RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH15P26_L", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &kl, NULL);
        DWORD v1 = 0x11223344u, v2 = 0x55667788u;
        RegSetValueExW(kh, L"A", 0, REG_DWORD, (const BYTE *)&v1, sizeof(v1));
        RegSetValueExW(kl, L"B", 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2));

        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"h15", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(OVERLAPPED hive) failed");
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE iocp = CreateIoCompletionPort(hf, NULL, 0x26Bu, 0);
            CHECK(iocp != NULL, "CreateIoCompletionPort(H15P-26b) failed err=%lu", GetLastError());
            LONG st = pSmg((HANDLE)kh, (HANDLE)kl, hf);
            CHECK(st == 0, "NtSaveMergedKeys(OVERLAPPED) failed status=0x%08lx", (unsigned long)st);
            LARGE_INTEGER sz = { 0 };
            GetFileSizeEx(hf, &sz);
            CHECK(sz.QuadPart >= 4096, "NtSaveMergedKeys(OVERLAPPED) hive too small: %lld", (long long)sz.QuadPart);
            if (iocp) {
                DWORD cb = 0; ULONG_PTR key = 0; OVERLAPPED *pov = NULL;
                BOOL qok = GetQueuedCompletionStatus(iocp, &cb, &key, &pov, 0);
                CHECK(!qok && GetLastError() == WAIT_TIMEOUT,
                      "NtSaveMergedKeys posted spurious IOCP packet! qok=%d err=%lu pov=%p",
                      qok, GetLastError(), (void *)pov);
                CloseHandle(iocp);
            }
            CloseHandle(hf);
        }
        DeleteFileW(tmpfile);
        if (kh) RegCloseKey(kh);
        if (kl) RegCloseKey(kl);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH15P26_H");
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH15P26_L");
    }
}

/* ============================================================================
 * 8. H15P-11: dialog.cpp DefDlgProcW NX DLGPROC guard & SEH unwind
 * ============================================================================ */
static INT_PTR CALLBACK seh_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_APP + 1) RaiseException(0xE0001511u, 0, 0, NULL);
    return FALSE;
}
struct dlg_msg_arg { HWND h; };
static void call_def_dlg_seh(void *p)
{
    struct dlg_msg_arg *a = (struct dlg_msg_arg *)p;
    DefDlgProcW(a->h, WM_APP + 1, 0, 0);
}

static void test_h15p11_dialog(void)
{
    g_step = "H15P-11";
    struct {
        DLGTEMPLATE t;
        WORD menu, cls, title;
    } tpl;
    memset(&tpl, 0, sizeof(tpl));
    tpl.t.style = WS_POPUP;
    tpl.t.cx = 40; tpl.t.cy = 20;

    HWND hdlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), &tpl.t, NULL, seh_dlg_proc, 0);
    CHECK(hdlg != NULL, "CreateDialogIndirectParamW failed err=%lu", GetLastError());
    if (!hdlg) return;

    /* SEH unwind out of DefDlgProcW */
    struct dlg_msg_arg da = { hdlg };
    struct seh_node sn = { 0, 0 };
    h15pa_seh_call(call_def_dlg_seh, &da, &sn);
    CHECK(sn.caught && sn.code == 0xE0001511u, "DefDlgProcW SEH not caught");

    /* NX DWLP_DLGPROC -> must not crash with NX SIGSEGV */
    SetWindowLongPtrW(hdlg, DWLP_DLGPROC, (LONG_PTR)g_nx_page);
    LRESULT r = DefDlgProcW(hdlg, WM_APP + 2, 0, 0);
    (void)r;
    CHECK(IsWindow(hdlg), "dialog invalid after NX DefDlgProcW");

    SetWindowLongPtrW(hdlg, DWLP_DLGPROC, 0);
    DestroyWindow(hdlg);
}

/* ============================================================================
 * 9. H15P-12 & H15P-16: menu.cpp probes & MF_POPUP invalid HMENU
 * ============================================================================ */
static void test_h15p12_h15p16_menu(void)
{
    g_step = "H15P-16";
    HMENU hm = CreatePopupMenu();
    CHECK(hm != NULL, "CreatePopupMenu failed");
    if (!hm) return;
    CHECK(AppendMenuW(hm, MF_STRING, 100, L"ItemOne"), "AppendMenuW valid failed");
    CHECK(GetMenuItemCount(hm) == 1, "expected 1 menu item");

    HMENU bad_sub = (HMENU)(uintptr_t)0x00DEAD01u;
    SetLastError(0);
    CHECK(!AppendMenuW(hm, MF_POPUP, (UINT_PTR)bad_sub, L"BadPopup"),
          "AppendMenuW(MF_POPUP, bad HMENU) must return FALSE");
    CHECK(GetLastError() == ERROR_INVALID_MENU_HANDLE,
          "AppendMenuW(MF_POPUP, bad) err=%lu expected 1401", GetLastError());
    CHECK(GetMenuItemCount(hm) == 1, "AppendMenuW(MF_POPUP, bad) still inserted item! count=%d", GetMenuItemCount(hm));

    SetLastError(0);
    CHECK(!InsertMenuW(hm, 0, MF_BYPOSITION | MF_POPUP, (UINT_PTR)bad_sub, L"BadIns"),
          "InsertMenuW(MF_POPUP, bad HMENU) must return FALSE");
    CHECK(GetLastError() == ERROR_INVALID_MENU_HANDLE,
          "InsertMenuW(MF_POPUP, bad) err=%lu expected 1401", GetLastError());
    CHECK(GetMenuItemCount(hm) == 1, "InsertMenuW(MF_POPUP, bad) still inserted item!");

    SetLastError(0);
    CHECK(!ModifyMenuW(hm, 0, MF_BYPOSITION | MF_POPUP, (UINT_PTR)bad_sub, L"BadMod"),
          "ModifyMenuW(MF_POPUP, bad HMENU) must return FALSE");
    CHECK(GetLastError() == ERROR_INVALID_MENU_HANDLE,
          "ModifyMenuW(MF_POPUP, bad) err=%lu expected 1401", GetLastError());
    WCHAR txt[32] = { 0 };
    CHECK(GetMenuStringW(hm, 0, txt, 32, MF_BYPOSITION) == 7 && wcscmp(txt, L"ItemOne") == 0,
          "ModifyMenuW(MF_POPUP, bad) clobbered existing item!");

    /* H15P-12: invalid/RO output buffers in GetMenuInfo / GetMenuStringW / GetMenuStringA / GetMenuItemInfoW */
    g_step = "H15P-12";
    SetLastError(0);
    CHECK(!GetMenuInfo(hm, (LPMENUINFO)g_bad_ptr), "GetMenuInfo(bad) must return FALSE");
    MENUINFO mi_ro;
    memset(&mi_ro, 0, sizeof(mi_ro));
    mi_ro.cbSize = sizeof(mi_ro);
    mi_ro.fMask = MIM_STYLE;
    /* Copy valid MENUINFO header to a RO page and test write fault */
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READWRITE, &oldp);
    memcpy(g_ro_page, &mi_ro, sizeof(mi_ro));
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    CHECK(!GetMenuInfo(hm, (LPMENUINFO)g_ro_page), "GetMenuInfo(RO) must return FALSE");

    CHECK(GetMenuStringW(hm, 0, (LPWSTR)g_ro_page, 32, MF_BYPOSITION) == 0,
          "GetMenuStringW(RO) must return 0");
    CHECK(GetMenuStringA(hm, 0, (LPSTR)g_ro_page, 32, MF_BYPOSITION) == 0,
          "GetMenuStringA(RO) must return 0");

    MENUITEMINFOW mii;
    memset(&mii, 0, sizeof(mii));
    mii.cbSize = sizeof(mii);
    mii.fMask = MIIM_STRING;
    mii.dwTypeData = (LPWSTR)g_ro_page;
    mii.cch = 32;
    CHECK(!GetMenuItemInfoW(hm, 0, TRUE, &mii), "GetMenuItemInfoW(RO dwTypeData) must return FALSE");

    DestroyMenu(hm);
}

/* ============================================================================
 * 10. H15P-13 & H15P-23: p3_com_sat.cpp probes & PropertySet SEH unwind
 * ============================================================================ */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    int throw_on_ar;
} MockInsp;
static HRESULT WINAPI mi_qi(MockInsp *m, REFIID r, void **o) { (void)m; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mi_ar(MockInsp *m)
{
    LONG v = InterlockedIncrement(&m->refs);
    if (m->throw_on_ar > 0 && v == m->throw_on_ar) {
        InterlockedDecrement(&m->refs);
        RaiseException(0xE0001523u, 0, 0, NULL);
    }
    return (ULONG)v;
}
static ULONG WINAPI mi_rel(MockInsp *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI mi_stub(MockInsp *m) { (void)m; return E_NOTIMPL; }
static void *g_mi_vtbl[6] = {
    (void *)mi_qi, (void *)mi_ar, (void *)mi_rel,
    (void *)mi_stub, (void *)mi_stub, (void *)mi_stub
};

struct pset_gv_arg { void *map; };
static void call_pset_getview(void *p)
{
    struct pset_gv_arg *a = (struct pset_gv_arg *)p;
    typedef HRESULT (WINAPI *gv_t)(void *, void **);
    void *v = NULL;
    ((gv_t)((RawCom *)a->map)->vtbl[9])(a->map, &v);
}
struct pset_sp_arg { void *view; };
static void call_pset_split(void *p)
{
    struct pset_sp_arg *a = (struct pset_sp_arg *)p;
    typedef HRESULT (WINAPI *sp_t)(void *, void **, void **);
    void *v1 = NULL, *v2 = NULL;
    ((sp_t)((RawCom *)a->view)->vtbl[9])(a->view, &v1, &v2);
}

static void test_h15p13_h15p23_p3_com_sat(void)
{
    /* H15P-13: xolehlp, actxprxy, mtxdm unprobed output/GUID pointers */
    g_step = "H15P-13";
    HMODULE hx = LoadLibraryA("xolehlp.dll");
    if (hx) {
        typedef HRESULT (__cdecl *pfn_DtcGetTM)(const char *, const char *, const GUID *, DWORD, WORD, void *, void **);
        pfn_DtcGetTM pDtc = (pfn_DtcGetTM)GetProcAddress(hx, "DtcGetTransactionManager");
        CHECK(pDtc != NULL, "missing DtcGetTransactionManager");
        if (pDtc) {
            void *pv = NULL;
            CHECK(pDtc(NULL, NULL, (const GUID *)g_bad_ptr, 0, 0, NULL, &pv) == E_INVALIDARG,
                  "DtcGetTransactionManager(bad riid) failed");
            CHECK(pDtc(NULL, NULL, &MY_IID_ITransactionDispenser, 0, 0, NULL, (void **)g_bad_ptr) == E_INVALIDARG,
                  "DtcGetTransactionManager(bad ppv) failed");
            CHECK(pDtc(NULL, NULL, &MY_IID_ITransactionDispenser, 0, 0, NULL, &pv) == S_OK && pv != NULL,
                  "DtcGetTransactionManager valid failed");
            if (pv) {
                typedef HRESULT (WINAPI *get_opt_t)(void *, void **);
                typedef HRESULT (WINAPI *beg_tx_t)(void *, void *, LONG, ULONG, void *, void **);
                typedef HRESULT (WINAPI *get_info_t)(void *, void *);
                CHECK(((get_opt_t)((RawCom *)pv)->vtbl[3])(pv, (void **)g_bad_ptr) == E_INVALIDARG,
                      "GetOptionsObject(bad) failed");
                CHECK(((beg_tx_t)((RawCom *)pv)->vtbl[4])(pv, NULL, 0, 0, NULL, (void **)g_bad_ptr) == E_INVALIDARG,
                      "BeginTransaction(bad) failed");
                void *tx = NULL;
                if (SUCCEEDED(((beg_tx_t)((RawCom *)pv)->vtbl[4])(pv, NULL, 0, 0, NULL, &tx)) && tx) {
                    CHECK(((get_info_t)((RawCom *)tx)->vtbl[5])(tx, g_bad_ptr) == E_INVALIDARG,
                          "GetTransactionInfo(bad) failed");
                    ((IUnknown *)tx)->lpVtbl->Release((IUnknown *)tx);
                }
                ((IUnknown *)pv)->lpVtbl->Release((IUnknown *)pv);
            }
        }
    }
    HMODULE ha = LoadLibraryA("actxprxy.dll");
    if (ha) {
        typedef void (WINAPI *pfn_GetProxyDllInfo)(const void ***, const GUID **);
        pfn_GetProxyDllInfo pGpi = (pfn_GetProxyDllInfo)GetProcAddress(ha, "GetProxyDllInfo");
        if (pGpi) pGpi((const void ***)g_bad_ptr, (const GUID **)g_bad_ptr);
    }
    HMODULE hm = LoadLibraryA("mtxdm.dll");
    if (hm) {
        typedef HRESULT (__cdecl *pfn_GetDM)(void **);
        pfn_GetDM pGdm = (pfn_GetDM)GetProcAddress(hm, "GetDispenserManager");
        if (pGdm) {
            CHECK(pGdm((void **)g_bad_ptr) == E_INVALIDARG, "GetDispenserManager(bad) failed");
        }
    }

    /* H15P-23: RoPropertySetImpl::GetView & RoPropertySetViewImpl::Split SEH unwind */
    g_step = "H15P-23";
    HMODULE hcb = LoadLibraryA("combase.dll");
    HMODULE hwt = LoadLibraryA("wintypes.dll");
    if (!hcb || !hwt) { CHECK(0, "LoadLibrary combase/wintypes failed"); return; }
    typedef HRESULT (WINAPI *pfn_CreateStr)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pfn_DeleteStr)(void *);
    typedef HRESULT (WINAPI *pfn_CreatePset)(void **);
    pfn_CreateStr pWcs = (pfn_CreateStr)GetProcAddress(hcb, "WindowsCreateString");
    pfn_DeleteStr pWds = (pfn_DeleteStr)GetProcAddress(hcb, "WindowsDeleteString");
    pfn_CreatePset pCps = (pfn_CreatePset)GetProcAddress(hwt, "RoCreateNonAgilePropertySet");
    if (!pWcs || !pWds || !pCps) { CHECK(0, "missing RoCreateNonAgilePropertySet"); return; }

    void *hs_a = NULL, *hs_b = NULL;
    pWcs(L"a_first", 7, &hs_a);
    pWcs(L"b_second", 8, &hs_b);
    void *ps_unk = NULL;
    HRESULT hr = pCps(&ps_unk);
    CHECK(SUCCEEDED(hr) && ps_unk != NULL, "RoCreateNonAgilePropertySet failed: 0x%08lx", (unsigned long)hr);
    if (ps_unk) {
        void *map = NULL;
        hr = ((IUnknown *)ps_unk)->lpVtbl->QueryInterface((IUnknown *)ps_unk, &MY_IID_IMap_HSTRING_Object, &map);
        CHECK(SUCCEEDED(hr) && map != NULL, "QI IMap failed: 0x%08lx", (unsigned long)hr);
        if (map) {
            MockInsp objA = { g_mi_vtbl, 1, 0 };
            MockInsp objB = { g_mi_vtbl, 1, 0 };
            typedef HRESULT (WINAPI *ins_t)(void *, void *, void *, BYTE *);
            BYTE rep = 0;
            CHECK(SUCCEEDED(((ins_t)((RawCom *)map)->vtbl[10])(map, hs_a, &objA, &rep)), "Insert A failed");
            CHECK(SUCCEEDED(((ins_t)((RawCom *)map)->vtbl[10])(map, hs_b, &objB, &rep)), "Insert B failed");

            /* Test GetView SEH when objB AddRef throws */
            objB.throw_on_ar = objB.refs + 1;
            LONG a_before = objA.refs;
            struct pset_gv_arg ga = { map };
            struct seh_node sn = { 0, 0 };
            h15pa_seh_call(call_pset_getview, &ga, &sn);
            CHECK(sn.caught && sn.code == 0xE0001523u, "PropertySet::GetView SEH not caught");
            CHECK(objA.refs == a_before, "PropertySet::GetView SEH leaked objA ref: before=%ld after=%ld",
                  a_before, objA.refs);

            /* Now get a valid view, then test Split SEH when objB AddRef throws */
            objB.throw_on_ar = 0;
            typedef HRESULT (WINAPI *gv_t)(void *, void **);
            void *view = NULL;
            hr = ((gv_t)((RawCom *)map)->vtbl[9])(map, &view);
            CHECK(SUCCEEDED(hr) && view != NULL, "PropertySet::GetView valid failed");
            if (view) {
                objB.throw_on_ar = objB.refs + 1;
                LONG a_before_sp = objA.refs;
                struct pset_sp_arg sa = { view };
                sn.caught = 0; sn.code = 0;
                h15pa_seh_call(call_pset_split, &sa, &sn);
                CHECK(sn.caught && sn.code == 0xE0001523u, "PropertySetView::Split SEH not caught");
                CHECK(objA.refs == a_before_sp, "PropertySetView::Split SEH leaked objA ref: before=%ld after=%ld",
                      a_before_sp, objA.refs);
                ((IUnknown *)view)->lpVtbl->Release((IUnknown *)view);
            }
            ((IUnknown *)map)->lpVtbl->Release((IUnknown *)map);
        }
        ((IUnknown *)ps_unk)->lpVtbl->Release((IUnknown *)ps_unk);
    }
    pWds(hs_a); pWds(hs_b);
}

/* ============================================================================
 * 11. H15P-25: listview.cpp LVM_INSERTMARKHITTEST 64-bit distance on tall LV
 * ============================================================================ */
static void test_h15p25_listview(void)
{
    g_step = "H15P-25";
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    HWND hlv = CreateWindowExW(0, WC_LISTVIEWW, L"",
                               WS_POPUP | LVS_REPORT | LVS_NOCOLUMNHEADER,
                               0, 0, 200, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hlv != NULL, "CreateWindowExW ListView failed err=%lu", GetLastError());
    if (!hlv) return;

    LVCOLUMNW col; memset(&col, 0, sizeof(col));
    col.mask = LVCF_WIDTH; col.cx = 150;
    SendMessageW(hlv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);

    /* Insert 3500 items so bottom items have y > 50000 px (> sqrt(2^31) = 46340) */
    LVITEMW it; memset(&it, 0, sizeof(it));
    it.mask = LVIF_TEXT;
    it.pszText = (LPWSTR)L"Row";
    for (int i = 0; i < 3500; i++) {
        it.iItem = i;
        SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    }

    RECT r0 = { 0 }, rlast = { 0 };
    r0.left = LVIR_BOUNDS;
    SendMessageW(hlv, LVM_GETITEMRECT, 0, (LPARAM)&r0);
    rlast.left = LVIR_BOUNDS;
    SendMessageW(hlv, LVM_GETITEMRECT, 3499, (LPARAM)&rlast);
    CHECK(rlast.top > 46341, "expected tall listview > 46341px, got rlast.top=%ld", (long)rlast.top);

    POINT pt = { (r0.left + r0.right) / 2, (r0.top + r0.bottom) / 2 };
    LVINSERTMARK im; memset(&im, 0, sizeof(im));
    im.cbSize = sizeof(im);
    BOOL ok = (BOOL)SendMessageW(hlv, LVM_INSERTMARKHITTEST, (WPARAM)&pt, (LPARAM)&im);
    CHECK(ok && im.iItem == 0,
          "LVM_INSERTMARKHITTEST on item 0 got ok=%d iItem=%d (expected 0)", ok, im.iItem);
    DestroyWindow(hlv);
}

int main(void)
{
    g_nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (!g_nx_page || !g_ro_page) { printf("FAIL alloc\n"); return 1; }
    memset(g_nx_page, 0xC3, 4096); /* RET opcode in non-executable RW page */

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_h15p1_self_context();
    test_h15p3_ole32();
    test_h15p2_hlink();
    test_h15p5_h264_mft();
    test_h15p6_h15p9_mfformat();
    test_h15p7_dxva_ifaces_run();
    test_h15p8_sib23_h15p26();
    test_h15p11_dialog();
    test_h15p12_h15p16_menu();
    test_h15p13_h15p23_p3_com_sat();
    test_h15p25_listview();

    CoUninitialize();
    VirtualFree(g_nx_page, 0, MEM_RELEASE);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H15P_A_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15P_A_1440 OK\n");
    return 0;
}
