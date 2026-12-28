/*
 * Regression test for Hunt 23 Class 3B (tt_cond_wait_look) + Slice 5 Media/Web P1/P2 fixes:
 *   1. Class 3B ExitProcess clean exit (no 5s watchdog hang):
 *      - shlwapi_misc.cpp:443 (SetProcessReference waiting while reader holds AddRef)
 *      - msacm.cpp:1704,1712 (acmDriverRemove waiting while driver proc is active; no cached ending)
 *   2. mf_dxva_ifaces.cpp:
 *      - UpdateNodeAttributes: SEH unwind cleans up heap-boxed updates + node ref; lifted >1024 cap + overflow check
 *      - RegisterMFTs: lifted >256 count/in/out caps + overflow check
 *      - SetBufferingParams: lifted >64 cBuckets cap + overflow check
 *   3. dxva2.cpp:
 *      - SetVideoProcessStreamState (PALETTE): SEH unwind in SW plugin callback leaves no leak / corrupt cache; happy path works
 *   4. mfbuffer.cpp:
 *      - UninitializeSampleAllocator: SEH unwind in IMFVideoSampleAllocatorNotifyEx::NotifyPrune cleans up heap-boxed pruned deque + refs
 *   5. p2_web_mshtml_classes.cpp:
 *      - IMarkupServices::CloneElement: truncated/unmapped cloned vtable returns E_INVALIDARG (no fault); valid cloned succeeds
 *   6. mshtml_dom.cpp:
 *      - <SELECT> indexed DISPID >100000 resolves & invokes cleanly; >INT32_MAX-0x50000000 rejected cleanly
 *   7. dshow_render.cpp:
 *      - ds_disp_get_ids (IBasicVideo::GetIDsOfNames): cNames >256 returns DISP_E_UNKNOWNNAME (not E_POINTER) with valid ids[0]
 *   8. p2_web_ifaces.cpp:
 *      - VBSAX / DTD walk: SEH unwind in startElement/comment/startDTD/internalEntityDecl/notationDecl/PI cleanly unwinds; happy path succeeds
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <d3d9.h>
#include <dxvahd.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_CODE 0xE0002355u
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

#define VT(o) (*(void ***)(o))
static ULONG com_rel(void *o) { return ((ULONG (WINAPI *)(void *))VT(o)[2])(o); }
static HRESULT com_qi(void *o, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(o)[0])(o, iid, out); }
static HRESULT WINAPI dummy_notimpl(void *s) { (void)s; return E_NOTIMPL; }

/* ================================================================== 1. Class 3B child modes */
static HANDLE g_ev_in = NULL;

typedef struct { void **vt; } BlockUnk;
static HRESULT WINAPI block_qi(BlockUnk *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI block_addref(BlockUnk *s)
{
    (void)s;
    SetEvent(g_ev_in);
    Sleep(60000);
    return 2;
}
static ULONG WINAPI block_rel(BlockUnk *s) { (void)s; return 1; }
static void *g_block_vt[] = { (void *)block_qi, (void *)block_addref, (void *)block_rel };
static BlockUnk g_block_unk = { g_block_vt };

static DWORD WINAPI shl_reader_thr(void *p)
{
    typedef HRESULT (WINAPI *get_fn)(IUnknown **);
    IUnknown *u = NULL;
    ((get_fn)p)(&u);
    return 0;
}
static DWORD WINAPI shl_clear_thr(void *p)
{
    typedef void (WINAPI *set_fn)(IUnknown *);
    ((set_fn)p)(NULL);
    return 0;
}
static int run_child_shlwapi(void)
{
    HMODULE shc = LoadLibraryA("shcore.dll");
    if (!shc) return 10;
    void *pSet = (void *)GetProcAddress(shc, "SetProcessReference");
    void *pGet = (void *)GetProcAddress(shc, "GetProcessReference");
    if (!pSet || !pGet) return 11;
    g_ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    ((void (WINAPI *)(IUnknown *))pSet)((IUnknown *)&g_block_unk);
    HANDLE t1 = CreateThread(NULL, 0, shl_reader_thr, pGet, 0, NULL);
    WaitForSingleObject(g_ev_in, 2000);
    HANDLE t2 = CreateThread(NULL, 0, shl_clear_thr, pSet, 0, NULL);
    Sleep(40);
    ExitProcess(0);
    CloseHandle(t1); CloseHandle(t2);
    return 12;
}

static LRESULT CALLBACK acm_block_proc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)h; (void)l1; (void)l2;
    if (msg == 0x0001 /* DRV_LOAD */ || msg == 0x0002 /* DRV_ENABLE */ || msg == 0x0003 /* DRV_OPEN */) return 1;
    if (msg == 0x6004 /* ACMDM_DRIVER_DETAILS */) {
        SetEvent(g_ev_in);
        Sleep(60000);
    }
    return 0;
}
typedef MMRESULT (WINAPI *acm_add_fn)(LPHACMDRIVERID, HINSTANCE, LPARAM, DWORD, DWORD);
typedef MMRESULT (WINAPI *acm_rem_fn)(HACMDRIVERID, DWORD);
typedef MMRESULT (WINAPI *acm_det_fn)(HACMDRIVERID, LPACMDRIVERDETAILSW, DWORD);
struct acm_ctx { HACMDRIVERID id; acm_det_fn det; acm_rem_fn rem; };
static DWORD WINAPI acm_user_thr(void *p)
{
    struct acm_ctx *c = (struct acm_ctx *)p;
    ACMDRIVERDETAILSW d;
    memset(&d, 0, sizeof(d));
    d.cbStruct = sizeof(d);
    c->det(c->id, &d, 0);
    return 0;
}
static DWORD WINAPI acm_rem_thr(void *p)
{
    struct acm_ctx *c = (struct acm_ctx *)p;
    c->rem(c->id, 0);
    return 0;
}
static int run_child_msacm(void)
{
    HMODULE m = LoadLibraryA("msacm32.dll");
    if (!m) return 20;
    acm_add_fn pAdd = (acm_add_fn)(void *)GetProcAddress(m, "acmDriverAddW");
    acm_rem_fn pRem = (acm_rem_fn)(void *)GetProcAddress(m, "acmDriverRemove");
    acm_det_fn pDet = (acm_det_fn)(void *)GetProcAddress(m, "acmDriverDetailsW");
    if (!pAdd || !pRem || !pDet) return 21;
    HACMDRIVERID hadid = NULL;
    if (pAdd(&hadid, GetModuleHandleA(NULL), (LPARAM)acm_block_proc, 0, ACM_DRIVERADDF_FUNCTION) != 0 || !hadid) return 22;
    g_ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct acm_ctx ctx = { hadid, pDet, pRem };
    HANDLE t1 = CreateThread(NULL, 0, acm_user_thr, &ctx, 0, NULL);
    WaitForSingleObject(g_ev_in, 2000);
    HANDLE t2 = CreateThread(NULL, 0, acm_rem_thr, &ctx, 0, NULL);
    Sleep(40);
    ExitProcess(0);
    CloseHandle(t1); CloseHandle(t2);
    return 23;
}

static void run_exit_child(const char *arg, const char *label)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "%s GetModuleFileNameA", label);
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    DWORD t0 = GetTickCount();
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "%s CreateProcessA", label);
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 2500);
    DWORD dt = GetTickCount() - t0;
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CHECK(w == WAIT_OBJECT_0 && ec == 0, "%s child exit w=%lu ec=%lu dt=%lu ms", label, (unsigned long)w, (unsigned long)ec, (unsigned long)dt);
}

/* ================================================================== 2. mf_dxva_ifaces */
static const GUID K_IID_IMFTopologyNodeAttributeEditor = { 0x676aa6dd, 0x238a, 0x410d, { 0xbb,0x99,0x65,0x66,0x8d,0x01,0x60,0x5a } };
static const GUID K_MF_TOPONODE_ATTR_ED_SVC            = { 0x65656e1a, 0x077f, 0x4472, { 0x83,0xef,0x31,0x6f,0x11,0xd5,0x08,0x7a } };
static const GUID K_IID_IMFLocalMFTRegistration        = { 0x149c4d73, 0xb4be, 0x4f8d, { 0x8b,0x87,0x07,0x9e,0x92,0x6b,0x6a,0xdd } };
static const GUID K_MF_LOCAL_MFT_REG_SVC               = { 0xddf5cf9c, 0x4506, 0x45aa, { 0xab,0xf0,0x6d,0x5d,0x94,0xdd,0x1b,0x4a } };
static const GUID K_IID_IMFByteStreamBuffering         = { 0x6d66d782, 0x1d4f, 0x4db7, { 0x8c,0x63,0xcb,0x8c,0x77,0xf1,0xef,0x5e } };
static const GUID K_MF_TOPONODE_DECODER                = { 0x494bbcf4, 0xb031, 0x4e38, { 0x97,0xc4,0xd5,0x42,0x2d,0xd6,0x18,0xdc } };
static const GUID K_MFT_CAT_VIDPROC                    = { 0x302ea3fc, 0xaa5f, 0x47f9, { 0x9f,0x7a,0xc2,0x18,0x8b,0xb1,0x63,0x02 } };
static const GUID K_MFMediaType_Video                  = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID K_MFVideoFormat_RGB32                = { 0x00000016, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID K_MF_MT_MAJOR_TYPE                   = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID K_MF_MT_SUBTYPE                      = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };
static const GUID K_MF_MT_FRAME_SIZE                   = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8,0x34,0x72,0x03,0x08,0x49,0xa3,0x7d } };

typedef struct __attribute__((aligned(8))) {
    ULONGLONG NodeId;
    GUID guidAttributeKey;
    DWORD attrType;
    union __attribute__((aligned(8))) { UINT32 u32; ULONGLONG u64; double d; };
} T_TopoAttrUpd;

typedef struct { GUID maj, sub; } T_MftTypeInfo;
typedef struct {
    GUID clsid, cat;
    UINT32 flags;
    const WCHAR *name;
    DWORD cIn; const T_MftTypeInfo *pIn;
    DWORD cOut; const T_MftTypeInfo *pOut;
} T_MftRegInfo;

typedef struct { DWORD dwBitrate; DWORD msBufferWindow; } T_LeakyBucket;
typedef struct __attribute__((aligned(8))) {
    ULONGLONG cbTotalFileSize;
    ULONGLONG cbPlayableDataSize;
    T_LeakyBucket *prgBuckets;
    DWORD cBuckets;
    ULONGLONG qwNetBufferingTime;
    ULONGLONG qwExtraBufferingTimeDuringSeek;
    ULONGLONG qwPlayDuration;
    float dRate;
} T_BufParams;

static void test_mf_dxva_ifaces(HMODULE mfplat, HMODULE mf)
{
    typedef HRESULT (WINAPI *mk_topo_t)(void **);
    typedef HRESULT (WINAPI *mk_node_t)(DWORD, void **);
    typedef HRESULT (WINAPI *mk_sess_t)(void *, void **);
    typedef HRESULT (WINAPI *get_svc_t)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *mk_tmp_t)(DWORD, DWORD, DWORD, void **);
    mk_topo_t pTopo = (mk_topo_t)(void *)GetProcAddress(mf, "MFCreateTopology");
    mk_node_t pNode = (mk_node_t)(void *)GetProcAddress(mf, "MFCreateTopologyNode");
    mk_sess_t pSess = (mk_sess_t)(void *)GetProcAddress(mf, "MFCreateMediaSession");
    get_svc_t pSvc  = (get_svc_t)(void *)GetProcAddress(mf, "MFGetService");
    mk_tmp_t  pTmp  = (mk_tmp_t)(void *)GetProcAddress(mfplat, "MFCreateTempFile");
    CHECK(pTopo && pNode && pSess && pSvc && pTmp, "mf exports present");
    if (!pTopo || !pNode || !pSess || !pSvc || !pTmp) return;

    /* 2a. UpdateNodeAttributes: >1024 updates + overflow */
    void *topo = NULL, *node = NULL, *ed = NULL;
    CHECK(pTopo(&topo) == S_OK && topo, "MFCreateTopology");
    CHECK(pNode(1 /* TRANSFORM */, &node) == S_OK && node, "MFCreateTopologyNode");
    if (topo && node) {
        ULONGLONG tid = 0, nid = 0;
        CHECK(((HRESULT (WINAPI *)(void *, void *))VT(topo)[34])(topo, node) == S_OK, "AddNode");
        CHECK(((HRESULT (WINAPI *)(void *, ULONGLONG *))VT(topo)[33])(topo, &tid) == S_OK, "GetTopologyID");
        CHECK(((HRESULT (WINAPI *)(void *, ULONGLONG *))VT(node)[36])(node, &nid) == S_OK, "GetTopoNodeID");
        CHECK(com_qi(topo, &K_IID_IMFTopologyNodeAttributeEditor, &ed) == S_OK && ed, "QI TopoNodeAttrEditor");
        if (ed) {
            DWORD N = 1025;
            T_TopoAttrUpd *upds = (T_TopoAttrUpd *)calloc(N, sizeof(T_TopoAttrUpd));
            for (DWORD i = 0; i < N; i++) {
                upds[i].NodeId = nid;
                upds[i].guidAttributeKey = K_MF_TOPONODE_DECODER;
                upds[i].attrType = 19; /* UINT32 */
                upds[i].u32 = i + 1;
            }
            HRESULT hr = ((HRESULT (WINAPI *)(void *, ULONGLONG, DWORD, T_TopoAttrUpd *))VT(ed)[3])(ed, tid, N, upds);
            CHECK(hr == S_OK, "UpdateNodeAttributes(1025) hr=0x%08lx", (unsigned long)hr);
            UINT32 got = 0;
            CHECK(((HRESULT (WINAPI *)(void *, const GUID *, UINT32 *))VT(node)[7])(node, &K_MF_TOPONODE_DECODER, &got) == S_OK && got == 1025,
                  "UpdateNodeAttributes last val=%u", (unsigned)got);
            HRESULT ovhr = ((HRESULT (WINAPI *)(void *, ULONGLONG, DWORD, T_TopoAttrUpd *))VT(ed)[3])(ed, tid, 0x40000001u, upds);
            CHECK(ovhr == E_INVALIDARG || ovhr == E_POINTER, "UpdateNodeAttributes overflow hr=0x%08lx", (unsigned long)ovhr);
            /* Early-exit paths clean up heap-boxed updates + node refs */
            upds[0].attrType = 999;
            CHECK(((HRESULT (WINAPI *)(void *, ULONGLONG, DWORD, T_TopoAttrUpd *))VT(ed)[3])(ed, tid, 1, upds) == E_INVALIDARG, "UpdateNodeAttributes bad attrType");
            upds[0].attrType = 19; upds[0].NodeId = nid + 9999;
            CHECK(FAILED(((HRESULT (WINAPI *)(void *, ULONGLONG, DWORD, T_TopoAttrUpd *))VT(ed)[3])(ed, tid, 1, upds)), "UpdateNodeAttributes missing node");
            free(upds);
            com_rel(ed);
        }
    }
    if (node) com_rel(node);
    if (topo) com_rel(topo);

    /* 2b. IMFLocalMFTRegistration (>256 types) */
    void *sess = NULL, *lmr = NULL;
    CHECK(pSess(NULL, &sess) == S_OK && sess, "MFCreateMediaSession");
    if (sess) {
        CHECK(pSvc(sess, &K_MF_LOCAL_MFT_REG_SVC, &K_IID_IMFLocalMFTRegistration, &lmr) == S_OK && lmr, "GetService LocalMftReg");
        if (lmr) {
            T_MftTypeInfo types[260];
            for (int i = 0; i < 260; i++) { types[i].maj = K_MFMediaType_Video; types[i].sub = K_MFVideoFormat_RGB32; }
            T_MftRegInfo ri;
            memset(&ri, 0, sizeof(ri));
            ri.clsid = (GUID){ 0x11223344, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
            ri.cat = K_MFT_CAT_VIDPROC;
            ri.name = L"BigTypesMFT";
            ri.cIn = 260; ri.pIn = types;
            ri.cOut = 260; ri.pOut = types;
            HRESULT hr = ((HRESULT (WINAPI *)(void *, T_MftRegInfo *, DWORD))VT(lmr)[3])(lmr, &ri, 1);
            CHECK(hr == S_OK, "RegisterMFTs(cIn=260,cOut=260) hr=0x%08lx", (unsigned long)hr);
            com_rel(lmr);
        }
        ((HRESULT (WINAPI *)(void *))VT(sess)[13])(sess); /* Shutdown */
        com_rel(sess);
    }

    /* 2c. IMFByteStreamBuffering: >64 buckets */
    void *bs = NULL, *buf = NULL;
    CHECK(pTmp(3 /* READWRITE */, 4 /* DELETE_IF_EXIST */, 0, &bs) == S_OK && bs, "MFCreateTempFile");
    if (bs) {
        CHECK(com_qi(bs, &K_IID_IMFByteStreamBuffering, &buf) == S_OK && buf, "QI IMFByteStreamBuffering");
        if (buf) {
            T_LeakyBucket bk[65];
            memset(bk, 0, sizeof(bk));
            for (int i = 0; i < 65; i++) { bk[i].dwBitrate = 100000 + i; bk[i].msBufferWindow = 500; }
            T_BufParams bp;
            memset(&bp, 0, sizeof(bp));
            bp.cbTotalFileSize = 4096; bp.dRate = 1.0f; bp.prgBuckets = bk; bp.cBuckets = 65;
            HRESULT hr = ((HRESULT (WINAPI *)(void *, T_BufParams *))VT(buf)[3])(buf, &bp);
            CHECK(hr == S_OK, "SetBufferingParams(cBuckets=65) hr=0x%08lx", (unsigned long)hr);
            com_rel(buf);
        }
        com_rel(bs);
    }
}

/* ================================================================== 3. dxva2 SEH unwind */
static const GUID K_IID_D3D9Ex = { 0xb18b10ce, 0x2649, 0x405a, { 0x87,0x0f,0x95,0xf7,0x77,0xd4,0x31,0x3a } };
static const GUID K_SW_VP_GUID = { 0x22334455, 0x6677, 0x8899, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11 } };
typedef struct { void **vt; LONG refs; } MockD3D9;
static HRESULT WINAPI d9_qi(MockD3D9 *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &K_IID_D3D9Ex)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI d9_ar(MockD3D9 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI d9_rl(MockD3D9 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_d9_vt[140];

static int g_dxva_raise = 0, g_dxva_seen_pal = 0;
static HRESULT CALLBACK dx_cdev(IDirect3DDevice9Ex *d, HANDLE *h) { (void)d; *h = (HANDLE)0x301; return S_OK; }
static HRESULT CALLBACK dx_ddev(HANDLE h) { (void)h; return S_OK; }
static HRESULT CALLBACK dx_dcaps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, DXVAHD_VPDEVCAPS *c)
{ (void)h; (void)d; (void)u; memset(c, 0, sizeof(*c)); c->DeviceType = DXVAHD_DEVICE_TYPE_OTHER; c->OutputFormatCount = 1; c->InputFormatCount = 1; c->VideoProcessorCount = 1; c->MaxInputStreams = 1; c->MaxStreamStates = 1; return S_OK; }
static HRESULT CALLBACK dx_ofmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f) { (void)h;(void)d;(void)u; if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK dx_ifmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f) { (void)h;(void)d;(void)u; if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK dx_vcaps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, DXVAHD_VPCAPS *c) { (void)h;(void)d;(void)u; if (n != 1) return E_INVALIDARG; memset(c, 0, sizeof(*c)); c[0].VPGuid = K_SW_VP_GUID; return S_OK; }
static HRESULT CALLBACK dx_rates(HANDLE h, const GUID *g, UINT n, DXVAHD_CUSTOM_RATE_DATA *r) { (void)h;(void)g;(void)n;(void)r; return E_INVALIDARG; }
static HRESULT CALLBACK dx_filt(HANDLE h, DXVAHD_FILTER f, DXVAHD_FILTER_RANGE_DATA *r) { (void)h;(void)f;(void)r; return E_INVALIDARG; }
static HRESULT CALLBACK dx_cvp(HANDLE h, const GUID *g, HANDLE *vp) { (void)h;(void)g; *vp = (HANDLE)0x302; return S_OK; }
static HRESULT CALLBACK dx_dvp(HANDLE vp) { (void)vp; return S_OK; }
static HRESULT CALLBACK dx_sblt(HANDLE vp, DXVAHD_BLT_STATE s, UINT sz, const void *d) { (void)vp;(void)s;(void)sz;(void)d; return S_OK; }
static HRESULT CALLBACK dx_sstrm(HANDLE vp, UINT st, DXVAHD_STREAM_STATE s, UINT sz, const void *d)
{
    (void)vp; (void)st; (void)sz;
    if (s == DXVAHD_STREAM_STATE_PALETTE) {
        const DXVAHD_STREAM_STATE_PALETTE_DATA *p = (const DXVAHD_STREAM_STATE_PALETTE_DATA *)d;
        if (p && p->Count == 4 && p->pEntries && p->pEntries[0] == 0x11223344u && p->pEntries[3] == 0xAABBCCDDu)
            g_dxva_seen_pal++;
        if (g_dxva_raise) raise_it();
    }
    return S_OK;
}
static HRESULT CALLBACK dx_blt(HANDLE vp, IDirect3DSurface9 *o, UINT f, UINT c, const DXVAHD_STREAM_DATA *s) { (void)vp;(void)o;(void)f;(void)c;(void)s; return S_OK; }
static HRESULT CALLBACK dx_plugin(UINT sz, void *p)
{
    if (sz < sizeof(DXVAHDSW_CALLBACKS)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS *c = (DXVAHDSW_CALLBACKS *)p;
    memset(c, 0, sizeof(*c));
    c->CreateDevice = dx_cdev; c->DestroyDevice = dx_ddev;
    c->GetVideoProcessorDeviceCaps = dx_dcaps;
    c->GetVideoProcessorOutputFormats = dx_ofmts; c->GetVideoProcessorInputFormats = dx_ifmts;
    c->GetVideoProcessorCaps = dx_vcaps; c->GetVideoProcessorCustomRates = dx_rates;
    c->GetVideoProcessorFilterRange = dx_filt;
    c->CreateVideoProcessor = dx_cvp; c->DestroyVideoProcessor = dx_dvp;
    c->SetVideoProcessBltState = dx_sblt; c->SetVideoProcessStreamState = dx_sstrm; c->VideoProcessBltHD = dx_blt;
    return S_OK;
}

struct dxva_call { IDXVAHD_VideoProcessor *vp; DXVAHD_STREAM_STATE_PALETTE_DATA *pal; };
static void call_dxva_pal(void *p)
{
    struct dxva_call *c = (struct dxva_call *)p;
    IDXVAHD_VideoProcessor_SetVideoProcessStreamState(c->vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(*c->pal), c->pal);
}

static void test_dxva2_pal_seh(void)
{
    HMODULE mod = LoadLibraryA("dxva2.dll");
    typedef HRESULT (WINAPI *c_fn)(IDirect3DDevice9Ex *, const DXVAHD_CONTENT_DESC *, DXVAHD_DEVICE_USAGE, PDXVAHDSW_Plugin, IDXVAHD_Device **);
    c_fn pCreate = mod ? (c_fn)(void *)GetProcAddress(mod, "DXVAHD_CreateDevice") : NULL;
    CHECK(pCreate != NULL, "DXVAHD_CreateDevice");
    if (!pCreate) return;
    for (int i = 0; i < 140; i++) g_d9_vt[i] = (void *)dummy_notimpl;
    g_d9_vt[0] = (void *)d9_qi; g_d9_vt[1] = (void *)d9_ar; g_d9_vt[2] = (void *)d9_rl;
    MockD3D9 dev = { g_d9_vt, 1 };
    DXVAHD_CONTENT_DESC desc = { DXVAHD_FRAME_FORMAT_PROGRESSIVE, { 60, 1 }, 640, 480, { 60, 1 }, 640, 480 };
    IDXVAHD_Device *hd = NULL;
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, dx_plugin, &hd) == S_OK && hd, "DXVAHD_CreateDevice SW");
    if (!hd) return;
    IDXVAHD_VideoProcessor *vp = NULL;
    CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &K_SW_VP_GUID, &vp) == S_OK && vp, "CreateVideoProcessor SW");
    if (vp) {
        D3DCOLOR entries[4] = { 0x11223344u, 0x22334455u, 0x33445566u, 0xAABBCCDDu };
        DXVAHD_STREAM_STATE_PALETTE_DATA pal = { 4, entries };
        g_dxva_raise = 1;
        struct dxva_call dc = { vp, &pal };
        for (int r = 0; r < 4; r++) CHECK(unwinds(call_dxva_pal, &dc), "DXVAHD palette SEH unwind #%d", r);
        /* Cache must still be empty after SEH unwind */
        DXVAHD_STREAM_STATE_PALETTE_DATA out_pal = { 0, NULL };
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(out_pal), &out_pal) == S_OK && out_pal.Count == 0,
              "DXVAHD palette cache untouched after SEH");
        g_dxva_raise = 0;
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(pal), &pal) == S_OK, "DXVAHD palette normal");
        D3DCOLOR got[4] = { 0 };
        out_pal.Count = 4; out_pal.pEntries = got;
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(out_pal), &out_pal) == S_OK && got[3] == 0xAABBCCDDu,
              "DXVAHD palette cached value");
        CHECK(g_dxva_seen_pal == 5, "DXVAHD plugin saw palette %d times", g_dxva_seen_pal);
        IDXVAHD_VideoProcessor_Release(vp);
    }
    IDXVAHD_Device_Release(hd);
    CHECK(dev.refs == 1, "DXVAHD dev refs balanced (%ld)", (long)dev.refs);
}

/* ================================================================== 4. mfbuffer SEH unwind */
static const GUID K_IID_VSA   = { 0x86cbc910, 0xe533, 0x4751, { 0x8e,0x3b,0xf1,0x9b,0x5b,0x80,0x6a,0x03 } };
static const GUID K_IID_VSACB = { 0x992388b4, 0x3372, 0x4f67, { 0x8b,0x6f,0xc8,0x4c,0x07,0x1f,0x47,0x51 } };
static const GUID K_IID_VSANX = { 0x3978aa1a, 0x6d5b, 0x4b7f, { 0xa3,0x40,0x90,0x89,0x91,0x89,0xae,0x34 } };

typedef struct { void **vt; LONG refs; int prunes; } PruneNotify;
static HRESULT WINAPI pn_qi(PruneNotify *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &K_IID_VSANX)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pn_ar(PruneNotify *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pn_rl(PruneNotify *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pn_notify_rel(PruneNotify *s) { (void)s; return S_OK; }
static HRESULT WINAPI pn_prune(PruneNotify *s, void *smp) { (void)smp; s->prunes++; raise_it(); return S_OK; }
static void *g_pn_vt[] = { (void *)pn_qi, (void *)pn_ar, (void *)pn_rl, (void *)pn_notify_rel, (void *)pn_prune };

static void call_uninit_vsa(void *vsa) { ((HRESULT (WINAPI *)(void *))VT(vsa)[4])(vsa); }

static void test_mfbuffer_seh(HMODULE mfplat)
{
    typedef HRESULT (WINAPI *vsa_fn)(const GUID *, void **);
    typedef HRESULT (WINAPI *mt_fn)(void **);
    vsa_fn pVSA = (vsa_fn)(void *)GetProcAddress(mfplat, "MFCreateVideoSampleAllocatorEx");
    mt_fn  pMT  = (mt_fn)(void *)GetProcAddress(mfplat, "MFCreateMediaType");
    CHECK(pVSA && pMT, "MFCreateVideoSampleAllocatorEx/MFCreateMediaType");
    if (!pVSA || !pMT) return;

    void *vsa = NULL, *mt = NULL, *cb = NULL;
    CHECK(pVSA(&K_IID_VSA, &vsa) == S_OK && vsa, "MFCreateVideoSampleAllocator");
    CHECK(pMT(&mt) == S_OK && mt, "MFCreateMediaType");
    if (vsa && mt) {
        ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &K_MF_MT_MAJOR_TYPE, &K_MFMediaType_Video);
        ((HRESULT (WINAPI *)(void *, const GUID *, const GUID *))VT(mt)[24])(mt, &K_MF_MT_SUBTYPE, &K_MFVideoFormat_RGB32);
        ((HRESULT (WINAPI *)(void *, const GUID *, UINT64))VT(mt)[22])(mt, &K_MF_MT_FRAME_SIZE, ((UINT64)32 << 32) | 32);
        PruneNotify pn = { g_pn_vt, 1, 0 };
        CHECK(com_qi(vsa, &K_IID_VSACB, &cb) == S_OK && cb, "QI IMFVideoSampleAllocatorCallback");
        if (cb) {
            CHECK(((HRESULT (WINAPI *)(void *, void *))VT(cb)[3])(cb, &pn) == S_OK, "SetCallback");
            for (int r = 0; r < 3; r++) {
                CHECK(((HRESULT (WINAPI *)(void *, DWORD, void *))VT(vsa)[5])(vsa, 3, mt) == S_OK, "InitializeSampleAllocator #%d", r);
                CHECK(unwinds(call_uninit_vsa, vsa), "UninitializeSampleAllocator NotifyPrune SEH unwind #%d", r);
            }
            CHECK(pn.prunes == 3, "NotifyPrune called %d times", pn.prunes);
            ((HRESULT (WINAPI *)(void *, void *))VT(cb)[3])(cb, NULL);
            com_rel(cb);
        }
        CHECK(pn.refs == 1, "PruneNotify refs balanced (%ld)", (long)pn.refs);
    }
    if (mt) com_rel(mt);
    if (vsa) com_rel(vsa);
}

/* ================================================================== 5 & 6. MSHTML CloneElement + SELECT DISPID */
static const GUID K_CLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID K_IID_IMarkupServices = { 0x3050F4A0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID K_IID_IHTMLDOMNode    = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID K_IID_IHTMLElement    = { 0x3050F1FF, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct { void **vt; LONG refs; void *clone_ret; } MockDom;
static HRESULT WINAPI md_qi(MockDom *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &K_IID_IHTMLDOMNode) || IsEqualGUID(r, &K_IID_IHTMLElement) || IsEqualGUID(r, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md_ar(MockDom *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI md_rl(MockDom *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI md_clone(MockDom *s, VARIANT_BOOL deep, void **out)
{
    (void)deep;
    *out = s->clone_ret;
    return S_OK;
}
static void *g_md_vt[20];

static void test_mshtml(void)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&K_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(hr == S_OK && doc, "CoCreate HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* 5. CloneElement with truncated cloned vtable */
    void *ms = NULL;
    CHECK(com_qi(doc, &K_IID_IMarkupServices, &ms) == S_OK && ms, "QI IMarkupServices");
    if (ms) {
        SYSTEM_INFO si; GetSystemInfo(&si);
        size_t ps = si.dwPageSize ? si.dwPageSize : 4096;
        char *reg = (char *)VirtualAlloc(NULL, ps * 2, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(reg && VirtualAlloc(reg, ps, MEM_COMMIT, PAGE_READWRITE), "alloc guard page");
        if (reg) {
            /* cloned object whose vtable pointer points directly to the PAGE_NOACCESS guard page */
            void *bad_cloned_vt_holder = (void *)(reg + ps); /* inaccessible vtable */
            typedef struct { void **vt; } BadCloned;
            BadCloned bad_cloned = { (void **)bad_cloned_vt_holder };
            for (int i = 0; i < 20; i++) g_md_vt[i] = (void *)dummy_notimpl;
            g_md_vt[0] = (void *)md_qi; g_md_vt[1] = (void *)md_ar; g_md_vt[2] = (void *)md_rl; g_md_vt[15] = (void *)md_clone;
            MockDom src = { g_md_vt, 1, &bad_cloned };
            void *out_el = (void *)0x1234;
            typedef HRESULT (WINAPI *clone_el_fn)(void *, void *, void **);
            hr = ((clone_el_fn)VT(ms)[6])(ms, &src, &out_el);
            CHECK(hr == E_INVALIDARG && out_el == NULL, "CloneElement bad cloned vtbl hr=0x%08lx out=%p", (unsigned long)hr, out_el);
            CHECK(src.refs == 1, "CloneElement bad src refs=%ld", (long)src.refs);

            /* Valid cloned object happy path */
            MockDom good_cloned = { g_md_vt, 2, NULL };
            src.clone_ret = &good_cloned;
            hr = ((clone_el_fn)VT(ms)[6])(ms, &src, &out_el);
            CHECK(hr == S_OK && out_el == &good_cloned, "CloneElement good cloned hr=0x%08lx", (unsigned long)hr);
            if (out_el) com_rel(out_el);
            CHECK(good_cloned.refs == 1 && src.refs == 1, "CloneElement good refs=%ld,%ld", (long)good_cloned.refs, (long)src.refs);
            VirtualFree(reg, 0, MEM_RELEASE);
        }
        com_rel(ms);
    }

    /* 6. <SELECT> indexed DISPID > 100000 */
    IDispatch *ddisp = NULL;
    CHECK(com_qi(doc, &IID_IDispatch, (void **)&ddisp) == S_OK && ddisp, "QI doc IDispatch");
    if (ddisp) {
        LPOLESTR fn = (LPOLESTR)L"createElement";
        DISPID id_ce = -1;
        CHECK(IDispatch_GetIDsOfNames(ddisp, &IID_NULL, &fn, 1, 0, &id_ce) == S_OK, "doc.createElement DISPID");
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"SELECT");
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        hr = IDispatch_Invoke(ddisp, id_ce, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal, "createElement(SELECT) hr=0x%08lx vt=%u", (unsigned long)hr, res.vt);
        if (res.vt == VT_DISPATCH && res.pdispVal) {
            IDispatch *sel = res.pdispVal;
            LPOLESTR idx_big = (LPOLESTR)L"100001";
            DISPID did = -1;
            hr = IDispatch_GetIDsOfNames(sel, &IID_NULL, &idx_big, 1, 0, &did);
            CHECK(hr == S_OK && did == (DISPID)(0x50000000 + 100001), "SELECT GetIDsOfNames('100001') hr=0x%08lx did=0x%08lx", (unsigned long)hr, (unsigned long)did);
            VARIANT vopt; VariantInit(&vopt);
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            hr = IDispatch_Invoke(sel, did, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vopt, NULL, NULL);
            CHECK(hr == S_OK && vopt.vt == VT_NULL, "SELECT Invoke(100001) hr=0x%08lx vt=%u", (unsigned long)hr, vopt.vt);
            VariantClear(&vopt);
            LPOLESTR idx_ovf = (LPOLESTR)L"999999999";
            did = -1;
            hr = IDispatch_GetIDsOfNames(sel, &IID_NULL, &idx_ovf, 1, 0, &did);
            CHECK(FAILED(hr), "SELECT GetIDsOfNames('999999999') overflow rejected hr=0x%08lx", (unsigned long)hr);
        }
        VariantClear(&res);
        VariantClear(&arg);
        IDispatch_Release(ddisp);
    }
    IUnknown_Release(doc);
}

/* ================================================================== 7. dshow_render ds_disp_get_ids > 256 */
static const GUID K_CLSID_VMR = { 0xb87beb7b, 0x8d29, 0x423f, { 0xae,0x4d,0x65,0x82,0xc1,0x01,0x75,0xac } };
static const GUID K_IID_IBasicVideo = { 0x56a868b5, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

static void test_dshow_render_disp(void)
{
    IDispatch *bv = NULL;
    HRESULT hr = CoCreateInstance(&K_CLSID_VMR, NULL, CLSCTX_INPROC_SERVER, &K_IID_IBasicVideo, (void **)&bv);
    CHECK(hr == S_OK && bv, "CoCreate VMR IBasicVideo hr=0x%08lx", (unsigned long)hr);
    if (!bv) return;
    LPOLESTR names[260];
    DISPID ids[260];
    names[0] = (LPOLESTR)L"VideoWidth";
    for (int i = 1; i < 260; i++) names[i] = (LPOLESTR)L"NoSuchParam";
    memset(ids, 0, sizeof(ids));
    hr = IDispatch_GetIDsOfNames(bv, &IID_NULL, names, 260, 0, ids);
    CHECK(hr == DISP_E_UNKNOWNNAME && ids[0] == 4 && ids[259] == DISPID_UNKNOWN,
          "IBasicVideo GetIDsOfNames(260) hr=0x%08lx ids[0]=%ld ids[259]=%ld", (unsigned long)hr, (long)ids[0], (long)ids[259]);
    IDispatch_Release(bv);
}

/* ================================================================== 8. p2_web_ifaces VBSAX SEH unwind */
static const GUID K_CLSID_SAX60     = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID K_IID_IVBSAXRdr   = { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F } };
static const GUID K_IID_IVBSAXCH    = { 0x2ED7290A, 0x4DD5, 0x4B46, { 0xBB,0x26,0x4E,0x41,0x55,0xE7,0x7F,0xAA } };
static const GUID K_IID_IVBSAXLex   = { 0x032AAC35, 0x8C0E, 0x4D9D, { 0x97,0x9F,0xE3,0xB7,0x02,0x93,0x55,0x76 } };
static const GUID K_IID_IVBSAXDecl  = { 0xE8917260, 0x7579, 0x4BE1, { 0xB5,0xDD,0x7A,0xFB,0xFA,0x6F,0x07,0x7B } };
static const GUID K_IID_IVBSAXDTD   = { 0x24FB3297, 0x302D, 0x4620, { 0xBA,0x39,0x3A,0x73,0x2D,0x85,0x05,0x58 } };

enum { VB_NONE = 0, VB_START_EL, VB_COMMENT, VB_START_DTD, VB_ENTITY, VB_NOTATION, VB_PI };

typedef struct { void **vt; LONG refs; int mode; int seen; } VbHandler;
static HRESULT WINAPI vb_qi(VbHandler *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch) ||
        IsEqualGUID(r, &K_IID_IVBSAXCH) || IsEqualGUID(r, &K_IID_IVBSAXLex) ||
        IsEqualGUID(r, &K_IID_IVBSAXDecl) || IsEqualGUID(r, &K_IID_IVBSAXDTD)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI vb_ar(VbHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI vb_rl(VbHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI vb_ok0(VbHandler *s) { (void)s; return S_OK; }
static HRESULT WINAPI vb_ok1(VbHandler *s, void *a) { (void)s;(void)a; return S_OK; }
static HRESULT WINAPI vb_ok2(VbHandler *s, void *a, void *b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI vb_ok3(VbHandler *s, void *a, void *b, void *c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI vb_ok4(VbHandler *s, void *a, void *b, void *c, void *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI vb_ok5(VbHandler *s, void *a, void *b, void *c, void *d, void *e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return S_OK; }

static HRESULT WINAPI vb_start_el(VbHandler *s, BSTR *u, BSTR *l, BSTR *q, void *a)
{ (void)u;(void)l;(void)q;(void)a; s->seen++; if (s->mode == VB_START_EL) raise_it(); return S_OK; }
static HRESULT WINAPI vb_pi(VbHandler *s, BSTR *t, BSTR *d)
{ (void)t;(void)d; s->seen++; if (s->mode == VB_PI) raise_it(); return S_OK; }
static HRESULT WINAPI vb_start_dtd(VbHandler *s, BSTR *n, BSTR *p, BSTR *sy)
{ (void)n;(void)p;(void)sy; s->seen++; if (s->mode == VB_START_DTD) raise_it(); return S_OK; }
static HRESULT WINAPI vb_comment(VbHandler *s, BSTR *c)
{ (void)c; s->seen++; if (s->mode == VB_COMMENT) raise_it(); return S_OK; }
static HRESULT WINAPI vb_int_ent(VbHandler *s, BSTR *n, BSTR *v)
{ (void)n;(void)v; s->seen++; if (s->mode == VB_ENTITY) raise_it(); return S_OK; }
static HRESULT WINAPI vb_notation(VbHandler *s, BSTR *n, BSTR *p, BSTR *sy)
{ (void)n;(void)p;(void)sy; s->seen++; if (s->mode == VB_NOTATION) raise_it(); return S_OK; }

static void *g_ch_vt[18], *g_lex_vt[14], *g_decl_vt[11], *g_dtd_vt[9];

struct vbsax_call { void *rdr; VARIANT v; HRESULT hr; };
static void call_vbsax_parse(void *p)
{
    struct vbsax_call *c = (struct vbsax_call *)p;
    /* IVBSAXXMLReader::parse is slot 23 (7 IDispatch + 16 before parse) */
    c->hr = ((HRESULT (WINAPI *)(void *, VARIANT))VT(c->rdr)[23])(c->rdr, c->v);
}

static void test_vbsax_seh(void)
{
    void *rdr = NULL;
    HRESULT hr = CoCreateInstance(&K_CLSID_SAX60, NULL, CLSCTX_INPROC_SERVER, &K_IID_IVBSAXRdr, &rdr);
    CHECK(hr == S_OK && rdr, "CoCreate IVBSAXXMLReader hr=0x%08lx", (unsigned long)hr);
    if (!rdr) return;

    /* Fill 4 handler vtables */
    for (int i = 0; i < 18; i++) g_ch_vt[i] = (void *)vb_ok0;
    g_ch_vt[0]=(void*)vb_qi; g_ch_vt[1]=(void*)vb_ar; g_ch_vt[2]=(void*)vb_rl;
    g_ch_vt[7]=(void*)vb_ok1; g_ch_vt[8]=(void*)vb_ok0; g_ch_vt[9]=(void*)vb_ok0;
    g_ch_vt[10]=(void*)vb_ok2; g_ch_vt[11]=(void*)vb_ok1; g_ch_vt[12]=(void*)vb_start_el;
    g_ch_vt[13]=(void*)vb_ok3; g_ch_vt[14]=(void*)vb_ok1; g_ch_vt[15]=(void*)vb_ok1;
    g_ch_vt[16]=(void*)vb_pi; g_ch_vt[17]=(void*)vb_ok1;

    for (int i = 0; i < 14; i++) g_lex_vt[i] = (void *)vb_ok0;
    g_lex_vt[0]=(void*)vb_qi; g_lex_vt[1]=(void*)vb_ar; g_lex_vt[2]=(void*)vb_rl;
    g_lex_vt[7]=(void*)vb_start_dtd; g_lex_vt[8]=(void*)vb_ok0;
    g_lex_vt[9]=(void*)vb_ok1; g_lex_vt[10]=(void*)vb_ok1;
    g_lex_vt[11]=(void*)vb_ok0; g_lex_vt[12]=(void*)vb_ok0; g_lex_vt[13]=(void*)vb_comment;

    for (int i = 0; i < 11; i++) g_decl_vt[i] = (void *)vb_ok0;
    g_decl_vt[0]=(void*)vb_qi; g_decl_vt[1]=(void*)vb_ar; g_decl_vt[2]=(void*)vb_rl;
    g_decl_vt[7]=(void*)vb_ok2; g_decl_vt[8]=(void*)vb_ok5;
    g_decl_vt[9]=(void*)vb_int_ent; g_decl_vt[10]=(void*)vb_ok3;

    for (int i = 0; i < 9; i++) g_dtd_vt[i] = (void *)vb_ok0;
    g_dtd_vt[0]=(void*)vb_qi; g_dtd_vt[1]=(void*)vb_ar; g_dtd_vt[2]=(void*)vb_rl;
    g_dtd_vt[7]=(void*)vb_notation; g_dtd_vt[8]=(void*)vb_ok4;

    VbHandler ch = { g_ch_vt, 1, VB_NONE, 0 };
    VbHandler lx = { g_lex_vt, 1, VB_NONE, 0 };
    VbHandler dc = { g_decl_vt, 1, VB_NONE, 0 };
    VbHandler dt = { g_dtd_vt, 1, VB_NONE, 0 };

    BSTR f_dtd = SysAllocString(L"prohibit-dtd");
    CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT_BOOL))VT(rdr)[8])(rdr, f_dtd, VARIANT_FALSE) == S_OK, "putFeature prohibit-dtd=false");
    SysFreeString(f_dtd);

    /* putref_contentHandler (slot 14), putref_dtdHandler (slot 16), putProperty (slot 10) */
    CHECK(((HRESULT (WINAPI *)(void *, void *))VT(rdr)[14])(rdr, &ch) == S_OK, "putref_contentHandler");
    CHECK(((HRESULT (WINAPI *)(void *, void *))VT(rdr)[16])(rdr, &dt) == S_OK, "putref_dtdHandler");
    BSTR p_lex = SysAllocString(L"http://xml.org/sax/properties/lexical-handler");
    BSTR p_dec = SysAllocString(L"http://xml.org/sax/properties/declaration-handler");
    VARIANT vl, vd; VariantInit(&vl); VariantInit(&vd);
    vl.vt = VT_UNKNOWN; vl.punkVal = (IUnknown *)&lx;
    vd.vt = VT_UNKNOWN; vd.punkVal = (IUnknown *)&dc;
    CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT))VT(rdr)[10])(rdr, p_lex, vl) == S_OK, "putProperty lexical");
    CHECK(((HRESULT (WINAPI *)(void *, BSTR, VARIANT))VT(rdr)[10])(rdr, p_dec, vd) == S_OK, "putProperty decl");
    SysFreeString(p_lex); SysFreeString(p_dec);

    BSTR xml = SysAllocString(
        L"<!DOCTYPE root [<!ENTITY e \"val\"><!ELEMENT root ANY><!NOTATION n PUBLIC \"p\" \"s\">]>"
        L"<root><!--comment--><child>hi</child><?pi data?></root>");
    struct vbsax_call sc;
    sc.rdr = rdr; VariantInit(&sc.v); sc.v.vt = VT_BSTR; sc.v.bstrVal = xml;

    int modes[] = { VB_START_DTD, VB_ENTITY, VB_NOTATION, VB_START_EL, VB_COMMENT, VB_PI };
    for (int i = 0; i < (int)(sizeof(modes)/sizeof(modes[0])); i++) {
        ch.mode = lx.mode = dc.mode = dt.mode = modes[i];
        CHECK(unwinds(call_vbsax_parse, &sc), "VBSAX SEH unwind mode=%d", modes[i]);
    }
    ch.mode = lx.mode = dc.mode = dt.mode = VB_NONE;
    ch.seen = lx.seen = dc.seen = dt.seen = 0;
    sc.hr = E_FAIL;
    call_vbsax_parse(&sc);
    CHECK(sc.hr == S_OK && ch.seen >= 3 && lx.seen >= 2 && dc.seen >= 1 && dt.seen >= 1,
          "VBSAX happy path hr=0x%08lx seen=%d,%d,%d,%d", (unsigned long)sc.hr, ch.seen, lx.seen, dc.seen, dt.seen);

    SysFreeString(xml);
    com_rel(rdr);
    CHECK(ch.refs == 1 && lx.refs == 1 && dc.refs == 1 && dt.refs == 1,
          "VBSAX handler refs balanced (%ld,%ld,%ld,%ld)", (long)ch.refs, (long)lx.refs, (long)dc.refs, (long)dt.refs);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child=shlwapi") == 0) return run_child_shlwapi();
    if (argc >= 2 && strcmp(argv[1], "--child=msacm") == 0)   return run_child_msacm();

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    run_exit_child("--child=shlwapi", "shlwapi_SetProcessReference");
    run_exit_child("--child=msacm",   "msacm_acmDriverRemove");

    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    HMODULE mf     = LoadLibraryA("mf.dll");
    typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shut_t)(void);
    mf_start_t pStart = mfplat ? (mf_start_t)(void *)GetProcAddress(mfplat, "MFStartup") : NULL;
    mf_shut_t  pShut  = mfplat ? (mf_shut_t)(void *)GetProcAddress(mfplat, "MFShutdown") : NULL;
    if (pStart) pStart(0x00020070, 0);

    if (mfplat && mf) test_mf_dxva_ifaces(mfplat, mf);
    test_dxva2_pal_seh();
    if (mfplat) test_mfbuffer_seh(mfplat);
    test_mshtml();
    test_dshow_render_disp();
    test_vbsax_seh();

    if (pShut) pShut();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H23_C3B_S5_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_C3B_S5_1440 OK\n");
    return 0;
}
