/*
 * Regression test for Post-Push-107 Sibling Pack (9 files):
 *   1. SIB-EAC-2 (src/process.cpp:3858): SIG_IOWAKE (SIGRTMIN+7 = 41, bit 40) stays
 *      blocked in SigBlk on both the main Win32 thread and freshly created threads.
 *   2. SIB-EAC-3 (src/process_env.cpp:1640): tt_user_name() resolves UID username
 *      from /etc/passwd cleanly without getpwuid() NSS dlopen or static-buffer race.
 *   3. SIB-PRES-5 (src/user32_msg.cpp:1951): longjmp unwind out of DispatchMessageW(WM_PAINT)
 *      (both after ValidateRect AND before ValidateRect with needs_paint still set)
 *      must end paint_batch and decrement defer_depth so subsequent GDI presents occur.
 *   4. SIB-COM-13-MARSHAL (src/marshal.cpp:1218, 1966-2013): InprocProxyManager::qi
 *      and StdMarshal::MarshalInterface must NOT call Release() on dirty *out when
 *      IPSFactoryBuffer::CreateStub or CreateProxy returns FAILED(hr), and must safely
 *      release real sb when CreateProxy fails.
 *   5. SIB-COM-7/11 (src/mfreader.cpp, src/mfwriter.cpp): SourceReader::open,
 *      GenericSourceReader::init, and Writer::read_attributes must check HRESULT on
 *      GetUnknown/QueryInterface (never adopting/releasing dirty *out on FAILED(hr))
 *      and must clear/keep-local members before com_release_safe (no double-Release UAF
 *      on SEH unwind).
 *   6. SIB-OOM-DWFS-1 (src/dwrite_fontset.cpp:807): IDWriteFontSet::GetPropertyValues
 *      functional and invalid-argument parity.
 *   7. SIB-NONLAA-HEAP-1 (src/kernel32_heap.cpp:5018): ntdll!RtlWalkHeap works on
 *      non-LAA i386 (and x64) without clamping host-stack &pe, plus NULL/unmapped
 *      pointer checks on both RtlWalkHeap and HeapWalk.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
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

#define TEST_SEH_CODE 0xE01440A7u

/* ---- Dual-arch SEH helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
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

static void *g_noaccess = NULL;

static const GUID kIID_IUnknown             = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory        = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPSFactoryBuffer     = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID kIID_CustomPS             = { 0x1440A701, 0x1070, 0x4440, { 0x91,0xA2,0xB3,0xC4,0xD5,0xE6,0x01,0x07 } };
static const GUID kCLSID_CustomPS           = { 0x1440A702, 0x1070, 0x4440, { 0x91,0xA2,0xB3,0xC4,0xD5,0xE6,0x01,0x07 } };

static const GUID kIID_IMFMediaSource       = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66 } };
static const GUID kMF_SR_ASYNC_CALLBACK     = { 0x1e3dbeac, 0xbb43, 0x4c35, { 0xb5,0x07,0xcd,0x64,0x44,0x64,0xc9,0x65 } };
static const GUID kMF_SR_D3D_MANAGER        = { 0xec822da2, 0xe1e9, 0x4b29, { 0xa0,0xd8,0x56,0x3c,0x71,0x9f,0x52,0x69 } };
static const GUID kIID_IMFSourceReaderCb    = { 0xdeec8d99, 0xfa1d, 0x4d82, { 0x84,0xc2,0x2c,0x89,0x69,0x94,0x48,0x67 } };
static const GUID kIID_IMFSourceReaderCb2   = { 0xcf839fe6, 0x8c2a, 0x4dd2, { 0xb6,0xea,0xc2,0x2d,0x69,0x61,0xaf,0x05 } };
static const GUID kMF_SW_ASYNC_CALLBACK     = { 0x48cb183e, 0x7b0b, 0x46f4, { 0x82,0x2e,0x5e,0x1d,0x2d,0xda,0x43,0x54 } };
static const GUID kIID_IMFSinkWriterCb      = { 0x666f76de, 0x33d2, 0x41b9, { 0xa4,0x58,0x29,0xed,0x0a,0x97,0x2c,0x58 } };
static const GUID kIID_IMFSinkWriterCb2     = { 0x2456bd58, 0xc067, 0x4513, { 0x84,0xfe,0x8d,0x0c,0x88,0xff,0xdc,0x61 } };
static const GUID kIID_IMFMediaSink         = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1,0x3d,0xcb,0xb7,0x17,0xf2,0xfa,0x2c } };
static const GUID kIID_IDWriteFactory3      = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87,0xfc,0xfe,0x67,0x55,0x6a,0x3b,0x65 } };

static HRESULT WINAPI stub_e_notimpl(void *self) { (void)self; return E_NOTIMPL; }

/* =========================================================================
 * 1. SIB-EAC-2 (src/process.cpp:3858): SIG_IOWAKE blocked on startup threads
 * ========================================================================= */
static int read_proc_self_status_sigblk(uint64_t *out_mask)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\status", GENERIC_READ, FILE_SHARE_READ,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[8192];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &got, NULL);
    CloseHandle(h);
    if (!ok || !got) return 0;
    buf[got] = 0;
    char *p = strstr(buf, "SigBlk:\t");
    if (!p) return 0;
    *out_mask = strtoull(p + 8, NULL, 16);
    return 1;
}

static DWORD WINAPI fresh_thread_sigblk(void *param)
{
    uint64_t mask = 0;
    int ok = read_proc_self_status_sigblk(&mask);
    *(uint64_t *)param = ok ? mask : ~0ULL;
    return ok ? 0 : 1;
}

static void test_sib_eac_2_sigblk(void)
{
    /* SIG_IOWAKE = SIGRTMIN + 7 = 34 + 7 = 41 -> bit 40 (1ULL << 40) in /proc/self/status SigBlk */
    const uint64_t bit_iowake = 1ULL << 40;
    uint64_t main_mask = 0;
    int ok = read_proc_self_status_sigblk(&main_mask);
    CHECK(ok, "SIB-EAC-2: failed to read Z:\\proc\\self\\status SigBlk");
    if (ok) {
        CHECK((main_mask & bit_iowake) != 0,
              "SIB-EAC-2: main thread SigBlk=0x%016llx missing SIG_IOWAKE bit 40",
              (unsigned long long)main_mask);
    }
    uint64_t child_mask = 0;
    HANDLE th = CreateThread(NULL, 0, fresh_thread_sigblk, &child_mask, 0, NULL);
    CHECK(th != NULL, "SIB-EAC-2: CreateThread failed");
    if (th) {
        WaitForSingleObject(th, 5000);
        DWORD ec = 1;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(ec == 0, "SIB-EAC-2: child thread failed to read SigBlk");
        if (ec == 0) {
            CHECK((child_mask & bit_iowake) != 0,
                  "SIB-EAC-2: fresh child thread SigBlk=0x%016llx missing SIG_IOWAKE bit 40",
                  (unsigned long long)child_mask);
        }
    }
}

/* =========================================================================
 * 2. SIB-EAC-3 (src/process_env.cpp:1640): user name resolution sanity
 * ========================================================================= */
static void test_sib_eac_3_username(void)
{
    typedef BOOL (WINAPI *get_user_name_a_t)(LPSTR, LPDWORD);
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "SIB-EAC-3: LoadLibraryA(advapi32) failed");
    if (!adv) return;
    get_user_name_a_t gun = (get_user_name_a_t)(void *)GetProcAddress(adv, "GetUserNameA");
    CHECK(gun != NULL, "SIB-EAC-3: GetProcAddress(GetUserNameA) failed");
    if (gun) {
        char name[256] = { 0 };
        DWORD sz = sizeof(name);
        BOOL ok = gun(name, &sz);
        CHECK(ok && name[0] != 0, "SIB-EAC-3: GetUserNameA failed ok=%d gle=%lu name='%s'",
              (int)ok, GetLastError(), name);
        char env_u[256] = { 0 };
        DWORD n = GetEnvironmentVariableA("USERNAME", env_u, sizeof(env_u));
        CHECK(n > 0 && strcmp(name, env_u) == 0,
              "SIB-EAC-3: USERNAME='%s' != GetUserNameA='%s'", env_u, name);
    }
    FreeLibrary(adv);
}

/* =========================================================================
 * 3. SIB-PRES-5 (src/user32_msg.cpp:1951): dispatch_paint unwind leaks defer_depth
 * ========================================================================= */
typedef int (WINAPI *test_msg_fn)(int what, HWND h);
static jmp_buf g_paint_jb;
static volatile int g_paint_mode = 0;

static LRESULT CALLBACK sib_pres5_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT && g_paint_mode != 0) {
        int mode = g_paint_mode;
        g_paint_mode = 0;
        if (mode == 1) {
            /* Subcase A: ValidateRect then longjmp out of dispatch_paint */
            ValidateRect(h, NULL);
            longjmp(g_paint_jb, 1);
        } else if (mode == 2) {
            /* Subcase B: longjmp WITHOUT ValidateRect (needs_paint stays 1) */
            longjmp(g_paint_jb, 2);
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_sib_pres_5_dispatch_paint_unwind(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    test_msg_fn test_msg = u32 ? (test_msg_fn)(void *)GetProcAddress(u32, "TitaniaTestMsg") : NULL;
    CHECK(test_msg != NULL && test_msg(2, NULL) >= 0,
          "SIB-PRES-5: TITANIA_TEST_HOOKS=1 required for TitaniaTestMsg(2)");
    if (!test_msg || test_msg(2, NULL) < 0) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = sib_pres5_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibPres5Wnd1440";
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    CHECK(RegisterClassW(&wc) != 0, "SIB-PRES-5: RegisterClassW failed");

    HWND w = CreateWindowExW(0, wc.lpszClassName, L"sib-pres-5",
                             WS_POPUP | WS_VISIBLE, 10, 10, 120, 80,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "SIB-PRES-5: CreateWindowExW failed");
    if (!w) return;

    /* Drain initial messages so paint_batch == false and defer_depth == 0 */
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    RECT rc = { 0, 0, 120, 80 };

    for (int mode = 1; mode <= 2; mode++) {
        InvalidateRect(w, NULL, FALSE);
        BOOL got = PeekMessageW(&msg, w, WM_PAINT, WM_PAINT, PM_REMOVE);
        CHECK(got && msg.message == WM_PAINT, "SIB-PRES-5 mode %d: expected WM_PAINT", mode);
        if (got && msg.message == WM_PAINT) {
            int jumped = setjmp(g_paint_jb);
            if (!jumped) {
                g_paint_mode = mode;
                DispatchMessageW(&msg);
            }
            g_paint_mode = 0;
            CHECK(jumped == mode, "SIB-PRES-5 mode %d: expected longjmp=%d got=%d", mode, mode, jumped);

            /* Immediately draw & ReleaseDC WITHOUT calling PeekMessage again:
             * if paint_batch/defer_depth leaked, ReleaseDC defers and presents stays unchanged! */
            int before = test_msg(2, w);
            HDC dc = GetDC(w);
            FillRect(dc, &rc, red);
            ReleaseDC(w, dc);
            int after = test_msg(2, w);
            CHECK(after > before,
                  "SIB-PRES-5 mode %d: defer_depth leaked across WM_PAINT unwind (presents before=%d after=%d)",
                  mode, before, after);

            /* Clean up invalid region before next subcase */
            ValidateRect(w, NULL);
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    DeleteObject(red);
    DestroyWindow(w);
}

/* =========================================================================
 * 4. SIB-COM-13-MARSHAL (src/marshal.cpp:1218, 1966-2013)
 * ========================================================================= */
struct counting_unk {
    void **vtbl;
    LONG refs;
    LONG releases;
};
static HRESULT WINAPI cunk_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_CustomPS)) {
        *out = self;
        InterlockedIncrement(&((struct counting_unk *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cunk_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct counting_unk *)self)->refs); }
static ULONG WINAPI cunk_release(void *self)
{
    struct counting_unk *u = (struct counting_unk *)self;
    InterlockedIncrement(&u->releases);
    return (ULONG)InterlockedDecrement(&u->refs);
}
static void *g_cunk_vtbl[10] = {
    (void *)cunk_qi, (void *)cunk_addref, (void *)cunk_release,
    (void *)stub_e_notimpl, (void *)stub_e_notimpl, (void *)stub_e_notimpl,
    (void *)stub_e_notimpl, (void *)stub_e_notimpl, (void *)stub_e_notimpl,
    (void *)stub_e_notimpl
};

static HRESULT WINAPI pb_connect_throw(void *self, void *ch)
{
    (void)self; (void)ch;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
/* Stub vtable with valid slots 0..4 and NULL slot 5 (Invoke) */
static void *g_bad_stub_slot5_vtbl[6] = {
    (void *)cunk_qi, (void *)cunk_addref, (void *)cunk_release,
    (void *)stub_e_notimpl, (void *)stub_e_notimpl, NULL
};
/* Proxy vtable with valid slots 0..2 and NULL slots 3..4 (Connect/Disconnect) */
static void *g_bad_pb_vtbl[5] = {
    (void *)cunk_qi, (void *)cunk_addref, (void *)cunk_release, NULL, NULL
};
/* Proxy vtable whose Connect (slot 3) raises SEH */
static void *g_throw_pb_vtbl[5] = {
    (void *)cunk_qi, (void *)cunk_addref, (void *)cunk_release,
    (void *)pb_connect_throw, (void *)stub_e_notimpl
};

struct mock_ps_factory {
    void **vtbl;
    LONG refs;
    int mode; /* 0: CreateStub E_FAIL+dirty; 1: CreateStub S_OK+good, CreateProxy E_FAIL+dirty (1st call);
               * 2: CreateStub E_FAIL+0xdeadbeef; 3: CreateStub S_OK+bad_slot5; 4: CreateStub S_OK+good,
               * CreateProxy S_OK+outer AddRef+bad_pb; 5: CreateProxy raises SEH; 6: pb->Connect raises SEH */
    LONG proxy_calls;
    LONG inproc_proxy_calls;
    void *expected_outer;
    struct counting_unk *dirty_obj;
    struct counting_unk *good_stub;
    struct counting_unk *bad_slot5_stub;
    struct counting_unk *bad_pb;
    struct counting_unk *throw_pb;
    struct counting_unk *dummy_iface;
};
static HRESULT WINAPI psf_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IPSFactoryBuffer)) {
        *out = self;
        InterlockedIncrement(&((struct mock_ps_factory *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI psf_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_ps_factory *)self)->refs); }
static ULONG WINAPI psf_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_ps_factory *)self)->refs); }
static HRESULT WINAPI psf_create_proxy(void *self, void *outer, const GUID *iid, void **proxy, void **ppv)
{
    struct mock_ps_factory *f = (struct mock_ps_factory *)self;
    (void)iid;
    if (ppv) *ppv = NULL;
    LONG call = InterlockedIncrement(&f->proxy_calls);
    if (outer == f->expected_outer) InterlockedIncrement(&f->inproc_proxy_calls);
    if (f->mode == 1) {
        /* Return FAILED(hr) while writing dirty non-null pointer on the InprocProxyManager::qi call
         * (subsequent fallback into orpc.cpp:1672 is tracked separately under SIB-COM-13-OLE). */
        *proxy = (call == 1) ? (void *)f->dirty_obj : NULL;
        return E_FAIL;
    }
    if (f->mode == 4 && call == 1) {
        if (outer) IUnknown_AddRef((IUnknown *)outer);
        InterlockedIncrement(&f->bad_pb->refs);
        *proxy = f->bad_pb;
        if (ppv) *ppv = f->dummy_iface;
        return S_OK;
    }
    if (f->mode == 5 && call == 1) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (f->mode == 6 && call == 1) {
        if (outer) IUnknown_AddRef((IUnknown *)outer);
        InterlockedIncrement(&f->throw_pb->refs);
        *proxy = f->throw_pb;
        if (ppv) *ppv = f->dummy_iface;
        return S_OK;
    }
    *proxy = NULL;
    return E_FAIL;
}
static HRESULT WINAPI psf_create_stub(void *self, const GUID *iid, void *server, void **stub)
{
    struct mock_ps_factory *f = (struct mock_ps_factory *)self;
    (void)iid; (void)server;
    if (f->mode == 0) {
        *stub = f->dirty_obj;
        return E_FAIL;
    }
    if (f->mode == 1 || f->mode == 4 || f->mode == 5 || f->mode == 6) {
        InterlockedIncrement(&f->good_stub->refs);
        *stub = f->good_stub;
        return S_OK;
    }
    if (f->mode == 3) {
        InterlockedIncrement(&f->bad_slot5_stub->refs);
        *stub = f->bad_slot5_stub;
        return S_OK;
    }
    *stub = (void *)(uintptr_t)0xdeadbeefu;
    return E_FAIL;
}
static void *g_psf_vtbl[5] = {
    (void *)psf_qi, (void *)psf_addref, (void *)psf_release,
    (void *)psf_create_proxy, (void *)psf_create_stub
};

struct qi_call_ctx {
    IUnknown *unk;
    const GUID *iid;
    void *out;
    HRESULT hr;
};
static void call_qi_seh(void *p)
{
    struct qi_call_ctx *c = (struct qi_call_ctx *)p;
    c->hr = IUnknown_QueryInterface(c->unk, c->iid, &c->out);
}
static ULONG peek_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

struct marshal_sta_arg {
    IStream *stm;
    struct mock_ps_factory *psf;
    struct counting_unk *dirty;
    struct counting_unk *good_stub;
    struct counting_unk *bad_slot5_stub;
    struct counting_unk *bad_pb;
    struct counting_unk *throw_pb;
};

static DWORD WINAPI marshal_client_thread(void *param)
{
    struct marshal_sta_arg *a = (struct marshal_sta_arg *)param;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    DWORD reg_cookie = 0;
    HRESULT rhr = CoRegisterClassObject(&kCLSID_CustomPS, (IUnknown *)a->psf,
                                        CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(SUCCEEDED(rhr), "SIB-COM-13-MARSHAL: client CoRegisterClassObject failed hr=0x%08lx", (unsigned long)rhr);
    IUnknown *proxy_unk = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(a->stm, &kIID_IUnknown, (void **)&proxy_unk);
    CHECK(SUCCEEDED(hr) && proxy_unk != NULL,
          "SIB-COM-13-MARSHAL: CoGetInterfaceAndReleaseStream failed hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && proxy_unk) {
        void *out = NULL;
        /* Case 4a: CreateStub E_FAIL + dirty *stub */
        a->psf->mode = 0;
        a->dirty->releases = 0;
        (void)IUnknown_QueryInterface(proxy_unk, &kIID_CustomPS, &out);
        CHECK(a->dirty->releases == 0,
              "SIB-COM-13-MARSHAL (4a): dirty *stub released %ld times after CreateStub E_FAIL",
              a->dirty->releases);
        if (out) IUnknown_Release((IUnknown *)out);
        out = NULL;

        /* Case 4b: CreateStub S_OK + good_stub, CreateProxy E_FAIL + dirty *proxy */
        a->psf->mode = 1;
        a->psf->proxy_calls = 0;
        a->dirty->releases = 0;
        a->good_stub->releases = 0;
        a->good_stub->refs = 1;
        (void)IUnknown_QueryInterface(proxy_unk, &kIID_CustomPS, &out);
        CHECK(a->psf->proxy_calls >= 1,
              "SIB-COM-13-MARSHAL (4b): CreateProxy was not called");
        CHECK(a->dirty->releases == 0,
              "SIB-COM-13-MARSHAL (4b): dirty *proxy released %ld times after CreateProxy E_FAIL",
              a->dirty->releases);
        CHECK(a->good_stub->releases == 1 && a->good_stub->refs == 1,
              "SIB-COM-13-MARSHAL (4b): good_stub releases=%ld refs=%ld (expected 1, 1)",
              a->good_stub->releases, a->good_stub->refs);
        if (out) IUnknown_Release((IUnknown *)out);
        out = NULL;

        /* Case 4c: CreateStub E_FAIL + unmapped bogus 0xdeadbeef *stub */
        a->psf->mode = 2;
        (void)IUnknown_QueryInterface(proxy_unk, &kIID_CustomPS, &out);
        if (out) IUnknown_Release((IUnknown *)out);
        out = NULL;

        /* Case 4e (R1 #1): CreateStub S_OK + NULL slot 5 (Invoke) -> rejected, InprocProxyManager::qi does not call CreateProxy, stub released */
        a->psf->mode = 3;
        a->psf->proxy_calls = 0;
        a->psf->inproc_proxy_calls = 0;
        a->psf->expected_outer = (void *)proxy_unk;
        a->bad_slot5_stub->refs = 1;
        a->bad_slot5_stub->releases = 0;
        (void)IUnknown_QueryInterface(proxy_unk, &kIID_CustomPS, &out);
        CHECK(a->psf->inproc_proxy_calls == 0,
              "SIB-COM-13-MARSHAL (4e): InprocProxyManager::qi called CreateProxy %ld times despite NULL stub Invoke slot 5",
              a->psf->inproc_proxy_calls);
        CHECK(a->bad_slot5_stub->releases == 1 && a->bad_slot5_stub->refs == 1,
              "SIB-COM-13-MARSHAL (4e): bad_slot5_stub releases=%ld refs=%ld (expected 1, 1)",
              a->bad_slot5_stub->releases, a->bad_slot5_stub->refs);
        if (out) IUnknown_Release((IUnknown *)out);
        out = NULL;

        /* Case 4f (R1 #2): CreateProxy S_OK + outer AddRef + bad pb (NULL slots 3..4) -> outer refcount NOT leaked */
        {
            ULONG r_before = peek_refcount(proxy_unk);
            a->psf->mode = 4;
            a->psf->proxy_calls = 0;
            a->good_stub->refs = 1;
            a->good_stub->releases = 0;
            a->bad_pb->refs = 1;
            a->bad_pb->releases = 0;
            (void)IUnknown_QueryInterface(proxy_unk, &kIID_CustomPS, &out);
            if (out) IUnknown_Release((IUnknown *)out);
            out = NULL;
            ULONG r_after = peek_refcount(proxy_unk);
            CHECK(r_after == r_before,
                  "SIB-COM-13-MARSHAL (4f): InprocProxyManager outer ref leaked (%lu -> %lu) on bad pb",
                  (unsigned long)r_before, (unsigned long)r_after);
            CHECK(a->bad_pb->releases == 1 && a->bad_pb->refs == 1,
                  "SIB-COM-13-MARSHAL (4f): bad_pb releases=%ld refs=%ld (expected 1, 1)",
                  a->bad_pb->releases, a->bad_pb->refs);
            CHECK(a->good_stub->releases == 1 && a->good_stub->refs == 1,
                  "SIB-COM-13-MARSHAL (4f): good_stub releases=%ld refs=%ld (expected 1, 1)",
                  a->good_stub->releases, a->good_stub->refs);
        }

        /* Case 4g (R1 #3): SEH unwind in CreateProxy AND in pb->Connect(ch) -> zero refcount leaks */
        {
            ULONG r_before = peek_refcount(proxy_unk);
            a->psf->mode = 5;
            a->psf->proxy_calls = 0;
            a->good_stub->refs = 1;
            a->good_stub->releases = 0;
            struct qi_call_ctx qctx = { proxy_unk, &kIID_CustomPS, NULL, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_qi_seh, &qctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE,
                  "SIB-COM-13-MARSHAL (4g-CreateProxy): expected SEH caught=1 code=0x%08x got %d/0x%08lx",
                  TEST_SEH_CODE, caught, (unsigned long)sn.code);
            CHECK(a->good_stub->releases == 1 && a->good_stub->refs == 1,
                  "SIB-COM-13-MARSHAL (4g-CreateProxy): good_stub leaked releases=%ld refs=%ld",
                  a->good_stub->releases, a->good_stub->refs);
            CHECK(peek_refcount(proxy_unk) == r_before,
                  "SIB-COM-13-MARSHAL (4g-CreateProxy): proxy_unk refcount changed (%lu -> %lu)",
                  (unsigned long)r_before, (unsigned long)peek_refcount(proxy_unk));

            a->psf->mode = 6;
            a->psf->proxy_calls = 0;
            a->good_stub->refs = 1;
            a->good_stub->releases = 0;
            a->throw_pb->refs = 1;
            a->throw_pb->releases = 0;
            qctx.out = NULL; qctx.hr = S_OK;
            sn.asked = 0; sn.code = 0;
            caught = seh_call(call_qi_seh, &qctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE,
                  "SIB-COM-13-MARSHAL (4g-Connect): expected SEH caught=1 code=0x%08x got %d/0x%08lx",
                  TEST_SEH_CODE, caught, (unsigned long)sn.code);
            CHECK(a->throw_pb->releases == 1 && a->throw_pb->refs == 1,
                  "SIB-COM-13-MARSHAL (4g-Connect): throw_pb leaked releases=%ld refs=%ld",
                  a->throw_pb->releases, a->throw_pb->refs);
            CHECK(a->good_stub->refs == 1,
                  "SIB-COM-13-MARSHAL (4g-Connect): good_stub leaked refs=%ld", a->good_stub->refs);
            CHECK(peek_refcount(proxy_unk) == r_before,
                  "SIB-COM-13-MARSHAL (4g-Connect): outer ref leaked (%lu -> %lu) on Connect SEH",
                  (unsigned long)r_before, (unsigned long)peek_refcount(proxy_unk));
        }

        IUnknown_Release(proxy_unk);
    }
    if (reg_cookie) CoRevokeClassObject(reg_cookie);
    CoUninitialize();
    return 0;
}

static void test_sib_com_13_marshal(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "SIB-COM-13-MARSHAL: CoInitializeEx failed hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    struct counting_unk dirty = { g_cunk_vtbl, 10, 0 };
    struct counting_unk good_stub = { g_cunk_vtbl, 1, 0 };
    struct counting_unk bad_slot5_stub = { g_bad_stub_slot5_vtbl, 1, 0 };
    struct counting_unk bad_pb = { g_bad_pb_vtbl, 1, 0 };
    struct counting_unk throw_pb = { g_throw_pb_vtbl, 1, 0 };
    struct counting_unk dummy_iface = { g_cunk_vtbl, 1, 0 };
    struct counting_unk srv = { g_cunk_vtbl, 1, 0 };
    struct mock_ps_factory psf = {
        g_psf_vtbl, 1, 0, 0, 0, NULL, &dirty, &good_stub, &bad_slot5_stub, &bad_pb, &throw_pb, &dummy_iface
    };

    DWORD reg_cookie = 0;
    hr = CoRegisterClassObject(&kCLSID_CustomPS, (IUnknown *)&psf,
                               CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(SUCCEEDED(hr), "SIB-COM-13-MARSHAL: CoRegisterClassObject failed hr=0x%08lx", (unsigned long)hr);
    hr = CoRegisterPSClsid(&kIID_CustomPS, &kCLSID_CustomPS);
    CHECK(SUCCEEDED(hr), "SIB-COM-13-MARSHAL: CoRegisterPSClsid failed hr=0x%08lx", (unsigned long)hr);

    /* Case 4d: StdMarshal::MarshalInterface (src/marshal.cpp:1218) CreateStub E_FAIL + dirty *stub */
    {
        IStream *stm = NULL;
        psf.mode = 0;
        dirty.releases = 0;
        HRESULT mhr = CoMarshalInterThreadInterfaceInStream(&kIID_CustomPS, (IUnknown *)&srv, &stm);
        CHECK(FAILED(mhr), "SIB-COM-13-MARSHAL (4d): expected MarshalInterface failure got 0x%08lx", (unsigned long)mhr);
        CHECK(dirty.releases == 0,
              "SIB-COM-13-MARSHAL (4d): StdMarshal::MarshalInterface released dirty *stub %ld times on E_FAIL",
              dirty.releases);
        if (stm) IStream_Release(stm);
    }

    /* Marshal IUnknown to another STA thread so InprocProxyManager::qi(kIID_CustomPS) runs */
    {
        IStream *stm = NULL;
        hr = CoMarshalInterThreadInterfaceInStream(&kIID_IUnknown, (IUnknown *)&srv, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL,
              "SIB-COM-13-MARSHAL: CoMarshalInterThreadInterfaceInStream(IUnknown) failed hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && stm) {
            struct marshal_sta_arg arg = { stm, &psf, &dirty, &good_stub, &bad_slot5_stub, &bad_pb, &throw_pb };
            HANDLE th = CreateThread(NULL, 0, marshal_client_thread, &arg, 0, NULL);
            CHECK(th != NULL, "SIB-COM-13-MARSHAL: CreateThread failed");
            if (th) {
                /* Pump STA messages while child calls InprocProxyManager::qi */
                DWORD t0 = GetTickCount();
                while (WaitForSingleObject(th, 10) == WAIT_TIMEOUT && GetTickCount() - t0 < 5000) {
                    MSG m;
                    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                        TranslateMessage(&m);
                        DispatchMessageW(&m);
                    }
                }
                CHECK(WaitForSingleObject(th, 0) == WAIT_OBJECT_0, "SIB-COM-13-MARSHAL: client thread timed out");
                CloseHandle(th);
            }
        }
    }

    if (reg_cookie) CoRevokeClassObject(reg_cookie);
    CoUninitialize();
}

/* =========================================================================
 * 5. SIB-COM-7 & SIB-COM-11 (src/mfreader.cpp, src/mfwriter.cpp)
 * ========================================================================= */
typedef HRESULT (WINAPI *fn_mf_startup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *fn_mf_shutdown_t)(void);
typedef HRESULT (WINAPI *fn_mf_create_sr_bs_t)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_mf_create_sr_ms_t)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_mf_create_sw_sink_t)(void *, void *, void **);

/* Throwing truncated callback (3 slots only, fails 5/6/7/8-slot probe, raises SEH on 1st Release) */
struct mock_throw_cb {
    void **vtbl;
    LONG refs;
    LONG release_calls;
    int throw_on_first;
};
static HRESULT WINAPI tcb_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tcb_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_throw_cb *)self)->refs); }
static ULONG WINAPI tcb_release(void *self)
{
    struct mock_throw_cb *b = (struct mock_throw_cb *)self;
    LONG n = InterlockedIncrement(&b->release_calls);
    LONG r = InterlockedDecrement(&b->refs);
    if (b->throw_on_first && n == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
/* 3 valid slots + NULL slots 3..7 so tt_probe_com_iface(p, 5/6/7/8, true) fails while com_release_safe succeeds */
static void *g_tcb_vtbl[8] = {
    (void *)tcb_qi, (void *)tcb_addref, (void *)tcb_release,
    NULL, NULL, NULL, NULL, NULL
};

/* Valid 6-slot callback whose QueryInterface(Callback2) returns dirty *out on E_NOINTERFACE or truncated cb2 on S_OK */
struct mock_good_cb {
    void **vtbl;
    LONG refs;
    int qi_mode; /* 0: E_NOINTERFACE + dirty_cb2; 1: S_OK + throw_cb2 */
    struct counting_unk *dirty_cb2;
    struct mock_throw_cb *throw_cb2;
};
static HRESULT WINAPI gcb_qi(void *self, const GUID *iid, void **out)
{
    struct mock_good_cb *c = (struct mock_good_cb *)self;
    if (IsEqualGUID(iid, &kIID_IMFSourceReaderCb2) || IsEqualGUID(iid, &kIID_IMFSinkWriterCb2)) {
        if (c->qi_mode == 0) {
            *out = c->dirty_cb2;
            return E_NOINTERFACE;
        }
        InterlockedIncrement(&c->throw_cb2->refs);
        *out = c->throw_cb2;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gcb_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_good_cb *)self)->refs); }
static ULONG WINAPI gcb_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_good_cb *)self)->refs); }
static void *g_gcb_vtbl[6] = {
    (void *)gcb_qi, (void *)gcb_addref, (void *)gcb_release,
    (void *)stub_e_notimpl, (void *)stub_e_notimpl, (void *)stub_e_notimpl
};

/* Mock IMFAttributes (33 slots; slot 17 is GetUnknown, slot 7 is GetUINT32, slot 10 is GetGUID) */
struct mock_mf_attrs {
    void **vtbl;
    LONG refs;
    int mode; /* 0: GetUnknown E_FAIL + dirty_cb/dirty_dxgi; 1: GetUnknown S_OK + good_cb */
    struct counting_unk *dirty_cb;
    struct counting_unk *dirty_dxgi;
    struct mock_good_cb *good_cb;
};
static HRESULT WINAPI mat_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mat_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_mf_attrs *)self)->refs); }
static ULONG WINAPI mat_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_mf_attrs *)self)->refs); }
static HRESULT WINAPI mat_get_u32(void *self, const GUID *key, UINT32 *val) { (void)self; (void)key; if (val) *val = 0; return E_FAIL; }
static HRESULT WINAPI mat_get_guid(void *self, const GUID *key, GUID *val) { (void)self; (void)key; (void)val; return E_FAIL; }
static HRESULT WINAPI mat_get_unk(void *self, const GUID *key, const GUID *riid, void **ppv)
{
    struct mock_mf_attrs *a = (struct mock_mf_attrs *)self;
    (void)riid;
    if (IsEqualGUID(key, &kMF_SR_ASYNC_CALLBACK) || IsEqualGUID(key, &kMF_SW_ASYNC_CALLBACK)) {
        if (a->mode == 0) {
            *ppv = a->dirty_cb;
            return E_FAIL;
        }
        InterlockedIncrement(&a->good_cb->refs);
        *ppv = a->good_cb;
        return S_OK;
    }
    if (IsEqualGUID(key, &kMF_SR_D3D_MANAGER)) {
        if (a->mode == 0) {
            *ppv = a->dirty_dxgi;
            return E_FAIL;
        }
    }
    *ppv = NULL;
    return E_FAIL;
}

/* Mock IMFMediaSource (13 slots) whose CreatePresentationDescriptor returns E_FAIL after init reads attrs */
struct mock_mf_source {
    void **vtbl;
    LONG refs;
};
static HRESULT WINAPI mfs_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFMediaSource)) {
        *out = self;
        InterlockedIncrement(&((struct mock_mf_source *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfs_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_mf_source *)self)->refs); }
static ULONG WINAPI mfs_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_mf_source *)self)->refs); }
static HRESULT WINAPI mfs_create_pd(void *self, void **out) { (void)self; *out = NULL; return E_FAIL; }
static HRESULT WINAPI mfs_ok(void *self) { (void)self; return S_OK; }

/* Mock IMFMediaSink (10 slots) whose GetStreamSinkCount returns E_FAIL after read_attributes runs */
struct mock_mf_sink {
    void **vtbl;
    LONG refs;
};
static HRESULT WINAPI msk_qi(void *self, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IMFMediaSink)) {
        *out = self;
        InterlockedIncrement(&((struct mock_mf_sink *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msk_addref(void *self) { return (ULONG)InterlockedIncrement(&((struct mock_mf_sink *)self)->refs); }
static ULONG WINAPI msk_release(void *self) { return (ULONG)InterlockedDecrement(&((struct mock_mf_sink *)self)->refs); }
static HRESULT WINAPI msk_get_count(void *self, DWORD *c) { (void)self; if (c) *c = 0; return E_FAIL; }

struct sw_call_ctx {
    fn_mf_create_sw_sink_t fn;
    void *sink;
    void *attrs;
    void *writer;
    HRESULT hr;
};
static void call_create_sw(void *p)
{
    struct sw_call_ctx *c = (struct sw_call_ctx *)p;
    c->hr = c->fn(c->sink, c->attrs, &c->writer);
}

static void test_sib_com_7_11_mf(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(mfp != NULL && mfrw != NULL, "SIB-COM-7/11: failed to load mfplat/mfreadwrite");
    if (!mfp || !mfrw) return;

    fn_mf_startup_t mf_startup = (fn_mf_startup_t)(void *)GetProcAddress(mfp, "MFStartup");
    fn_mf_shutdown_t mf_shutdown = (fn_mf_shutdown_t)(void *)GetProcAddress(mfp, "MFShutdown");
    fn_mf_create_sr_bs_t sr_bs = (fn_mf_create_sr_bs_t)(void *)GetProcAddress(mfrw, "MFCreateSourceReaderFromByteStream");
    fn_mf_create_sr_ms_t sr_ms = (fn_mf_create_sr_ms_t)(void *)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
    fn_mf_create_sw_sink_t sw_sink = (fn_mf_create_sw_sink_t)(void *)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
    CHECK(mf_startup && mf_shutdown && sr_bs && sr_ms && sw_sink, "SIB-COM-7/11: missing MF exports");
    if (!mf_startup || !mf_shutdown || !sr_bs || !sr_ms || !sw_sink) return;

    CHECK(SUCCEEDED(mf_startup(0x00020070u, 0)), "SIB-COM-7/11: MFStartup failed");

    void *mat_vtbl[33];
    for (int i = 0; i < 33; i++) mat_vtbl[i] = (void *)stub_e_notimpl;
    mat_vtbl[0] = (void *)mat_qi;
    mat_vtbl[1] = (void *)mat_addref;
    mat_vtbl[2] = (void *)mat_release;
    mat_vtbl[7] = (void *)mat_get_u32;
    mat_vtbl[10] = (void *)mat_get_guid;
    mat_vtbl[17] = (void *)mat_get_unk;

    void *mfs_vtbl[13];
    for (int i = 0; i < 13; i++) mfs_vtbl[i] = (void *)stub_e_notimpl;
    mfs_vtbl[0] = (void *)mfs_qi;
    mfs_vtbl[1] = (void *)mfs_addref;
    mfs_vtbl[2] = (void *)mfs_release;
    mfs_vtbl[8] = (void *)mfs_create_pd;
    mfs_vtbl[12] = (void *)mfs_ok;

    void *msk_vtbl[10];
    for (int i = 0; i < 10; i++) msk_vtbl[i] = (void *)stub_e_notimpl;
    msk_vtbl[0] = (void *)msk_qi;
    msk_vtbl[1] = (void *)msk_addref;
    msk_vtbl[2] = (void *)msk_release;
    msk_vtbl[4] = (void *)msk_get_count;

    struct counting_unk dirty_cb = { g_cunk_vtbl, 10, 0 };
    struct counting_unk dirty_dxgi = { g_cunk_vtbl, 10, 0 };
    struct counting_unk dirty_cb2 = { g_cunk_vtbl, 10, 0 };
    struct mock_throw_cb throw_cb2 = { g_tcb_vtbl, 1, 0, 1 };
    struct mock_good_cb good_cb = { g_gcb_vtbl, 1, 0, &dirty_cb2, &throw_cb2 };
    struct mock_mf_attrs attrs = { mat_vtbl, 1, 0, &dirty_cb, &dirty_dxgi, &good_cb };
    struct mock_mf_source msrc = { mfs_vtbl, 1 };
    struct mock_mf_sink msink = { msk_vtbl, 1 };

    /* 5a. GenericSourceReader::init (both x64 and i386, no FFmpeg needed):
     * GetUnknown E_FAIL + dirty callback / dirty d3d_mgr */
    {
        void *reader = NULL;
        attrs.mode = 0;
        dirty_cb.releases = 0;
        dirty_dxgi.releases = 0;
        (void)sr_ms(&msrc, &attrs, &reader);
        CHECK(dirty_cb.releases == 0,
              "SIB-COM-11 (GenericSourceReader): dirty callback released %ld times on E_FAIL", dirty_cb.releases);
        CHECK(dirty_dxgi.releases == 0,
              "SIB-COM-11 (GenericSourceReader): dirty d3d_mgr released %ld times on E_FAIL", dirty_dxgi.releases);
        if (reader) IUnknown_Release((IUnknown *)reader);
    }

    /* 5b. SourceReader::open (runs whenever FFmpeg is loaded; always on x64):
     * GetUnknown E_FAIL + dirty callback/dxgi, and QI(Callback2) E_NOINTERFACE + dirty_cb2 */
    {
        struct counting_unk fake_bs = { g_cunk_vtbl, 1, 0 };
        void *reader = NULL;
        attrs.mode = 0;
        dirty_cb.releases = 0;
        dirty_dxgi.releases = 0;
        (void)sr_bs(&fake_bs, &attrs, &reader);
        if (reader) IUnknown_Release((IUnknown *)reader);
        reader = NULL;
        CHECK(dirty_cb.releases == 0,
              "SIB-COM-11 (SourceReader::open): dirty callback released %ld times on E_FAIL", dirty_cb.releases);
        CHECK(dirty_dxgi.releases == 0,
              "SIB-COM-11 (SourceReader::open): dirty dxgi released %ld times on E_FAIL", dirty_dxgi.releases);

        attrs.mode = 1;
        good_cb.qi_mode = 0;
        dirty_cb2.releases = 0;
        (void)sr_bs(&fake_bs, &attrs, &reader);
        if (reader) IUnknown_Release((IUnknown *)reader);
        CHECK(dirty_cb2.releases == 0,
              "SIB-COM-11 (SourceReader::open): dirty callback2 released %ld times on QI E_NOINTERFACE", dirty_cb2.releases);
    }

    /* 5c. Writer::read_attributes (runs whenever FFmpeg is loaded; always on x64):
     *   - GetUnknown E_FAIL + dirty_cb
     *   - QI(Callback2) E_NOINTERFACE + dirty_cb2
     *   - SIB-COM-7: QI(Callback2) S_OK + truncated throwing cb2 -> exactly 1 Release (no double-Release UAF) */
    {
        void *writer = NULL;
        attrs.mode = 0;
        dirty_cb.releases = 0;
        HRESULT whr = sw_sink(&msink, &attrs, &writer);
        if (whr != (HRESULT)0xC00D5212u /* MF_E_TOPO_CODEC_NOT_FOUND */) {
            if (writer) IUnknown_Release((IUnknown *)writer);
            writer = NULL;
            CHECK(dirty_cb.releases == 0,
                  "SIB-COM-11 (Writer::read_attributes): dirty callback released %ld times on E_FAIL", dirty_cb.releases);

            attrs.mode = 1;
            good_cb.qi_mode = 0;
            dirty_cb2.releases = 0;
            (void)sw_sink(&msink, &attrs, &writer);
            if (writer) IUnknown_Release((IUnknown *)writer);
            writer = NULL;
            CHECK(dirty_cb2.releases == 0,
                  "SIB-COM-11 (Writer::read_attributes): dirty callback2 released %ld times on QI E_NOINTERFACE",
                  dirty_cb2.releases);

            /* SIB-COM-7 double-Release UAF check on SEH unwind */
            attrs.mode = 1;
            good_cb.qi_mode = 1;
            throw_cb2.refs = 1;
            throw_cb2.release_calls = 0;
            throw_cb2.throw_on_first = 1;
            struct sw_call_ctx ctx = { sw_sink, &msink, &attrs, NULL, S_OK };
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(call_create_sw, &ctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE,
                  "SIB-COM-7 (Writer::read_attributes): expected SEH caught=1 code=0x%08x, got caught=%d code=0x%08lx",
                  TEST_SEH_CODE, caught, (unsigned long)sn.code);
            CHECK(throw_cb2.release_calls == 1 && throw_cb2.refs == 1,
                  "SIB-COM-7 (Writer::read_attributes): double-Release UAF! release_calls=%ld refs=%ld (expected 1, 1)",
                  throw_cb2.release_calls, throw_cb2.refs);
            if (ctx.writer) IUnknown_Release((IUnknown *)ctx.writer);
        } else {
#ifdef __x86_64__
            CHECK(0, "SIB-COM-7/11: unexpected MF_E_TOPO_CODEC_NOT_FOUND on x64");
#endif
        }
    }

    mf_shutdown();
    FreeLibrary(mfrw);
    FreeLibrary(mfp);
}

/* =========================================================================
 * 6. SIB-OOM-DWFS-1 (src/dwrite_fontset.cpp:807): GetPropertyValues parity
 * ========================================================================= */
typedef HRESULT (WINAPI *dw_create_factory_t)(int, const GUID *, void **);
typedef HRESULT (WINAPI *dw_get_sys_fs_t)(void *, void **);
typedef HRESULT (WINAPI *dw_fs_get_prop_t)(void *, UINT32, int, BOOL *, void **);

static void test_sib_oom_dwfs_1(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "SIB-OOM-DWFS-1: LoadLibraryA(dwrite) failed");
    if (!dw) return;
    dw_create_factory_t create_f = (dw_create_factory_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(create_f != NULL, "SIB-OOM-DWFS-1: DWriteCreateFactory not found");
    if (!create_f) { FreeLibrary(dw); return; }

    void *f3 = NULL;
    HRESULT hr = create_f(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_IDWriteFactory3, &f3);
    CHECK(SUCCEEDED(hr) && f3 != NULL, "SIB-OOM-DWFS-1: DWriteCreateFactory(IDWriteFactory3) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && f3) {
        /* IDWriteFactory3::GetSystemFontSet is slot 35 (IUnknown 3 + F0 21 + F1 2 + F2 5 + F3 4 = 35) */
        void **f3_vt = *(void ***)f3;
        void *fs = NULL;
        hr = ((dw_get_sys_fs_t)f3_vt[35])(f3, &fs);
        CHECK(SUCCEEDED(hr) && fs != NULL, "SIB-OOM-DWFS-1: GetSystemFontSet hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fs) {
            void **fs_vt = *(void ***)fs;
            /* IDWriteFontSet::GetPropertyValues(index, id, &exists, &values) is slot 9 */
            BOOL exists = TRUE;
            void *ls = (void *)(uintptr_t)0x1;
            hr = ((dw_fs_get_prop_t)fs_vt[9])(fs, 0, 1 /* FAMILY_NAME */, &exists, &ls);
            CHECK(hr == S_OK && exists == TRUE && ls != NULL,
                  "SIB-OOM-DWFS-1: GetPropertyValues(0, FAMILY_NAME) hr=0x%08lx exists=%d ls=%p",
                  (unsigned long)hr, (int)exists, ls);
            if (ls && ls != (void *)(uintptr_t)0x1) IUnknown_Release((IUnknown *)ls);

            /* Invalid index -> E_INVALIDARG, exists=FALSE, values=NULL */
            exists = TRUE;
            ls = (void *)(uintptr_t)0x1;
            hr = ((dw_fs_get_prop_t)fs_vt[9])(fs, 0xFFFFFFFEu, 1, &exists, &ls);
            CHECK(hr == E_INVALIDARG && exists == FALSE && ls == NULL,
                  "SIB-OOM-DWFS-1: invalid index hr=0x%08lx exists=%d ls=%p",
                  (unsigned long)hr, (int)exists, ls);

            IUnknown_Release((IUnknown *)fs);
        }
        IUnknown_Release((IUnknown *)f3);
    }
    FreeLibrary(dw);
}

/* =========================================================================
 * 7. SIB-NONLAA-HEAP-1 (src/kernel32_heap.cpp:5018): RtlWalkHeap on non-LAA i386
 * ========================================================================= */
typedef struct {
    void *lpData;
    SIZE_T cbData;
    BYTE cbOverhead;
    BYTE iRegionIndex;
    WORD wFlags;
    union {
        struct {
            HANDLE hMem;
            DWORD dwReserved[3];
        } Block;
        struct {
            DWORD dwCommittedSize;
            DWORD dwUnCommittedSize;
            void *lpFirstBlock;
            void *lpLastBlock;
        } Region;
    };
} RTL_HEAP_WALK_ENTRY_T;

typedef LONG (WINAPI *rtl_walk_heap_t)(HANDLE, void *);

static void test_sib_nonlaa_heap_1(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    rtl_walk_heap_t rwh = nt ? (rtl_walk_heap_t)(void *)GetProcAddress(nt, "RtlWalkHeap") : NULL;
    CHECK(rwh != NULL, "SIB-NONLAA-HEAP-1: RtlWalkHeap export missing");
    if (!rwh) return;

    HANDLE h = HeapCreate(0, 4096, 0);
    CHECK(h != NULL, "SIB-NONLAA-HEAP-1: HeapCreate failed");
    if (!h) return;

    void *blk = HeapAlloc(h, 0, 128);
    CHECK(blk != NULL, "SIB-NONLAA-HEAP-1: HeapAlloc failed");

    RTL_HEAP_WALK_ENTRY_T e;
    memset(&e, 0, sizeof(e));
    int count = 0, saw_region = 0, saw_blk = 0;
    LONG st = 0;
    while (count < 4096) {
        st = rwh(h, &e);
        if (st == (LONG)0x8000001Au /* STATUS_NO_MORE_ENTRIES */) break;
        CHECK(st == 0, "SIB-NONLAA-HEAP-1: RtlWalkHeap private heap step %d failed st=0x%08lx",
              count, (unsigned long)st);
        if (st != 0) break;
        if (e.wFlags & 0x0002u) saw_region = 1;
        if ((e.wFlags & 0x0001u) && e.lpData == blk) saw_blk = 1;
        count++;
    }
    CHECK(st == (LONG)0x8000001Au && count > 0 && saw_region && saw_blk,
          "SIB-NONLAA-HEAP-1: private heap walk st=0x%08lx count=%d region=%d blk=%d",
          (unsigned long)st, count, saw_region, saw_blk);

    /* Also verify RtlWalkHeap succeeds on the process heap */
    memset(&e, 0, sizeof(e));
    st = rwh(GetProcessHeap(), &e);
    CHECK(st == 0, "SIB-NONLAA-HEAP-1: RtlWalkHeap(GetProcessHeap) first step failed st=0x%08lx",
          (unsigned long)st);

    /* Error/probe edge cases on both RtlWalkHeap and HeapWalk */
    CHECK(rwh(h, NULL) == (LONG)0xC000000Du,
          "SIB-NONLAA-HEAP-1: RtlWalkHeap(h, NULL) expected STATUS_INVALID_PARAMETER");
    CHECK(rwh(h, g_noaccess) == (LONG)0xC0000005u,
          "SIB-NONLAA-HEAP-1: RtlWalkHeap(h, noaccess) expected STATUS_ACCESS_VIOLATION");

    SetLastError(0);
    CHECK(!HeapWalk(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-NONLAA-HEAP-1: HeapWalk(h, NULL) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!HeapWalk(h, (LPPROCESS_HEAP_ENTRY)g_noaccess) && GetLastError() == ERROR_NOACCESS,
          "SIB-NONLAA-HEAP-1: HeapWalk(h, noaccess) gle=%lu", GetLastError());

    HeapFree(h, 0, blk);
    HeapDestroy(h);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS failed");

    test_sib_eac_2_sigblk();
    test_sib_eac_3_username();
    test_sib_pres_5_dispatch_paint_unwind();
    test_sib_com_13_marshal();
    test_sib_com_7_11_mf();
    test_sib_oom_dwfs_1();
    test_sib_nonlaa_heap_1();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_SIB_POST107_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_SIB_POST107_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
