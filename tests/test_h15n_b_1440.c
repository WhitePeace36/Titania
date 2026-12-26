/*
 * Regression test for Hunt-15 P6A Satellites Fix Worker B:
 *   H15N-4:  updown.cpp UDM_SETACCEL / WM_TIMER / WM_MOUSEMOVE OOB vector read & timer filter
 *   H15N-14: progress.cpp PBM_GETRANGE unprobed guest write via lParam
 *   H15N-15: scrollbar.cpp unprobed GetScrollBarInfo & cross-process GetScrollPos/GetScrollRange
 *   H15N-16: mf_ext_asf.cpp unprobed *out writes across ASF COM methods & exports
 *   H15N-17: mf_ext_asf.cpp SEH unwind COM / ObjRef leaks & stale clock_
 *   H15N-18: treeview.cpp text_rect SEH unwind GDI HDC / bold HFONT leak across TVN_GETDISPINFO
 *   H15N-19: msdmo.cpp MoDeleteMediaType & MoDuplicateMediaType SEH unwind leaks
 *   H15N-20: usrmarshal.cpp wdtp_marshal_w & wdtp_unmarshal_w SEH unwind IStream leaks
 *   H15N-21: opcservices.cpp OpcRelationshipSetObj::GetRelationshipsContentStream SEH unwind snap leak
 *   H15N-22: ndr_ext.cpp mes_proc_encode_decode unprobed *(void**)slot & mes_encode_one new_dyn unwind leak
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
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

#define TEST_EX_CODE 0xE0001234u

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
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
    f.prev = (struct seh_frame *)__readfsdword(0); f.handler = seh_call_handler; f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *g_ro_page = NULL;

/* ================================================================== H15N-4: updown.cpp */

static int g_ud_clear_on_notify = 0;
static HWND g_ud_hwnd = NULL;

static LRESULT CALLBACK ud_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && g_ud_clear_on_notify) {
        NMHDR *hdr = (NMHDR *)lp;
        if (hdr && hdr->code == UDN_DELTAPOS && g_ud_hwnd) {
            g_ud_clear_on_notify = 0;
            SendMessageW(g_ud_hwnd, UDM_SETACCEL, 0, 0);
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h15n4_updown(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = ud_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15N4UdParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H15N4UdParent", L"", WS_OVERLAPPEDWINDOW,
                               0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "H15N-4 CreateWindow parent failed");
    if (!par) return;

    HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, L"", WS_CHILD | WS_VISIBLE,
                              10, 10, 24, 40, par, (HMENU)1, wc.hInstance, NULL);
    CHECK(ud != NULL, "H15N-4 CreateWindow updown failed");
    if (!ud) { DestroyWindow(par); return; }
    g_ud_hwnd = ud;

    SendMessageW(ud, UDM_SETRANGE32, 0, 1000);
    SendMessageW(ud, UDM_SETPOS32, 0, 10);

    UDACCEL acc[3] = { {0, 1}, {1, 5}, {2, 20} };
    CHECK(SendMessageW(ud, UDM_SETACCEL, 3, (LPARAM)acc) == TRUE, "H15N-4 UDM_SETACCEL(3)");

    /* Press top arrow -> FLAG_MOUSEIN | FLAG_INCR */
    SendMessageW(ud, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(8, 4));
    /* TIMER_AUTOREPEAT (1): accel_index 0 -> do_action -> accel_index becomes 1 */
    SendMessageW(ud, WM_TIMER, 1, 0);
    /* TIMER_ACCEL (2): accel_index 1 -> do_action -> accel_index becomes 2 */
    SendMessageW(ud, WM_TIMER, 2, 0);

    /* Shrink accel table to 1 entry while accel_index == 2, then fire TIMER_ACCEL */
    UDACCEL acc1[1] = { {0, 3} };
    CHECK(SendMessageW(ud, UDM_SETACCEL, 1, (LPARAM)acc1) == TRUE, "H15N-4 UDM_SETACCEL(1)");
    SendMessageW(ud, WM_TIMER, 2, 0);

    /* Clear accel table to 0 entries while spinning, then fire TIMER_ACCEL */
    CHECK(SendMessageW(ud, UDM_SETACCEL, 0, 0) == TRUE, "H15N-4 UDM_SETACCEL(0)");
    SendMessageW(ud, WM_TIMER, 2, 0);

    /* WM_MOUSEMOVE outside arrow while accel is empty must keep accel_index == -1 */
    SendMessageW(ud, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(100, 100));
    SendMessageW(ud, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(8, 4));
    SendMessageW(ud, WM_TIMER, 2, 0);

    /* Unrelated timer ID must NOT step position */
    LRESULT before = SendMessageW(ud, UDM_GETPOS32, 0, 0);
    SendMessageW(ud, WM_TIMER, 99, 0);
    LRESULT after = SendMessageW(ud, UDM_GETPOS32, 0, 0);
    CHECK(after == before, "H15N-4 unrelated WM_TIMER(99) stepped pos %ld -> %ld", (long)before, (long)after);

    /* Re-entrant UDM_SETACCEL(0) from UDN_DELTAPOS during WM_TIMER */
    CHECK(SendMessageW(ud, UDM_SETACCEL, 3, (LPARAM)acc) == TRUE, "H15N-4 restore UDM_SETACCEL(3)");
    SendMessageW(ud, WM_TIMER, 1, 0);
    g_ud_clear_on_notify = 1;
    SendMessageW(ud, WM_TIMER, 2, 0);
    CHECK(g_ud_clear_on_notify == 0, "H15N-4 UDN_DELTAPOS callback did not fire");

    SendMessageW(ud, WM_CANCELMODE, 0, 0);
    g_ud_hwnd = NULL;
    DestroyWindow(par);
    UnregisterClassW(L"H15N4UdParent", wc.hInstance);
}

/* ================================================================== H15N-14: progress.cpp */

static void test_h15n14_progress(void)
{
    HWND pb = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_POPUP,
                              0, 0, 120, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(pb != NULL, "H15N-14 CreateWindow progress failed");
    if (!pb) return;

    SendMessageW(pb, PBM_SETRANGE32, 10, 90);
    /* Writable PBRANGE works normally */
    PBRANGE r = {0, 0};
    LRESULT lo = SendMessageW(pb, PBM_GETRANGE, TRUE, (LPARAM)&r);
    CHECK(lo == 10 && r.iLow == 10 && r.iHigh == 90, "H15N-14 valid PBM_GETRANGE: lo=%ld [%d,%d]", (long)lo, r.iLow, r.iHigh);

    /* Read-only and unmapped lParam must NOT crash */
    LRESULT lo_ro = SendMessageW(pb, PBM_GETRANGE, TRUE, (LPARAM)g_ro_page);
    LRESULT hi_bad = SendMessageW(pb, PBM_GETRANGE, FALSE, (LPARAM)(ULONG_PTR)0x1000);
    CHECK(lo_ro == 10 && hi_bad == 90, "H15N-14 bad lParam PBM_GETRANGE: lo=%ld hi=%ld", (long)lo_ro, (long)hi_bad);

    DestroyWindow(pb);
}

/* ================================================================== H15N-15: scrollbar.cpp */

static int run_xproc_sb_child(const char *hwnd_hex)
{
    ULONG_PTR raw = (ULONG_PTR)strtoull(hwnd_hex, NULL, 16);
    HWND h = (HWND)raw;
    int pos = GetScrollPos(h, SB_VERT);
    int lo = -1, hi = -1;
    BOOL rg = GetScrollRange(h, SB_VERT, &lo, &hi);
    if (pos != 77 || !rg || lo != 5 || hi != 250) {
        fprintf(stderr, "H15N-15 child xproc mismatch: pos=%d rg=%d lo=%d hi=%d err=%lu\n",
                pos, (int)rg, lo, hi, (unsigned long)GetLastError());
        return 1;
    }
    /* Cross-process GetScrollBarInfo with read-only & unmapped pointers must fail with ERROR_NOACCESS */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ro) return 2;
    ((SCROLLBARINFO *)ro)->cbSize = sizeof(SCROLLBARINFO);
    DWORD oldp = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    SetLastError(0);
    BOOL b1 = GetScrollBarInfo(h, OBJID_VSCROLL, (PSCROLLBARINFO)ro);
    DWORD e1 = GetLastError();
    SetLastError(0);
    BOOL b2 = GetScrollBarInfo(h, OBJID_VSCROLL, (PSCROLLBARINFO)(ULONG_PTR)0x1000);
    DWORD e2 = GetLastError();
    VirtualFree(ro, 0, MEM_RELEASE);
    if (b1 || e1 != ERROR_NOACCESS || b2 || e2 != ERROR_NOACCESS) {
        fprintf(stderr, "H15N-15 child GetScrollBarInfo bad ptr: b1=%d e1=%lu b2=%d e2=%lu\n",
                (int)b1, (unsigned long)e1, (int)b2, (unsigned long)e2);
        return 3;
    }
    return 0;
}

static void test_h15n15_scrollbar(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15N15SbWin";
    RegisterClassW(&wc);

    HWND w = CreateWindowExW(0, L"H15N15SbWin", L"", WS_OVERLAPPEDWINDOW | WS_VSCROLL,
                             0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "H15N-15 CreateWindow failed");
    if (!w) return;

    CHECK(SetScrollRange(w, SB_VERT, 5, 250, FALSE), "H15N-15 SetScrollRange");
    SetScrollPos(w, SB_VERT, 77, FALSE);
    CHECK(GetScrollPos(w, SB_VERT) == 77, "H15N-15 local GetScrollPos");

    /* Local GetScrollBarInfo with read-only & unmapped pointers */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "H15N-15 VirtualAlloc");
    if (ro) {
        ((SCROLLBARINFO *)ro)->cbSize = sizeof(SCROLLBARINFO);
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        BOOL b1 = GetScrollBarInfo(w, OBJID_VSCROLL, (PSCROLLBARINFO)ro);
        DWORD e1 = GetLastError();
        CHECK(!b1 && e1 == ERROR_NOACCESS, "H15N-15 local ro GetScrollBarInfo: b=%d err=%lu", (int)b1, (unsigned long)e1);

        SetLastError(0);
        BOOL b2 = GetScrollBarInfo(w, OBJID_VSCROLL, (PSCROLLBARINFO)(ULONG_PTR)0x1000);
        DWORD e2 = GetLastError();
        CHECK(!b2 && e2 == ERROR_NOACCESS, "H15N-15 local unmapped GetScrollBarInfo: b=%d err=%lu", (int)b2, (unsigned long)e2);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Spawn child for cross-process GetScrollPos / GetScrollRange / GetScrollBarInfo */
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --xproc-sb %llx", exe, (unsigned long long)(ULONG_PTR)w);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H15N-15 CreateProcessW failed err=%lu", (unsigned long)GetLastError());
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "H15N-15 xproc child wr=%lu ec=%lu", (unsigned long)wr, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    DestroyWindow(w);
    UnregisterClassW(L"H15N15SbWin", wc.hInstance);
}

/* ================================================================== H15N-16 & H15N-17: mf_ext_asf.cpp */

static const GUID MF_MT_MAJOR_TYPE_ = { 0x48eba18e, 0xf8c9, 0x4687, {0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f} };
static const GUID MFMediaType_Binary_ = { 0x72178c25, 0xe45b, 0x11d5, {0xbc,0x2a,0x00,0xb0,0xd0,0xf3,0xf4,0xab} };
static const GUID IID_IMFASFContentInfo_ = { 0xb1dca5cd, 0xd5da, 0x4451, {0x8e,0x9e,0xdb,0x5c,0x59,0x91,0x4e,0xad} };
#define MF_E_NO_CLOCK_ ((HRESULT)0xC00D36D7)

typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateMFByteStreamOnStream)(IStream *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFProfile)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFContentInfo)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFStreamSelector)(void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFMultiplexer)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFMediaSink)(void *, void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFProfileFromPD)(void *, void **);

/* Generic COM call helper by vtable slot */
#define VCALL0(obj, slot, ret) (((ret (WINAPI *)(void *))(*(void ***)(obj))[slot])(obj))
#define VCALL1(obj, slot, ret, T1, a1) (((ret (WINAPI *)(void *, T1))(*(void ***)(obj))[slot])(obj, a1))
#define VCALL2(obj, slot, ret, T1, a1, T2, a2) (((ret (WINAPI *)(void *, T1, T2))(*(void ***)(obj))[slot])(obj, a1, a2))
#define VCALL3(obj, slot, ret, T1, a1, T2, a2, T3, a3) (((ret (WINAPI *)(void *, T1, T2, T3))(*(void ***)(obj))[slot])(obj, a1, a2, a3))

static HRESULT WINAPI stub_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI stub_ok(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI stub_fail(void *self) { (void)self; return E_NOTIMPL; }

/* Mock IMFPresentationClock with configurable raise mode (0=AddClockStateSink, 1=AddRef, 2=AddClockStateSink E_FAIL + Release raise) */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    int mode;
} MockClock;

static ULONG WINAPI mclk_addref(void *s)
{
    MockClock *c = (MockClock *)s;
    if (c->mode == 1) RaiseException(TEST_EX_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI mclk_release(void *s)
{
    MockClock *c = (MockClock *)s;
    ULONG r = (ULONG)InterlockedDecrement(&c->refs);
    if (c->mode == 2) RaiseException(TEST_EX_CODE, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI mclk_add_sink(void *s, void *sink)
{
    MockClock *c = (MockClock *)s;
    (void)sink;
    if (c->mode == 2) return E_FAIL;
    RaiseException(TEST_EX_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mclk_rem_sink(void *s, void *sink) { (void)s; (void)sink; return S_OK; }

/* Mock IMFMediaType whose CopyAllItems raises (pins Profile::CreateStream unwind fix) */
typedef struct { void **vtbl; volatile LONG refs; } MockMt;
static ULONG WINAPI mmt_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMt *)s)->refs); }
static ULONG WINAPI mmt_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMt *)s)->refs); }
static HRESULT WINAPI mmt_copy_all(void *s, void *dst) { (void)s; (void)dst; RaiseException(TEST_EX_CODE, 0, 0, NULL); return S_OK; }

/* Mock IMFMediaBuffer whose Lock raises */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} MockBuf;

static ULONG WINAPI mbuf_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockBuf *)s)->refs); }
static ULONG WINAPI mbuf_release(void *s) { return (ULONG)InterlockedDecrement(&((MockBuf *)s)->refs); }
static HRESULT WINAPI mbuf_lock(void *s, BYTE **d, DWORD *m, DWORD *c) { (void)s; (void)d; (void)m; (void)c; RaiseException(TEST_EX_CODE, 0, 0, NULL); return S_OK; }

/* Mock IMFSample returning MockBuf */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    MockBuf *buf;
} MockSample;

static ULONG WINAPI msmp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG WINAPI msmp_release(void *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->refs); }
static HRESULT WINAPI msmp_get_time(void *s, LONGLONG *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI msmp_get_dur(void *s, LONGLONG *d) { (void)s; *d = 10000; return S_OK; }
static HRESULT WINAPI msmp_get_u32(void *s, const GUID *k, UINT *v) { (void)s; (void)k; *v = 1; return S_OK; }
static HRESULT WINAPI msmp_contig(void *s, void **out)
{
    MockSample *ms = (MockSample *)s;
    InterlockedIncrement(&ms->buf->refs);
    *out = ms->buf;
    return S_OK;
}

/* Mock IMFASFStreamConfig whose CopyAllItems raises */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} MockStreamCfg;

static ULONG WINAPI msc_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockStreamCfg *)s)->refs); }
static ULONG WINAPI msc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockStreamCfg *)s)->refs); }
static HRESULT WINAPI msc_copy_all(void *s, void *dst) { (void)s; (void)dst; RaiseException(TEST_EX_CODE, 0, 0, NULL); return S_OK; }

/* Mock IMFASFProfile returning MockStreamCfg */
typedef struct {
    void **vtbl;
    volatile LONG refs;
    MockStreamCfg *sc;
} MockProfile;

static ULONG WINAPI mpr_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockProfile *)s)->refs); }
static ULONG WINAPI mpr_release(void *s) { return (ULONG)InterlockedDecrement(&((MockProfile *)s)->refs); }
static HRESULT WINAPI mpr_copy_all(void *s, void *dst) { (void)s; (void)dst; return S_OK; }
static HRESULT WINAPI mpr_get_count(void *s, DWORD *n) { (void)s; *n = 1; return S_OK; }
static HRESULT WINAPI mpr_get_stream(void *s, DWORD i, WORD *num, void **out)
{
    MockProfile *mp = (MockProfile *)s;
    (void)i;
    if (num) *num = 1;
    InterlockedIncrement(&mp->sc->refs);
    *out = mp->sc;
    return S_OK;
}

/* Mock PD -> SD -> TypeHandler where GetCurrentMediaType raises */
typedef struct { void **vtbl; volatile LONG refs; } MockMth;
static ULONG WINAPI mmth_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMth *)s)->refs); }
static ULONG WINAPI mmth_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMth *)s)->refs); }
static HRESULT WINAPI mmth_get_cur(void *s, void **out) { (void)s; (void)out; RaiseException(TEST_EX_CODE, 0, 0, NULL); return S_OK; }

typedef struct { void **vtbl; volatile LONG refs; MockMth *mth; } MockSd;
static ULONG WINAPI msd_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockSd *)s)->refs); }
static ULONG WINAPI msd_release(void *s) { return (ULONG)InterlockedDecrement(&((MockSd *)s)->refs); }
static HRESULT WINAPI msd_get_id(void *s, DWORD *id) { (void)s; *id = 1; return S_OK; }
static HRESULT WINAPI msd_get_mth(void *s, void **out) { MockSd *ms = (MockSd *)s; InterlockedIncrement(&ms->mth->refs); *out = ms->mth; return S_OK; }

typedef struct { void **vtbl; volatile LONG refs; MockSd *sd; } MockPd;
static ULONG WINAPI mpd_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPd *)s)->refs); }
static ULONG WINAPI mpd_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPd *)s)->refs); }
static HRESULT WINAPI mpd_copy_all(void *s, void *dst) { (void)s; (void)dst; return S_OK; }
static HRESULT WINAPI mpd_get_count(void *s, DWORD *n) { (void)s; *n = 1; return S_OK; }
static HRESULT WINAPI mpd_get_sd(void *s, DWORD i, BOOL *sel, void **out)
{
    MockPd *mp = (MockPd *)s;
    (void)i;
    if (sel) *sel = TRUE;
    InterlockedIncrement(&mp->sd->refs);
    *out = mp->sd;
    return S_OK;
}

struct mf_call_ctx {
    void *obj;
    void *arg1;
    void *fn;
};
static void call_set_clock(void *p) { struct mf_call_ctx *c = (struct mf_call_ctx *)p; VCALL1(c->obj, 9, HRESULT, void *, c->arg1); }
static void call_mux_sample(void *p) { struct mf_call_ctx *c = (struct mf_call_ctx *)p; (((HRESULT (WINAPI *)(void *, WORD, void *, LONGLONG))(*(void ***)(c->obj))[6])(c->obj, 1, c->arg1, 0)); }
static void call_set_profile(void *p) { struct mf_call_ctx *c = (struct mf_call_ctx *)p; VCALL1(c->obj, 7, HRESULT, void *, c->arg1); }
static void call_prof_from_pd(void *p) { struct mf_call_ctx *c = (struct mf_call_ctx *)p; void *out = NULL; ((pfn_MFCreateASFProfileFromPD)c->fn)(c->obj, &out); }
static void call_create_stream(void *p) { struct mf_call_ctx *c = (struct mf_call_ctx *)p; VCALL2(c->obj, 38, HRESULT, void *, c->arg1, void **, (void **)c->fn); }

static void test_h15n16_17_mf_asf(int run_16, int run_17)
{
    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    CHECK(mfplat && mf, "H15N-16/17 LoadLibrary mfplat/mf failed");
    if (!mfplat || !mf) return;

    pfn_MFStartup pMFStartup = (pfn_MFStartup)GetProcAddress(mfplat, "MFStartup");
    pfn_MFShutdown pMFShutdown = (pfn_MFShutdown)GetProcAddress(mfplat, "MFShutdown");
    pfn_MFCreateMediaType pMFCreateMediaType = (pfn_MFCreateMediaType)GetProcAddress(mfplat, "MFCreateMediaType");
    pfn_MFCreateMFByteStreamOnStream pCreateBS = (pfn_MFCreateMFByteStreamOnStream)GetProcAddress(mfplat, "MFCreateMFByteStreamOnStream");
    pfn_MFCreateASFProfile pCreateProf = (pfn_MFCreateASFProfile)GetProcAddress(mf, "MFCreateASFProfile");
    pfn_MFCreateASFContentInfo pCreateCI = (pfn_MFCreateASFContentInfo)GetProcAddress(mf, "MFCreateASFContentInfo");
    pfn_MFCreateASFStreamSelector pCreateSel = (pfn_MFCreateASFStreamSelector)GetProcAddress(mf, "MFCreateASFStreamSelector");
    pfn_MFCreateASFMultiplexer pCreateMux = (pfn_MFCreateASFMultiplexer)GetProcAddress(mf, "MFCreateASFMultiplexer");
    pfn_MFCreateASFMediaSink pCreateSink = (pfn_MFCreateASFMediaSink)GetProcAddress(mf, "MFCreateASFMediaSink");
    pfn_MFCreateASFProfileFromPD pProfFromPD = (pfn_MFCreateASFProfileFromPD)GetProcAddress(mf, "MFCreateASFProfileFromPresentationDescriptor");
    CHECK(pMFStartup && pCreateProf && pCreateCI && pCreateSel && pCreateMux && pCreateSink && pProfFromPD, "H15N-16/17 exports missing");
    if (!pMFStartup || !pCreateProf || !pCreateCI) return;

    pMFStartup(0x00020070, 0);

    void *mt = NULL;
    CHECK(SUCCEEDED(pMFCreateMediaType(&mt)) && mt, "H15N-16/17 MFCreateMediaType");
    if (mt) {
        /* SetGUID slot 24 on IMFAttributes: 3+21=24 */
        VCALL2(mt, 24, HRESULT, const GUID *, &MF_MT_MAJOR_TYPE_, const GUID *, &MFMediaType_Binary_);
    }

    void *prof = NULL, *sc = NULL, *me = NULL, *sp = NULL, *ci = NULL, *sel = NULL;
    CHECK(SUCCEEDED(pCreateProf(&prof)) && prof, "MFCreateASFProfile");
    CHECK(SUCCEEDED(pCreateCI(&ci)) && ci, "MFCreateASFContentInfo");
    if (prof && mt) {
        /* CreateStream = slot 38 */
        CHECK(SUCCEEDED(VCALL2(prof, 38, HRESULT, void *, mt, void **, &sc)) && sc, "CreateStream");
        if (sc) {
            /* SetStreamNumber = slot 35 */
            VCALL1(sc, 35, HRESULT, WORD, 1);
            /* SetStream = slot 36 */
            VCALL1(prof, 36, HRESULT, void *, sc);
        }
        /* CreateMutualExclusion = slot 43, CreateStreamPrioritization = slot 47 */
        VCALL1(prof, 43, HRESULT, void **, &me);
        VCALL1(prof, 47, HRESULT, void **, &sp);
        if (ci) VCALL1(ci, 7, HRESULT, void *, prof); /* SetProfile */
        pCreateSel(prof, &sel);
    }

    IStream *istm = NULL;
    void *mbs = NULL, *sink = NULL, *ss = NULL, *mth = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &istm);
    if (istm && pCreateBS) {
        pCreateBS(istm, &mbs);
        if (mbs) {
            pCreateSink(mbs, &sink);
            if (sink) {
                void *sink_ci = NULL;
                if (SUCCEEDED(VCALL2(sink, 0, HRESULT, const GUID *, &IID_IMFASFContentInfo_, void **, &sink_ci)) && sink_ci) {
                    if (prof) VCALL1(sink_ci, 7, HRESULT, void *, prof);
                    VCALL0(sink_ci, 2, ULONG);
                }
                /* GetStreamSinkByIndex = slot 7 */
                VCALL2(sink, 7, HRESULT, DWORD, 0, void **, &ss);
                if (ss) VCALL1(ss, 9, HRESULT, void **, &mth); /* GetMediaTypeHandler */
            }
        }
    }

    if (run_16) {
        CHECK(pCreateProf((void **)g_ro_page) == E_POINTER, "H15N-16 MFCreateASFProfile ro");
        CHECK(pCreateCI((void **)g_ro_page) == E_POINTER, "H15N-16 MFCreateASFContentInfo ro");
        if (sc) CHECK(VCALL1(sc, 42, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 StreamConfig::Clone ro");
        if (me) CHECK(VCALL1(me, 11, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 MutualExclusion::Clone ro");
        if (sp) CHECK(VCALL1(sp, 7, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 StreamPrioritization::Clone ro");
        if (prof) {
            CHECK(VCALL2(prof, 35, HRESULT, WORD, 1, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 Profile::GetStreamByNumber ro");
            CHECK(VCALL2(prof, 40, HRESULT, DWORD, 0, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 Profile::GetMutualExclusion ro");
            CHECK(VCALL1(prof, 43, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 Profile::CreateMutualExclusion ro");
            CHECK(VCALL1(prof, 44, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 Profile::GetStreamPrioritization ro");
            CHECK(VCALL1(prof, 47, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 Profile::CreateStreamPrioritization ro");
            CHECK(VCALL1(prof, 48, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 Profile::Clone ro");
        }
        if (ci) {
            CHECK(VCALL1(ci, 6, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 ContentInfo::GetProfile ro");
            CHECK(VCALL2(ci, 9, HRESULT, WORD, 1, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 ContentInfo::GetEncodingConfigurationPropertyStore ro");
            CHECK(VCALL1(ci, 8, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 ContentInfo::GeneratePresentationDescriptor ro");
        }
        if (sel) {
            CHECK(VCALL2(sel, 7, HRESULT, WORD, 1, DWORD *, (DWORD *)g_ro_page) == E_POINTER, "H15N-16 StreamSelector::GetOutputFromStream ro");
        }
        if (sink) {
            CHECK(VCALL2(sink, 7, HRESULT, DWORD, 0, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 AsfSink::GetStreamSinkByIndex ro");
            CHECK(VCALL2(sink, 8, HRESULT, DWORD, 1, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 AsfSink::GetStreamSinkById ro");
            CHECK(VCALL1(sink, 10, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 AsfSink::GetPresentationClock ro");
        }
        if (ss) {
            CHECK(VCALL1(ss, 7, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 AsfStreamSink::GetMediaSink ro");
            CHECK(VCALL1(ss, 9, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 AsfStreamSink::GetMediaTypeHandler ro");
        }
        if (mth) {
            CHECK(VCALL2(mth, 5, HRESULT, DWORD, 0, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 AsfTypeHandler::GetMediaTypeByIndex ro");
            CHECK(VCALL1(mth, 7, HRESULT, void **, (void **)g_ro_page) == E_POINTER, "H15N-16 AsfTypeHandler::GetCurrentMediaType ro");
        }
    }

    if (run_17) {
        /* 17a: AsfSink::SetPresentationClock SEH unwind clears clock_, releases next, and never leaks AsfSink ref */
        if (sink) {
            void *clk_vt[16];
            for (int i = 0; i < 16; i++) clk_vt[i] = (void *)stub_fail;
            clk_vt[0] = (void *)stub_qi; clk_vt[1] = (void *)mclk_addref; clk_vt[2] = (void *)mclk_release;
            clk_vt[11] = (void *)mclk_add_sink; clk_vt[12] = (void *)mclk_rem_sink;

            VCALL0(sink, 1, ULONG);
            ULONG sink_refs_before = VCALL0(sink, 2, ULONG);

            MockClock clk = { clk_vt, 1, 0 };
            struct mf_call_ctx ctx = { sink, &clk, NULL };
            struct seh_node n = {0, 0};
            int caught = seh_call(call_set_clock, &ctx, &n);
            CHECK(caught && n.code == TEST_EX_CODE, "H15N-17a SetPresentationClock SEH caught=%d code=%#lx", caught, (unsigned long)n.code);
            CHECK(clk.refs == 1, "H15N-17a SetPresentationClock leaked clock refs=%ld", (long)clk.refs);
            void *got_clk = (void *)(ULONG_PTR)1;
            HRESULT ghr = VCALL1(sink, 10, HRESULT, void **, &got_clk);
            CHECK(ghr == MF_E_NO_CLOCK_ && got_clk == NULL, "H15N-17a stale clock_ hr=%#lx got=%p", (unsigned long)ghr, got_clk);

            /* Review fix #1: SEH unwind inside clock->AddRef leaves sink/clock clean */
            MockClock clk_ar = { clk_vt, 1, 1 };
            struct mf_call_ctx ctx_ar = { sink, &clk_ar, NULL };
            struct seh_node n_ar = {0, 0};
            int caught_ar = seh_call(call_set_clock, &ctx_ar, &n_ar);
            CHECK(caught_ar && n_ar.code == TEST_EX_CODE && clk_ar.refs == 1, "H15N-17a AddRef unwind caught=%d refs=%ld", caught_ar, (long)clk_ar.refs);

            /* Review fix #2: AddClockStateSink E_FAIL + clock->Release unwind must NOT leak AsfSink self-ref */
            MockClock clk_rel = { clk_vt, 1, 2 };
            struct mf_call_ctx ctx_rel = { sink, &clk_rel, NULL };
            struct seh_node n_rel = {0, 0};
            int caught_rel = seh_call(call_set_clock, &ctx_rel, &n_rel);
            CHECK(caught_rel && n_rel.code == TEST_EX_CODE && clk_rel.refs == 1, "H15N-17a Release unwind caught=%d refs=%ld", caught_rel, (long)clk_rel.refs);

            VCALL0(sink, 1, ULONG);
            ULONG sink_refs_after = VCALL0(sink, 2, ULONG);
            CHECK(sink_refs_after == sink_refs_before, "H15N-17a AsfSink refcount leaked: before=%lu after=%lu",
                  (unsigned long)sink_refs_before, (unsigned long)sink_refs_after);
        }

        /* Review fix #3: Profile::CreateStream SEH unwind in IMFMediaType::CopyAllItems */
        if (prof) {
            void *mt_vt[36];
            for (int i = 0; i < 36; i++) mt_vt[i] = (void *)stub_fail;
            mt_vt[0] = (void *)stub_qi; mt_vt[1] = (void *)mmt_addref; mt_vt[2] = (void *)mmt_release;
            mt_vt[32] = (void *)mmt_copy_all;
            MockMt mmt = { mt_vt, 1 };
            void *cs_out = (void *)(ULONG_PTR)1;
            struct mf_call_ctx ctx_cs = { prof, &mmt, &cs_out };
            struct seh_node n_cs = {0, 0};
            int caught_cs = seh_call(call_create_stream, &ctx_cs, &n_cs);
            CHECK(caught_cs && n_cs.code == TEST_EX_CODE && cs_out == NULL && mmt.refs == 1,
                  "H15N-17e CreateStream unwind caught=%d out=%p refs=%ld", caught_cs, cs_out, (long)mmt.refs);
        }

        /* 17b: sample_bytes SEH unwind releases IMFMediaBuffer b */
        void *mux = NULL;
        if (ci && SUCCEEDED(pCreateMux(&mux)) && mux) {
            CHECK(SUCCEEDED(VCALL1(mux, 3, HRESULT, void *, ci)), "H15N-17b Mux::Initialize");
            void *buf_vt[8];
            for (int i = 0; i < 8; i++) buf_vt[i] = (void *)stub_ok;
            buf_vt[0] = (void *)stub_qi; buf_vt[1] = (void *)mbuf_addref; buf_vt[2] = (void *)mbuf_release;
            buf_vt[3] = (void *)mbuf_lock;
            MockBuf mb = { buf_vt, 1 };

            void *smp_vt[48];
            for (int i = 0; i < 48; i++) smp_vt[i] = (void *)stub_fail;
            smp_vt[0] = (void *)stub_qi; smp_vt[1] = (void *)msmp_addref; smp_vt[2] = (void *)msmp_release;
            smp_vt[7] = (void *)msmp_get_u32;   /* GetUINT32 = 3+4 = 7 */
            smp_vt[35] = (void *)msmp_get_time; /* GetSampleTime = 33+2 = 35 */
            smp_vt[37] = (void *)msmp_get_dur;  /* GetSampleDuration = 33+4 = 37 */
            smp_vt[41] = (void *)msmp_contig;   /* ConvertToContiguousBuffer = 33+8 = 41 */
            MockSample ms = { smp_vt, 1, &mb };
            struct mf_call_ctx ctx = { mux, &ms, NULL };
            struct seh_node n = {0, 0};
            int caught = seh_call(call_mux_sample, &ctx, &n);
            CHECK(caught && n.code == TEST_EX_CODE, "H15N-17b sample_bytes SEH caught=%d", caught);
            CHECK(mb.refs == 1, "H15N-17b sample_bytes leaked buffer refs=%ld", (long)mb.refs);
            VCALL0(mux, 2, ULONG);
        }

        /* 17c: copy_profile SEH unwind releases guest stream config s */
        if (ci) {
            void *sc_vt[44];
            for (int i = 0; i < 44; i++) sc_vt[i] = (void *)stub_fail;
            sc_vt[0] = (void *)stub_qi; sc_vt[1] = (void *)msc_addref; sc_vt[2] = (void *)msc_release;
            sc_vt[32] = (void *)msc_copy_all;
            MockStreamCfg msc = { sc_vt, 1 };

            void *pr_vt[50];
            for (int i = 0; i < 50; i++) pr_vt[i] = (void *)stub_fail;
            pr_vt[0] = (void *)stub_qi; pr_vt[1] = (void *)mpr_addref; pr_vt[2] = (void *)mpr_release;
            pr_vt[32] = (void *)mpr_copy_all;
            pr_vt[33] = (void *)mpr_get_count;
            pr_vt[34] = (void *)mpr_get_stream;
            MockProfile mpr = { pr_vt, 1, &msc };
            struct mf_call_ctx ctx = { ci, &mpr, NULL };
            struct seh_node n = {0, 0};
            int caught = seh_call(call_set_profile, &ctx, &n);
            CHECK(caught && n.code == TEST_EX_CODE, "H15N-17c copy_profile SEH caught=%d", caught);
            CHECK(msc.refs == 1, "H15N-17c copy_profile leaked stream config refs=%ld", (long)msc.refs);
        }

        /* 17d: MFCreateASFProfileFromPresentationDescriptor SEH unwind releases sd and h */
        {
            void *mth_vt[10];
            for (int i = 0; i < 10; i++) mth_vt[i] = (void *)stub_fail;
            mth_vt[0] = (void *)stub_qi; mth_vt[1] = (void *)mmth_addref; mth_vt[2] = (void *)mmth_release;
            mth_vt[7] = (void *)mmth_get_cur;
            MockMth mmth = { mth_vt, 1 };

            void *sd_vt[36];
            for (int i = 0; i < 36; i++) sd_vt[i] = (void *)stub_fail;
            sd_vt[0] = (void *)stub_qi; sd_vt[1] = (void *)msd_addref; sd_vt[2] = (void *)msd_release;
            sd_vt[33] = (void *)msd_get_id; sd_vt[34] = (void *)msd_get_mth;
            MockSd msd = { sd_vt, 1, &mmth };

            void *pd_vt[38];
            for (int i = 0; i < 38; i++) pd_vt[i] = (void *)stub_fail;
            pd_vt[0] = (void *)stub_qi; pd_vt[1] = (void *)mpd_addref; pd_vt[2] = (void *)mpd_release;
            pd_vt[32] = (void *)mpd_copy_all; pd_vt[33] = (void *)mpd_get_count; pd_vt[34] = (void *)mpd_get_sd;
            MockPd mpd = { pd_vt, 1, &msd };
            struct mf_call_ctx ctx = { &mpd, NULL, (void *)pProfFromPD };
            struct seh_node n = {0, 0};
            int caught = seh_call(call_prof_from_pd, &ctx, &n);
            CHECK(caught && n.code == TEST_EX_CODE, "H15N-17d ProfFromPD SEH caught=%d", caught);
            CHECK(msd.refs == 1 && mmth.refs == 1, "H15N-17d ProfFromPD leaked sd=%ld mth=%ld", (long)msd.refs, (long)mmth.refs);
        }
    }

    if (mth) VCALL0(mth, 2, ULONG);
    if (ss) VCALL0(ss, 2, ULONG);
    if (sink) { VCALL0(sink, 11, HRESULT); VCALL0(sink, 2, ULONG); }
    if (mbs) VCALL0(mbs, 2, ULONG);
    if (istm) istm->lpVtbl->Release(istm);
    if (sel) VCALL0(sel, 2, ULONG);
    if (ci) VCALL0(ci, 2, ULONG);
    if (sp) VCALL0(sp, 2, ULONG);
    if (me) VCALL0(me, 2, ULONG);
    if (sc) VCALL0(sc, 2, ULONG);
    if (prof) VCALL0(prof, 2, ULONG);
    if (mt) VCALL0(mt, 2, ULONG);
    if (pMFShutdown) pMFShutdown();
}

/* ================================================================== H15N-18: treeview.cpp */

static int g_tv_raise = 0;

static LRESULT CALLBACK tv_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && g_tv_raise) {
        NMHDR *hdr = (NMHDR *)lp;
        if (hdr && (hdr->code == TVN_GETDISPINFOW || hdr->code == TVN_GETDISPINFOA)) {
            RaiseException(TEST_EX_CODE, 0, 0, NULL);
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

struct tv_ctx { HWND tv; HTREEITEM item; };
static void call_tv_getrect(void *p)
{
    struct tv_ctx *c = (struct tv_ctx *)p;
    RECT rc = {0};
    *(HTREEITEM *)&rc = c->item;
    SendMessageW(c->tv, TVM_GETITEMRECT, TRUE, (LPARAM)&rc);
}

static void test_h15n18_treeview(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = tv_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15N18TvParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H15N18TvParent", L"", WS_OVERLAPPEDWINDOW,
                               0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "H15N-18 CreateWindow parent failed");
    if (!par) return;

    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 180, 180, par, (HMENU)1, wc.hInstance, NULL);
    CHECK(tv != NULL, "H15N-18 CreateWindow treeview failed");
    if (!tv) { DestroyWindow(par); return; }

    TVINSERTSTRUCTW ins = {0};
    ins.hParent = TVI_ROOT;
    ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT | TVIF_STATE;
    ins.item.pszText = LPSTR_TEXTCALLBACKW;
    ins.item.state = TVIS_BOLD;
    ins.item.stateMask = TVIS_BOLD;
    HTREEITEM item = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    CHECK(item != NULL, "H15N-18 TVM_INSERTITEMW failed");

    if (item) {
        /* Warm up once without raising to settle any lazy GDI caches */
        struct tv_ctx ctx = { tv, item };
        call_tv_getrect(&ctx);
        DWORD gdi_before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        g_tv_raise = 1;
        for (int i = 0; i < 8; i++) {
            struct seh_node n = {0, 0};
            int caught = seh_call(call_tv_getrect, &ctx, &n);
            CHECK(caught && n.code == TEST_EX_CODE, "H15N-18 TVN_GETDISPINFO SEH iter=%d caught=%d", i, caught);
        }
        g_tv_raise = 0;
        DWORD gdi_after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        CHECK(gdi_after == gdi_before, "H15N-18 GDI leak on TVN_GETDISPINFO SEH unwind: before=%lu after=%lu",
              (unsigned long)gdi_before, (unsigned long)gdi_after);
    }

    DestroyWindow(par);
    UnregisterClassW(L"H15N18TvParent", wc.hInstance);
}

/* ================================================================== H15N-19: msdmo.cpp */

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT;

typedef HRESULT (WINAPI *pfn_MoCreateMediaType)(DMO_MT **, DWORD);
typedef HRESULT (WINAPI *pfn_MoDeleteMediaType)(DMO_MT *);
typedef HRESULT (WINAPI *pfn_MoDuplicateMediaType)(DMO_MT **, const DMO_MT *);

/* IMallocSpy to count live CoTaskMem allocations deterministically */
static volatile LONG g_spy_live = 0;
static volatile LONG g_spy_active = 0;

static HRESULT WINAPI spy_qi(IMallocSpy *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMallocSpy)) {
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *s) { (void)s; return 1; }
static ULONG WINAPI spy_release(IMallocSpy *s) { (void)s; return 1; }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *s, SIZE_T cb) { (void)s; return cb; }
static void *WINAPI spy_post_alloc(IMallocSpy *s, void *p) { (void)s; if (p && g_spy_active) InterlockedIncrement(&g_spy_live); return p; }
static void *WINAPI spy_pre_free(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; if (p && g_spy_active) InterlockedDecrement(&g_spy_live); return p; }
static void WINAPI spy_post_free(IMallocSpy *s, BOOL f) { (void)s; (void)f; }
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *s, void *p, SIZE_T cb, void **np, BOOL f) { (void)s; (void)f; *np = p; return cb; }
static void *WINAPI spy_post_realloc(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void *WINAPI spy_pre_getsize(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *s, SIZE_T cb, BOOL f) { (void)s; (void)f; return cb; }
static void *WINAPI spy_pre_didalloc(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static int WINAPI spy_post_didalloc(IMallocSpy *s, void *p, BOOL f, int r) { (void)s; (void)p; (void)f; return r; }
static void WINAPI spy_pre_min(IMallocSpy *s) { (void)s; }
static void WINAPI spy_post_min(IMallocSpy *s) { (void)s; }

static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc, spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc, spy_pre_min, spy_post_min
};
static IMallocSpy g_spy = { &g_spy_vtbl };

/* Raising IUnknown for DMO_MEDIA_TYPE::pUnk */
static HRESULT WINAPI dmo_unk_qi(IUnknown *s, REFIID i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dmo_unk_raise_addref(IUnknown *s) { (void)s; RaiseException(TEST_EX_CODE, 0, 0, NULL); return 1; }
static ULONG WINAPI dmo_unk_raise_release(IUnknown *s) { (void)s; RaiseException(TEST_EX_CODE, 0, 0, NULL); return 0; }
static IUnknownVtbl g_dmo_unk_vtbl = { dmo_unk_qi, dmo_unk_raise_addref, dmo_unk_raise_release };
static IUnknown g_dmo_unk = { &g_dmo_unk_vtbl };

struct dmo_ctx { void *fn; void *a; void *b; };
static void call_mo_del(void *p) { struct dmo_ctx *c = (struct dmo_ctx *)p; ((pfn_MoDeleteMediaType)c->fn)((DMO_MT *)c->a); }
static void call_mo_dup(void *p) { struct dmo_ctx *c = (struct dmo_ctx *)p; ((pfn_MoDuplicateMediaType)c->fn)((DMO_MT **)c->a, (const DMO_MT *)c->b); }

static void test_h15n19_msdmo(void)
{
    HMODULE dmo = LoadLibraryW(L"msdmo.dll");
    CHECK(dmo != NULL, "H15N-19 LoadLibrary msdmo.dll failed");
    if (!dmo) return;

    pfn_MoCreateMediaType pCreate = (pfn_MoCreateMediaType)GetProcAddress(dmo, "MoCreateMediaType");
    pfn_MoDeleteMediaType pDelete = (pfn_MoDeleteMediaType)GetProcAddress(dmo, "MoDeleteMediaType");
    pfn_MoDuplicateMediaType pDup = (pfn_MoDuplicateMediaType)GetProcAddress(dmo, "MoDuplicateMediaType");
    CHECK(pCreate && pDelete && pDup, "H15N-19 msdmo exports missing");
    if (!pCreate || !pDelete || !pDup) return;

    HRESULT shr = CoRegisterMallocSpy(&g_spy);
    CHECK(SUCCEEDED(shr), "H15N-19 CoRegisterMallocSpy hr=%#lx", (unsigned long)shr);

    g_spy_live = 0;
    g_spy_active = 1;

    /* 19a: MoDeleteMediaType SEH unwind in pUnk->Release must still free pmt */
    DMO_MT *mt = NULL;
    CHECK(SUCCEEDED(pCreate(&mt, 64)) && mt != NULL, "H15N-19a MoCreateMediaType");
    if (mt) {
        CHECK(g_spy_live == 2, "H15N-19a expected 2 allocs, got %ld", (long)g_spy_live);
        mt->pUnk = &g_dmo_unk;
        struct dmo_ctx ctx = { (void *)pDelete, mt, NULL };
        struct seh_node n = {0, 0};
        int caught = seh_call(call_mo_del, &ctx, &n);
        CHECK(caught && n.code == TEST_EX_CODE, "H15N-19a MoDeleteMediaType SEH caught=%d", caught);
        CHECK(g_spy_live == 0, "H15N-19a MoDeleteMediaType leaked %ld CoTaskMem blocks", (long)g_spy_live);
    }

    /* 19b: MoDuplicateMediaType SEH unwind in pUnk->AddRef must free both mt and mt->pbFormat */
    g_spy_live = 0;
    BYTE fmt_bytes[48] = { 1, 2, 3, 4 };
    DMO_MT src = {0};
    src.cbFormat = sizeof(fmt_bytes);
    src.pbFormat = fmt_bytes;
    src.pUnk = &g_dmo_unk;
    DMO_MT *dup = (DMO_MT *)(ULONG_PTR)1;
    struct dmo_ctx ctx2 = { (void *)pDup, &dup, &src };
    struct seh_node n2 = {0, 0};
    int caught2 = seh_call(call_mo_dup, &ctx2, &n2);
    CHECK(caught2 && n2.code == TEST_EX_CODE, "H15N-19b MoDuplicateMediaType SEH caught=%d", caught2);
    CHECK(dup == NULL && g_spy_live == 0, "H15N-19b MoDuplicateMediaType leaked dup=%p live=%ld", (void *)dup, (long)g_spy_live);

    g_spy_active = 0;
    if (SUCCEEDED(shr)) CoRevokeMallocSpy();
}

/* ================================================================== H15N-20: usrmarshal.cpp */

typedef unsigned char *(WINAPI *pfn_WdtpMarshal)(ULONG *, ULONG, unsigned char *, IUnknown *, REFIID);
typedef unsigned char *(WINAPI *pfn_WdtpUnmarshal)(ULONG *, unsigned char *, IUnknown **, REFIID);

static const GUID CLSID_H15N20_Unmarshal = { 0x9b2f7e41, 0x3c18, 0x4a55, {0x88,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde} };
static IStream *g_captured_stm = NULL;
static int g_marshal_raise = 0;
static int g_unmarshal_raise = 0;

static HRESULT WINAPI um_qi(IMarshal *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMarshal)) {
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI um_addref(IMarshal *s) { (void)s; return 2; }
static ULONG WINAPI um_release(IMarshal *s) { (void)s; return 1; }
static HRESULT WINAPI um_get_clsid(IMarshal *s, REFIID r, void *pv, DWORD ctx, void *pv2, DWORD f, CLSID *clsid)
{
    (void)s; (void)r; (void)pv; (void)ctx; (void)pv2; (void)f;
    *clsid = CLSID_H15N20_Unmarshal;
    return S_OK;
}
static HRESULT WINAPI um_get_size(IMarshal *s, REFIID r, void *pv, DWORD ctx, void *pv2, DWORD f, DWORD *sz)
{
    (void)s; (void)r; (void)pv; (void)ctx; (void)pv2; (void)f;
    *sz = 16;
    return S_OK;
}
static HRESULT WINAPI um_marshal(IMarshal *s, IStream *pStm, REFIID r, void *pv, DWORD ctx, void *pv2, DWORD f)
{
    (void)s; (void)r; (void)pv; (void)ctx; (void)pv2; (void)f;
    if (g_marshal_raise) {
        g_captured_stm = pStm;
        pStm->lpVtbl->AddRef(pStm);
        RaiseException(TEST_EX_CODE, 0, 0, NULL);
    }
    DWORD dummy = 0x11223344u;
    ULONG wr = 0;
    return pStm->lpVtbl->Write(pStm, &dummy, sizeof(dummy), &wr);
}
static HRESULT WINAPI um_unmarshal(IMarshal *s, IStream *pStm, REFIID r, void **out)
{
    (void)s; (void)r; (void)out;
    if (g_unmarshal_raise) {
        g_captured_stm = pStm;
        pStm->lpVtbl->AddRef(pStm);
        RaiseException(TEST_EX_CODE, 0, 0, NULL);
    }
    return E_FAIL;
}
static HRESULT WINAPI um_release_data(IMarshal *s, IStream *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI um_disconnect(IMarshal *s, DWORD r) { (void)s; (void)r; return S_OK; }

static IMarshalVtbl g_um_vtbl = {
    um_qi, um_addref, um_release,
    um_get_clsid, um_get_size, um_marshal, um_unmarshal, um_release_data, um_disconnect
};
static IMarshal g_um_obj = { &g_um_vtbl };

/* IClassFactory returning g_um_obj */
static HRESULT WINAPI cf_qi(IClassFactory *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *s) { (void)s; return 2; }
static ULONG WINAPI cf_release(IClassFactory *s) { (void)s; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *s, IUnknown *outer, REFIID iid, void **out)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    return um_qi(&g_um_obj, iid, out);
}
static HRESULT WINAPI cf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory g_cf_obj = { &g_cf_vtbl };

struct wdtp_ctx { void *fn; ULONG *flags; unsigned char *buf; IUnknown **pp; };
static void call_wdtp_marshal(void *p)
{
    struct wdtp_ctx *c = (struct wdtp_ctx *)p;
    ((pfn_WdtpMarshal)c->fn)(c->flags, MSHCTX_INPROC, c->buf, (IUnknown *)&g_um_obj, &IID_IUnknown);
}
static void call_wdtp_unmarshal(void *p)
{
    struct wdtp_ctx *c = (struct wdtp_ctx *)p;
    ((pfn_WdtpUnmarshal)c->fn)(c->flags, c->buf, c->pp, &IID_IUnknown);
}

static void test_h15n20_usrmarshal(void)
{
    HMODULE ole = LoadLibraryW(L"ole32.dll");
    pfn_WdtpMarshal pMarshal = (pfn_WdtpMarshal)GetProcAddress(ole, "WdtpInterfacePointer_UserMarshal");
    pfn_WdtpUnmarshal pUnmarshal = (pfn_WdtpUnmarshal)GetProcAddress(ole, "WdtpInterfacePointer_UserUnmarshal");
    CHECK(pMarshal && pUnmarshal, "H15N-20 WdtpInterfacePointer exports missing");
    if (!pMarshal || !pUnmarshal) return;

    unsigned char wire[512] = {0};
    ULONG flags = MSHCTX_INPROC;

    /* 20a: wdtp_marshal_w SEH unwind must release its IStream st */
    g_captured_stm = NULL;
    g_marshal_raise = 1;
    struct wdtp_ctx ctx1 = { (void *)pMarshal, &flags, wire, NULL };
    struct seh_node n1 = {0, 0};
    int caught1 = seh_call(call_wdtp_marshal, &ctx1, &n1);
    g_marshal_raise = 0;
    CHECK(caught1 && n1.code == TEST_EX_CODE && g_captured_stm != NULL, "H15N-20a marshal SEH caught=%d stm=%p", caught1, (void *)g_captured_stm);
    if (g_captured_stm) {
        ULONG rem = g_captured_stm->lpVtbl->Release(g_captured_stm);
        CHECK(rem == 0, "H15N-20a wdtp_marshal_w leaked IStream refcount=%lu", (unsigned long)rem);
        g_captured_stm = NULL;
    }

    /* Produce valid wire bytes without raising, then unmarshal with raising IMarshal */
    unsigned char *end = pMarshal(&flags, MSHCTX_INPROC, wire, (IUnknown *)&g_um_obj, &IID_IUnknown);
    CHECK(end > wire, "H15N-20b valid marshal produced bytes");

    DWORD reg = 0;
    HRESULT rhr = CoRegisterClassObject(&CLSID_H15N20_Unmarshal, (IUnknown *)&g_cf_obj, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(SUCCEEDED(rhr), "H15N-20b CoRegisterClassObject hr=%#lx", (unsigned long)rhr);
    if (SUCCEEDED(rhr)) {
        IUnknown *out_u = NULL;
        g_captured_stm = NULL;
        g_unmarshal_raise = 1;
        struct wdtp_ctx ctx2 = { (void *)pUnmarshal, &flags, wire, &out_u };
        struct seh_node n2 = {0, 0};
        int caught2 = seh_call(call_wdtp_unmarshal, &ctx2, &n2);
        g_unmarshal_raise = 0;
        CHECK(caught2 && n2.code == TEST_EX_CODE && g_captured_stm != NULL, "H15N-20b unmarshal SEH caught=%d stm=%p", caught2, (void *)g_captured_stm);
        if (g_captured_stm) {
            ULONG rem = g_captured_stm->lpVtbl->Release(g_captured_stm);
            CHECK(rem == 0, "H15N-20b wdtp_unmarshal_w leaked IStream refcount=%lu", (unsigned long)rem);
            g_captured_stm = NULL;
        }
        CoRevokeClassObject(reg);
    }
}

/* ================================================================== H15N-21: opcservices.cpp */

static const GUID CLSID_OpcFactory_ = { 0x6B2D6BA0, 0x9F3E, 0x4F27, {0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E} };
static const GUID IID_IOpcFactory_ = { 0x6D0B4446, 0xCD73, 0x4AB3, {0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54} };

typedef struct {
    void **vtbl;
    volatile LONG refs;
    int should_raise;
} MockUri;

static ULONG WINAPI muri_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockUri *)s)->refs); }
static ULONG WINAPI muri_release(void *s) { return (ULONG)InterlockedDecrement(&((MockUri *)s)->refs); }
static HRESULT WINAPI muri_get_raw(void *s, BSTR *out)
{
    MockUri *u = (MockUri *)s;
    if (u->should_raise) RaiseException(TEST_EX_CODE, 0, 0, NULL);
    *out = SysAllocString(L"https://example.com/a");
    return S_OK;
}

static void call_opc_rel_stream(void *p)
{
    void *stm = NULL;
    /* IOpcRelationshipSet::GetRelationshipsContentStream = slot 9 */
    VCALL1(p, 9, HRESULT, void **, &stm);
    if (stm) VCALL0(stm, 2, ULONG);
}

static void test_h15n21_opcservices(void)
{
    void *fac = NULL, *pkg = NULL, *rset = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "H15N-21 CoCreateInstance OpcFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* IOpcFactory::CreatePackage = slot 6 */
    hr = VCALL1(fac, 6, HRESULT, void **, &pkg);
    CHECK(SUCCEEDED(hr) && pkg != NULL, "H15N-21 CreatePackage hr=%#lx", (unsigned long)hr);
    if (pkg) {
        /* IOpcPackage::GetRelationshipSet = slot 4 */
        hr = VCALL1(pkg, 4, HRESULT, void **, &rset);
        CHECK(SUCCEEDED(hr) && rset != NULL, "H15N-21 GetRelationshipSet hr=%#lx", (unsigned long)hr);
    }

    if (rset) {
        void *uri_vt[28];
        for (int i = 0; i < 28; i++) uri_vt[i] = (void *)stub_fail;
        uri_vt[0] = (void *)stub_qi; uri_vt[1] = (void *)muri_addref; uri_vt[2] = (void *)muri_release;
        uri_vt[18] = (void *)muri_get_raw; /* GetRawUri = slot 18 (3 + 15) */

        MockUri u0 = { uri_vt, 1, 0 };
        MockUri u1 = { uri_vt, 1, 0 };

        void *rel0 = NULL, *rel1 = NULL;
        /* IOpcRelationshipSet::CreateRelationship = slot 4 */
        typedef HRESULT (WINAPI *pfn_CreateRel)(void *, const WCHAR *, const WCHAR *, void *, DWORD, void **);
        pfn_CreateRel fnCreateRel = (pfn_CreateRel)(*(void ***)rset)[4];
        CHECK(SUCCEEDED(fnCreateRel(rset, L"rId1", L"http://example.com/t", &u0, 1 /* EXTERNAL */, &rel0)), "H15N-21 CreateRelationship 0");
        CHECK(SUCCEEDED(fnCreateRel(rset, L"rId2", L"http://example.com/t", &u1, 1 /* EXTERNAL */, &rel1)), "H15N-21 CreateRelationship 1");
        if (rel0) VCALL0(rel0, 2, ULONG);
        if (rel1) VCALL0(rel1, 2, ULONG);

        /* Trigger SEH unwind on u0->GetRawUri while snap holds refs on both rel0 and rel1 */
        u0.should_raise = 1;
        struct seh_node n = {0, 0};
        int caught = seh_call(call_opc_rel_stream, rset, &n);
        u0.should_raise = 0;
        CHECK(caught && n.code == TEST_EX_CODE, "H15N-21 GetRelationshipsContentStream SEH caught=%d", caught);

        /* Delete both relationships; if snap leaked refs, OpcRelationshipObj won't destroy and u0/u1 refs stay > 1 */
        /* IOpcRelationshipSet::DeleteRelationship = slot 5 */
        VCALL1(rset, 5, HRESULT, const WCHAR *, L"rId1");
        VCALL1(rset, 5, HRESULT, const WCHAR *, L"rId2");
        CHECK(u0.refs == 1 && u1.refs == 1, "H15N-21 snap leaked refs: u0=%ld u1=%ld", (long)u0.refs, (long)u1.refs);

        VCALL0(rset, 2, ULONG);
    }
    if (pkg) VCALL0(pkg, 2, ULONG);
    VCALL0(fac, 2, ULONG);
}

/* ================================================================== H15N-22: ndr_ext.cpp */

typedef struct {
    ULONG (WINAPI *pfnBufferSize)(ULONG *, ULONG, void *);
    unsigned char *(WINAPI *pfnMarshall)(ULONG *, unsigned char *, void *);
    unsigned char *(WINAPI *pfnUnmarshall)(ULONG *, unsigned char *, void *);
    void (WINAPI *pfnFree)(ULONG *, void *);
} UM_QUAD;

typedef struct {
    void *RpcInterfaceInformation;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    void *IMPLICIT_HANDLE_INFO;
    void *apfnNdrRundownRoutines;
    void *aGenericBindingRoutinePairs;
    void *apfnExprEval;
    void *aXmitQuintuple;
    const unsigned char *pFormatTypes;
    int fCheckBounds;
    unsigned long Version;
    void *pMallocFreeStruct;
    long MIDLVersion;
    void *CommFaultOffsets;
    const UM_QUAD *aUserMarshalQuadruple;
    void *NotifyRoutineTable;
    ULONG_PTR mFlags;
    void *CsRoutineTables;
    void *ProxyServerInfo;
    void *pExprInfo;
} STUB_DESC_;

typedef LONG (WINAPI *pfn_MesEncodeDyn)(char **, ULONG *, void **);
typedef LONG (WINAPI *pfn_MesHandleFree)(void *);
typedef void (WINAPI *pfn_NdrMesTypeEncode2)(void *, const void *, const STUB_DESC_ *, const unsigned char *, const void *);
typedef void (__cdecl *pfn_NdrMesProcEncodeDecode)(void *, const STUB_DESC_ *, const unsigned char *, ...);

static volatile LONG g_ndr_allocs = 0;
static volatile LONG g_ndr_frees = 0;
static jmp_buf g_ndr_jb;

static void *WINAPI ndr_my_alloc(size_t sz) { InterlockedIncrement(&g_ndr_allocs); return malloc(sz ? sz : 1); }
static void WINAPI ndr_my_free(void *p) { if (p) { InterlockedIncrement(&g_ndr_frees); free(p); } }

static ULONG WINAPI ndr_um_size(ULONG *fl, ULONG off, void *obj) { (void)fl; (void)obj; return off + 8; }
static unsigned char *WINAPI ndr_um_marshal_jump(ULONG *fl, unsigned char *buf, void *obj)
{
    (void)fl; (void)buf; (void)obj;
    longjmp(g_ndr_jb, 1);
    return buf;
}
static unsigned char *WINAPI ndr_um_unmarshal(ULONG *fl, unsigned char *buf, void *obj) { (void)fl; (void)obj; return buf; }
static void WINAPI ndr_um_free(ULONG *fl, void *obj) { (void)fl; (void)obj; }

struct ndr22a_ctx {
    pfn_NdrMesProcEncodeDecode fn;
    void *handle;
    const STUB_DESC_ *desc;
    const unsigned char *fmt;
    volatile DWORD code;
    volatile int caught;
};

static void call_ndr_proc_bad_slot(void *p)
{
    struct ndr22a_ctx *c = (struct ndr22a_ctx *)p;
    DWORD dummy = 42;
    c->fn(c->handle, c->desc, c->fmt, &dummy);
}

static DWORD WINAPI ndr22a_thread(void *p)
{
    struct ndr22a_ctx *c = (struct ndr22a_ctx *)p;
    struct seh_node n = {0, 0};
    c->caught = seh_call(call_ndr_proc_bad_slot, c, &n);
    c->code = n.code;
    return 0;
}

static void test_h15n22_ndr_ext(void)
{
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "H15N-22 LoadLibrary rpcrt4.dll failed");
    if (!rpc) return;

    pfn_MesEncodeDyn pCreateDyn = (pfn_MesEncodeDyn)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate");
    pfn_MesHandleFree pFreeH = (pfn_MesHandleFree)GetProcAddress(rpc, "MesHandleFree");
    pfn_NdrMesTypeEncode2 pTypeEnc2 = (pfn_NdrMesTypeEncode2)GetProcAddress(rpc, "NdrMesTypeEncode2");
    pfn_NdrMesProcEncodeDecode pProcEnc = (pfn_NdrMesProcEncodeDecode)GetProcAddress(rpc, "NdrMesProcEncodeDecode");
    CHECK(pCreateDyn && pFreeH && pTypeEnc2 && pProcEnc, "H15N-22 rpcrt4 exports missing");
    if (!pCreateDyn || !pFreeH || !pTypeEnc2 || !pProcEnc) return;

    /* 22a: mes_proc_encode_decode with huge stack_off past top of a small-stack thread must raise RPC_S_INVALID_ARG (87), not SIGSEGV */
    {
        char *buf = NULL;
        ULONG sz = 0;
        void *mh = NULL;
        CHECK(pCreateDyn(&buf, &sz, &mh) == 0 && mh != NULL, "H15N-22a MesEncodeDynBufferHandleCreate");
        if (mh) {
            /* /Oicf proc fmt: FC_AUTO_HANDLE(0x33), oi_flags(0), proc_num(0), stack_size(0x20),
             * client_buf(0), server_buf(0), oi2_flags(0), nparams(1),
             * param0: attr=0x0148 (in|base|sref), stack_off=0xFFF0, type_off=FC_LONG(0x08) */
            static const unsigned char proc_fmt[] = {
                0x33, 0x00,
                0x00, 0x00, 0x20, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                0x48, 0x01, 0xF0, 0xFF, 0x08, 0x00
            };
            STUB_DESC_ desc = {0};
            desc.pfnAllocate = ndr_my_alloc;
            desc.pfnFree = ndr_my_free;
            struct ndr22a_ctx ctx = { pProcEnc, mh, &desc, proc_fmt, 0, 0 };
            /* Small thread stack ensures frame + 0xFFE8 lies past StackBase in unmapped memory */
            HANDLE th = CreateThread(NULL, 4096, ndr22a_thread, &ctx, 0, NULL);
            CHECK(th != NULL, "H15N-22a CreateThread");
            if (th) {
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
                CHECK(ctx.caught && ctx.code == ERROR_INVALID_PARAMETER,
                      "H15N-22a bad stack_off caught=%d code=%lu (want %d)", ctx.caught, (unsigned long)ctx.code, ERROR_INVALID_PARAMETER);
            }
            pFreeH(mh);
            if (buf) ndr_my_free(buf);
        }
    }

    /* 22b: mes_encode_one longjmp/unwind during eng_marshal_err must free new_dyn */
    {
        g_ndr_allocs = 0;
        g_ndr_frees = 0;
        char *buf = NULL;
        ULONG sz = 0;
        void *mh = NULL;
        CHECK(pCreateDyn(&buf, &sz, &mh) == 0 && mh != NULL, "H15N-22b MesEncodeDynBufferHandleCreate");
        if (mh) {
            static const UM_QUAD quads[1] = {
                { ndr_um_size, ndr_um_marshal_jump, ndr_um_unmarshal, ndr_um_free }
            };
            /* FC_USER_MARSHAL(0xB4), flags=0x03(align 4), idx=0, msize=4, wsize=4, rel_off=+2 -> FC_LONG(0x08) */
            static const unsigned char type_fmt[] = {
                0xB4, 0x03, 0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x02, 0x00,
                0x08, 0x5B
            };
            STUB_DESC_ desc = {0};
            desc.pfnAllocate = ndr_my_alloc;
            desc.pfnFree = ndr_my_free;
            desc.pFormatTypes = type_fmt;
            desc.aUserMarshalQuadruple = quads;
            DWORD val = 0x12345678u;
            int jumped = 0;
            if (!setjmp(g_ndr_jb)) {
                pTypeEnc2(mh, NULL, &desc, type_fmt, &val);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1, "H15N-22b longjmp did not trigger");
            CHECK(g_ndr_allocs == 1 && g_ndr_frees == 1,
                  "H15N-22b new_dyn unwind leak: allocs=%ld frees=%ld", (long)g_ndr_allocs, (long)g_ndr_frees);
            CHECK(buf == NULL, "H15N-22b dyn_buf should remain NULL on unwind");
            pFreeH(mh);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--xproc-sb") == 0) {
        return run_xproc_sb_child(argv[2]);
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    InitCommonControls();

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_ro_page != NULL, "VirtualAlloc PAGE_READONLY failed");

    const char *only = (argc >= 2) ? argv[1] : NULL;
    if (!only || strcmp(only, "h15n4") == 0)  test_h15n4_updown();
    if (!only || strcmp(only, "h15n14") == 0) test_h15n14_progress();
    if (!only || strcmp(only, "h15n15") == 0) test_h15n15_scrollbar();
    if (!only || strcmp(only, "h15n16") == 0) test_h15n16_17_mf_asf(1, 0);
    if (!only || strcmp(only, "h15n17") == 0) test_h15n16_17_mf_asf(0, 1);
    if (!only || strcmp(only, "h15n18") == 0) test_h15n18_treeview();
    if (!only || strcmp(only, "h15n19") == 0) test_h15n19_msdmo();
    if (!only || strcmp(only, "h15n20") == 0) test_h15n20_usrmarshal();
    if (!only || strcmp(only, "h15n21") == 0) test_h15n21_opcservices();
    if (!only || strcmp(only, "h15n22") == 0) test_h15n22_ndr_ext();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H15N_B_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15N_B_1440 OK\n");
    return 0;
}
