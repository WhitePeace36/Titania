/*
 * Regression tests for Hunt 38 P1 CRT Legacy + ComDlg Print + MFSource + ORPC Types batch:
 *   1. H38-CRT-05 (src/crt_legacy.cpp): >64 KiB ExceptionPtr capture/rethrow (no 64 KiB cap /
 *      dangling stack pointer), unreadable obj failure, x64 tt_code_callable & tt::AppCall on
 *      guest copy-ctor/dtor (including NX pointer skip and SEH unwind from dtor).
 *   2. H38-UI-05 (src/comdlg_print.cpp): PrintDlgExW stages IID_IPrintDialogCallback on guest
 *      stack (not host .rodata) for lpCallback->QueryInterface, releases via com_release_safe,
 *      and snapshots PRINTDLGEXW before QueryInterface so unmapping pd in QI does not SIGSEGV.
 *   3. H38-MED-08 + H38-MED-06 + H37-DLK-04 (src/mfsource.cpp):
 *      - ByteStreamIStream::Seek & Stat release refcounts cleanly via CallRefs on SEH unwind.
 *      - MediaSource::Start / SourceStream::RequestSample invoke tt_mf_queue_work off lock_
 *        (including synchronous fallback after MFShutdown) and CallLock on MediaSource::lock_
 *        survives SuspendThread/ResumeThread stress without deadlock.
 *   4. H38-COM-11 (src/orpc_types.cpp): orpc::put K_DISPPARAMS rejects nn=0x40000000 wrap
 *      (no 32-bit nn*4 -> 0 truncation) and rejects unprobed PAGE_NOACCESS DISPPARAMS* cleanly
 *      with RPC_X_BAD_STUB_DATA (0x800706F7).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commdlg.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== VEH + setjmp/longjmp helper */

static __attribute__((aligned(16))) BYTE g_jb[256];
static void (__cdecl *g_longjmp)(void *, int);
#ifdef __x86_64__
static int (__cdecl *g_setjmp)(void *, void *);
#define DO_SETJMP(b) g_setjmp((b), NULL)
#else
static int (__cdecl *g_setjmp)(void *);
#define DO_SETJMP(b) g_setjmp((b))
#endif
static volatile DWORD g_want_exc;
static volatile DWORD g_seen_exc;
static volatile uintptr_t g_seen_exc_obj;
static volatile DWORD g_seen_head;
static volatile DWORD g_seen_mid;
static volatile DWORD g_seen_tail;
static volatile size_t g_check_large_sz;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_want_exc && code == g_want_exc) {
        g_seen_exc = code;
        if (code == 0xE06D7363u && ep->ExceptionRecord->NumberParameters >= 2 &&
            ep->ExceptionRecord->ExceptionInformation[1]) {
            const BYTE *p = (const BYTE *)ep->ExceptionRecord->ExceptionInformation[1];
            g_seen_exc_obj = (uintptr_t)p;
            if (g_check_large_sz >= 16) {
                memcpy((void *)&g_seen_head, p, 4);
                memcpy((void *)&g_seen_mid, p + g_check_large_sz / 2, 4);
                memcpy((void *)&g_seen_tail, p + g_check_large_sz - 4, 4);
            }
        }
        g_want_exc = 0;
        g_longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== 1. H38-CRT-05 (crt_legacy.cpp) */

struct ep_slot { void *ptr; void *ctrl; };
struct ep_ti_t { DWORD attr, dtor, fwd, cta; };
struct ep_cta_t { DWORD count; DWORD info[1]; };
struct ep_ct_t { DWORD prop, ptype; int mdisp, pdisp, vdisp, size; DWORD copy; };

static struct ep_ti_t g_large_ti;
static struct ep_cta_t g_large_cta;
static struct ep_ct_t g_large_ct;

#ifdef __x86_64__
static volatile LONG g_copy_calls;
static volatile LONG g_dtor_calls;
static volatile LONG g_dtor_throw;
static void *g_copy_protect_ro_page;

static void WINAPI h38_copy_ctor(void *dst, const void *src)
{
    InterlockedIncrement(&g_copy_calls);
    memcpy(dst, src, 64);
    if (g_copy_protect_ro_page) {
        DWORD oldp = 0;
        VirtualProtect(g_copy_protect_ro_page, 4096, PAGE_READONLY, &oldp);
    }
}
static void WINAPI h38_dtor(void *self)
{
    (void)self;
    InterlockedIncrement(&g_dtor_calls);
    if (g_dtor_throw)
        RaiseException(0xE0003855u, 0, 0, NULL);
}
#endif

static void test_h38_crt_05(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    void (__cdecl *ep_create)(void *) = (void (__cdecl *)(void *))(void *)GetProcAddress(ms, "__ExceptionPtrCreate");
    void (__cdecl *ep_destroy)(void *) = (void (__cdecl *)(void *))(void *)GetProcAddress(ms, "__ExceptionPtrDestroy");
    void (__cdecl *ep_copy_exc)(void *, const void *, const void *) =
        (void (__cdecl *)(void *, const void *, const void *))(void *)GetProcAddress(ms, "__ExceptionPtrCopyException");
    void (__cdecl *ep_rethrow)(const void *) = (void (__cdecl *)(const void *))(void *)GetProcAddress(ms, "__ExceptionPtrRethrow");
    BOOL (__cdecl *ep_to_bool)(const void *) = (BOOL (__cdecl *)(const void *))(void *)GetProcAddress(ms, "__ExceptionPtrToBool");
    CHECK(ep_create && ep_destroy && ep_copy_exc && ep_rethrow && ep_to_bool, "H38-CRT-05 exports");
    if (!ep_create || !ep_destroy || !ep_copy_exc || !ep_rethrow || !ep_to_bool) return;

    /* 1a: Capture a 72 KiB (> 64 KiB) exception object, then VirtualFree the source buffer! */
    const size_t kLargeSz = 72u * 1024u;
    BYTE *src_buf = (BYTE *)VirtualAlloc(NULL, kLargeSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(src_buf != NULL, "VirtualAlloc 72 KiB");
    if (src_buf) {
        memset(src_buf, 0x3Au, kLargeSz);
        DWORD h = 0x11223344u, m = 0x55667788u, t = 0x99AABBCCu;
        memcpy(src_buf, &h, 4);
        memcpy(src_buf + kLargeSz / 2, &m, 4);
        memcpy(src_buf + kLargeSz - 4, &t, 4);

        memset(&g_large_ct, 0, sizeof g_large_ct);
        memset(&g_large_cta, 0, sizeof g_large_cta);
        memset(&g_large_ti, 0, sizeof g_large_ti);
        g_large_ct.pdisp = -1;
        g_large_ct.size = (int)kLargeSz;
        g_large_cta.count = 1;
#ifdef __x86_64__
        uintptr_t base = (uintptr_t)GetModuleHandleA(NULL);
        g_large_cta.info[0] = (DWORD)((uintptr_t)&g_large_ct - base);
        g_large_ti.cta = (DWORD)((uintptr_t)&g_large_cta - base);
#else
        g_large_cta.info[0] = (DWORD)(uintptr_t)&g_large_ct;
        g_large_ti.cta = (DWORD)(uintptr_t)&g_large_cta;
#endif
        struct ep_slot ep;
        ep_create(&ep);
        ep_copy_exc(&ep, src_buf, &g_large_ti);
        CHECK(ep_to_bool(&ep), "H38-CRT-05a: >64 KiB exception captured");

        /* Immediately unmap original buffer so any dangling pointer faults on rethrow */
        uintptr_t freed_addr = (uintptr_t)src_buf;
        VirtualFree(src_buf, 0, MEM_RELEASE);

        g_seen_exc = 0; g_seen_exc_obj = 0;
        g_seen_head = 0; g_seen_mid = 0; g_seen_tail = 0;
        g_check_large_sz = kLargeSz;
        if (!DO_SETJMP(g_jb)) {
            g_want_exc = 0xE06D7363u;
            ep_rethrow(&ep);
        }
        g_want_exc = 0;
        g_check_large_sz = 0;
        CHECK(g_seen_exc == 0xE06D7363u, "H38-CRT-05a: >64 KiB rethrow delivered");
        CHECK(g_seen_exc_obj != 0 && g_seen_exc_obj != freed_addr, "H38-CRT-05a: rethrown ptr not dangling");
        CHECK(g_seen_head == h && g_seen_mid == m && g_seen_tail == t,
              "H38-CRT-05a: 72 KiB payload intact (got %#lx/%#lx/%#lx)",
              (unsigned long)g_seen_head, (unsigned long)g_seen_mid, (unsigned long)g_seen_tail);
        ep_destroy(&ep);
    }

    /* 1b: Unreadable obj with ct.size > 0 must yield empty exception_ptr (not store raw obj) */
    {
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(na != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (na) {
            g_large_ct.size = 64;
            struct ep_slot ep;
            ep_create(&ep);
            ep_copy_exc(&ep, na, &g_large_ti);
            CHECK(!ep_to_bool(&ep), "H38-CRT-05b: unreadable obj yields empty exception_ptr");
            ep_destroy(&ep);
            VirtualFree(na, 0, MEM_RELEASE);
        }
    }

#ifdef __x86_64__
    /* 1c: x64 guest copy-ctor/dtor with tt_code_callable (NX data skipped) and AppCall SEH unwind */
    {
        static BYTE nx_code[32] = { 0xCC, 0xCC, 0xC3 };
        uintptr_t base = (uintptr_t)GetModuleHandleA(NULL);
        BYTE payload[64];
        memset(payload, 0x42, sizeof payload);
        DWORD magic = 0xCAFE1440u;
        memcpy(payload, &magic, 4);

        /* Non-executable copy-ctor/dtor pointers must NOT be jumped to */
        g_large_ct.size = 64;
        g_large_ct.copy = (DWORD)((uintptr_t)nx_code - base);
        g_large_ti.dtor = (DWORD)((uintptr_t)nx_code - base);
        struct ep_slot ep;
        ep_create(&ep);
        ep_copy_exc(&ep, payload, &g_large_ti);
        CHECK(ep_to_bool(&ep), "H38-CRT-05c: NX copy-ctor skipped safely");
        ep_destroy(&ep);

        /* Real executable copy-ctor & throwing dtor must run under AppCall & unwind cleanly */
        g_copy_calls = 0; g_dtor_calls = 0; g_dtor_throw = 1;
        g_large_ct.copy = (DWORD)((uintptr_t)&h38_copy_ctor - base);
        g_large_ti.dtor = (DWORD)((uintptr_t)&h38_dtor - base);
        ep_create(&ep);
        ep_copy_exc(&ep, payload, &g_large_ti);
        CHECK(ep_to_bool(&ep) && g_copy_calls == 1, "H38-CRT-05c: x64 copy-ctor ran (%ld)", (long)g_copy_calls);
        g_seen_exc = 0;
        if (!DO_SETJMP(g_jb)) {
            g_want_exc = 0xE0003855u;
            ep_destroy(&ep);
        }
        g_want_exc = 0;
        g_dtor_throw = 0;
        CHECK(g_dtor_calls == 1 && g_seen_exc == 0xE0003855u,
              "H38-CRT-05c: x64 throwing dtor unwound cleanly (dtor=%ld exc=%#lx)",
              (long)g_dtor_calls, (unsigned long)g_seen_exc);

        /* 1d: Copy-ctor flips tail page of page-straddling dst to PAGE_READONLY -> no partial clobber / no double-free */
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc 2 pages for straddling ExcPtrSlot");
        if (two) {
            struct ep_slot *straddle = (struct ep_slot *)(two + 4096 - sizeof(void *));
            g_copy_calls = 0; g_dtor_calls = 0; g_dtor_throw = 0; g_copy_protect_ro_page = NULL;
            ep_create(straddle);
            ep_copy_exc(straddle, payload, &g_large_ti);
            struct ep_slot saved = *straddle;
            CHECK(saved.ptr != NULL && saved.ctrl != NULL && g_dtor_calls == 0, "H38-CRT-05d: initial straddle ep");

            g_copy_protect_ro_page = two + 4096;
            ep_copy_exc(straddle, payload, &g_large_ti);
            g_copy_protect_ro_page = NULL;
            CHECK(straddle->ptr == saved.ptr && straddle->ctrl == saved.ctrl,
                  "H38-CRT-05d: straddling dst not partially clobbered on RW->RO tail");
            CHECK(g_dtor_calls == 1, "H38-CRT-05d: newly constructed o released once (dtor=%ld)", (long)g_dtor_calls);

            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_READWRITE, &oldp);
            ep_destroy(straddle);
            CHECK(g_dtor_calls == 2, "H38-CRT-05d: original old_s still alive until destroy (dtor=%ld)", (long)g_dtor_calls);
            VirtualFree(two, 0, MEM_RELEASE);
        }
    }
#endif
}

/* ================================================================== 2. H38-UI-05 (comdlg_print.cpp) */

static const GUID kIID_IPrintDialogCallback =
    { 0x5852A2C3, 0x6530, 0x11D1, { 0xB6, 0xA3, 0x00, 0x00, 0xF8, 0x75, 0x7B, 0xF9 } };

typedef struct PrintCbObj {
    void **lpVtbl;
    volatile LONG refs;
    int qi_calls;
    int iid_matched;
    int iid_on_stack;
    int initdone_calls;
    int handlemsg_calls;
    void *unmap_pd_in_qi;
} PrintCbObj;

static HRESULT WINAPI pcb_qi(void *This, const GUID *riid, void **ppv)
{
    PrintCbObj *o = (PrintCbObj *)This;
    o->qi_calls++;
    *ppv = NULL;
    if (riid && memcmp(riid, &kIID_IPrintDialogCallback, sizeof(GUID)) == 0) {
        o->iid_matched = 1;
        /* Verify riid resides on the current thread's guest stack (not host .rodata) */
        volatile int stack_anchor = 0;
        uintptr_t a = (uintptr_t)riid, b = (uintptr_t)&stack_anchor;
        uintptr_t diff = a > b ? a - b : b - a;
        if (diff < 1024u * 1024u) o->iid_on_stack = 1;
        if (o->unmap_pd_in_qi) {
            void *p = o->unmap_pd_in_qi;
            o->unmap_pd_in_qi = NULL;
            VirtualFree(p, 0, MEM_RELEASE);
        }
        InterlockedIncrement(&o->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pcb_addref(void *This) { return (ULONG)InterlockedIncrement(&((PrintCbObj *)This)->refs); }
static ULONG WINAPI pcb_release(void *This) { return (ULONG)InterlockedDecrement(&((PrintCbObj *)This)->refs); }
static HRESULT WINAPI pcb_initdone(void *This)
{
    ((PrintCbObj *)This)->initdone_calls++;
    return S_OK;
}
static HRESULT WINAPI pcb_selchange(void *This) { (void)This; return S_OK; }
static HRESULT WINAPI pcb_handlemsg(void *This, HWND hdlg, UINT msg, WPARAM wp, LPARAM lp, LRESULT *res)
{
    (void)wp; (void)lp;
    PrintCbObj *o = (PrintCbObj *)This;
    o->handlemsg_calls++;
    if (msg == WM_INITDIALOG) {
        PostMessageW(hdlg, WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
        if (res) *res = 1;
        return S_OK;
    }
    return S_FALSE;
}
static void *g_pcb_vtbl[6] = {
    (void *)pcb_qi, (void *)pcb_addref, (void *)pcb_release,
    (void *)pcb_initdone, (void *)pcb_selchange, (void *)pcb_handlemsg
};

static void test_h38_ui_05(void)
{
    HMODULE cd = LoadLibraryA("comdlg32.dll");
    typedef HRESULT (WINAPI *pPrintDlgExW)(LPPRINTDLGEXW);
    pPrintDlgExW fnPrintDlgExW = (pPrintDlgExW)(void *)GetProcAddress(cd, "PrintDlgExW");
    CHECK(fnPrintDlgExW != NULL, "H38-UI-05 PrintDlgExW lookup");
    if (!fnPrintDlgExW) return;

    HWND owner = CreateWindowExW(0, L"STATIC", L"h38_owner", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL, "H38-UI-05 owner window");
    if (!owner) return;

    /* 2a: Normal callback verifies stack GUID (not host .rodata) and balanced com_release_safe */
    {
        PrintCbObj cb;
        memset(&cb, 0, sizeof cb);
        cb.lpVtbl = g_pcb_vtbl;
        cb.refs = 1;
        PRINTDLGEXW px;
        memset(&px, 0, sizeof px);
        px.lStructSize = sizeof px;
        px.hwndOwner = owner;
        px.Flags = PD_NOPAGENUMS;
        px.nStartPage = START_PAGE_GENERAL;
        px.nCopies = 1;
        px.lpCallback = (IUnknown *)&cb;

        HRESULT hr = fnPrintDlgExW(&px);
        CHECK(hr == S_OK && px.dwResultAction == PD_RESULT_CANCEL,
              "H38-UI-05a: PrintDlgExW hr=%#lx action=%lu", (unsigned long)hr, (unsigned long)px.dwResultAction);
        CHECK(cb.qi_calls == 1 && cb.iid_matched == 1 && cb.iid_on_stack == 1,
              "H38-UI-05a: stack IID_IPrintDialogCallback (qi=%d match=%d stack=%d)",
              cb.qi_calls, cb.iid_matched, cb.iid_on_stack);
        CHECK(cb.initdone_calls >= 1 && cb.handlemsg_calls >= 1 && cb.refs == 1,
              "H38-UI-05a: callback invoked & released (init=%d msg=%d refs=%ld)",
              cb.initdone_calls, cb.handlemsg_calls, (long)cb.refs);
    }

    /* 2b: Callback unmaps PRINTDLGEXW page inside QueryInterface -> must NOT SIGSEGV */
    {
        PRINTDLGEXW *px = (PRINTDLGEXW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(px != NULL, "VirtualAlloc PRINTDLGEXW");
        if (px) {
            PrintCbObj cb;
            memset(&cb, 0, sizeof cb);
            cb.lpVtbl = g_pcb_vtbl;
            cb.refs = 1;
            cb.unmap_pd_in_qi = px;

            px->lStructSize = sizeof(*px);
            px->hwndOwner = owner;
            px->Flags = PD_NOPAGENUMS;
            px->nStartPage = START_PAGE_GENERAL;
            px->nMinPage = 1;
            px->nMaxPage = 5;
            px->nCopies = 1;
            px->lpCallback = (IUnknown *)&cb;

            HRESULT hr = fnPrintDlgExW(px);
            CHECK(hr == E_INVALIDARG, "H38-UI-05b: unmapped pd in QI returns E_INVALIDARG (got %#lx)", (unsigned long)hr);
            CHECK(cb.qi_calls == 1 && cb.iid_on_stack == 1 && cb.refs == 1,
                  "H38-UI-05b: cb cleaned up cleanly (qi=%d stack=%d refs=%ld)",
                  cb.qi_calls, cb.iid_on_stack, (long)cb.refs);
        }
    }

    DestroyWindow(owner);
}

/* ================================================================== 3. H38-MED-08 / MED-06 / DLK-04 (mfsource.cpp) */

typedef struct MockBs {
    void **lpVtbl;
    volatile LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
    volatile LONG throw_in_getlen;
    volatile LONG throw_in_getcaps;
    void *protect_ro_in_getlen;
} MockBs;

static HRESULT WINAPI mbs_qi(void *This, const GUID *riid, void **ppv)
{
    static const GUID kIID_IMFByteStream =
        { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IMFByteStream)) {
        InterlockedIncrement(&((MockBs *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mbs_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockBs *)This)->refs); }
static ULONG WINAPI mbs_release(void *This) { return (ULONG)InterlockedDecrement(&((MockBs *)This)->refs); }
static HRESULT WINAPI mbs_getcaps(void *This, DWORD *caps)
{
    MockBs *b = (MockBs *)This;
    if (b->throw_in_getcaps) RaiseException(0xE0003802u, 0, 0, NULL);
    *caps = 1 /* READABLE */ | 4 /* SEEKABLE */;
    return S_OK;
}
static HRESULT WINAPI mbs_getlen(void *This, UINT64 *len)
{
    MockBs *b = (MockBs *)This;
    if (b->protect_ro_in_getlen) {
        DWORD oldp = 0;
        VirtualProtect(b->protect_ro_in_getlen, 4096, PAGE_READONLY, &oldp);
    }
    if (b->throw_in_getlen) RaiseException(0xE0003801u, 0, 0, NULL);
    *len = b->size;
    return S_OK;
}
static HRESULT WINAPI mbs_setlen(void *This, UINT64 len) { (void)This; (void)len; return E_NOTIMPL; }
static HRESULT WINAPI mbs_getpos(void *This, UINT64 *pos) { *pos = ((MockBs *)This)->pos; return S_OK; }
static HRESULT WINAPI mbs_setpos(void *This, UINT64 pos) { ((MockBs *)This)->pos = (ULONG)pos; return S_OK; }
static HRESULT WINAPI mbs_iseos(void *This, BOOL *eos) { MockBs *b = (MockBs *)This; *eos = b->pos >= b->size; return S_OK; }
static HRESULT WINAPI mbs_read(void *This, BYTE *buf, ULONG cb, ULONG *got)
{
    MockBs *b = (MockBs *)This;
    ULONG rem = b->pos < b->size ? b->size - b->pos : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n && b->data) memcpy(buf, b->data + b->pos, n);
    b->pos += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI mbs_notimpl_4(void *This, void *a, ULONG b, void *c, void *d)
{ (void)This; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI mbs_notimpl_2(void *This, void *a, void *b)
{ (void)This; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mbs_seek(void *This, int origin, INT64 off, DWORD flags, UINT64 *pos)
{
    (void)flags;
    MockBs *b = (MockBs *)This;
    INT64 base = origin == 0 ? 0 : (INT64)b->pos;
    INT64 np = base + off;
    if (np < 0) return E_INVALIDARG;
    b->pos = (ULONG)np;
    if (pos) *pos = b->pos;
    return S_OK;
}
static HRESULT WINAPI mbs_flush(void *This) { (void)This; return S_OK; }
static HRESULT WINAPI mbs_close(void *This) { (void)This; return S_OK; }

static void *g_mbs_vtbl[18] = {
    (void *)mbs_qi, (void *)mbs_addref, (void *)mbs_release,
    (void *)mbs_getcaps, (void *)mbs_getlen, (void *)mbs_setlen,
    (void *)mbs_getpos, (void *)mbs_setpos, (void *)mbs_iseos,
    (void *)mbs_read, (void *)mbs_notimpl_4, (void *)mbs_notimpl_2,
    (void *)mbs_notimpl_2, (void *)mbs_notimpl_4, (void *)mbs_notimpl_2,
    (void *)mbs_seek, (void *)mbs_flush, (void *)mbs_close
};

/* Minimal COM vtables for IMFSourceResolver / IMFMediaSource / IMFMediaStream */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateObjectFromURL)(void *, const WCHAR *, DWORD, void *, DWORD *, IUnknown **);
    HRESULT (WINAPI *CreateObjectFromByteStream)(void *, void *, const WCHAR *, DWORD, void *, DWORD *, IUnknown **);
} SRVtbl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetEvent)(void *, DWORD, IUnknown **);
    HRESULT (WINAPI *BeginGetEvent)(void *, void *, void *);
    HRESULT (WINAPI *EndGetEvent)(void *, void *, IUnknown **);
    HRESULT (WINAPI *QueueEvent)(void *, DWORD, const GUID *, HRESULT, const PROPVARIANT *);
    HRESULT (WINAPI *GetCharacteristics)(void *, DWORD *);
    HRESULT (WINAPI *CreatePresentationDescriptor)(void *, IUnknown **);
    HRESULT (WINAPI *Start)(void *, IUnknown *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Shutdown)(void *);
} MSVtbl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetEvent)(void *, DWORD, IUnknown **);
    HRESULT (WINAPI *BeginGetEvent)(void *, void *, void *);
    HRESULT (WINAPI *EndGetEvent)(void *, void *, IUnknown **);
    HRESULT (WINAPI *QueueEvent)(void *, DWORD, const GUID *, HRESULT, const PROPVARIANT *);
    HRESULT (WINAPI *GetMediaSource)(void *, IUnknown **);
    HRESULT (WINAPI *GetStreamDescriptor)(void *, IUnknown **);
    HRESULT (WINAPI *RequestSample)(void *, IUnknown *);
} StrmVtbl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    /* IMFAttributes (3..32) + GetType(33), GetExtendedType(34), GetStatus(35), GetValue(36) */
    void *attrs[30];
    HRESULT (WINAPI *GetType)(void *, DWORD *);
    HRESULT (WINAPI *GetExtendedType)(void *, GUID *);
    HRESULT (WINAPI *GetStatus)(void *, HRESULT *);
    HRESULT (WINAPI *GetValue)(void *, PROPVARIANT *);
} EvVtbl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    /* IMFMediaSourceEx extends IMFMediaSource (0..12) with GetSourceAttributes(13) */
    void *ms_methods[10];
    HRESULT (WINAPI *GetSourceAttributes)(void *, IUnknown **);
} MSExVtbl;

typedef struct {
    void *ms_ex;
    volatile LONG stop;
    volatile LONG iters;
} MfStressCtx;

static DWORD WINAPI mf_attr_stress_thread(void *arg)
{
    MfStressCtx *ctx = (MfStressCtx *)arg;
    MSExVtbl *vt = *(MSExVtbl **)ctx->ms_ex;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        IUnknown *a = NULL;
        if (vt->GetSourceAttributes(ctx->ms_ex, &a) == S_OK && a) {
            IUnknown_Release(a);
            InterlockedIncrement(&ctx->iters);
        }
    }
    return 0;
}

static void build_tiny_wav(BYTE *buf, size_t *out_sz)
{
    /* 44-byte RIFF/WAVE PCM header + 1600 bytes of 16-bit 8kHz mono silence (100 ms) */
    const uint32_t data_sz = 1600;
    const uint32_t riff_sz = 36 + data_sz;
    memset(buf, 0, 44 + data_sz);
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16, sr = 8000, br = 16000;
    uint16_t tag = 1, ch = 1, ba = 2, bps = 16;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &sr, 4);
    memcpy(buf + 28, &br, 4);
    memcpy(buf + 32, &ba, 2);
    memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
    *out_sz = 44 + data_sz;
}

static void test_h38_mfsource(void)
{
    HMODULE mf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pCreateStm)(void *, IStream **);
    typedef HRESULT (WINAPI *pCreateRes)(void **);
    pMFStartup fnStartup = (pMFStartup)(void *)GetProcAddress(mf, "MFStartup");
    pMFShutdown fnShutdown = (pMFShutdown)(void *)GetProcAddress(mf, "MFShutdown");
    pCreateStm fnCreateStm = (pCreateStm)(void *)GetProcAddress(mf, "MFCreateStreamOnMFByteStream");
    pCreateRes fnCreateRes = (pCreateRes)(void *)GetProcAddress(mf, "MFCreateSourceResolver");
    CHECK(fnStartup && fnShutdown && fnCreateStm && fnCreateRes, "H38-MF exports");
    if (!fnStartup || !fnShutdown || !fnCreateStm || !fnCreateRes) return;

    CHECK(fnStartup(0x00020070u, 0) == S_OK, "MFStartup");

    /* 3a: H38-MED-08 — ByteStreamIStream::Seek & Stat release refcounts on guest SEH unwind */
    {
        static const BYTE sample[32] = { 1, 2, 3, 4 };
        MockBs bs;
        memset(&bs, 0, sizeof bs);
        bs.lpVtbl = g_mbs_vtbl;
        bs.refs = 1;
        bs.data = sample;
        bs.size = sizeof sample;

        IStream *stm = NULL;
        HRESULT hr = fnCreateStm(&bs, &stm);
        CHECK(hr == S_OK && stm && bs.refs == 2, "H38-MED-08: create stm hr=%#lx refs=%ld", (unsigned long)hr, (long)bs.refs);
        if (stm) {
            /* Throw inside Seek -> GetLength */
            bs.throw_in_getlen = 1;
            g_seen_exc = 0;
            if (!DO_SETJMP(g_jb)) {
                LARGE_INTEGER mv; mv.QuadPart = 0;
                g_want_exc = 0xE0003801u;
                IStream_Seek(stm, mv, STREAM_SEEK_SET, NULL);
            }
            g_want_exc = 0;
            bs.throw_in_getlen = 0;
            CHECK(g_seen_exc == 0xE0003801u, "H38-MED-08: Seek SEH caught");

            /* Throw inside Stat -> GetCapabilities */
            bs.throw_in_getcaps = 1;
            g_seen_exc = 0;
            if (!DO_SETJMP(g_jb)) {
                STATSTG stg;
                memset(&stg, 0, sizeof stg);
                g_want_exc = 0xE0003802u;
                IStream_Stat(stm, &stg, STATFLAG_NONAME);
            }
            g_want_exc = 0;
            bs.throw_in_getcaps = 0;
            CHECK(g_seen_exc == 0xE0003802u, "H38-MED-08: Stat SEH caught");

            /* RW->RO tail page change during GetLength must NOT partially clobber Seek/Stat outputs */
            BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(two != NULL, "VirtualAlloc 2 pages for Seek/Stat RW->RO");
            if (two) {
                DWORD oldp = 0;
                ULARGE_INTEGER *np = (ULARGE_INTEGER *)(two + 4096 - 4);
                memset(np, 0x5A, sizeof(*np));
                bs.protect_ro_in_getlen = two + 4096;
                LARGE_INTEGER mv; mv.QuadPart = 8;
                HRESULT shr = IStream_Seek(stm, mv, STREAM_SEEK_SET, np);
                bs.protect_ro_in_getlen = NULL;
                CHECK(shr == STG_E_INVALIDPOINTER && two[4092] == 0x5A && two[4095] == 0x5A,
                      "H38-MED-08: Seek RW->RO tail no partial clobber (hr=%#lx b=%#x)", (unsigned long)shr, two[4092]);

                VirtualProtect(two + 4096, 4096, PAGE_READWRITE, &oldp);
                STATSTG *stg = (STATSTG *)(two + 4096 - 4);
                memset(stg, 0x5B, sizeof(*stg));
                bs.protect_ro_in_getlen = two + 4096;
                HRESULT sthr = IStream_Stat(stm, stg, STATFLAG_NONAME);
                bs.protect_ro_in_getlen = NULL;
                CHECK(sthr == STG_E_INVALIDPOINTER && two[4092] == 0x5B && two[4095] == 0x5B,
                      "H38-MED-08: Stat RW->RO tail no partial clobber (hr=%#lx b=%#x)", (unsigned long)sthr, two[4092]);
                VirtualFree(two, 0, MEM_RELEASE);
            }

            ULONG rem = IStream_Release(stm);
            CHECK(rem == 0 && bs.refs == 1,
                  "H38-MED-08: ByteStreamIStream & bs refs balanced after SEH (rem=%lu bs.refs=%ld)",
                  (unsigned long)rem, (long)bs.refs);
        }
    }

    /* 3b: H37-DLK-04 (CallLock suspend-safety) + H38-MED-06 (kick off lock_, incl. post-MFShutdown fallback) */
    {
        BYTE wav[44 + 1600];
        size_t wav_sz = 0;
        build_tiny_wav(wav, &wav_sz);

        MockBs bs;
        memset(&bs, 0, sizeof bs);
        bs.lpVtbl = g_mbs_vtbl;
        bs.refs = 1;
        bs.data = wav;
        bs.size = (ULONG)wav_sz;

        void *res = NULL;
        HRESULT hr = fnCreateRes(&res);
        if (hr == S_OK && res) {
            SRVtbl *rvt = *(SRVtbl **)res;
            DWORD obj_type = 0;
            IUnknown *unk = NULL;
            hr = rvt->CreateObjectFromByteStream(res, &bs, L"test.wav", 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &obj_type, &unk);
            rvt->Release(res);
            if (hr == S_OK && unk) {
                static const GUID kIID_IMFMediaSource =
                    { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
                static const GUID kIID_IMFMediaSourceEx =
                    { 0x3c9b2eb9, 0x86d5, 0x4514, { 0xa3, 0x94, 0xf5, 0x66, 0x64, 0xf9, 0xf0, 0xd8 } };
                void *ms = NULL, *ms_ex = NULL;
                CHECK(IUnknown_QueryInterface(unk, &kIID_IMFMediaSource, &ms) == S_OK && ms, "QI IMFMediaSource");
                CHECK(IUnknown_QueryInterface(unk, &kIID_IMFMediaSourceEx, &ms_ex) == S_OK && ms_ex, "QI IMFMediaSourceEx");
                IUnknown_Release(unk);

                if (ms && ms_ex) {
                    /* H37-DLK-04: Suspend/Resume stress while worker hits CallLock(&lock_) in GetSourceAttributes */
                    MfStressCtx sctx = { ms_ex, 0, 0 };
                    HANDLE th = CreateThread(NULL, 0, mf_attr_stress_thread, &sctx, 0, NULL);
                    CHECK(th != NULL, "H37-DLK-04 stress thread");
                    if (th) {
                        for (int i = 0; i < 40; i++) {
                            SuspendThread(th);
                            /* Main thread also takes MediaSource::lock_ while worker is suspended */
                            IUnknown *a = NULL;
                            MSExVtbl *evt = *(MSExVtbl **)ms_ex;
                            CHECK(evt->GetSourceAttributes(ms_ex, &a) == S_OK && a, "H37-DLK-04 main GetSourceAttributes while worker suspended");
                            if (a) IUnknown_Release(a);
                            ResumeThread(th);
                            SwitchToThread();
                        }
                        InterlockedExchange(&sctx.stop, 1);
                        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H37-DLK-04 stress thread joined");
                        CloseHandle(th);
                    }

                    /* H38-MED-06: Start -> get MENewStream -> RequestSample -> verify delivery & post-MFShutdown fallback */
                    MSVtbl *mvt = *(MSVtbl **)ms;
                    IUnknown *pd = NULL;
                    CHECK(mvt->CreatePresentationDescriptor(ms, &pd) == S_OK && pd, "CreatePresentationDescriptor");
                    if (pd) {
                        PROPVARIANT start_pos;
                        memset(&start_pos, 0, sizeof start_pos);
                        CHECK(mvt->Start(ms, pd, &GUID_NULL, &start_pos) == S_OK, "MediaSource::Start");
                        IUnknown_Release(pd);

                        IUnknown *strm_unk = NULL;
                        for (int i = 0; i < 4 && !strm_unk; i++) {
                            IUnknown *ev = NULL;
                            if (mvt->GetEvent(ms, 1 /* MF_EVENT_FLAG_NO_WAIT */, &ev) != S_OK || !ev) break;
                            EvVtbl *evvt = *(EvVtbl **)ev;
                            DWORD et = 0;
                            evvt->GetType(ev, &et);
                            if (et == 205 /* MENewStream */) {
                                PROPVARIANT pv;
                                memset(&pv, 0, sizeof pv);
                                if (evvt->GetValue(ev, &pv) == S_OK && pv.vt == VT_UNKNOWN && pv.punkVal) {
                                    strm_unk = pv.punkVal;
                                }
                            }
                            IUnknown_Release(ev);
                        }
                        CHECK(strm_unk != NULL, "H38-MED-06: got MENewStream");
                        if (strm_unk) {
                            static const GUID kIID_IMFMediaStream =
                                { 0xd182108f, 0x4ec6, 0x443f, { 0xaa, 0x42, 0xa7, 0x11, 0x06, 0xec, 0x82, 0x5f } };
                            void *strm = NULL;
                            CHECK(IUnknown_QueryInterface(strm_unk, &kIID_IMFMediaStream, &strm) == S_OK && strm, "QI IMFMediaStream");
                            IUnknown_Release(strm_unk);
                            if (strm) {
                                StrmVtbl *svt = *(StrmVtbl **)strm;
                                CHECK(svt->RequestSample(strm, NULL) == S_OK, "H38-MED-06: RequestSample #1");
                                /* Drain stream events until MEMediaSample (213) or MEEndOfStream (212) */
                                int got_sample = 0;
                                for (int i = 0; i < 4; i++) {
                                    IUnknown *ev = NULL;
                                    if (svt->GetEvent(strm, 0, &ev) != S_OK || !ev) break;
                                    EvVtbl *evvt = *(EvVtbl **)ev;
                                    DWORD et = 0;
                                    evvt->GetType(ev, &et);
                                    IUnknown_Release(ev);
                                    if (et == 213 || et == 212) { got_sample = 1; break; }
                                }
                                CHECK(got_sample == 1, "H38-MED-06: sample delivered off lock_");
                                svt->Release(strm);
                            }
                        }
                    }
                    mvt->Shutdown(ms);
                    mvt->Release(ms);
                    (*(MSExVtbl **)ms_ex)->Release(ms_ex);
                }
            }
        }
    }

    fnShutdown();
}

/* ================================================================== 4. H38-COM-11 (orpc_types.cpp) */

typedef struct MiniDisp {
    IDispatch iface;
    volatile LONG refs;
    volatile LONG invoke_calls;
    volatile LONG last_arg;
    volatile LONG last_named;
} MiniDisp;

static HRESULT WINAPI md_qi(IDispatch *This, REFIID riid, void **ppv)
{
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&((MiniDisp *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI md_addref(IDispatch *This) { return (ULONG)InterlockedIncrement(&((MiniDisp *)This)->refs); }
static ULONG WINAPI md_release(IDispatch *This) { return (ULONG)InterlockedDecrement(&((MiniDisp *)This)->refs); }
static HRESULT WINAPI md_gtc(IDispatch *This, UINT *n) { (void)This; *n = 0; return S_OK; }
static HRESULT WINAPI md_gti(IDispatch *This, UINT i, LCID l, ITypeInfo **o) { (void)This; (void)i; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md_gids(IDispatch *This, REFIID r, LPOLESTR *nm, UINT c, LCID l, DISPID *id)
{ (void)This; (void)r; (void)nm; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI md_invoke(IDispatch *This, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)riid; (void)lcid; (void)flags; (void)ei; (void)ae;
    MiniDisp *m = (MiniDisp *)This;
    InterlockedIncrement(&m->invoke_calls);
    if (dp && dp->cArgs == 1 && dp->rgvarg && dp->rgvarg[0].vt == VT_I4)
        m->last_arg = dp->rgvarg[0].lVal;
    if (dp && dp->cNamedArgs == 1 && dp->rgdispidNamedArgs)
        m->last_named = dp->rgdispidNamedArgs[0];
    if (res) { VariantInit(res); res->vt = VT_I4; res->lVal = 777; }
    return S_OK;
}
static IDispatchVtbl g_md_vtbl = {
    md_qi, md_addref, md_release, md_gtc, md_gti, md_gids, md_invoke
};

typedef struct StaArgs {
    MiniDisp *obj;
    IStream *stream;
    HANDLE ready;
    HANDLE done;
} StaArgs;

static DWORD WINAPI orpc_sta_thread(void *arg)
{
    StaArgs *a = (StaArgs *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&a->obj->iface, &a->stream);
    SetEvent(a->ready);
    while (WaitForSingleObject(a->done, 0) != WAIT_OBJECT_0) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(1, &a->done, FALSE, 50, QS_ALLINPUT);
    }
    CoUninitialize();
    return 0;
}

static void test_h38_orpc_11(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    MiniDisp obj;
    memset(&obj, 0, sizeof obj);
    obj.iface.lpVtbl = &g_md_vtbl;
    obj.refs = 1;

    StaArgs sa;
    memset(&sa, 0, sizeof sa);
    sa.obj = &obj;
    sa.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    sa.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, orpc_sta_thread, &sa, 0, NULL);
    CHECK(th != NULL, "H38-COM-11 STA thread");
    if (th) {
        WaitForSingleObject(sa.ready, 5000);
        IDispatch *proxy = NULL;
        HRESULT hr = sa.stream ? CoGetInterfaceAndReleaseStream(sa.stream, &IID_IDispatch, (void **)&proxy) : E_FAIL;
        CHECK(hr == S_OK && proxy && proxy != &obj.iface,
              "H38-COM-11 unmarshaled cross-apartment IDispatch proxy (hr=%#lx)", (unsigned long)hr);
        if (proxy) {
            /* 4a: Normal Invoke with 1 arg + 1 named arg succeeds */
            VARIANT arg, res;
            VariantInit(&arg); VariantInit(&res);
            arg.vt = VT_I4; arg.lVal = 1234;
            DISPID named = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &arg, &named, 1, 1 };
            hr = IDispatch_Invoke(proxy, 1, &GUID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, &res, NULL, NULL);
            CHECK(hr == S_OK && obj.invoke_calls == 1 && obj.last_arg == 1234 && obj.last_named == DISPID_PROPERTYPUT && res.lVal == 777,
                  "H38-COM-11a: normal Invoke ok (hr=%#lx calls=%ld arg=%ld named=%ld)",
                  (unsigned long)hr, (long)obj.invoke_calls, (long)obj.last_arg, (long)obj.last_named);

            /* 4b: nn = 0x40000000u must NOT wrap nn*4 to 0 in orpc::put */
            DISPPARAMS dp_wrap = { &arg, &named, 1, 0x40000000u };
            hr = IDispatch_Invoke(proxy, 1, &GUID_NULL, 0, DISPATCH_METHOD, &dp_wrap, &res, NULL, NULL);
            CHECK(hr == (HRESULT)0x800706F7 /* RPC_X_BAD_STUB_DATA */ && obj.invoke_calls == 1,
                  "H38-COM-11b: nn=0x40000000 rejected with BAD_STUB_DATA (hr=%#lx calls=%ld)",
                  (unsigned long)hr, (long)obj.invoke_calls);

            /* 4c: Unprobed PAGE_NOACCESS DISPPARAMS*, non-flat K_CARRAY, and K_WSTR must NOT host-SIGSEGV */
            void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            CHECK(na != NULL, "VirtualAlloc PAGE_NOACCESS DISPPARAMS");
            if (na) {
                hr = IDispatch_Invoke(proxy, 1, &GUID_NULL, 0, DISPATCH_METHOD, (DISPPARAMS *)na, &res, NULL, NULL);
                CHECK(hr == (HRESULT)0x800706F7 /* RPC_X_BAD_STUB_DATA */ && obj.invoke_calls == 1,
                      "H38-COM-11c: PAGE_NOACCESS DISPPARAMS rejected cleanly (hr=%#lx)", (unsigned long)hr);

                DISPID out_id = 0;
                hr = IDispatch_GetIDsOfNames(proxy, &GUID_NULL, (LPOLESTR *)na, 1, 0, &out_id);
                CHECK(hr == (HRESULT)0x800706F7 /* RPC_X_BAD_STUB_DATA */,
                      "H38-COM-11d: PAGE_NOACCESS non-flat K_CARRAY rejected cleanly (hr=%#lx)", (unsigned long)hr);

                LPOLESTR bad_names[1] = { (LPOLESTR)na };
                hr = IDispatch_GetIDsOfNames(proxy, &GUID_NULL, bad_names, 1, 0, &out_id);
                CHECK(hr == (HRESULT)0x800706F7 /* RPC_X_BAD_STUB_DATA */,
                      "H38-COM-11e: PAGE_NOACCESS K_WSTR rejected cleanly (hr=%#lx)", (unsigned long)hr);

                VirtualFree(na, 0, MEM_RELEASE);
            }

            IDispatch_Release(proxy);
        }
        SetEvent(sa.done);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(sa.ready);
    CloseHandle(sa.done);
    CoUninitialize();
}

int main(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    g_longjmp = (void (__cdecl *)(void *, int))(void *)GetProcAddress(ms, "longjmp");
#ifdef __x86_64__
    g_setjmp = (int (__cdecl *)(void *, void *))(void *)GetProcAddress(ms, "_setjmp");
#else
    g_setjmp = (int (__cdecl *)(void *))(void *)GetProcAddress(ms, "_setjmp");
#endif
    CHECK(g_setjmp && g_longjmp, "msvcrt setjmp/longjmp");
    if (!g_setjmp || !g_longjmp) return 1;

    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    test_h38_crt_05();
    test_h38_ui_05();
    test_h38_mfsource();
    test_h38_orpc_11();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_H38_P1_CRTLEG_PRN_MF_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H38_P1_CRTLEG_PRN_MF_1440 OK\n");
    return 0;
}
