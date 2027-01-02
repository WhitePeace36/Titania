/*
 * Bug Hunt 89 P1 Deadlock & SEH-Unwind Batch 1 regression test:
 *   - H89-DLK-01: user32_window.cpp create_window_common split on_create_flag (at_end=true)
 *                 + on_create (at_end=false) SEH unwind outside tt_nosuspend
 *   - H89-DLK-02: wic_meta.cpp re-arming drain_item_refs_vec + ItemRef::clear_and_delete
 *                 multi-field chained SEH zero-leak
 *   - H89-DLK-03: wic_meta.cpp serialize_items heap-boxed snap re-arming UnwindUndo +
 *                 tt_probe_com_slots on subv->punkVal (slot 0) and sps (slot 9 SaveEx)
 *   - H89-DLK-04: mf_ext_asf.cpp AsfSink::Shutdown heap-boxed re-arming stream shutdown
 *                 + freed before clock RemoveClockStateSink/drop AppCalls
 *   - H89-DLK-05: dshow_render.cpp AudioRenderer::write_ds & write_wo_pooled release
 *                 dev_lock_ and raise Win11 EXCEPTION_ACCESS_VIOLATION on PAGE_NOACCESS
 *                 (plus EXCEPTION_CONTINUE_EXECUTION retry parity)
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_pass = 0, g_fail = 0;
static volatile const char *g_stage = "init";

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d [%s]: %s: " fmt "\n", __LINE__, g_stage, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static DWORD WINAPI watchdog_thread(void *arg)
{
    (void)arg;
    Sleep(15000);
    fprintf(stderr, "WATCHDOG TIMEOUT at stage=%s (pass=%ld fail=%ld)\n",
            g_stage, (long)g_pass, (long)g_fail);
    fflush(stderr);
    ExitProcess(99);
}

/* ---- Cross-arch real SEH helper (RtlUnwindEx / RtlUnwind) ---- */
#define H89_SEH_CODE 0xE0008901u

struct seh_ctx {
    DWORD code;
    ULONG_PTR info0;
    ULONG_PTR info1;
};

#ifdef __x86_64__
extern int h89_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char h89_seh_call_land[];
__asm__(
    ".text\n.globl h89_seh_call\n.def h89_seh_call; .scl 2; .type 32; .endef\n.seh_proc h89_seh_call\nh89_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler h89_seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl h89_seh_call_land\nh89_seh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION h89_seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    ctx->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    ctx->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwindEx(frame, h89_seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct h89_seh_frame32 {
    struct h89_seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl h89_seh_call_handler(
    EXCEPTION_RECORD *r, struct h89_seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    f->ctx->info0 = r->NumberParameters >= 1 ? r->ExceptionInformation[0] : 0;
    f->ctx->info1 = r->NumberParameters >= 2 ? r->ExceptionInformation[1] : 0;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int h89_seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct h89_seh_frame32 f;
    int caught = 0;
    f.handler = (void *)h89_seh_call_handler;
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

/* ================================================================ 1. H89-DLK-01 */

static volatile int g_dlk01_throw_msg = 0;
static volatile HWND g_dlk01_seen_hwnd = NULL;
static volatile LONG g_dlk01_stop = 0;
static HANDLE g_dlk01_main_th = NULL;
static jmp_buf g_dlk01_jb;

static LRESULT CALLBACK dlk01_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == (UINT)g_dlk01_throw_msg && g_dlk01_throw_msg != 0) {
        g_dlk01_seen_hwnd = hwnd;
        longjmp(g_dlk01_jb, 1);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static LRESULT CALLBACK dlk01_cbt_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && g_dlk01_throw_msg == -1) {
        g_dlk01_seen_hwnd = (HWND)wp;
        longjmp(g_dlk01_jb, 1);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static DWORD WINAPI dlk01_hammer_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_dlk01_stop, 0, 0)) {
        if (g_dlk01_main_th) {
            if (SuspendThread(g_dlk01_main_th) != (DWORD)-1) {
                Sleep(0);
                ResumeThread(g_dlk01_main_th);
            }
        }
        HWND h = CreateWindowExW(0, L"STATIC", L"s", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
        if (h) DestroyWindow(h);
    }
    return 0;
}

static void test_h89_dlk01_create_window_seh(void)
{
    g_stage = "H89-DLK-01";
    static const WCHAR kCls[] = L"H89Dlk01WndCls";
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = dlk01_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = kCls;
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW failed err=%lu", (unsigned long)GetLastError());

    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                    &g_dlk01_main_th, THREAD_SUSPEND_RESUME, FALSE, 0);
    InterlockedExchange(&g_dlk01_stop, 0);
    HANDLE hammer = CreateThread(NULL, 0, dlk01_hammer_thread, NULL, 0, NULL);
    CHECK(hammer != NULL, "spawn hammer thread");

    /* Unwind via longjmp/RtlUnwindEx out of WH_CBT (unlinked -> cancel), WM_NCCREATE (linked -> destroy_window), WM_CREATE */
    HHOOK hook = SetWindowsHookExW(WH_CBT, dlk01_cbt_hook, NULL, GetCurrentThreadId());
    CHECK(hook != NULL, "SetWindowsHookExW WH_CBT");

    const int modes[3] = { -1, WM_NCCREATE, WM_CREATE };
    for (int iter = 0; iter < 6; iter++) {
        for (int m = 0; m < 3; m++) {
            g_dlk01_seen_hwnd = NULL;
            g_dlk01_throw_msg = modes[m];
            int unwound = 0;
            if (setjmp(g_dlk01_jb) == 0) {
                HWND h = CreateWindowExW(0, kCls, L"h89", WS_OVERLAPPEDWINDOW,
                                         10, 10, 120, 90, NULL, NULL, GetModuleHandleW(NULL), NULL);
                if (h) DestroyWindow(h);
            } else {
                unwound = 1;
            }
            g_dlk01_throw_msg = 0;
            CHECK(unwound == 1, "iter=%d mode=%d expected longjmp unwind", iter, modes[m]);
            HWND aborted = (HWND)g_dlk01_seen_hwnd;
            CHECK(aborted != NULL && !IsWindow(aborted),
                  "iter=%d mode=%d aborted HWND must be destroyed (hwnd=%p isWin=%d)",
                  iter, modes[m], (void *)aborted, aborted ? (int)IsWindow(aborted) : -1);
        }
    }

    if (hook) UnhookWindowsHookEx(hook);
    InterlockedExchange(&g_dlk01_stop, 1);
    if (hammer) {
        CHECK(WaitForSingleObject(hammer, 5000) == WAIT_OBJECT_0, "hammer thread joined cleanly");
        CloseHandle(hammer);
    }
    if (g_dlk01_main_th) { CloseHandle(g_dlk01_main_th); g_dlk01_main_th = NULL; }

    /* Verify normal creation still works cleanly after repeated unwinds */
    HWND okw = CreateWindowExW(0, kCls, L"ok", WS_OVERLAPPEDWINDOW,
                               20, 20, 100, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(okw != NULL && IsWindow(okw), "normal CreateWindowExW after unwinds");
    if (okw) DestroyWindow(okw);
    UnregisterClassW(kCls, GetModuleHandleW(NULL));
}

/* ================================================================ 2. H89-DLK-02 (WIC) */

static const GUID MY_CLSID_WICGCEMetadataWriter =
    { 0xaf95dc76, 0x16b2, 0x47f4, { 0xb3, 0xea, 0x3c, 0x31, 0x79, 0x66, 0x93, 0xe7 } };
static const GUID MY_CLSID_WICApp1MetadataWriter =
    { 0xee366069, 0x1832, 0x420f, { 0xb3, 0x81, 0x04, 0x79, 0xad, 0x06, 0x6f, 0x19 } };
static const GUID MY_GUID_MetadataFormatIfd =
    { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
static const GUID MY_GUID_MetadataFormatThumbnail =
    { 0x243dcee9, 0x8703, 0x40ee, { 0x8e, 0xf0, 0x22, 0xa6, 0x00, 0xb8, 0x05, 0x8c } };
static const GUID MY_IID_IWICMetadataReader =
    { 0x9204fe99, 0xd8fc, 0x4fd5, { 0xa0, 0x01, 0x95, 0x36, 0xb0, 0x67, 0xa8, 0x99 } };
static const GUID MY_IID_IWICMetadataWriter =
    { 0xf7836e16, 0x3be0, 0x470b, { 0x86, 0xbb, 0x16, 0x0d, 0x0a, 0xec, 0xd7, 0xde } };
static const GUID MY_IID_IWICPersistStream =
    { 0x00675040, 0x6908, 0x45f8, { 0x86, 0xa3, 0x49, 0xc7, 0xdf, 0xd6, 0xd9, 0xad } };

typedef struct ThrowUnk {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG releases;
    int throw_on_release;
} ThrowUnk;

static HRESULT WINAPI tu_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&((ThrowUnk *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(IUnknown *s)
{
    return (ULONG)InterlockedIncrement(&((ThrowUnk *)s)->refs);
}
static ULONG WINAPI tu_release(IUnknown *s)
{
    ThrowUnk *self = (ThrowUnk *)s;
    InterlockedIncrement(&self->releases);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->throw_on_release)
        RaiseException(H89_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

static void do_release_unk(void *p)
{
    IUnknown *u = (IUnknown *)p;
    IUnknown_Release(u);
}

static void test_h89_dlk02_wic_chained_seh(void)
{
    g_stage = "H89-DLK-02";

    /* 2a: release_item_refs chained SEH across 3 items */
    IWICMetadataWriter *mw = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_WICGCEMetadataWriter, NULL, CLSCTX_INPROC_SERVER,
                                  &MY_IID_IWICMetadataWriter, (void **)&mw);
    CHECK(SUCCEEDED(hr) && mw, "CoCreate WICGCEMetadataWriter hr=0x%08lx", (unsigned long)hr);
    if (mw) {
        ThrowUnk u[3];
        for (int i = 0; i < 3; i++) {
            u[i].lpVtbl = &g_tu_vtbl;
            u[i].refs = 1;
            u[i].releases = 0;
            u[i].throw_on_release = 0;
            PROPVARIANT id, val;
            memset(&id, 0, sizeof id);
            memset(&val, 0, sizeof val);
            id.vt = VT_UI2; id.uiVal = (USHORT)(10 + i);
            val.vt = VT_UNKNOWN; val.punkVal = (IUnknown *)&u[i];
            hr = IWICMetadataWriter_SetValue(mw, NULL, &id, &val);
            CHECK(SUCCEEDED(hr), "SetValue item %d hr=0x%08lx", i, (unsigned long)hr);
            CHECK(u[i].refs == 2, "item %d retained refs=%ld", i, (long)u[i].refs);
        }
        /* Arm SEH on every item's Release() */
        for (int i = 0; i < 3; i++) u[i].throw_on_release = 1;
        struct seh_ctx ctx = { 0, 0, 0 };
        int caught = h89_seh_call(do_release_unk, mw, &ctx);
        CHECK(caught && ctx.code == H89_SEH_CODE,
              "2a chained release_item_refs SEH caught=%d code=0x%08lx", caught, (unsigned long)ctx.code);
        for (int i = 0; i < 3; i++) {
            CHECK(u[i].refs == 1 && u[i].releases == 1,
                  "2a item %d must not leak on chained SEH (refs=%ld rel=%ld)",
                  i, (long)u[i].refs, (long)u[i].releases);
        }
    }

    /* 2b: ItemRef::release multi-field chained SEH (schema + id + value all VT_UNKNOWN throwing) */
    mw = NULL;
    hr = CoCreateInstance(&MY_CLSID_WICGCEMetadataWriter, NULL, CLSCTX_INPROC_SERVER,
                          &MY_IID_IWICMetadataWriter, (void **)&mw);
    CHECK(SUCCEEDED(hr) && mw, "2b CoCreate WICGCEMetadataWriter hr=0x%08lx", (unsigned long)hr);
    if (mw) {
        ThrowUnk f[3];
        for (int i = 0; i < 3; i++) {
            f[i].lpVtbl = &g_tu_vtbl;
            f[i].refs = 1;
            f[i].releases = 0;
            f[i].throw_on_release = 0;
        }
        PROPVARIANT sc, id, val;
        memset(&sc, 0, sizeof sc); memset(&id, 0, sizeof id); memset(&val, 0, sizeof val);
        sc.vt = VT_UNKNOWN; sc.punkVal = (IUnknown *)&f[0];
        id.vt = VT_UNKNOWN; id.punkVal = (IUnknown *)&f[1];
        val.vt = VT_UNKNOWN; val.punkVal = (IUnknown *)&f[2];
        hr = IWICMetadataWriter_SetValue(mw, &sc, &id, &val);
        CHECK(SUCCEEDED(hr), "2b SetValue(schema+id+val=VT_UNKNOWN) hr=0x%08lx", (unsigned long)hr);
        CHECK(f[0].refs == 2 && f[1].refs == 2 && f[2].refs == 2,
              "2b all 3 fields retained (%ld,%ld,%ld)", (long)f[0].refs, (long)f[1].refs, (long)f[2].refs);
        for (int i = 0; i < 3; i++) f[i].throw_on_release = 1;
        struct seh_ctx ctx = { 0, 0, 0 };
        int caught = h89_seh_call(do_release_unk, mw, &ctx);
        CHECK(caught && ctx.code == H89_SEH_CODE,
              "2b multi-field ItemRef::release SEH caught=%d code=0x%08lx", caught, (unsigned long)ctx.code);
        for (int i = 0; i < 3; i++) {
            CHECK(f[i].refs == 1 && f[i].releases == 1,
                  "2b field %d must not leak on chained SEH (refs=%ld rel=%ld)",
                  i, (long)f[i].refs, (long)f[i].releases);
        }
    }
}

/* ================================================================ 3. H89-DLK-03 (WIC serialize_items) */

typedef struct MockPersistStream {
    void **lpVtbl;
    LONG refs;
    int throw_in_saveex;
    int saveex_calls;
} MockPersistStream;

static HRESULT WINAPI mps_qi(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &MY_IID_IWICPersistStream)) {
        InterlockedIncrement(&((MockPersistStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mps_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPersistStream *)s)->refs); }
static ULONG WINAPI mps_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPersistStream *)s)->refs); }
static HRESULT WINAPI mps_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mps_saveex(void *s, IStream *stm, DWORD opts, BOOL clear)
{
    MockPersistStream *self = (MockPersistStream *)s;
    (void)stm; (void)opts; (void)clear;
    self->saveex_calls++;
    if (self->throw_in_saveex)
        RaiseException(H89_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static void *g_mps_vtbl[10] = {
    (void *)mps_qi, (void *)mps_addref, (void *)mps_release,
    (void *)mps_notimpl, (void *)mps_notimpl, (void *)mps_notimpl,
    (void *)mps_notimpl, (void *)mps_notimpl, (void *)mps_notimpl,
    (void *)mps_saveex
};
static void *g_mps_bad_slot9_vtbl[10] = {
    (void *)mps_qi, (void *)mps_addref, (void *)mps_release,
    (void *)mps_notimpl, (void *)mps_notimpl, (void *)mps_notimpl,
    (void *)mps_notimpl, (void *)mps_notimpl, (void *)mps_notimpl,
    (void *)(uintptr_t)0x1000
};

typedef struct MockApp1Sub {
    void **lpVtbl;
    LONG refs;
    GUID fmt;
    int throw_on_ps_qi;
    MockPersistStream *ps_ret;
} MockApp1Sub;

static HRESULT WINAPI mas_qi(void *s, REFIID iid, void **out)
{
    MockApp1Sub *self = (MockApp1Sub *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &MY_IID_IWICMetadataReader)) {
        InterlockedIncrement(&self->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualIID(iid, &MY_IID_IWICPersistStream)) {
        if (self->throw_on_ps_qi)
            RaiseException(H89_SEH_CODE, 0, 0, NULL);
        if (self->ps_ret) {
            InterlockedIncrement(&self->ps_ret->refs);
            *out = self->ps_ret;
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mas_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockApp1Sub *)s)->refs); }
static ULONG WINAPI mas_release(void *s) { return (ULONG)InterlockedDecrement(&((MockApp1Sub *)s)->refs); }
static HRESULT WINAPI mas_get_fmt(void *s, GUID *g) { if (!g) return E_POINTER; *g = ((MockApp1Sub *)s)->fmt; return S_OK; }
static HRESULT WINAPI mas_stub(void *s) { (void)s; return E_NOTIMPL; }

struct saveex_arg {
    IWICPersistStream *ps;
    IStream *stm;
    HRESULT hr;
};
static void do_wic_saveex(void *p)
{
    struct saveex_arg *a = (struct saveex_arg *)p;
    typedef HRESULT (WINAPI *pfn_SaveEx)(void *, IStream *, DWORD, BOOL);
    void **vt = *(void ***)a->ps;
    a->hr = ((pfn_SaveEx)vt[9])(a->ps, a->stm, 0, FALSE);
}

static void test_h89_dlk03_wic_serialize_items(void)
{
    g_stage = "H89-DLK-03";
    void *mas_vtbl[8] = {
        (void *)mas_qi, (void *)mas_addref, (void *)mas_release,
        (void *)mas_get_fmt, (void *)mas_stub, (void *)mas_stub,
        (void *)mas_stub, (void *)mas_stub
    };

    /* 3a: SEH inside subv->punkVal->QueryInterface(IID_IWICPersistStream) must not leak snap refs */
    /* 3b: SEH inside sps->SaveEx must not leak snap refs or sps */
    /* 3c: Corrupt slot 9 on sps and corrupt slot 0 on subv->punkVal must not crash */
    for (int mode = 0; mode < 4; mode++) {
        IWICMetadataWriter *mw = NULL;
        HRESULT hr = CoCreateInstance(&MY_CLSID_WICApp1MetadataWriter, NULL, CLSCTX_INPROC_SERVER,
                                      &MY_IID_IWICMetadataWriter, (void **)&mw);
        CHECK(SUCCEEDED(hr) && mw, "mode=%d CoCreate WICApp1MetadataWriter hr=0x%08lx", mode, (unsigned long)hr);
        if (!mw) continue;

        MockPersistStream mps = { (mode == 2) ? g_mps_bad_slot9_vtbl : g_mps_vtbl, 1, (mode == 1) ? 1 : 0, 0 };
        MockApp1Sub sub0 = { mas_vtbl, 1, MY_GUID_MetadataFormatIfd, (mode == 0) ? 1 : 0, (mode == 1 || mode == 2) ? &mps : NULL };
        MockApp1Sub sub1 = { mas_vtbl, 1, MY_GUID_MetadataFormatThumbnail, 0, NULL };

        PROPVARIANT id0, val0, id1, val1;
        memset(&id0, 0, sizeof id0); memset(&val0, 0, sizeof val0);
        memset(&id1, 0, sizeof id1); memset(&val1, 0, sizeof val1);
        id0.vt = VT_UI2; id0.uiVal = 0; val0.vt = VT_UNKNOWN; val0.punkVal = (IUnknown *)&sub0;
        id1.vt = VT_UI2; id1.uiVal = 1; val1.vt = VT_UNKNOWN; val1.punkVal = (IUnknown *)&sub1;
        hr = IWICMetadataWriter_SetValue(mw, NULL, &id0, &val0);
        CHECK(SUCCEEDED(hr), "mode=%d SetValue(0) hr=0x%08lx", mode, (unsigned long)hr);
        hr = IWICMetadataWriter_SetValue(mw, NULL, &id1, &val1);
        CHECK(SUCCEEDED(hr), "mode=%d SetValue(1) hr=0x%08lx", mode, (unsigned long)hr);

        IWICPersistStream *ps = NULL;
        hr = IWICMetadataWriter_QueryInterface(mw, &MY_IID_IWICPersistStream, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps, "mode=%d QI IWICPersistStream hr=0x%08lx", mode, (unsigned long)hr);

        IStream *mem = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &mem);
        CHECK(SUCCEEDED(hr) && mem, "mode=%d CreateStreamOnHGlobal hr=0x%08lx", mode, (unsigned long)hr);

        if (ps && mem) {
            void *saved_slot0 = mas_vtbl[0];
            if (mode == 3) mas_vtbl[0] = (void *)(uintptr_t)0x1000; /* corrupt QI slot before SaveEx */
            struct saveex_arg arg = { ps, mem, E_FAIL };
            struct seh_ctx ctx = { 0, 0, 0 };
            int caught = h89_seh_call(do_wic_saveex, &arg, &ctx);
            if (mode == 3) mas_vtbl[0] = saved_slot0;

            if (mode == 0 || mode == 1) {
                CHECK(caught && ctx.code == H89_SEH_CODE,
                      "mode=%d expected SEH caught=%d code=0x%08lx", mode, caught, (unsigned long)ctx.code);
            } else {
                CHECK(!caught && SUCCEEDED(arg.hr),
                      "mode=%d probe must prevent crash (caught=%d hr=0x%08lx)", mode, caught, (unsigned long)arg.hr);
            }
            CHECK(mps.refs == 1, "mode=%d mps must not leak (refs=%ld)", mode, (long)mps.refs);
        }
        if (mem) IStream_Release(mem);
        if (ps) IUnknown_Release((IUnknown *)ps);
        IWICMetadataWriter_Release(mw);
        CHECK(sub0.refs == 1 && sub1.refs == 1,
              "mode=%d snap ItemRef leak check failed (sub0=%ld sub1=%ld)",
              mode, (long)sub0.refs, (long)sub1.refs);
    }
}

/* ================================================================ 4. H89-DLK-04 (AsfSink::Shutdown) */

typedef HRESULT (WINAPI *pfn_MFCreateASFMediaSink)(IMFByteStream *, IMFMediaSink **);
typedef HRESULT (WINAPI *pfn_MFCreateASFProfile)(void **);

typedef struct DummyBs {
    void **lpVtbl;
    LONG refs;
} DummyBs;
static HRESULT WINAPI dbs_qi(void *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFByteStream)) {
        InterlockedIncrement(&((DummyBs *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dbs_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyBs *)s)->refs); }
static ULONG WINAPI dbs_release(void *s) { return (ULONG)InterlockedDecrement(&((DummyBs *)s)->refs); }
static HRESULT WINAPI dbs_caps(void *s, DWORD *c) { (void)s; if (c) *c = MFBYTESTREAM_IS_WRITABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI dbs_qword0(void *s, QWORD *q) { (void)s; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI dbs_set0(void *s, QWORD q) { (void)s; (void)q; return S_OK; }
static HRESULT WINAPI dbs_iseos(void *s, BOOL *b) { (void)s; if (b) *b = FALSE; return S_OK; }
static HRESULT WINAPI dbs_rw(void *s, BYTE *b, ULONG cb, ULONG *done) { (void)s; (void)b; if (done) *done = cb; return S_OK; }
static HRESULT WINAPI dbs_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dbs_notimpl(void *s) { (void)s; return E_NOTIMPL; }

static void *g_dbs_vtbl[18] = {
    (void *)dbs_qi, (void *)dbs_addref, (void *)dbs_release,
    (void *)dbs_caps, (void *)dbs_qword0, (void *)dbs_set0,
    (void *)dbs_qword0, (void *)dbs_set0, (void *)dbs_iseos,
    (void *)dbs_rw, (void *)dbs_notimpl, (void *)dbs_notimpl,
    (void *)dbs_rw, (void *)dbs_notimpl, (void *)dbs_notimpl,
    (void *)dbs_notimpl, (void *)dbs_ok, (void *)dbs_ok
};

typedef struct MockClock {
    void **lpVtbl;
    LONG refs;
    int throw_on_remove;
    int remove_calls;
} MockClock;
static HRESULT WINAPI mclk_qi(void *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFClock) || IsEqualIID(iid, &IID_IMFPresentationClock)) {
        InterlockedIncrement(&((MockClock *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mclk_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockClock *)s)->refs); }
static ULONG WINAPI mclk_release(void *s) { return (ULONG)InterlockedDecrement(&((MockClock *)s)->refs); }
static HRESULT WINAPI mclk_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mclk_add_sink(void *s, void *sink) { (void)s; (void)sink; return S_OK; }
static HRESULT WINAPI mclk_rem_sink(void *s, void *sink)
{
    MockClock *self = (MockClock *)s;
    (void)sink;
    self->remove_calls++;
    if (self->throw_on_remove)
        RaiseException(H89_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
/* IMFPresentationClock: IUnknown(0..2), IMFClock(3..7), IMFPresentationClock(8..15)
 * 8:SetTimeSource 9:GetTimeSource 10:GetTime 11:AddClockStateSink 12:RemoveClockStateSink 13:Start 14:Stop 15:Pause */
static void *g_mclk_vtbl[16] = {
    (void *)mclk_qi, (void *)mclk_addref, (void *)mclk_release,
    (void *)mclk_ok, (void *)mclk_ok, (void *)mclk_ok, (void *)mclk_ok, (void *)mclk_ok,
    (void *)mclk_ok, (void *)mclk_ok, (void *)mclk_ok,
    (void *)mclk_add_sink, (void *)mclk_rem_sink,
    (void *)mclk_ok, (void *)mclk_ok, (void *)mclk_ok
};

static IMFMediaSink *make_asf_sink_2streams(HMODULE mf, DummyBs *bs)
{
    pfn_MFCreateASFMediaSink fn_sink = (pfn_MFCreateASFMediaSink)GetProcAddress(mf, "MFCreateASFMediaSink");
    pfn_MFCreateASFProfile fn_prof = (pfn_MFCreateASFProfile)GetProcAddress(mf, "MFCreateASFProfile");
    if (!fn_sink || !fn_prof) return NULL;
    IMFMediaSink *sink = NULL;
    if (FAILED(fn_sink((IMFByteStream *)bs, &sink)) || !sink) return NULL;
    static const GUID MY_IID_IMFASFContentInfo =
        { 0xb1dca5cd, 0xd5da, 0x4451, { 0x8e, 0x9e, 0xdb, 0x5c, 0x59, 0x91, 0x4e, 0xad } };
    IUnknown *ci = NULL, *prof = NULL;
    IMFMediaType *mt = NULL;
    if (SUCCEEDED(IMFMediaSink_QueryInterface(sink, &MY_IID_IMFASFContentInfo, (void **)&ci)) && ci &&
        SUCCEEDED(fn_prof((void **)&prof)) && prof && SUCCEEDED(MFCreateMediaType(&mt)) && mt) {
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
        typedef HRESULT (WINAPI *pfn_CreateStream)(void *, IMFMediaType *, void **);
        typedef HRESULT (WINAPI *pfn_SetStream)(void *, void *);
        typedef HRESULT (WINAPI *pfn_SetProfile)(void *, void *);
        typedef HRESULT (WINAPI *pfn_SetNum)(void *, WORD);
        void **pvt = *(void ***)prof;
        for (WORD num = 1; num <= 2; num++) {
            IUnknown *sc = NULL;
            if (SUCCEEDED(((pfn_CreateStream)pvt[38])(prof, mt, (void **)&sc)) && sc) {
                void **svt = *(void ***)sc;
                ((pfn_SetNum)svt[35])(sc, num);
                ((pfn_SetStream)pvt[36])(prof, sc);
                IUnknown_Release(sc);
            }
        }
        void **cvt = *(void ***)ci;
        ((pfn_SetProfile)cvt[7])(ci, prof);
    }
    if (mt) IMFMediaType_Release(mt);
    if (prof) IUnknown_Release(prof);
    if (ci) IUnknown_Release(ci);
    return sink;
}

static void do_asf_shutdown(void *p)
{
    IMFMediaSink_Shutdown((IMFMediaSink *)p);
}

static void test_h89_dlk04_asf_sink_shutdown(void)
{
    g_stage = "H89-DLK-04";
    HMODULE mf = LoadLibraryW(L"mf.dll");
    CHECK(mf != NULL, "LoadLibrary mf.dll");
    if (!mf) return;

    /* 4a: SEH in clock->RemoveClockStateSink during Shutdown() */
    {
        DummyBs bs = { g_dbs_vtbl, 1 };
        IMFMediaSink *sink = make_asf_sink_2streams(mf, &bs);
        CHECK(sink != NULL, "4a make_asf_sink_2streams");
        if (sink) {
            DWORD cnt = 0;
            CHECK(SUCCEEDED(IMFMediaSink_GetStreamSinkCount(sink, &cnt)) && cnt == 2,
                  "4a stream count=%lu", (unsigned long)cnt);
            IMFStreamSink *s0 = NULL, *s1 = NULL;
            IMFMediaSink_GetStreamSinkByIndex(sink, 0, &s0);
            IMFMediaSink_GetStreamSinkByIndex(sink, 1, &s1);
            MockClock clk = { g_mclk_vtbl, 1, 1, 0 };
            HRESULT hr = IMFMediaSink_SetPresentationClock(sink, (IMFPresentationClock *)&clk);
            CHECK(SUCCEEDED(hr), "4a SetPresentationClock hr=0x%08lx", (unsigned long)hr);

            struct seh_ctx ctx = { 0, 0, 0 };
            int caught = h89_seh_call(do_asf_shutdown, sink, &ctx);
            CHECK(caught && ctx.code == H89_SEH_CODE,
                  "4a clock RemoveClockStateSink SEH caught=%d code=0x%08lx", caught, (unsigned long)ctx.code);
            CHECK(clk.refs == 1 && clk.remove_calls == 1,
                  "4a clock must be dropped on SEH (refs=%ld rem=%d)", (long)clk.refs, clk.remove_calls);
            if (s0 && s1) {
                IMFMediaSink *tmp = NULL;
                CHECK(IMFStreamSink_GetMediaSink(s0, &tmp) == MF_E_STREAMSINK_REMOVED, "4a stream 0 shut down");
                CHECK(IMFStreamSink_GetMediaSink(s1, &tmp) == MF_E_STREAMSINK_REMOVED, "4a stream 1 shut down");
            }
            if (s0) IMFStreamSink_Release(s0);
            if (s1) IMFStreamSink_Release(s1);
            IMFMediaSink_Release(sink);
            CHECK(bs.refs == 1, "4a bs refs=%ld", (long)bs.refs);
        }
    }

    /* 4b: SEH inside stream 0 shutdown (queued VT_UNKNOWN ThrowUnk) must still shut down stream 1 + drop clock */
    {
        DummyBs bs = { g_dbs_vtbl, 1 };
        IMFMediaSink *sink = make_asf_sink_2streams(mf, &bs);
        CHECK(sink != NULL, "4b make_asf_sink_2streams");
        if (sink) {
            IMFStreamSink *s0 = NULL, *s1 = NULL;
            IMFMediaSink_GetStreamSinkByIndex(sink, 0, &s0);
            IMFMediaSink_GetStreamSinkByIndex(sink, 1, &s1);
            CHECK(s0 != NULL && s1 != NULL, "4b got both stream sinks");
            ThrowUnk ev_unk = { &g_tu_vtbl, 1, 0, 0 };
            if (s0) {
                PROPVARIANT pv;
                memset(&pv, 0, sizeof pv);
                pv.vt = VT_UNKNOWN;
                pv.punkVal = (IUnknown *)&ev_unk;
                HRESULT qhr = IMFStreamSink_QueueEvent(s0, MEStreamSinkMarker, &GUID_NULL, S_OK, &pv);
                CHECK(SUCCEEDED(qhr), "4b QueueEvent on stream 0 hr=0x%08lx", (unsigned long)qhr);
                ev_unk.throw_on_release = 1;
            }
            MockClock clk = { g_mclk_vtbl, 1, 0, 0 };
            CHECK(SUCCEEDED(IMFMediaSink_SetPresentationClock(sink, (IMFPresentationClock *)&clk)),
                  "4b SetPresentationClock");

            struct seh_ctx ctx = { 0, 0, 0 };
            int caught = h89_seh_call(do_asf_shutdown, sink, &ctx);
            CHECK(caught && ctx.code == H89_SEH_CODE,
                  "4b stream 0 shutdown SEH caught=%d code=0x%08lx", caught, (unsigned long)ctx.code);
            CHECK(ev_unk.refs == 1 && ev_unk.releases >= 1,
                  "4b queued event unk released (refs=%ld rel=%ld)", (long)ev_unk.refs, (long)ev_unk.releases);
            CHECK(clk.refs == 1, "4b clock dropped by c_undo (refs=%ld)", (long)clk.refs);
            if (s1) {
                IMFMediaSink *tmp = NULL;
                HRESULT ghr = IMFStreamSink_GetMediaSink(s1, &tmp);
                CHECK(ghr == MF_E_STREAMSINK_REMOVED,
                      "4b stream 1 must STILL be shut down after stream 0 SEH (hr=0x%08lx)", (unsigned long)ghr);
                /* Verify stream 1's event queue was shut down too */
                IMFMediaEvent *ev = NULL;
                HRESULT ehr = IMFStreamSink_GetEvent(s1, MF_EVENT_FLAG_NO_WAIT, &ev);
                CHECK(ehr == MF_E_SHUTDOWN, "4b stream 1 queue shut down (hr=0x%08lx)", (unsigned long)ehr);
                if (ev) IMFMediaEvent_Release(ev);
            }
            if (s0) IMFStreamSink_Release(s0);
            if (s1) IMFStreamSink_Release(s1);
            IMFMediaSink_Release(sink);
            CHECK(bs.refs == 1, "4b bs refs=%ld", (long)bs.refs);
        }
    }
    FreeLibrary(mf);
}

/* ================================================================ 5. H89-DLK-05 (AudioRenderer AV parity) */

static const GUID MY_CLSID_DSoundRender =
    { 0x79376820, 0x07d0, 0x11cf, { 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67 } };
static const GUID MY_CLSID_AudioRender =
    { 0xe30629d1, 0x27e5, 0x11ce, { 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66 } };

typedef struct MockSrcPin {
    IPin iface;
    LONG refs;
} MockSrcPin;
static HRESULT WINAPI msp_qi(IPin *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        InterlockedIncrement(&((MockSrcPin *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msp_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((MockSrcPin *)s)->refs); }
static ULONG WINAPI msp_release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockSrcPin *)s)->refs); }
static HRESULT WINAPI msp_connect(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI msp_recv_conn(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI msp_disc(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_conn_to(IPin *s, IPin **p) { (void)s; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI msp_conn_mt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI msp_qpi(IPin *s, PIN_INFO *pi) { (void)s; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI msp_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI msp_qid(IPin *s, LPWSTR *id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI msp_qacc(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI msp_enum_mt(IPin *s, IEnumMediaTypes **e) { (void)s; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI msp_qic(IPin *s, IPin **p, ULONG *n) { (void)s; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI msp_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_msp_vtbl = {
    msp_qi, msp_addref, msp_release, msp_connect, msp_recv_conn, msp_disc, msp_conn_to, msp_conn_mt,
    msp_qpi, msp_qdir, msp_qid, msp_qacc, msp_enum_mt, msp_qic, msp_eos, msp_bf, msp_ef, msp_ns
};

typedef struct MockSample {
    IMediaSample iface;
    LONG refs;
    BYTE *buf;
    LONG cap;
    LONG actual;
} MockSample;
static HRESULT WINAPI msmp_qi(IMediaSample *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) {
        InterlockedIncrement(&((MockSample *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msmp_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG WINAPI msmp_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->refs); }
static HRESULT WINAPI msmp_getptr(IMediaSample *s, BYTE **p) { *p = ((MockSample *)s)->buf; return S_OK; }
static LONG WINAPI msmp_getsize(IMediaSample *s) { return ((MockSample *)s)->cap; }
static HRESULT WINAPI msmp_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return VFW_E_SAMPLE_TIME_NOT_SET; }
static HRESULT WINAPI msmp_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI msmp_issync(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI msmp_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI msmp_ispreroll(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI msmp_setpreroll(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG WINAPI msmp_getactual(IMediaSample *s) { return ((MockSample *)s)->actual; }
static HRESULT WINAPI msmp_setactual(IMediaSample *s, LONG n) { ((MockSample *)s)->actual = n; return S_OK; }
static HRESULT WINAPI msmp_getmt(IMediaSample *s, AM_MEDIA_TYPE **m) { (void)s; if (m) *m = NULL; return S_FALSE; }
static HRESULT WINAPI msmp_setmt(IMediaSample *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI msmp_isdisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI msmp_setdisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI msmp_getmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI msmp_setmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static IMediaSampleVtbl g_msmp_vtbl = {
    msmp_qi, msmp_addref, msmp_release, msmp_getptr, msmp_getsize, msmp_gettime, msmp_settime,
    msmp_issync, msmp_setsync, msmp_ispreroll, msmp_setpreroll, msmp_getactual, msmp_setactual,
    msmp_getmt, msmp_setmt, msmp_isdisc, msmp_setdisc, msmp_getmtime, msmp_setmtime
};

struct recv_arg {
    IMemInputPin *mip;
    IMediaSample *smp;
    HRESULT hr;
};
static void do_mip_receive(void *p)
{
    struct recv_arg *a = (struct recv_arg *)p;
    a->hr = IMemInputPin_Receive(a->mip, a->smp);
}

static BYTE *g_veh_fix_page = NULL;
static volatile LONG g_veh_hits = 0;
static LONG CALLBACK dlk05_continue_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_veh_fix_page &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        ep->ExceptionRecord->ExceptionInformation[0] == 0 &&
        ep->ExceptionRecord->ExceptionInformation[1] >= (ULONG_PTR)g_veh_fix_page &&
        ep->ExceptionRecord->ExceptionInformation[1] < (ULONG_PTR)g_veh_fix_page + 4096) {
        DWORD old = 0;
        VirtualProtect(g_veh_fix_page, 4096, PAGE_READWRITE, &old);
        memset(g_veh_fix_page, 0, 4096);
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_audio_renderer_one(const GUID *clsid, const char *tag)
{
    IBaseFilter *ar = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar);
    CHECK(SUCCEEDED(hr) && ar, "%s CoCreate hr=0x%08lx", tag, (unsigned long)hr);
    if (!ar) return;

    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    if (SUCCEEDED(IBaseFilter_EnumPins(ar, &ep)) && ep) {
        ULONG got = 0;
        IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL, "%s get input pin", tag);
    if (!in_pin) { IBaseFilter_Release(ar); return; }

    MockSrcPin up = { { &g_msp_vtbl }, 1 };
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 44100;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 176400;

    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = MEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof wf;
    mt.pbFormat = (BYTE *)&wf;

    hr = IPin_ReceiveConnection(in_pin, &up.iface, &mt);
    CHECK(SUCCEEDED(hr), "%s ReceiveConnection hr=0x%08lx", tag, (unsigned long)hr);

    IMemInputPin *mip = NULL;
    hr = IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
    CHECK(SUCCEEDED(hr) && mip, "%s QI IMemInputPin hr=0x%08lx", tag, (unsigned long)hr);

    if (mip) {
        CHECK(SUCCEEDED(IBaseFilter_Pause(ar)), "%s Pause", tag);

        /* (a) PAGE_NOACCESS sample -> EXCEPTION_ACCESS_VIOLATION read fault at exact bad_buf */
        BYTE *bad_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(bad_buf != NULL, "%s alloc PAGE_NOACCESS", tag);
        MockSample bad_smp = { { &g_msmp_vtbl }, 1, bad_buf, 4096, 4096 };
        struct recv_arg ra = { mip, &bad_smp.iface, E_FAIL };
        struct seh_ctx ctx = { 0, 99, 0 };
        int caught = h89_seh_call(do_mip_receive, &ra, &ctx);
        CHECK(caught && ctx.code == EXCEPTION_ACCESS_VIOLATION &&
              ctx.info0 == 0 && ctx.info1 == (ULONG_PTR)bad_buf,
              "%s PAGE_NOACCESS must raise read AV at bad_buf (caught=%d code=0x%08lx rw=%lu addr=%p want=%p)",
              tag, caught, (unsigned long)ctx.code, (unsigned long)ctx.info0, (void *)ctx.info1, (void *)bad_buf);

        /* (b) Subsequent valid sample must succeed (dev_lock_ and buf_ both cleanly unlocked) */
        BYTE good_buf[1024];
        memset(good_buf, 0, sizeof good_buf);
        MockSample good_smp = { { &g_msmp_vtbl }, 1, good_buf, sizeof good_buf, sizeof good_buf };
        hr = IMemInputPin_Receive(mip, &good_smp.iface);
        CHECK(hr == S_OK, "%s subsequent valid Receive hr=0x%08lx", tag, (unsigned long)hr);

        /* (c) EXCEPTION_CONTINUE_EXECUTION via VEH making page readable must retry and return S_OK */
        BYTE *fix_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(fix_buf != NULL, "%s alloc fix_buf", tag);
        if (fix_buf) {
            g_veh_fix_page = fix_buf;
            InterlockedExchange(&g_veh_hits, 0);
            PVOID veh = AddVectoredExceptionHandler(1, dlk05_continue_veh);
            MockSample fix_smp = { { &g_msmp_vtbl }, 1, fix_buf, 4096, 4096 };
            hr = IMemInputPin_Receive(mip, &fix_smp.iface);
            if (veh) RemoveVectoredExceptionHandler(veh);
            g_veh_fix_page = NULL;
            CHECK(hr == S_OK && g_veh_hits == 1,
                  "%s VEH EXCEPTION_CONTINUE_EXECUTION retry must succeed (hr=0x%08lx hits=%ld)",
                  tag, (unsigned long)hr, (long)g_veh_hits);
            VirtualFree(fix_buf, 0, MEM_RELEASE);
        }

        CHECK(SUCCEEDED(IBaseFilter_Stop(ar)), "%s Stop", tag);
        VirtualFree(bad_buf, 0, MEM_RELEASE);
        IMemInputPin_Release(mip);
    }

    IPin_Disconnect(in_pin);
    IPin_Release(in_pin);
    IBaseFilter_Release(ar);
}

static void test_h89_dlk05_audio_renderer(void)
{
    g_stage = "H89-DLK-05";
    test_audio_renderer_one(&MY_CLSID_DSoundRender, "DSoundRender");
    test_audio_renderer_one(&MY_CLSID_AudioRender, "WaveOutRender");
}

int main(void)
{
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    if (wd) CloseHandle(wd);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_h89_dlk01_create_window_seh();
    test_h89_dlk02_wic_chained_seh();
    test_h89_dlk03_wic_serialize_items();
    test_h89_dlk04_asf_sink_shutdown();
    test_h89_dlk05_audio_renderer();

    MFShutdown();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H89_P1_DLK1_1440 FAILED (pass=%ld fail=%ld)\n", (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H89_P1_DLK1_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
