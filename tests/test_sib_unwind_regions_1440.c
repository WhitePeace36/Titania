/*
 * Regression test for TT_UNWIND_REGION (bit 63 of tt_unwind_lock::seq) and all
 * Class A tt_nosuspend-entering unwind guards + drop-path tt_nosuspend leaks:
 *   1. DirectDraw (DdLockGuard / Guard)
 *   2. XAudio2 (EngineHold / EngineFree)
 *   3. MSXML (NodeDocLock / MiscLock)
 *   4. GDI shared reader lock (gdi_shared_guard_ms)
 *   5. MSVCRT stdio (FilesLock / FLock)
 *
 * Verifies that guest faults under each guard unwind cleanly to VEH/SEH (never
 * fatal "the runtime holds a lock there (no-suspend region)"), release the
 * underlying lock (verified by another thread acquiring it), and never leak
 * tt_nosuspend (verified by SuspendThread + TitaniaRegionTest(0, 0) == 0).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <ddraw.h>
#include <xaudio2.h>
#include <msxml6.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;
static volatile DWORD g_exc_code;
static BYTE *g_bad_page;

typedef LONGLONG (WINAPI *fn_region_test)(int, DWORD);
static fn_region_test g_region_test;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_IN_PAGE_ERROR)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    g_exc_code = code;
    longjmp(g_jb, 1);
}

#define CATCH_FAULT(call) __extension__({ \
    DWORD code_ = 0; \
    g_exc_code = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; (void)(call); g_armed = 0; } \
    else { g_armed = 0; code_ = g_exc_code; } \
    code_; \
})

/* Verify the main thread holds zero leaked tt_nosuspend count:
 * SuspendThread from a helper thread must succeed promptly, and TitaniaRegionTest(0, 0) == 0. */
typedef struct {
    HANDLE thr;
    HANDLE done;
    DWORD prev;
} SuspReq;

static DWORD WINAPI susp_worker(void *p)
{
    SuspReq *r = (SuspReq *)p;
    r->prev = SuspendThread(r->thr);
    if (r->prev != (DWORD)-1) ResumeThread(r->thr);
    SetEvent(r->done);
    return 0;
}

static void check_clean_region(const char *tag)
{
    if (g_region_test) {
        LONGLONG ns = g_region_test(0, 0);
        CHECK(ns == 0, "%s: TitaniaRegionTest(0,0) = %lld (expected 0)", tag, (long long)ns);
    }
    HANDLE self = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                          &self, THREAD_SUSPEND_RESUME, FALSE, 0),
          "%s: DuplicateHandle failed", tag);
    if (!self) return;
    SuspReq req = { self, CreateEventA(NULL, TRUE, FALSE, NULL), (DWORD)-1 };
    HANDLE h = CreateThread(NULL, 0, susp_worker, &req, 0, NULL);
    DWORD w = WaitForSingleObject(req.done, 2000);
    CHECK(w == WAIT_OBJECT_0 && req.prev != (DWORD)-1,
          "%s: thread not suspendable after unwind (wait=%lu prev=%lu)",
          tag, (unsigned long)w, (unsigned long)req.prev);
    if (w == WAIT_OBJECT_0) WaitForSingleObject(h, 2000);
    CloseHandle(h);
    CloseHandle(req.done);
    CloseHandle(self);
}

static void check_other_thread(const char *tag, LPTHREAD_START_ROUTINE fn, void *arg)
{
    DWORD rc = 1;
    HANDLE h = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(h != NULL, "%s: CreateThread failed", tag);
    if (!h) return;
    DWORD w = WaitForSingleObject(h, 5000);
    CHECK(w == WAIT_OBJECT_0, "%s: other thread hung (lock leaked on unwind!)", tag);
    if (w == WAIT_OBJECT_0) {
        GetExitCodeThread(h, &rc);
        CHECK(rc == 0, "%s: other thread rc=%lu", tag, (unsigned long)rc);
    }
    CloseHandle(h);
}

/* ============================================================================
 * 1. DirectDraw: DdLockGuard / Guard
 * ============================================================================ */
static DWORD WINAPI ddraw_probe_thread(void *arg)
{
    IDirectDrawSurface7 *s = (IDirectDrawSurface7 *)arg;
    DDBLTFX fx;
    memset(&fx, 0, sizeof(fx));
    fx.dwSize = sizeof(fx);
    fx.dwFillColor = 0x00112233;
    HRESULT hr = IDirectDrawSurface7_Blt(s, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx);
    return hr == DD_OK ? 0 : 1;
}

static void test_ddraw_guard(void)
{
    HMODULE mod = LoadLibraryA("ddraw.dll");
    CHECK(mod != NULL, "ddraw: LoadLibraryA failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *fn_dd_ex)(GUID *, void **, REFIID, IUnknown *);
    fn_dd_ex pCreateEx = (fn_dd_ex)(void *)GetProcAddress(mod, "DirectDrawCreateEx");
    CHECK(pCreateEx != NULL, "ddraw: GetProcAddress(DirectDrawCreateEx) failed");
    if (!pCreateEx) return;

    IDirectDraw7 *dd = NULL;
    HRESULT hr = pCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "ddraw: DirectDrawCreateEx hr=%08lx", (unsigned long)hr);
    if (hr != DD_OK || !dd) return;

    hr = IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "ddraw: SetCooperativeLevel hr=%08lx", (unsigned long)hr);

    DDSURFACEDESC2 ddsd;
    memset(&ddsd, 0, sizeof(ddsd));
    ddsd.dwSize = sizeof(ddsd);
    ddsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    ddsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    ddsd.dwWidth = 256;
    ddsd.dwHeight = 256;
    ddsd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    ddsd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    ddsd.ddpfPixelFormat.dwRGBBitCount = 32;
    ddsd.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
    ddsd.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
    ddsd.ddpfPixelFormat.dwBBitMask = 0x000000FF;

    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &ddsd, &surf, NULL);
    CHECK(hr == DD_OK && surf != NULL, "ddraw: CreateSurface hr=%08lx", (unsigned long)hr);
    if (hr != DD_OK || !surf) { IDirectDraw7_Release(dd); return; }

    DDSURFACEDESC2 ldesc;
    memset(&ldesc, 0, sizeof(ldesc));
    ldesc.dwSize = sizeof(ldesc);
    hr = IDirectDrawSurface7_Lock(surf, NULL, &ldesc, DDLOCK_WAIT, NULL);
    CHECK(hr == DD_OK && ldesc.lpSurface != NULL, "ddraw: Lock hr=%08lx", (unsigned long)hr);
    void *bits = ldesc.lpSurface;
    if (hr == DD_OK) IDirectDrawSurface7_Unlock(surf, NULL);

    DWORD oldp = 0;
    BOOL vp_ok = bits && VirtualProtect(bits, 4096, PAGE_NOACCESS, &oldp);
    CHECK(vp_ok, "ddraw: VirtualProtect(PAGE_NOACCESS) failed err=%lu", (unsigned long)GetLastError());
    if (vp_ok) {
        DDBLTFX fx;
        memset(&fx, 0, sizeof(fx));
        fx.dwSize = sizeof(fx);
        fx.dwFillColor = 0x00445566;
        DWORD code = CATCH_FAULT(IDirectDrawSurface7_Blt(surf, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx));
        CHECK(code == EXCEPTION_ACCESS_VIOLATION, "ddraw: Blt under Guard expected AV, got %08lx", (unsigned long)code);
        VirtualProtect(bits, 4096, oldp, &oldp);
    }

    check_clean_region("ddraw");
    check_other_thread("ddraw", ddraw_probe_thread, surf);

    IDirectDrawSurface7_Release(surf);
    IDirectDraw7_Release(dd);
}

/* ============================================================================
 * 2. XAudio2: EngineHold / EngineEntry / EngineFree
 * ============================================================================ */
typedef struct FakeXapo FakeXapo;
typedef struct FakeXapoVtbl {
    HRESULT (WINAPI *QueryInterface)(FakeXapo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakeXapo *);
    ULONG   (WINAPI *Release)(FakeXapo *);
    HRESULT (WINAPI *GetRegistrationProperties)(FakeXapo *, void **);
    HRESULT (WINAPI *IsInputFormatSupported)(FakeXapo *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *IsOutputFormatSupported)(FakeXapo *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *Initialize)(FakeXapo *, const void *, UINT32);
    void    (WINAPI *Reset)(FakeXapo *);
    HRESULT (WINAPI *LockForProcess)(FakeXapo *, UINT32, const void *, UINT32, const void *);
    void    (WINAPI *UnlockForProcess)(FakeXapo *);
    void    (WINAPI *Process)(FakeXapo *, UINT32, const void *, UINT32, void *, BOOL);
    UINT32  (WINAPI *CalcInputFrames)(FakeXapo *, UINT32);
    UINT32  (WINAPI *CalcOutputFrames)(FakeXapo *, UINT32);
} FakeXapoVtbl;

typedef struct FakeXapoParamsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *SetParameters)(void *, const void *, UINT32);
    void    (WINAPI *GetParameters)(void *, void *, UINT32);
} FakeXapoParamsVtbl;

static const GUID kIID_IXAPO = { 0xa410b984, 0x9839, 0x4819, { 0xa0, 0xbe, 0x28, 0x56, 0xae, 0x6b, 0x3a, 0xdb } };
static const GUID kIID_IXAPOParameters = { 0x26d95c66, 0x80f2, 0x499a, { 0xad, 0x54, 0x5a, 0xe7, 0xf0, 0x1c, 0x6d, 0x98 } };

struct FakeXapo {
    FakeXapoVtbl *lpVtbl;
    FakeXapoParamsVtbl *params_vtbl;
    LONG refs;
    int fault_on_set;
};

static FakeXapo *from_params(void *p) { return (FakeXapo *)((char *)p - offsetof(FakeXapo, params_vtbl)); }

static HRESULT WINAPI fx_qi(FakeXapo *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IXAPO)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IXAPOParameters)) {
        InterlockedIncrement(&s->refs); *out = &s->params_vtbl; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fx_addref(FakeXapo *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fx_release(FakeXapo *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fx_get_reg(FakeXapo *s, void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fx_in_ok(FakeXapo *s, const WAVEFORMATEX *o, const WAVEFORMATEX *r, WAVEFORMATEX **sup) { (void)s; (void)o; (void)r; if (sup) *sup = NULL; return S_OK; }
static HRESULT WINAPI fx_out_ok(FakeXapo *s, const WAVEFORMATEX *i, const WAVEFORMATEX *r, WAVEFORMATEX **sup) { (void)s; (void)i; (void)r; if (sup) *sup = NULL; return S_OK; }
static HRESULT WINAPI fx_init(FakeXapo *s, const void *d, UINT32 n) { (void)s; (void)d; (void)n; return S_OK; }
static void WINAPI fx_reset(FakeXapo *s) { (void)s; }
static HRESULT WINAPI fx_lock(FakeXapo *s, UINT32 ni, const void *ip, UINT32 no, const void *op) { (void)s; (void)ni; (void)ip; (void)no; (void)op; return S_OK; }
static void WINAPI fx_unlock(FakeXapo *s) { (void)s; }
static void WINAPI fx_process(FakeXapo *s, UINT32 ni, const void *ip, UINT32 no, void *op, BOOL en) { (void)s; (void)ni; (void)ip; (void)no; (void)op; (void)en; }
static UINT32 WINAPI fx_calc_in(FakeXapo *s, UINT32 o) { (void)s; return o; }
static UINT32 WINAPI fx_calc_out(FakeXapo *s, UINT32 i) { (void)s; return i; }

static HRESULT WINAPI fxp_qi(void *p, REFIID iid, void **out) { return fx_qi(from_params(p), iid, out); }
static ULONG WINAPI fxp_addref(void *p) { return fx_addref(from_params(p)); }
static ULONG WINAPI fxp_release(void *p) { return fx_release(from_params(p)); }
static void WINAPI fxp_set(void *p, const void *buf, UINT32 sz)
{
    FakeXapo *s = from_params(p);
    (void)buf; (void)sz;
    if (s->fault_on_set) {
        s->fault_on_set = 0;
        *(volatile BYTE *)g_bad_page = 1;   /* AV inside CommitChanges under EngineHold + EngineFree */
    }
}
static void WINAPI fxp_get(void *p, void *buf, UINT32 sz) { (void)p; if (buf && sz) memset(buf, 0, sz); }

static FakeXapoVtbl g_fx_vtbl = {
    fx_qi, fx_addref, fx_release, fx_get_reg, fx_in_ok, fx_out_ok,
    fx_init, fx_reset, fx_lock, fx_unlock, fx_process, fx_calc_in, fx_calc_out
};
static FakeXapoParamsVtbl g_fxp_vtbl = { fxp_qi, fxp_addref, fxp_release, fxp_set, fxp_get };

static volatile LONG g_xa2_hammer_ready;
static DWORD WINAPI xa2_hammer_thread(void *arg)
{
    IXAudio2 *xa = (IXAudio2 *)arg;
    InterlockedExchange(&g_xa2_hammer_ready, 1);
    for (;;) {
        XAUDIO2_PERFORMANCE_DATA pd;
        IXAudio2_GetPerformanceData(xa, &pd);
    }
    return 0;
}

static DWORD WINAPI xa2_probe_thread(void *arg)
{
    IXAudio2 *xa = (IXAudio2 *)arg;
    XAUDIO2_PERFORMANCE_DATA pd;
    memset(&pd, 0, sizeof(pd));
    IXAudio2_GetPerformanceData(xa, &pd);
    return 0;
}

static void test_xaudio2_guard(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "xaudio2: LoadLibraryA(xaudio2_9.dll) failed");
    if (!mod) return;
    typedef HRESULT (WINAPI *fn_xa2_create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    fn_xa2_create pCreate = (fn_xa2_create)(void *)GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "xaudio2: GetProcAddress(XAudio2Create) failed");
    if (!pCreate) return;

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa != NULL, "xaudio2: XAudio2Create hr=%08lx", (unsigned long)hr);
    if (hr != S_OK || !xa) return;

    IXAudio2MasteringVoice *mv = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && mv != NULL, "xaudio2: CreateMasteringVoice hr=%08lx", (unsigned long)hr);
    if (hr != S_OK || !mv) { IXAudio2_Release(xa); return; }

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    FakeXapo fx = { &g_fx_vtbl, &g_fxp_vtbl, 1, 0 };
    XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)&fx, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN chain = { 1, &ed };

    IXAudio2SourceVoice *sv = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, NULL, &chain);
    CHECK(hr == S_OK && sv != NULL, "xaudio2: CreateSourceVoice hr=%08lx", (unsigned long)hr);
    if (hr == S_OK && sv) {
        /* Deferred SetEffectParameters + CommitChanges: exercises EngineHold + EngineFree
         * clearing TT_UNWIND_REGION / obj before guest SetParameters faults and unwinds. */
        DWORD param = 42;
        hr = IXAudio2SourceVoice_SetEffectParameters(sv, 0, &param, sizeof(param), 1);
        CHECK(hr == S_OK, "xaudio2: SetEffectParameters hr=%08lx", (unsigned long)hr);
        fx.fault_on_set = 1;
        DWORD code = CATCH_FAULT(IXAudio2_CommitChanges(xa, 1));
        CHECK(code == EXCEPTION_ACCESS_VIOLATION, "xaudio2: CommitChanges under EngineHold/EngineFree expected AV, got %08lx", (unsigned long)code);
        check_clean_region("xaudio2-commit");
        check_other_thread("xaudio2-after-commit", xa2_probe_thread, xa);

        /* TerminateThread on workers hammering EngineHold (GetPerformanceData):
         * verifies EngineHold unwinds EngineLock + tt_nosuspend via tt_unwind_locks_end. */
        for (int i = 0; i < 4; i++) {
            g_xa2_hammer_ready = 0;
            HANDLE w = CreateThread(NULL, 0, xa2_hammer_thread, xa, 0, NULL);
            CHECK(w != NULL, "xaudio2: CreateThread hammer failed");
            if (!w) break;
            while (!InterlockedCompareExchange(&g_xa2_hammer_ready, 0, 0)) Sleep(1);
            Sleep(10);
            TerminateThread(w, 0);
            WaitForSingleObject(w, 3000);
            CloseHandle(w);
        }
        check_clean_region("xaudio2-terminate");
        check_other_thread("xaudio2-after-terminate", xa2_probe_thread, xa);
        IXAudio2SourceVoice_DestroyVoice(sv);
    }

    IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
}

/* ============================================================================
 * 3. MSXML: NodeDocLock & MiscLock
 * ============================================================================ */
static DWORD WINAPI msxml_probe_thread(void *arg)
{
    IXMLDOMNode *node = (IXMLDOMNode *)arg;
    BSTR name = NULL;
    HRESULT hr = IXMLDOMNode_get_nodeName(node, &name);
    if (name) SysFreeString(name);
    return hr == S_OK ? 0 : 1;
}

static void test_msxml_guards(void)
{
    IXMLDOMDocument *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "msxml: CoCreateInstance(FreeThreadedDOMDocument60) hr=%08lx", (unsigned long)hr);
    if (hr != S_OK || !doc) return;

    BSTR xml = SysAllocString(L"<root>hello</root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    hr = IXMLDOMDocument_loadXML(doc, xml, &ok);
    SysFreeString(xml);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "msxml: loadXML hr=%08lx ok=%d", (unsigned long)hr, (int)ok);

    IXMLDOMElement *root = NULL;
    hr = IXMLDOMDocument_get_documentElement(doc, &root);
    CHECK(hr == S_OK && root != NULL, "msxml: get_documentElement hr=%08lx", (unsigned long)hr);
    if (hr == S_OK && root) {
        IXMLDOMNode *txt = NULL;
        hr = IXMLDOMElement_get_firstChild(root, &txt);
        CHECK(hr == S_OK && txt != NULL, "msxml: get_firstChild hr=%08lx", (unsigned long)hr);
        if (hr == S_OK && txt) {
            /* NodeDocLock: direct write to VARIANT* under LOCK */
            DWORD code1 = CATCH_FAULT(IXMLDOMNode_get_nodeValue(txt, (VARIANT *)g_bad_page));
            CHECK(code1 == EXCEPTION_ACCESS_VIOLATION, "msxml: get_nodeValue under NodeDocLock expected AV, got %08lx", (unsigned long)code1);
            check_clean_region("msxml-nodeValue");

            DWORD code2 = CATCH_FAULT(IXMLDOMNode_get_dataType(txt, (VARIANT *)g_bad_page));
            CHECK(code2 == EXCEPTION_ACCESS_VIOLATION, "msxml: get_dataType under NodeDocLock expected AV, got %08lx", (unsigned long)code2);
            check_clean_region("msxml-dataType");

            check_other_thread("msxml-node", msxml_probe_thread, txt);
            IXMLDOMNode_Release(txt);
        }
        IXMLDOMElement_Release(root);
    }

    /* MiscLock: XMLSchemaCache60 */
    IXMLDOMSchemaCollection *sc = NULL;
    hr = CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IXMLDOMSchemaCollection, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "msxml: CoCreateInstance(XMLSchemaCache60) hr=%08lx", (unsigned long)hr);
    if (hr == S_OK && sc) {
        LONG len = -1;
        CHECK(IXMLDOMSchemaCollection_get_length(sc, &len) == S_OK && len == 0, "msxml: SchemaCache get_length");
        check_clean_region("msxml-schema");
        IXMLDOMSchemaCollection_Release(sc);
    }

    IXMLDOMDocument_Release(doc);
}

/* ============================================================================
 * 4. GDI shared reader lock (gdi_shared_guard_ms)
 * ============================================================================ */
static DWORD WINAPI gdi_excl_probe_thread(void *arg)
{
    (void)arg;
    /* Exclusive gdi_lock() waits for all shared reader stripes to drain. */
    HDC d = CreateCompatibleDC(NULL);
    HBITMAP b = CreateBitmap(8, 8, 1, 32, NULL);
    if (!d || !b) return 1;
    SelectObject(d, b);
    BOOL ok = PatBlt(d, 0, 0, 8, 8, WHITENESS) && GetPixel(d, 1, 1) == 0xFFFFFF;
    DeleteDC(d);
    DeleteObject(b);
    return ok ? 0 : 1;
}

static void test_gdi_shared_guard(const char *cut_file)
{
    if (!cut_file || !cut_file[0]) {
        CHECK(0, "gdi: missing cut_file argument");
        return;
    }
    char map_sig[MAX_PATH], cut_sig[MAX_PATH];
    snprintf(map_sig, sizeof(map_sig), "%s.mapped", cut_file);
    snprintf(cut_sig, sizeof(cut_sig), "%s.cut", cut_file);

    HANDLE f = CreateFileA(cut_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "gdi: CreateFileA(%s) failed err=%lu", cut_file, (unsigned long)GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;

    static char zeros[64 * 256 * 4];
    DWORD nw = 0;
    CHECK(WriteFile(f, zeros, sizeof(zeros), &nw, NULL) && nw == sizeof(zeros), "gdi: WriteFile failed");

    HANDLE map = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);
    CHECK(map != NULL, "gdi: CreateFileMappingA failed");

    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -256;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HDC src_dc = CreateCompatibleDC(NULL);
    HBITMAP src_bm = CreateDIBSection(src_dc, &bi, DIB_RGB_COLORS, &bits, map, 0);
    CHECK(src_dc && src_bm && bits && SelectObject(src_dc, src_bm), "gdi: CreateDIBSection failed");

    HDC dst_dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi_dst = bi;
    bi_dst.bmiHeader.biHeight = -64;
    void *dbits = NULL;
    HBITMAP dst_bm = CreateDIBSection(dst_dc, &bi_dst, DIB_RGB_COLORS, &dbits, NULL, 0);
    CHECK(dst_dc && dst_bm && dbits && SelectObject(dst_dc, dst_bm), "gdi: dst DIB failed");

    /* Signal host helper to truncate the file to 4096 bytes so BitBlt at y=100 faults with SIGBUS
     * inside bitblt_fast_32bpp (gdi_shared_guard_ms, no fast_mu). */
    CloseHandle(CreateFileA(map_sig, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    int cut_ok = 0;
    for (int i = 0; i < 400; i++) {
        if (GetFileAttributesA(cut_sig) != INVALID_FILE_ATTRIBUTES) { cut_ok = 1; break; }
        Sleep(10);
    }
    CHECK(cut_ok, "gdi: host helper did not truncate backing file");

    if (cut_ok) {
        DWORD code = CATCH_FAULT(BitBlt(dst_dc, 0, 0, 64, 64, src_dc, 0, 100, SRCCOPY));
        CHECK(code == EXCEPTION_IN_PAGE_ERROR, "gdi: BitBlt under gdi_shared_guard_ms expected IN_PAGE_ERROR, got %08lx", (unsigned long)code);
    }

    check_clean_region("gdi-shared");
    check_other_thread("gdi-shared-excl", gdi_excl_probe_thread, NULL);

    DeleteDC(dst_dc);
    DeleteObject(dst_bm);
    DeleteDC(src_dc);
    DeleteObject(src_bm);
    CloseHandle(map);
    CloseHandle(f);
}

/* ============================================================================
 * 5. MSVCRT stdio: FilesLock & FLock unwind + TerminateThread safety
 * ============================================================================ */
static volatile LONG g_stdio_ready;
static char g_stdio_path[MAX_PATH];

static DWORD WINAPI stdio_hammer(void *arg)
{
    (void)arg;
    InterlockedExchange(&g_stdio_ready, 1);
    for (;;) {
        FILE *fp = fopen(g_stdio_path, "rb");
        if (fp) fclose(fp);
        _setmaxstdio(_getmaxstdio());
    }
    return 0;
}

static DWORD WINAPI stdio_probe_thread(void *arg)
{
    (void)arg;
    FILE *fp = fopen(g_stdio_path, "rb");
    if (!fp) return 1;
    fclose(fp);
    return _setmaxstdio(_getmaxstdio()) > 0 ? 0 : 1;
}

static void test_msvcrt_stdio_guard(void)
{
    char dir[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    snprintf(g_stdio_path, sizeof(g_stdio_path), "%stt_sib_uw_stdio_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());

    FILE *fp = fopen(g_stdio_path, "wb");
    CHECK(fp != NULL, "msvcrt: fopen failed");
    if (fp) {
        CHECK(setvbuf(fp, (char *)g_bad_page, _IOFBF, 4096) == 0, "msvcrt: setvbuf failed");
        DWORD code = CATCH_FAULT(fputc('X', fp));
        CHECK(code == EXCEPTION_ACCESS_VIOLATION, "msvcrt: fputc with bad setvbuf expected AV, got %08lx", (unsigned long)code);
        check_clean_region("msvcrt-fputc");
        /* Replace bad buffer before closing so fclose succeeds cleanly */
        setvbuf(fp, NULL, _IONBF, 0);
        fclose(fp);
    }

    /* TerminateThread while workers hammer fopen/_setmaxstdio (FilesLock): verifies FilesLock
     * unwinds both files_mutex and tt_nosuspend via tt_mutex_unlock_unwind. */
    for (int i = 0; i < 6; i++) {
        g_stdio_ready = 0;
        HANDLE w = CreateThread(NULL, 0, stdio_hammer, NULL, 0, NULL);
        CHECK(w != NULL, "msvcrt: CreateThread failed");
        if (!w) break;
        while (!InterlockedCompareExchange(&g_stdio_ready, 0, 0)) Sleep(1);
        Sleep(15);
        TerminateThread(w, 0);
        WaitForSingleObject(w, 3000);
        CloseHandle(w);
    }

    check_clean_region("msvcrt-fileslock");
    check_other_thread("msvcrt-fileslock", stdio_probe_thread, NULL);
    DeleteFileA(g_stdio_path);
}

int main(int argc, char **argv)
{
    g_main_tid = GetCurrentThreadId();
    g_region_test = (fn_region_test)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    g_bad_page = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_bad_page != NULL, "VirtualAlloc(PAGE_NOACCESS) failed");
    if (!g_bad_page) return 1;

    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%08lx", (unsigned long)hr);

    test_ddraw_guard();
    test_xaudio2_guard();
    test_msxml_guards();
    test_gdi_shared_guard(argc > 1 ? argv[1] : NULL);
    test_msvcrt_stdio_guard();

    CoUninitialize();
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_bad_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_SIB_UNWIND_REGIONS_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_UNWIND_REGIONS_1440 OK\n");
    return 0;
}
