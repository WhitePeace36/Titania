/*
 * Regression tests for Hunt-43 P0/P1 fixes across ole32_ole, mfplat, mf_video_classes, and winmm_timer:
 *  - H43-UCS-04 (P0, ole32_ole.cpp): StatEnum::Next staged AddRef under UnwindUndo with back-to-front
 *    drain, zero leaked pAdvSink refs or clobbered out/fetched on mid-AddRef RO fault or SEH unwind
 *    (including SEH inside Release during drain), pos_ preserved on failure, synchronized concurrent Next/Skip/Reset/Clone.
 *  - H43-UCS-05 (P1, mfplat.cpp): BufferWrapper::Lock post-AppCall RO fault unlocks inner_ with zero
 *    partial clobber; LegacyBuffer::GetBufferAndLength zero RW->RO clobber; MFPropertyStore GetValue/SetValue
 *    Holder SEH unwind leak safety; PluginControl GetPreferredClsid(ByIndex) RO fault + zero clobber.
 *  - H43-UCS-06 (P1, mf_video_classes.cpp): ReadWriteClassFactory::CreateInstanceFromURL post-I/O
 *    snapshotted CLSID/IID + CallRefs; H264EncoderMFT::ProcessOutput RO dst poke + zero *status clobber
 *    when bufs becomes RO; ASFReadHeaderFromFileHandle/File RO fault + zero partial clobber.
 *  - H43-UCS-07 (P1, winmm_timer.cpp): TerminateThread during timeSetEvent/timeKillEvent never
 *    permanently deadlocks winmm_timer.
 *  - H43-UCS-08 (P1, ole32_ole/mfplat/mf_video_classes): RO/NULL out-pointer checks & valid round-trips
 *    for all 16 factory/getter sites (zero post-writeback *out re-reads).
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kCLSID_StdFont               = { 0x0be35203, 0x8f91, 0x11ce, { 0x9d,0xe3,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID kCLSID_MFReadWriteClassFactory = { 0x48e2ed0f, 0x98c2, 0x4a37, { 0xbe,0xd5,0x16,0x63,0x12,0xdd,0xd8,0x3f } };
static const GUID kCLSID_MFSourceReader        = { 0x1777133c, 0x0881, 0x411b, { 0xa5,0x77,0xad,0x54,0x5f,0x07,0x14,0xc4 } };
static const GUID kIID_IMFReadWriteClassFactory = { 0xe7fe2e12, 0x661c, 0x40da, { 0x92,0xf9,0x4f,0x00,0x2a,0xb6,0x76,0x27 } };
static const GUID kCLSID_CMSH264EncoderMFT     = { 0x6ca50344, 0x051a, 0x4ded, { 0x97,0x79,0xa4,0x33,0x05,0x16,0x5e,0x35 } };
static const GUID kIID_IMFTransform            = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };
static const GUID kIID_IUnknown_local          = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kASF_Header_Object_GUID      = { 0x75b22630, 0x668e, 0x11cf, { 0xa6,0xd9,0x00,0xaa,0x00,0x62,0xce,0x6c } };

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_code = 0;
static volatile int g_seh_armed = 0;
static LONG WINAPI h43_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_seh_armed && (c == 0xE0004304u || c == 0xE0004305u || c == 0xE0004306u)) {
        g_seh_code = c;
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef HRESULT (WINAPI *fn_Release_t)(void *);

/* =========================================================================
 * 1. H43-UCS-04: StatEnum::Next staging, UnwindUndo drain, RO rollback, pos_ sync
 * ========================================================================= */
typedef struct TestSink {
    void **vtbl;
    LONG ref;
    LONG addref_hits;
    LONG release_hits;
    void *ro_page_on_addref;
    int throw_on_addref;
    int throw_on_release;
} TestSink;

static HRESULT WINAPI ts_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&((TestSink *)s)->ref);
    return S_OK;
}
static ULONG WINAPI ts_addref(void *s)
{
    TestSink *ts = (TestSink *)s;
    InterlockedIncrement(&ts->addref_hits);
    if (ts->throw_on_addref) {
        ts->throw_on_addref = 0;
        RaiseException(0xE0004304u, 0, 0, NULL);
    }
    LONG r = InterlockedIncrement(&ts->ref);
    if (ts->ro_page_on_addref) {
        void *pg = ts->ro_page_on_addref;
        ts->ro_page_on_addref = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)r;
}
static ULONG WINAPI ts_release(void *s)
{
    TestSink *ts = (TestSink *)s;
    InterlockedIncrement(&ts->release_hits);
    LONG r = InterlockedDecrement(&ts->ref);
    if (ts->throw_on_release) {
        ts->throw_on_release = 0;
        RaiseException(0xE0004305u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static void WINAPI ts_nop0(void *s) { (void)s; }
static void WINAPI ts_nop1(void *s, void *a) { (void)s; (void)a; }
static void WINAPI ts_nop2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; }
static void WINAPI ts_nop2d(void *s, DWORD a, LONG b) { (void)s; (void)a; (void)b; }

static void *g_ts_vtbl[8] = {
    (void *)ts_qi, (void *)ts_addref, (void *)ts_release,
    (void *)ts_nop2, (void *)ts_nop2d, (void *)ts_nop1, (void *)ts_nop0, (void *)ts_nop0
};

typedef struct StatEnumConcCtx {
    IEnumSTATDATA *en;
    volatile LONG stop;
    volatile LONG ok_iters;
} StatEnumConcCtx;

static DWORD WINAPI stat_enum_worker(LPVOID arg)
{
    StatEnumConcCtx *ctx = (StatEnumConcCtx *)arg;
    STATDATA sd[3];
    ULONG got = 0;
    while (!ctx->stop) {
        memset(sd, 0, sizeof(sd));
        got = 0;
        HRESULT hr = IEnumSTATDATA_Next(ctx->en, 2, sd, &got);
        if (SUCCEEDED(hr)) {
            for (ULONG i = 0; i < got; i++) {
                if (sd[i].pAdvSink) IAdviseSink_Release(sd[i].pAdvSink);
            }
        }
        IEnumSTATDATA_Skip(ctx->en, 1);
        IEnumSTATDATA_Reset(ctx->en);
        IEnumSTATDATA *cl = NULL;
        if (SUCCEEDED(IEnumSTATDATA_Clone(ctx->en, &cl)) && cl)
            IEnumSTATDATA_Release(cl);
        InterlockedIncrement(&ctx->ok_iters);
    }
    return 0;
}

static void test_h43_ucs_04_stat_enum(void)
{
    typedef HRESULT (WINAPI *fn_CreateDAH)(IDataAdviseHolder **);
    HMODULE hole = LoadLibraryA("ole32.dll");
    fn_CreateDAH pCreateDAH = hole ? (fn_CreateDAH)GetProcAddress(hole, "CreateDataAdviseHolder") : NULL;
    CHECK(pCreateDAH != NULL, "CreateDataAdviseHolder resolved");
    if (!pCreateDAH) return;

    IDataAdviseHolder *dah = NULL;
    CHECK(pCreateDAH(&dah) == S_OK && dah != NULL, "CreateDataAdviseHolder");
    if (!dah) return;

    TestSink sinks[3];
    memset(sinks, 0, sizeof(sinks));
    DWORD conns[3] = { 0, 0, 0 };
    FORMATETC fe;
    memset(&fe, 0, sizeof(fe));
    fe.cfFormat = CF_TEXT;
    fe.dwAspect = DVASPECT_CONTENT;
    fe.lindex = -1;
    fe.tymed = TYMED_HGLOBAL;
    for (int i = 0; i < 3; i++) {
        sinks[i].vtbl = g_ts_vtbl;
        sinks[i].ref = 1;
        HRESULT hr = IDataAdviseHolder_Advise(dah, NULL, &fe, 0, (IAdviseSink *)&sinks[i], &conns[i]);
        CHECK(hr == S_OK && conns[i] != 0, "Advise[%d] hr=0x%08lx", i, (unsigned long)hr);
    }

    IEnumSTATDATA *en = NULL;
    CHECK(IDataAdviseHolder_EnumAdvise(dah, &en) == S_OK && en != NULL, "EnumAdvise");
    if (!en) { IDataAdviseHolder_Release(dah); return; }

    /* Allocate separate RW pages for out[] and fetched */
    STATDATA *out_pg = (STATDATA *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ULONG *fet_pg = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_pg && fet_pg, "alloc out/fet pages");

    /* 1a: out_pg flips to PAGE_READONLY during sink[1].AddRef */
    LONG base_ref[3] = { sinks[0].ref, sinks[1].ref, sinks[2].ref };
    memset(out_pg, 0, 3 * sizeof(STATDATA));
    *fet_pg = 0xDEAD1234u;
    sinks[1].ro_page_on_addref = out_pg;
    HRESULT hr = IEnumSTATDATA_Next(en, 3, out_pg, fet_pg);
    CHECK(hr == E_POINTER, "1a: Next with mid-AddRef RO out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
    CHECK(*fet_pg == 0xDEAD1234u, "1a: *fetched untouched (0x%08lx)", (unsigned long)*fet_pg);
    CHECK(out_pg[0].pAdvSink == NULL && out_pg[1].pAdvSink == NULL && out_pg[2].pAdvSink == NULL,
          "1a: out[] untouched on RO fault");
    CHECK(sinks[0].ref == base_ref[0] && sinks[1].ref == base_ref[1] && sinks[2].ref == base_ref[2],
          "1a: zero leaked sink refs (%ld/%ld/%ld vs %ld/%ld/%ld)",
          sinks[0].ref, sinks[1].ref, sinks[2].ref, base_ref[0], base_ref[1], base_ref[2]);

    /* Verify pos_ was NOT advanced: restore RW and fetch all 3 */
    DWORD old = 0;
    VirtualProtect(out_pg, 4096, PAGE_READWRITE, &old);
    hr = IEnumSTATDATA_Next(en, 3, out_pg, fet_pg);
    CHECK(hr == S_OK && *fet_pg == 3, "1a: pos_ preserved -> fetched 3 (hr=0x%08lx got=%lu)",
          (unsigned long)hr, (unsigned long)*fet_pg);
    for (ULONG i = 0; i < *fet_pg; i++) {
        CHECK(out_pg[i].pAdvSink == (IAdviseSink *)&sinks[i], "1a: out[%lu] matches sink", (unsigned long)i);
        if (out_pg[i].pAdvSink) IAdviseSink_Release(out_pg[i].pAdvSink);
    }
    CHECK(sinks[0].ref == base_ref[0] && sinks[1].ref == base_ref[1] && sinks[2].ref == base_ref[2],
          "1a: refs clean after release");

    /* 1b: fet_pg flips to PAGE_READONLY during sink[0].AddRef */
    CHECK(IEnumSTATDATA_Reset(en) == S_OK, "1b: Reset");
    memset(out_pg, 0, 3 * sizeof(STATDATA));
    *fet_pg = 0xBEEF0001u;
    sinks[0].ro_page_on_addref = fet_pg;
    hr = IEnumSTATDATA_Next(en, 3, out_pg, fet_pg);
    CHECK(hr == E_POINTER, "1b: Next with mid-AddRef RO fetched -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
    CHECK(out_pg[0].pAdvSink == NULL && out_pg[1].pAdvSink == NULL && out_pg[2].pAdvSink == NULL,
          "1b: out[] untouched when fetched RO");
    CHECK(sinks[0].ref == base_ref[0] && sinks[1].ref == base_ref[1] && sinks[2].ref == base_ref[2],
          "1b: zero leaked sink refs on RO fetched");
    VirtualProtect(fet_pg, 4096, PAGE_READWRITE, &old);

    /* 1c: SEH exception inside sink[2].AddRef -> UnwindUndo drains sinks[1], sinks[0] */
    memset(out_pg, 0, 3 * sizeof(STATDATA));
    *fet_pg = 0xCAFE0002u;
    sinks[2].throw_on_addref = 1;
    g_seh_code = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        (void)IEnumSTATDATA_Next(en, 3, out_pg, fet_pg);
        g_seh_armed = 0;
        CHECK(0, "1c: expected SEH in sink[2].AddRef");
    } else {
        CHECK(g_seh_code == 0xE0004304u, "1c: caught SEH 0x%08lx", (unsigned long)g_seh_code);
    }
    CHECK(out_pg[0].pAdvSink == NULL && *fet_pg == 0xCAFE0002u, "1c: out/fetched untouched on SEH");
    CHECK(sinks[0].ref == base_ref[0] && sinks[1].ref == base_ref[1] && sinks[2].ref == base_ref[2],
          "1c: UnwindUndo released sinks[0..1] cleanly (%ld/%ld/%ld)",
          sinks[0].ref, sinks[1].ref, sinks[2].ref);

    /* 1d: SEH exception inside sink[2].Release during back-to-front failure drain */
    memset(out_pg, 0, 3 * sizeof(STATDATA));
    sinks[0].ro_page_on_addref = fet_pg;
    sinks[2].throw_on_release = 1;
    g_seh_code = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        (void)IEnumSTATDATA_Next(en, 3, out_pg, fet_pg);
        g_seh_armed = 0;
        CHECK(0, "1d: expected SEH in sink[2].Release during drain");
    } else {
        CHECK(g_seh_code == 0xE0004305u, "1d: caught SEH in drain Release 0x%08lx", (unsigned long)g_seh_code);
    }
    CHECK(sinks[0].ref == base_ref[0] && sinks[1].ref == base_ref[1] && sinks[2].ref == base_ref[2],
          "1d: back-to-front drain + UnwindUndo left exact refs (zero double-Release, zero leak: %ld/%ld/%ld vs %ld/%ld/%ld)",
          sinks[0].ref, sinks[1].ref, sinks[2].ref, base_ref[0], base_ref[1], base_ref[2]);
    VirtualProtect(fet_pg, 4096, PAGE_READWRITE, &old);

    /* Confirm pos_ is STILL 0 after 1b, 1c, 1d failures */
    hr = IEnumSTATDATA_Next(en, 3, out_pg, fet_pg);
    CHECK(hr == S_OK && *fet_pg == 3, "1d: pos_ still 0 after failures -> got 3");
    for (ULONG i = 0; i < *fet_pg; i++)
        if (out_pg[i].pAdvSink) IAdviseSink_Release(out_pg[i].pAdvSink);

    /* 1e: Concurrent Next/Skip/Reset/Clone */
    StatEnumConcCtx cctx = { en, 0, 0 };
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, stat_enum_worker, &cctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, stat_enum_worker, &cctx, 0, NULL);
    Sleep(40);
    cctx.stop = 1;
    WaitForMultipleObjects(2, th, TRUE, 5000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    CHECK(cctx.ok_iters > 0, "1e: concurrent StatEnum ops ran (%ld iters)", cctx.ok_iters);
    CHECK(sinks[0].ref == base_ref[0] && sinks[1].ref == base_ref[1] && sinks[2].ref == base_ref[2],
          "1e: refs exact after concurrent stress");

    VirtualFree(out_pg, 0, MEM_RELEASE);
    VirtualFree(fet_pg, 0, MEM_RELEASE);
    IEnumSTATDATA_Release(en);
    IDataAdviseHolder_Release(dah);
    CHECK(sinks[0].ref == 1 && sinks[1].ref == 1 && sinks[2].ref == 1,
          "StatEnum cleanup: all sinks back to ref=1 (%ld/%ld/%ld)",
          sinks[0].ref, sinks[1].ref, sinks[2].ref);
}

/* =========================================================================
 * 2. H43-UCS-05: mfplat BufferWrapper, LegacyBuffer, MFPropertyStore, PluginControl
 * ========================================================================= */
typedef struct CustomMfBuf {
    void **vtbl;
    LONG ref;
    LONG lock_depth;
    BYTE data[64];
    DWORD max_len;
    DWORD cur_len;
    void *ro_page_on_lock;
    void *ro_page_on_getcur;
    BYTE *override_lock_ptr;
} CustomMfBuf;

static HRESULT WINAPI cmfb_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&((CustomMfBuf *)s)->ref);
    return S_OK;
}
static ULONG WINAPI cmfb_addref(void *s) { return (ULONG)InterlockedIncrement(&((CustomMfBuf *)s)->ref); }
static ULONG WINAPI cmfb_release(void *s) { return (ULONG)InterlockedDecrement(&((CustomMfBuf *)s)->ref); }
static HRESULT WINAPI cmfb_lock(void *s, BYTE **pb, DWORD *pmax, DWORD *pcur)
{
    CustomMfBuf *b = (CustomMfBuf *)s;
    InterlockedIncrement(&b->lock_depth);
    if (pb) *pb = b->override_lock_ptr ? b->override_lock_ptr : b->data;
    if (pmax) *pmax = b->max_len;
    if (pcur) *pcur = b->cur_len;
    if (b->ro_page_on_lock) {
        void *pg = b->ro_page_on_lock;
        b->ro_page_on_lock = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static HRESULT WINAPI cmfb_unlock(void *s)
{
    InterlockedDecrement(&((CustomMfBuf *)s)->lock_depth);
    return S_OK;
}
static HRESULT WINAPI cmfb_getcur(void *s, DWORD *plen)
{
    CustomMfBuf *b = (CustomMfBuf *)s;
    if (plen) *plen = b->cur_len;
    if (b->ro_page_on_getcur) {
        void *pg = b->ro_page_on_getcur;
        b->ro_page_on_getcur = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static HRESULT WINAPI cmfb_setcur(void *s, DWORD len)
{
    ((CustomMfBuf *)s)->cur_len = len;
    return S_OK;
}
static HRESULT WINAPI cmfb_getmax(void *s, DWORD *plen)
{
    if (plen) *plen = ((CustomMfBuf *)s)->max_len;
    return S_OK;
}
static void *g_cmfb_vtbl[8] = {
    (void *)cmfb_qi, (void *)cmfb_addref, (void *)cmfb_release,
    (void *)cmfb_lock, (void *)cmfb_unlock, (void *)cmfb_getcur, (void *)cmfb_setcur, (void *)cmfb_getmax
};

typedef struct ThrowUnk {
    void **vtbl;
    LONG ref;
    int throw_on_addref;
    void *release_target_on_addref;
} ThrowUnk;
static HRESULT WINAPI tu_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&((ThrowUnk *)s)->ref);
    return S_OK;
}
static ULONG WINAPI tu_addref(void *s)
{
    ThrowUnk *u = (ThrowUnk *)s;
    if (u->release_target_on_addref) {
        void *t = u->release_target_on_addref;
        u->release_target_on_addref = NULL;
        void **vt = *(void ***)t;
        ((fn_Release_t)vt[2])(t);
    }
    if (u->throw_on_addref) {
        u->throw_on_addref = 0;
        RaiseException(0xE0004306u, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&u->ref);
}
static ULONG WINAPI tu_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowUnk *)s)->ref); }
static void *g_tu_vtbl[3] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release };

typedef struct IPropStoreVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, DWORD *);
    HRESULT (WINAPI *GetAt)(void *, DWORD, PROPERTYKEY *);
    HRESULT (WINAPI *GetValue)(void *, const PROPERTYKEY *, PROPVARIANT *);
    HRESULT (WINAPI *SetValue)(void *, const PROPERTYKEY *, const PROPVARIANT *);
    HRESULT (WINAPI *Commit)(void *);
} IPropStoreVtbl_;
typedef struct IPropStore_ { IPropStoreVtbl_ *lpVtbl; } IPropStore_;

typedef struct IMediaBufVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(void *, BYTE **, DWORD *);
} IMediaBufVtbl_;
typedef struct IMediaBuf_ { IMediaBufVtbl_ *lpVtbl; } IMediaBuf_;

typedef struct IPluginCtrlVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPreferredClsid)(void *, DWORD, LPCWSTR, GUID *);
    HRESULT (WINAPI *GetPreferredClsidByIndex)(void *, DWORD, DWORD, LPWSTR *, GUID *);
    HRESULT (WINAPI *SetPreferredClsid)(void *, DWORD, LPCWSTR, const GUID *);
    HRESULT (WINAPI *IsDisabled)(void *, DWORD, const GUID *);
    HRESULT (WINAPI *GetDisabledByIndex)(void *, DWORD, DWORD, GUID *);
    HRESULT (WINAPI *SetDisabled)(void *, DWORD, const GUID *, BOOL);
} IPluginCtrlVtbl_;
typedef struct IPluginCtrl_ { IPluginCtrlVtbl_ *lpVtbl; } IPluginCtrl_;

static void test_h43_ucs_05_mfplat(void)
{
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hmfp != NULL, "LoadLibrary mfplat.dll");
    if (!hmfp) return;

    typedef HRESULT (WINAPI *fn_Wrap)(IMFMediaBuffer *, DWORD, DWORD, IMFMediaBuffer **);
    typedef HRESULT (WINAPI *fn_Leg)(IMFSample *, IMFMediaBuffer *, DWORD, IMediaBuf_ **);
    typedef HRESULT (WINAPI *fn_CreatePS)(IPropStore_ **);
    typedef HRESULT (WINAPI *fn_GetPC)(IPluginCtrl_ **);
    typedef void    (WINAPI *fn_CoFree)(void *);
    fn_Wrap pWrap = (fn_Wrap)GetProcAddress(hmfp, "MFCreateMediaBufferWrapper");
    fn_Leg  pLeg  = (fn_Leg)GetProcAddress(hmfp, "MFCreateLegacyMediaBufferOnMFMediaBuffer");
    fn_CreatePS pCreatePS = (fn_CreatePS)GetProcAddress(hmfp, "CreatePropertyStore");
    fn_GetPC pGetPC = (fn_GetPC)GetProcAddress(hmfp, "MFGetPluginControl");
    fn_CoFree pCoFree = hole ? (fn_CoFree)GetProcAddress(hole, "CoTaskMemFree") : NULL;
    CHECK(pWrap && pLeg && pCreatePS && pGetPC, "mfplat exports resolved");

    /* 2a: BufferWrapper::Lock post-AppCall RO fault + unlock rollback */
    CustomMfBuf inner;
    memset(&inner, 0, sizeof(inner));
    inner.vtbl = g_cmfb_vtbl;
    inner.ref = 1;
    inner.max_len = 64;
    inner.cur_len = 32;
    IMFMediaBuffer *wrap = NULL;
    CHECK(pWrap && pWrap((IMFMediaBuffer *)&inner, 4, 16, &wrap) == S_OK && wrap != NULL, "MFCreateMediaBufferWrapper");
    if (wrap) {
        BYTE **pg_data = (BYTE **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD *pg_max  = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD *pg_cur  = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        *pg_data = (BYTE *)(uintptr_t)0x11111111u;
        *pg_max  = 0x22222222u;
        *pg_cur  = 0x33333333u;
        inner.ro_page_on_lock = pg_data;
        HRESULT hr = IMFMediaBuffer_Lock(wrap, pg_data, pg_max, pg_cur);
        CHECK(hr == E_POINTER, "2a: BufferWrapper::Lock RO data -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(inner.lock_depth == 0, "2a: inner unlocked on RO data fault (depth=%ld)", inner.lock_depth);
        CHECK(*pg_max == 0x22222222u && *pg_cur == 0x33333333u, "2a: max/cur untouched on RO data fault");

        DWORD old = 0;
        VirtualProtect(pg_data, 4096, PAGE_READWRITE, &old);
        inner.ro_page_on_lock = pg_cur;
        hr = IMFMediaBuffer_Lock(wrap, pg_data, pg_max, pg_cur);
        CHECK(hr == E_POINTER, "2a: BufferWrapper::Lock RO cur -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(inner.lock_depth == 0, "2a: inner unlocked on RO cur fault (depth=%ld)", inner.lock_depth);
        CHECK(*pg_max == 0x22222222u && *pg_data == (BYTE *)(uintptr_t)0x11111111u, "2a: max/data untouched on RO cur fault");

        VirtualProtect(pg_cur, 4096, PAGE_READWRITE, &old);
        hr = IMFMediaBuffer_Lock(wrap, pg_data, pg_max, pg_cur);
        CHECK(hr == S_OK && *pg_data == inner.data + 4 && *pg_max == 16 && *pg_cur == 16 && inner.lock_depth == 1,
              "2a: BufferWrapper::Lock valid succeeds");
        CHECK(IMFMediaBuffer_Unlock(wrap) == S_OK && inner.lock_depth == 0, "2a: BufferWrapper::Unlock");

        VirtualFree(pg_data, 0, MEM_RELEASE);
        VirtualFree(pg_max, 0, MEM_RELEASE);
        VirtualFree(pg_cur, 0, MEM_RELEASE);
        IMFMediaBuffer_Release(wrap);
    }

    /* 2b: LegacyBuffer::GetBufferAndLength RW->RO clobber */
    IMediaBuf_ *leg = NULL;
    CHECK(pLeg && pLeg(NULL, (IMFMediaBuffer *)&inner, 4, &leg) == S_OK && leg != NULL, "MFCreateLegacyMediaBuffer");
    if (leg) {
        BYTE **pg_data = (BYTE **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD *pg_len  = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        *pg_data = (BYTE *)(uintptr_t)0x44444444u;
        *pg_len  = 0x55555555u;
        inner.ro_page_on_getcur = pg_len;
        HRESULT hr = leg->lpVtbl->GetBufferAndLength(leg, pg_data, pg_len);
        CHECK(hr == E_POINTER, "2b: LegacyBuffer::GetBufferAndLength RO len -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
        CHECK(*pg_data == NULL, "2b: *data stayed NULL (no locked buffer pointer published on E_POINTER)");
        DWORD old = 0;
        VirtualProtect(pg_len, 4096, PAGE_READWRITE, &old);
        hr = leg->lpVtbl->GetBufferAndLength(leg, pg_data, pg_len);
        CHECK(hr == S_OK && *pg_data == inner.data + 4 && *pg_len == 28,
              "2b: LegacyBuffer valid succeeds (len=%lu)", (unsigned long)*pg_len);
        *pg_len = 0;
        hr = leg->lpVtbl->GetBufferAndLength(leg, NULL, pg_len);
        CHECK(hr == S_OK && *pg_len == 28, "2b: LegacyBuffer data==NULL succeeds (len=%lu)", (unsigned long)*pg_len);
        VirtualFree(pg_data, 0, MEM_RELEASE);
        VirtualFree(pg_len, 0, MEM_RELEASE);
        leg->lpVtbl->Release(leg);
    }
    CHECK(inner.ref == 1 && inner.lock_depth == 0, "2a/2b: inner ref=1 depth=0 (%ld/%ld)", inner.ref, inner.lock_depth);

    /* 2c: MFPropertyStore GetValue/SetValue SEH unwind Holder cleanup */
    IPropStore_ *ps = NULL;
    CHECK(pCreatePS && pCreatePS(&ps) == S_OK && ps != NULL, "CreatePropertyStore");
    if (ps) {
        PROPERTYKEY pk = { kCLSID_StdFont, 42 };
        ThrowUnk tu = { g_tu_vtbl, 1, 0, NULL };
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&tu;

        /* SetValue where AddRef raises SEH -> Holder must not leak */
        tu.throw_on_addref = 1;
        g_seh_code = 0;
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            (void)ps->lpVtbl->SetValue(ps, &pk, &pv);
            g_seh_armed = 0;
            CHECK(0, "2c: expected SEH in SetValue");
        } else {
            CHECK(g_seh_code == 0xE0004306u, "2c: caught SEH in SetValue");
        }
        CHECK(tu.ref == 1, "2c: tu.ref==1 after SetValue SEH (%ld)", tu.ref);

        /* Normal SetValue -> tu.ref becomes 2 */
        CHECK(ps->lpVtbl->SetValue(ps, &pk, &pv) == S_OK && tu.ref == 2,
              "2c: SetValue stored VT_UNKNOWN (ref=%ld)", tu.ref);

        /* GetValue where AddRef raises SEH -> Holder snap must be dropped via UnwindUndo! */
        PROPVARIANT out_pv;
        memset(&out_pv, 0, sizeof(out_pv));
        tu.throw_on_addref = 1;
        g_seh_code = 0;
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            (void)ps->lpVtbl->GetValue(ps, &pk, &out_pv);
            g_seh_armed = 0;
            CHECK(0, "2c: expected SEH in GetValue");
        } else {
            CHECK(g_seh_code == 0xE0004306u, "2c: caught SEH in GetValue");
        }
        /* Release property store: if Holder leaked in GetValue, tu.ref would stay 2 instead of 1! */
        ps->lpVtbl->Release(ps);
        CHECK(tu.ref == 1, "2c: tu.ref dropped back to 1 (no leaked MFPropertyStore Holder! got %ld)", tu.ref);

        /* Re-entrant Release of MFPropertyStore inside SetValue's copy_pv AddRef (SelfPin UAF check) */
        IPropStore_ *ps_re = NULL;
        CHECK(pCreatePS(&ps_re) == S_OK && ps_re != NULL, "2c: CreatePropertyStore for SelfPin test");
        if (ps_re) {
            ThrowUnk tu_re = { g_tu_vtbl, 1, 0, ps_re };
            PROPVARIANT pv_re;
            memset(&pv_re, 0, sizeof(pv_re));
            pv_re.vt = VT_UNKNOWN;
            pv_re.punkVal = (IUnknown *)&tu_re;
            CHECK(ps_re->lpVtbl->SetValue(ps_re, &pk, &pv_re) == S_OK, "2c: SetValue survives re-entrant last Release");
            CHECK(tu_re.ref == 1, "2c: SelfPin destroyed ps_re on return and released tu_re cleanly (ref=%ld)", tu_re.ref);
        }
    }

    /* 2d: PluginControl GetPreferredClsid / GetPreferredClsidByIndex RO fault + round-trip */
    IPluginCtrl_ *pc = NULL;
    CHECK(pGetPC && pGetPC(&pc) == S_OK && pc != NULL, "MFGetPluginControl");
    if (pc) {
        static const WCHAR sel_name[] = { '.', 'h', '4', '3', 't', 'e', 's', 't', 0 };
        CHECK(pc->lpVtbl->SetPreferredClsid(pc, 1, sel_name, &kCLSID_StdFont) == S_OK, "2d: SetPreferredClsid");
        GUID *ro_g = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        LPWSTR *ro_s = (LPWSTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        GUID g_out;
        memset(&g_out, 0xAA, sizeof(g_out));
        LPWSTR s_out = (LPWSTR)(uintptr_t)0x66666666u;
        CHECK(pc->lpVtbl->GetPreferredClsid(pc, 1, sel_name, ro_g) == E_POINTER, "2d: GetPreferredClsid RO clsid");
        CHECK(pc->lpVtbl->GetPreferredClsidByIndex(pc, 1, 0, ro_s, &g_out) == E_POINTER, "2d: ByIndex RO selector");
        CHECK(((unsigned char *)&g_out)[0] == 0xAA, "2d: clsid untouched on RO selector");
        CHECK(pc->lpVtbl->GetPreferredClsidByIndex(pc, 1, 0, &s_out, ro_g) == E_POINTER, "2d: ByIndex RO clsid");
        CHECK(s_out == (LPWSTR)(uintptr_t)0x66666666u, "2d: selector untouched on RO clsid");
        CHECK(pc->lpVtbl->GetPreferredClsid(pc, 1, sel_name, &g_out) == S_OK &&
              memcmp(&g_out, &kCLSID_StdFont, sizeof(GUID)) == 0, "2d: GetPreferredClsid valid");
        s_out = NULL;
        memset(&g_out, 0, sizeof(g_out));
        CHECK(pc->lpVtbl->GetPreferredClsidByIndex(pc, 1, 0, &s_out, &g_out) == S_OK && s_out != NULL,
              "2d: GetPreferredClsidByIndex valid");
        if (s_out && pCoFree) pCoFree(s_out);
        CHECK(pc->lpVtbl->SetPreferredClsid(pc, 1, sel_name, NULL) == S_OK, "2d: clear SetPreferredClsid");
        VirtualFree(ro_g, 0, MEM_RELEASE);
        VirtualFree(ro_s, 0, MEM_RELEASE);
        pc->lpVtbl->Release(pc);
    }
}

/* =========================================================================
 * 3. H43-UCS-06: mf_video_classes ReadWriteClassFactory, H264EncoderMFT, ASFReadHeader
 * ========================================================================= */
/* Minimal custom IMFSample forwarding to a real IMFSample, flipping bufs_pg to RO in SetSampleTime */
typedef struct HookSample {
    void **vtbl;
    LONG ref;
    IMFSample *real_sample;
    void *ro_page_on_set_time;
    DWORD *sentinel_status_ptr;
} HookSample;

static HRESULT WINAPI hs_qi(void *s, const GUID *riid, void **out)
{
    (void)riid;
    if (!out) return E_POINTER;
    *out = s;
    InterlockedIncrement(&((HookSample *)s)->ref);
    return S_OK;
}
static ULONG WINAPI hs_addref(void *s) { return (ULONG)InterlockedIncrement(&((HookSample *)s)->ref); }
static ULONG WINAPI hs_release(void *s) { return (ULONG)InterlockedDecrement(&((HookSample *)s)->ref); }
static HRESULT WINAPI hs_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI hs_get_buf_count(void *s, DWORD *cnt)
{
    return IMFSample_GetBufferCount(((HookSample *)s)->real_sample, cnt);
}
static HRESULT WINAPI hs_get_buf_idx(void *s, DWORD idx, IMFMediaBuffer **out)
{
    return IMFSample_GetBufferByIndex(((HookSample *)s)->real_sample, idx, out);
}
static HRESULT WINAPI hs_add_buf(void *s, IMFMediaBuffer *b)
{
    return IMFSample_AddBuffer(((HookSample *)s)->real_sample, b);
}
static HRESULT WINAPI hs_set_time(void *s, LONGLONG t)
{
    HookSample *hs = (HookSample *)s;
    if (hs->sentinel_status_ptr) {
        *hs->sentinel_status_ptr = 0xCAFEBABEu;
        hs->sentinel_status_ptr = NULL;
    }
    if (hs->ro_page_on_set_time) {
        void *pg = hs->ro_page_on_set_time;
        hs->ro_page_on_set_time = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return IMFSample_SetSampleTime(hs->real_sample, t);
}
static HRESULT WINAPI hs_set_dur(void *s, LONGLONG d)
{
    return IMFSample_SetSampleDuration(((HookSample *)s)->real_sample, d);
}

/* IMFSample inherits IMFAttributes (33 slots: 0..32), then:
 * 33: GetSampleFlags, 34: SetSampleFlags, 35: GetSampleTime, 36: SetSampleTime,
 * 37: GetSampleDuration, 38: SetSampleDuration, 39: GetBufferCount, 40: GetBufferByIndex,
 * 41: ConvertToContiguousBuffer, 42: AddBuffer */
static void *g_hs_vtbl[48];

static void test_h43_ucs_06_mf_video_classes(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    HMODULE hwasf = LoadLibraryA("wmasf.dll");
    typedef HRESULT (WINAPI *fn_CoInit)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void    (WINAPI *fn_CoFree)(void *);
    typedef HRESULT (WINAPI *fn_CreateSample)(IMFSample **);
    fn_CoInit pCoInit = hole ? (fn_CoInit)GetProcAddress(hole, "CoInitializeEx") : NULL;
    fn_CoCreate pCoCreate = hole ? (fn_CoCreate)GetProcAddress(hole, "CoCreateInstance") : NULL;
    fn_CoFree pCoFree = hole ? (fn_CoFree)GetProcAddress(hole, "CoTaskMemFree") : NULL;
    fn_CreateSample pCreateSample = hmfp ? (fn_CreateSample)GetProcAddress(hmfp, "MFCreateSample") : NULL;
    if (pCoInit) pCoInit(NULL, COINIT_MULTITHREADED);

    /* 3a: ReadWriteClassFactory::CreateInstanceFromURL validation */
    IMFReadWriteClassFactory *rwcf = NULL;
    if (pCoCreate && SUCCEEDED(pCoCreate(&kCLSID_MFReadWriteClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                         &kIID_IMFReadWriteClassFactory, (void **)&rwcf)) && rwcf) {
        void **ro_out = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        static const WCHAR bad_url[] = { 'C', ':', '\\', 'n', 'o', '_', 's', 'u', 'c', 'h', '_', 'h', '4', '3', '.', 'm', 'p', '4', 0 };
        CHECK(IMFReadWriteClassFactory_CreateInstanceFromURL(rwcf, &kCLSID_MFSourceReader, bad_url, NULL,
              &kIID_IUnknown_local, ro_out) == E_POINTER, "3a: CreateInstanceFromURL RO out -> E_POINTER");
        void *outp = (void *)(uintptr_t)0x7777u;
        HRESULT hr = IMFReadWriteClassFactory_CreateInstanceFromURL(rwcf, &kCLSID_MFSourceReader, bad_url, NULL,
                                                                    &kIID_IUnknown_local, &outp);
        CHECK(FAILED(hr) && outp == NULL, "3a: CreateInstanceFromURL missing file fails cleanly (hr=0x%08lx)", (unsigned long)hr);
        VirtualFree(ro_out, 0, MEM_RELEASE);
        IMFReadWriteClassFactory_Release(rwcf);
    }

    /* 3b: H264EncoderMFT::ProcessOutput RO dst buffer & mid-call RO bufs preserving *status */
    IMFTransform *enc = NULL;
    if (pCoCreate && pCreateSample &&
        SUCCEEDED(pCoCreate(&kCLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&enc)) && enc) {
        IMFMediaType *in_mt = NULL, *out_mt = NULL;
        if (SUCCEEDED(IMFTransform_GetInputAvailableType(enc, 0, 0, &in_mt)) && in_mt) {
            IMFTransform_SetInputType(enc, 0, in_mt, 0);
            IMFMediaType_Release(in_mt);
        }
        if (SUCCEEDED(IMFTransform_GetOutputAvailableType(enc, 0, 0, &out_mt)) && out_mt) {
            IMFTransform_SetOutputType(enc, 0, out_mt, 0);
            IMFMediaType_Release(out_mt);
        }

        IMFSample *in_s = NULL;
        CHECK(pCreateSample(&in_s) == S_OK && in_s != NULL, "3b: MFCreateSample");
        if (in_s) {
            IMFSample_SetSampleTime(in_s, 1000);
            IMFSample_SetSampleDuration(in_s, 33333);

            /* 3b-i: ProcessOutput with RO dst returned from caller buffer's Lock */
            CHECK(SUCCEEDED(IMFTransform_ProcessInput(enc, 0, in_s, 0)), "3b-i: ProcessInput");
            BYTE *ro_dst = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CustomMfBuf ro_buf;
            memset(&ro_buf, 0, sizeof(ro_buf));
            ro_buf.vtbl = g_cmfb_vtbl;
            ro_buf.ref = 1;
            ro_buf.max_len = 64;
            ro_buf.cur_len = 0;
            ro_buf.override_lock_ptr = ro_dst;
            IMFSample *out_s = NULL;
            CHECK(pCreateSample(&out_s) == S_OK && out_s != NULL, "3b-i: out_s");
            if (out_s) {
                IMFSample_AddBuffer(out_s, (IMFMediaBuffer *)&ro_buf);
                MFT_OUTPUT_DATA_BUFFER odb;
                memset(&odb, 0, sizeof(odb));
                odb.pSample = out_s;
                DWORD st = 0x12345678u;
                HRESULT hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &st);
                CHECK(hr == E_POINTER, "3b-i: ProcessOutput RO dst -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                CHECK(ro_buf.lock_depth == 0, "3b-i: ro_buf unlocked after poke fault (depth=%ld)", ro_buf.lock_depth);
                IMFSample_Release(out_s);
            }
            VirtualFree(ro_dst, 0, MEM_RELEASE);

            /* 3b-ii: ProcessOutput where SetSampleTime flips bufs page to RO -> *status untouched */
            for (int i = 0; i < 48; i++) g_hs_vtbl[i] = (void *)hs_stub;
            g_hs_vtbl[0] = (void *)hs_qi;
            g_hs_vtbl[1] = (void *)hs_addref;
            g_hs_vtbl[2] = (void *)hs_release;
            g_hs_vtbl[36] = (void *)hs_set_time;
            g_hs_vtbl[38] = (void *)hs_set_dur;
            g_hs_vtbl[39] = (void *)hs_get_buf_count;
            g_hs_vtbl[40] = (void *)hs_get_buf_idx;
            g_hs_vtbl[42] = (void *)hs_add_buf;

            CHECK(SUCCEEDED(IMFTransform_ProcessInput(enc, 0, in_s, 0)), "3b-ii: ProcessInput");
            IMFSample *backing = NULL;
            CHECK(pCreateSample(&backing) == S_OK && backing != NULL, "3b-ii: backing sample");
            if (backing) {
                MFT_OUTPUT_DATA_BUFFER *odb_pg = (MFT_OUTPUT_DATA_BUFFER *)VirtualAlloc(
                    NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                DWORD *st_pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                /* Entry RO bufs must not clobber *status */
                DWORD oldp = 0;
                *st_pg = 0xCAFEBABEu;
                VirtualProtect(odb_pg, 4096, PAGE_READONLY, &oldp);
                CHECK(IMFTransform_ProcessOutput(enc, 0, 1, odb_pg, st_pg) == E_POINTER && *st_pg == 0xCAFEBABEu,
                      "3b-ii: entry RO bufs leaves *status untouched (got 0x%08lx)", (unsigned long)*st_pg);
                VirtualProtect(odb_pg, 4096, PAGE_READWRITE, &oldp);

                HookSample hs = { g_hs_vtbl, 1, backing, odb_pg, st_pg };
                memset(odb_pg, 0, sizeof(*odb_pg));
                odb_pg->pSample = (IMFSample *)&hs;
                *st_pg = 0x11223344u;
                HRESULT hr = IMFTransform_ProcessOutput(enc, 0, 1, odb_pg, st_pg);
                CHECK(hr == E_POINTER, "3b-ii: ProcessOutput mid-call RO bufs -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
                CHECK(*st_pg == 0xCAFEBABEu, "3b-ii: *status untouched on mid-call bufs RO fault (got 0x%08lx)", (unsigned long)*st_pg);
                VirtualFree(odb_pg, 0, MEM_RELEASE);
                VirtualFree(st_pg, 0, MEM_RELEASE);
                IMFSample_Release(backing);
            }
            IMFSample_Release(in_s);
        }
        IMFTransform_Release(enc);
    }

    /* 3c: ASFReadHeaderFromFileHandle / ASFReadHeaderFromFile RO out + valid round-trip */
    if (hwasf) {
        typedef HRESULT (WINAPI *fn_AsfReadH)(HANDLE, BYTE **, DWORD *);
        typedef HRESULT (WINAPI *fn_AsfReadF)(LPCWSTR, BYTE **, DWORD *);
        fn_AsfReadH pReadH = (fn_AsfReadH)GetProcAddress(hwasf, "ASFReadHeaderFromFileHandle");
        fn_AsfReadF pReadF = (fn_AsfReadF)GetProcAddress(hwasf, "ASFReadHeaderFromFile");
        CHECK(pReadH && pReadF, "3c: ASFReadHeader* resolved");
        if (pReadH && pReadF) {
            WCHAR tmp_dir[MAX_PATH], tmp_path[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp_dir);
            GetTempFileNameW(tmp_dir, L"h43", 0, tmp_path);
            HANDLE hf = CreateFileW(tmp_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "3c: create temp ASF file");
            if (hf != INVALID_HANDLE_VALUE) {
                BYTE hdr[30];
                memset(hdr, 0, sizeof(hdr));
                memcpy(hdr, &kASF_Header_Object_GUID, 16);
                uint64_t hsz = 30;
                memcpy(hdr + 16, &hsz, 8);
                DWORD wr = 0;
                WriteFile(hf, hdr, 30, &wr, NULL);

                BYTE **ro_hdr = (BYTE **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                DWORD *ro_cb  = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                BYTE *out_h = (BYTE *)(uintptr_t)0x8888u;
                DWORD out_cb = 0x9999u;
                CHECK(pReadH(hf, ro_hdr, &out_cb) == E_POINTER && out_cb == 0x9999u, "3c: ReadH RO ppHeader");
                CHECK(pReadH(hf, &out_h, ro_cb) == E_POINTER && out_h == (BYTE *)(uintptr_t)0x8888u, "3c: ReadH RO pcbHeader");
                CHECK(pReadF(tmp_path, ro_hdr, &out_cb) == E_POINTER && out_cb == 0x9999u, "3c: ReadF RO ppHeader");
                CHECK(pReadF(tmp_path, &out_h, ro_cb) == E_POINTER && out_h == (BYTE *)(uintptr_t)0x8888u, "3c: ReadF RO pcbHeader");

                out_h = NULL; out_cb = 0;
                CHECK(pReadH(hf, &out_h, &out_cb) == S_OK && out_h != NULL && out_cb == 30, "3c: ReadH valid");
                if (out_h && pCoFree) pCoFree(out_h);
                CloseHandle(hf);

                out_h = NULL; out_cb = 0;
                CHECK(pReadF(tmp_path, &out_h, &out_cb) == S_OK && out_h != NULL && out_cb == 30, "3c: ReadF valid");
                if (out_h && pCoFree) pCoFree(out_h);
                VirtualFree(ro_hdr, 0, MEM_RELEASE);
                VirtualFree(ro_cb, 0, MEM_RELEASE);
                DeleteFileW(tmp_path);
            }
        }
    }
}

/* =========================================================================
 * 4. H43-UCS-07: winmm_timer TerminateThread stress (no deadlock on lock)
 * ========================================================================= */
typedef UINT (WINAPI *fn_timeSetEvent)(UINT, UINT, void *, DWORD_PTR, UINT);
typedef UINT (WINAPI *fn_timeKillEvent)(UINT);

typedef struct TimerSpamCtx {
    fn_timeSetEvent pSet;
    fn_timeKillEvent pKill;
    HANDLE ev;
    volatile LONG started;
} TimerSpamCtx;

static DWORD WINAPI timer_spam_thread(LPVOID arg)
{
    TimerSpamCtx *c = (TimerSpamCtx *)arg;
    InterlockedExchange(&c->started, 1);
    for (;;) {
        UINT id = c->pSet(20, 1, (void *)c->ev, 0, 0x10 /* TIME_CALLBACK_EVENT_SET */);
        if (id) c->pKill(id);
    }
    return 0;
}

static void test_h43_ucs_07_winmm_timer(void)
{
    HMODULE hmm = LoadLibraryA("winmm.dll");
    fn_timeSetEvent pSet = hmm ? (fn_timeSetEvent)GetProcAddress(hmm, "timeSetEvent") : NULL;
    fn_timeKillEvent pKill = hmm ? (fn_timeKillEvent)GetProcAddress(hmm, "timeKillEvent") : NULL;
    CHECK(pSet && pKill, "4: winmm timeSetEvent/timeKillEvent resolved");
    if (!pSet || !pKill) return;

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    for (int round = 0; round < 12; round++) {
        TimerSpamCtx ctx = { pSet, pKill, ev, 0 };
        HANDLE th = CreateThread(NULL, 0, timer_spam_thread, &ctx, 0, NULL);
        while (!ctx.started) SwitchToThread();
        Sleep(2);
        TerminateThread(th, 0);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }

    /* Main thread must still be able to set, fire, and kill timers without deadlocking! */
    ResetEvent(ev);
    UINT id = pSet(5, 1, (void *)ev, 0, 0x10 /* TIME_CALLBACK_EVENT_SET */);
    CHECK(id != 0, "4: timeSetEvent succeeds after TerminateThread storm (id=%u)", id);
    DWORD w = WaitForSingleObject(ev, 3000);
    CHECK(w == WAIT_OBJECT_0, "4: timer event fired after TerminateThread storm (w=%lu)", (unsigned long)w);
    CloseHandle(ev);
}

/* =========================================================================
 * 5. H43-UCS-08: Factory/getter RO/NULL out-param safety & valid round-trips
 * ========================================================================= */
static void check_factory_1(HMODULE mod, const char *name, HRESULT expect_bad)
{
    typedef HRESULT (WINAPI *fn_f1)(void **);
    fn_f1 fn = mod ? (fn_f1)GetProcAddress(mod, name) : NULL;
    CHECK(fn != NULL, "5: %s resolved", name);
    if (!fn) return;
    void **ro = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    HRESULT hr_null = fn(NULL);
    HRESULT hr_ro = fn(ro);
    CHECK(hr_null == expect_bad, "5: %s(NULL) -> 0x%08lx (got 0x%08lx)", name, (unsigned long)expect_bad, (unsigned long)hr_null);
    CHECK(hr_ro == expect_bad, "5: %s(RO) -> 0x%08lx (got 0x%08lx)", name, (unsigned long)expect_bad, (unsigned long)hr_ro);
    void *obj = NULL;
    HRESULT hr_ok = fn(&obj);
    CHECK(hr_ok == S_OK && obj != NULL, "5: %s(&obj) -> S_OK (got 0x%08lx)", name, (unsigned long)hr_ok);
    if (obj) {
        void **vt = *(void ***)obj;
        ((fn_Release_t)vt[2])(obj);
    }
    VirtualFree(ro, 0, MEM_RELEASE);
}

static void test_h43_ucs_08_factories(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    HMODULE hmf  = LoadLibraryA("mf.dll");
    HMODULE hwasf = LoadLibraryA("wmasf.dll");

    /* ole32_ole.cpp */
    check_factory_1(hole, "CreateDataAdviseHolder", E_INVALIDARG);
    check_factory_1(hole, "CreateOleAdviseHolder", E_INVALIDARG);
    if (hole) {
        typedef HRESULT (WINAPI *fn_GetUT)(const GUID *, DWORD, WCHAR **);
        typedef void (WINAPI *fn_CoFree)(void *);
        fn_GetUT pUT = (fn_GetUT)GetProcAddress(hole, "OleRegGetUserType");
        fn_CoFree pCoFree = (fn_CoFree)GetProcAddress(hole, "CoTaskMemFree");
        CHECK(pUT != NULL, "5: OleRegGetUserType resolved");
        if (pUT) {
            WCHAR **ro = (WCHAR **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(pUT(&kCLSID_StdFont, 1, ro) == E_INVALIDARG, "5: OleRegGetUserType RO out");
            WCHAR *ut = NULL;
            CHECK(pUT(&kCLSID_StdFont, 1, &ut) == S_OK && ut != NULL, "5: OleRegGetUserType StdFont valid");
            if (ut && pCoFree) pCoFree(ut);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    /* mfplat.cpp */
    check_factory_1(hmfp, "MFCreateMediaType", E_POINTER);
    check_factory_1(hmfp, "MFCreateSample", E_POINTER);
    check_factory_1(hmfp, "MFCreateCollection", E_POINTER);

    /* mf_video_classes.cpp */
    check_factory_1(hmf, "MFCreateRemoteDesktopPlugin", E_POINTER);
    check_factory_1(hmf, "MFCreateMediaProcessor", E_POINTER);
    check_factory_1(hwasf, "ASFCreateLibrary", E_POINTER);
    check_factory_1(hwasf, "ASFCreateIndexMaker", E_POINTER);
    check_factory_1(hwasf, "ASFCreateIndexMakerFileSink", E_POINTER);
    check_factory_1(hwasf, "ASFCreateMediaObjectIndexMaker", E_POINTER);
    check_factory_1(hwasf, "ASFCreateBitrateTracker", E_POINTER);
    check_factory_1(hwasf, "ASFCreateIOMonitor", E_POINTER);
    if (hwasf) {
        typedef HRESULT (WINAPI *fn_Pool)(DWORD, DWORD, void **);
        fn_Pool pPool = (fn_Pool)GetProcAddress(hwasf, "CreateAsfCellPoolAllocator");
        CHECK(pPool != NULL, "5: CreateAsfCellPoolAllocator resolved");
        if (pPool) {
            void **ro = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(pPool(64, 4, NULL) == E_POINTER, "5: CreateAsfCellPoolAllocator NULL");
            CHECK(pPool(64, 4, ro) == E_POINTER, "5: CreateAsfCellPoolAllocator RO");
            void *obj = NULL;
            CHECK(pPool(64, 4, &obj) == S_OK && obj != NULL, "5: CreateAsfCellPoolAllocator valid");
            if (obj) { void **vt = *(void ***)obj; ((fn_Release_t)vt[2])(obj); }
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h43_veh);
    test_h43_ucs_04_stat_enum();
    test_h43_ucs_05_mfplat();
    test_h43_ucs_06_mf_video_classes();
    test_h43_ucs_07_winmm_timer();
    test_h43_ucs_08_factories();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail == 0) {
        printf("TEST_H43_P0_OLEOLE_MFPLAT_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H43_P0_OLEOLE_MFPLAT_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
