/*
 * Regression tests for H41-AMI-01 [P0], H45-DSE-08 (mftransform/mfreader), and H45-NFI-04 (dirwatch):
 *  1. MFTEnumEx (src/mftransform.cpp): RO *count / RO *activates rollback & concurrent RO-flip
 *     race without re-reading guest-writable CoTaskMem arr[j] or leaking MftActivate/factory refs.
 *  2. MFTUnregisterLocal (src/mftransform.cpp): heap-boxed BoxVec back-to-front drain under armed
 *     UnwindUndo releases remaining local factories cleanly when a guest Release() raises SEH.
 *  3. GenericSourceReader::SetStreamSelection (src/mfreader.cpp): heap-boxed BoxVec back-to-front
 *     drain under armed UnwindUndo releases remaining StreamBox refs cleanly when a guest
 *     IMFMediaStream::Release() raises SEH.
 *  4. ReadDirectoryChangesW / NtNotifyChangeDirectoryFile (src/dirwatch.cpp): tt_code_callable
 *     rejects invalid/non-executable completion routines on entry and guards apc_tramp /
 *     nt_io_apc_tramp when a valid routine becomes non-executable before delivery.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kIID_IUnknown_l       = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMFMediaSource_l = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c,0x6b,0xa6,0xb4,0x92,0xc7,0x8a,0x66 } };
static const GUID kIID_IMFMediaStream_l = { 0xd182108f, 0x4ec6, 0x443f, { 0xaa,0x42,0xa7,0x11,0x06,0xec,0x82,0x5f } };
static const GUID kCat_TestMFT          = { 0x14404101, 0x2026, 0x4508, { 0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44 } };

#define SEH_CODE_MFT_UNREG 0xE0004501u
#define SEH_CODE_MFR_SEL   0xE0004502u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_code = 0;
static volatile int g_seh_armed = 0;

static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_seh_armed && (c == SEH_CODE_MFT_UNREG || c == SEH_CODE_MFR_SEL)) {
        g_seh_code = c;
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1 & 2. MFTEnumEx RO *count rollback + MFTUnregisterLocal SEH unwind drain
 * ========================================================================= */
typedef struct { GUID guidMajorType, guidSubtype; } MFT_REG_TYPE_INFO_;

typedef struct TestFactory {
    void **vtbl;
    LONG refs;
    LONG release_hits;
    int throw_on_zero;
} TestFactory;

static HRESULT WINAPI tf_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown_l)) {
        InterlockedIncrement(&((TestFactory *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tf_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestFactory *)s)->refs); }
static ULONG WINAPI tf_release(void *s)
{
    TestFactory *f = (TestFactory *)s;
    InterlockedIncrement(&f->release_hits);
    LONG r = InterlockedDecrement(&f->refs);
    if (r == 0 && f->throw_on_zero) {
        f->throw_on_zero = 0;
        RaiseException(SEH_CODE_MFT_UNREG, 0, 0, NULL);
    }
    return (ULONG)r;
}
static void *g_tf_vtbl[3] = { (void *)tf_qi, (void *)tf_addref, (void *)tf_release };

typedef struct {
    void *count_page;
    volatile LONG stop;
} CountFlipCtx;

static DWORD WINAPI count_flip_thread(void *arg)
{
    CountFlipCtx *ctx = (CountFlipCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(ctx->count_page, 4096, PAGE_READONLY, &old);
        SwitchToThread();
        VirtualProtect(ctx->count_page, 4096, PAGE_READWRITE, &old);
        SwitchToThread();
    }
    DWORD old = 0;
    VirtualProtect(ctx->count_page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_mft_enum_and_unregister(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary mfplat.dll");
    if (!mfp) return;

    typedef HRESULT (WINAPI *fn_reg_t)(void *, const GUID *, const WCHAR *, UINT32, UINT32, const MFT_REG_TYPE_INFO_ *, UINT32, const MFT_REG_TYPE_INFO_ *);
    typedef HRESULT (WINAPI *fn_unreg_t)(void *);
    typedef HRESULT (WINAPI *fn_enum_t)(GUID, UINT32, const MFT_REG_TYPE_INFO_ *, const MFT_REG_TYPE_INFO_ *, IUnknown ***, UINT32 *);
    fn_reg_t pReg = (fn_reg_t)(void *)GetProcAddress(mfp, "MFTRegisterLocal");
    fn_unreg_t pUnreg = (fn_unreg_t)(void *)GetProcAddress(mfp, "MFTUnregisterLocal");
    fn_enum_t pEnum = (fn_enum_t)(void *)GetProcAddress(mfp, "MFTEnumEx");
    CHECK(pReg && pUnreg && pEnum, "MFTEnumEx/MFTRegisterLocal/MFTUnregisterLocal exports");
    if (!pReg || !pUnreg || !pEnum) return;

    /* 1a. Deterministic RO *count and RO *activates rollback */
    TestFactory f0 = { g_tf_vtbl, 1, 0, 0 };
    HRESULT hr = pReg(&f0, &kCat_TestMFT, L"H41TestMFT0", 0x10 /* LOCALMFT */, 0, NULL, 0, NULL);
    CHECK(hr == S_OK && f0.refs == 2, "MFTRegisterLocal f0 hr=0x%lx refs=%ld", (unsigned long)hr, (long)f0.refs);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page && rw_page, "VirtualAlloc pages");
    if (ro_page && rw_page) {
        *(UINT32 *)ro_page = 0x55555555u;
        DWORD old = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &old);

        IUnknown **sentinel = (IUnknown **)(uintptr_t)0x12345678u;
        IUnknown **acts = sentinel;
        hr = pEnum(kCat_TestMFT, 0x10, NULL, NULL, &acts, (UINT32 *)ro_page);
        CHECK(hr == E_POINTER, "MFTEnumEx RO *count -> E_POINTER (got 0x%lx)", (unsigned long)hr);
        CHECK(acts == sentinel, "MFTEnumEx RO *count leaves *activates untouched");
        CHECK(f0.refs == 2, "MFTEnumEx RO *count leaks zero factory refs (refs=%ld)", (long)f0.refs);

        UINT32 cnt = 0x77777777u;
        hr = pEnum(kCat_TestMFT, 0x10, NULL, NULL, (IUnknown ***)ro_page, &cnt);
        CHECK(hr == E_POINTER, "MFTEnumEx RO *activates -> E_POINTER (got 0x%lx)", (unsigned long)hr);
        CHECK(cnt == 0x77777777u, "MFTEnumEx RO *activates leaves *count untouched");
        CHECK(f0.refs == 2, "MFTEnumEx RO *activates leaks zero factory refs (refs=%ld)", (long)f0.refs);

        /* 1b. Concurrent *count page RO/RW flip stress: never publish arr on failure, zero ref leaks */
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        CountFlipCtx ctx = { ro_page, 0 };
        HANDLE th = CreateThread(NULL, 0, count_flip_thread, &ctx, 0, NULL);
        int ok_cnt = 0, fail_cnt = 0, bad_pub = 0;
        for (int i = 0; i < 300; i++) {
            IUnknown **a = NULL;
            HRESULT r = pEnum(kCat_TestMFT, 0x10, NULL, NULL, &a, (UINT32 *)ro_page);
            if (r == S_OK) {
                ok_cnt++;
                UINT32 n = *(volatile UINT32 *)ro_page;
                if (!a || n < 1) { bad_pub++; }
                else {
                    for (UINT32 j = 0; j < n; j++) a[j]->lpVtbl->Release(a[j]);
                    CoTaskMemFree(a);
                }
            } else if (r == E_POINTER) {
                fail_cnt++;
                if (a != NULL) bad_pub++;
            } else {
                bad_pub++;
            }
        }
        InterlockedExchange(&ctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(bad_pub == 0, "MFTEnumEx concurrent RO-flip never leaves dangling activates (ok=%d fail=%d bad=%d)", ok_cnt, fail_cnt, bad_pub);
        CHECK(f0.refs == 2, "MFTEnumEx concurrent RO-flip leaks zero factory refs (refs=%ld)", (long)f0.refs);

        VirtualFree(ro_page, 0, MEM_RELEASE);
        VirtualFree(rw_page, 0, MEM_RELEASE);
    }

    hr = pUnreg(&f0);
    CHECK(hr == S_OK && f0.refs == 1, "MFTUnregisterLocal f0 hr=0x%lx refs=%ld", (unsigned long)hr, (long)f0.refs);

    /* 2. MFTUnregisterLocal(NULL) SEH unwind drain: second factory raises on Release(), first MUST still drain! */
    TestFactory f1 = { g_tf_vtbl, 0, 0, 0 }; /* refs will become 1 on MFTRegisterLocal */
    TestFactory f2 = { g_tf_vtbl, 0, 0, 1 }; /* back-to-front drain pops f2 first -> raises SEH */
    CHECK(pReg(&f1, &kCat_TestMFT, L"H45Drain1", 0x10, 0, NULL, 0, NULL) == S_OK && f1.refs == 1, "register f1");
    CHECK(pReg(&f2, &kCat_TestMFT, L"H45Drain2", 0x10, 0, NULL, 0, NULL) == S_OK && f2.refs == 1, "register f2");

    g_seh_code = 0;
    if (setjmp(g_seh_jmp) == 0) {
        g_seh_armed = 1;
        pUnreg(NULL);
        g_seh_armed = 0;
    }
    CHECK(g_seh_code == SEH_CODE_MFT_UNREG, "MFTUnregisterLocal SEH caught (code=0x%lx)", (unsigned long)g_seh_code);
    CHECK(f2.refs == 0 && f2.release_hits == 1, "f2 released exactly once (refs=%ld hits=%ld)", (long)f2.refs, (long)f2.release_hits);
    CHECK(f1.refs == 0 && f1.release_hits == 1, "f1 drained by UnwindUndo after f2 SEH (refs=%ld hits=%ld)", (long)f1.refs, (long)f1.release_hits);
}

/* =========================================================================
 * 3. GenericSourceReader::SetStreamSelection SEH unwind drain (mfreader.cpp)
 * ========================================================================= */
typedef struct TestMediaStream {
    void **vtbl;
    LONG refs;
    LONG release_hits;
    int throw_on_drop_to_one;
    void *sd;
    void *eos_ev;
} TestMediaStream;

typedef struct TestMediaSource {
    void **vtbl;
    LONG refs;
    void *pd;
    void *events[4];
    int ev_idx;
    int ev_count;
} TestMediaSource;

static HRESULT WINAPI tms_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown_l) || IsEqualGUID(riid, &kIID_IMFMediaStream_l)) {
        InterlockedIncrement(&((TestMediaStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tms_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestMediaStream *)s)->refs); }
static ULONG WINAPI tms_release(void *s)
{
    TestMediaStream *m = (TestMediaStream *)s;
    InterlockedIncrement(&m->release_hits);
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 1 && m->throw_on_drop_to_one) {
        m->throw_on_drop_to_one = 0;
        RaiseException(SEH_CODE_MFR_SEL, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI tms_get_event(void *s, DWORD flags, void **out)
{
    (void)flags;
    TestMediaStream *m = (TestMediaStream *)s;
    if (!out) return E_POINTER;
    if (m->eos_ev) {
        *out = m->eos_ev;
        m->eos_ev = NULL;
        return S_OK;
    }
    *out = NULL;
    return (HRESULT)0xC00D3E80u; /* MF_E_NO_EVENTS_AVAILABLE */
}
static HRESULT WINAPI tms_stub2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI tms_stub3(void *s, DWORD a, const GUID *b, HRESULT c, const PROPVARIANT *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI tms_get_src(void *s, void **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tms_get_sd(void *s, void **out)
{
    TestMediaStream *m = (TestMediaStream *)s;
    if (!out) return E_POINTER;
    *out = m->sd;
    if (m->sd) ((IUnknown *)m->sd)->lpVtbl->AddRef((IUnknown *)m->sd);
    return m->sd ? S_OK : E_FAIL;
}
static HRESULT WINAPI tms_req_sample(void *s, void *tok) { (void)s; (void)tok; return S_OK; }

static void *g_tms_vtbl[10] = {
    (void *)tms_qi, (void *)tms_addref, (void *)tms_release,
    (void *)tms_get_event, (void *)tms_stub2, (void *)tms_stub2, (void *)tms_stub3,
    (void *)tms_get_src, (void *)tms_get_sd, (void *)tms_req_sample
};

static HRESULT WINAPI tsrc_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown_l) || IsEqualGUID(riid, &kIID_IMFMediaSource_l)) {
        InterlockedIncrement(&((TestMediaSource *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tsrc_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestMediaSource *)s)->refs); }
static ULONG WINAPI tsrc_release(void *s) { return (ULONG)InterlockedDecrement(&((TestMediaSource *)s)->refs); }
static HRESULT WINAPI tsrc_get_event(void *s, DWORD flags, void **out)
{
    (void)flags;
    TestMediaSource *src = (TestMediaSource *)s;
    if (!out) return E_POINTER;
    if (src->ev_idx < src->ev_count) {
        *out = src->events[src->ev_idx++];
        return S_OK;
    }
    *out = NULL;
    return (HRESULT)0xC00D3E80u;
}
static HRESULT WINAPI tsrc_get_chars(void *s, DWORD *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI tsrc_create_pd(void *s, void **out)
{
    TestMediaSource *src = (TestMediaSource *)s;
    *out = src->pd;
    if (src->pd) ((IUnknown *)src->pd)->lpVtbl->AddRef((IUnknown *)src->pd);
    return src->pd ? S_OK : E_FAIL;
}
static HRESULT WINAPI tsrc_start(void *s, void *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)s; (void)pd; (void)fmt; (void)pos;
    return S_OK;
}
static HRESULT WINAPI tsrc_nop(void *s) { (void)s; return S_OK; }

static void *g_tsrc_vtbl[13] = {
    (void *)tsrc_qi, (void *)tsrc_addref, (void *)tsrc_release,
    (void *)tsrc_get_event, (void *)tms_stub2, (void *)tms_stub2, (void *)tms_stub3,
    (void *)tsrc_get_chars, (void *)tsrc_create_pd, (void *)tsrc_start,
    (void *)tsrc_nop, (void *)tsrc_nop, (void *)tsrc_nop
};

/* Minimal IMFSourceReader vtable layout: 0..2 IUnknown, 3 GetStreamSelection, 4 SetStreamSelection,
 * 5 GetNativeMediaType, 6 GetCurrentMediaType, 7 SetCurrentMediaType, 8 SetCurrentPosition, 9 ReadSample */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetStreamSelection)(void *, DWORD, BOOL *);
    HRESULT (WINAPI *SetStreamSelection)(void *, DWORD, BOOL);
    void    *GetNativeMediaType;
    void    *GetCurrentMediaType;
    void    *SetCurrentMediaType;
    void    *SetCurrentPosition;
    HRESULT (WINAPI *ReadSample)(void *, DWORD, DWORD, DWORD *, DWORD *, LONGLONG *, void **);
} ReaderVtbl_;
typedef struct { ReaderVtbl_ *lpVtbl; } Reader_;

/* IMFPresentationDescriptor SelectStream = slot 35 */
typedef HRESULT (WINAPI *pd_sel_t)(void *, DWORD);

static void test_mfreader_set_stream_selection_unwind(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(mfp && mfrw, "LoadLibrary mfplat/mfreadwrite");
    if (!mfp || !mfrw) return;

    typedef HRESULT (WINAPI *cmt_t)(void **);
    typedef HRESULT (WINAPI *csd_t)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *cpd_t)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *cme_t)(DWORD, const GUID *, HRESULT, const PROPVARIANT *, void **);
    typedef HRESULT (WINAPI *csrms_t)(void *, void *, void **);
    cmt_t pCmt = (cmt_t)(void *)GetProcAddress(mfp, "MFCreateMediaType");
    csd_t pCsd = (csd_t)(void *)GetProcAddress(mfp, "MFCreateStreamDescriptor");
    cpd_t pCpd = (cpd_t)(void *)GetProcAddress(mfp, "MFCreatePresentationDescriptor");
    cme_t pCme = (cme_t)(void *)GetProcAddress(mfp, "MFCreateMediaEvent");
    csrms_t pCsrms = (csrms_t)(void *)GetProcAddress(mfrw, "MFCreateSourceReaderFromMediaSource");
    CHECK(pCmt && pCsd && pCpd && pCme && pCsrms, "MF reader exports");
    if (!pCmt || !pCsd || !pCpd || !pCme || !pCsrms) return;

    void *mt = NULL, *sd0 = NULL, *sd1 = NULL, *pd = NULL;
    CHECK(pCmt(&mt) == S_OK && mt, "MFCreateMediaType");
    CHECK(mt && pCsd(10, 1, &mt, &sd0) == S_OK && sd0, "MFCreateStreamDescriptor 0");
    CHECK(mt && pCsd(20, 1, &mt, &sd1) == S_OK && sd1, "MFCreateStreamDescriptor 1");
    void *sds[2] = { sd0, sd1 };
    CHECK(sd0 && sd1 && pCpd(2, sds, &pd) == S_OK && pd, "MFCreatePresentationDescriptor");
    if (!pd) goto cleanup_mt;

    /* Select both streams in PD so GenericSourceReader::init sees both selected */
    pd_sel_t pd_select = (pd_sel_t)((void ***)pd)[0][35];
    pd_select(pd, 0);
    pd_select(pd, 1);

    void *eos_ev = NULL;
    GUID zero_guid = {};
    CHECK(pCme(212 /* MEEndOfStream */, &zero_guid, S_OK, NULL, &eos_ev) == S_OK && eos_ev, "create MEEndOfStream");

    TestMediaStream ms0 = { g_tms_vtbl, 1, 0, 0, sd0, eos_ev };
    TestMediaStream ms1 = { g_tms_vtbl, 1, 0, 0, sd1, NULL };

    PROPVARIANT pv0 = {}, pv1 = {};
    pv0.vt = VT_UNKNOWN; pv0.punkVal = (IUnknown *)&ms0;
    pv1.vt = VT_UNKNOWN; pv1.punkVal = (IUnknown *)&ms1;
    void *ev_ns0 = NULL, *ev_ns1 = NULL, *ev_started = NULL;
    CHECK(pCme(205 /* MENewStream */, &zero_guid, S_OK, &pv0, &ev_ns0) == S_OK && ev_ns0, "create MENewStream 0");
    CHECK(pCme(205 /* MENewStream */, &zero_guid, S_OK, &pv1, &ev_ns1) == S_OK && ev_ns1, "create MENewStream 1");
    CHECK(pCme(201 /* MESourceStarted */, &zero_guid, S_OK, NULL, &ev_started) == S_OK && ev_started, "create MESourceStarted");

    TestMediaSource src = { g_tsrc_vtbl, 1, pd, { ev_ns0, ev_ns1, ev_started, NULL }, 0, 3 };
    Reader_ *reader = NULL;
    HRESULT hr = pCsrms(&src, NULL, (void **)&reader);
    CHECK(hr == S_OK && reader != NULL, "MFCreateSourceReaderFromMediaSource hr=0x%lx", (unsigned long)hr);
    if (reader) {
        /* ReadSample(0) triggers ensure_started() which attaches BOTH ms0 and ms1 into streams_[].stream */
        DWORD act_idx = 0, flags = 0;
        LONGLONG ts = 0;
        void *samp = NULL;
        hr = reader->lpVtbl->ReadSample(reader, 0, 0, &act_idx, &flags, &ts, &samp);
        CHECK(hr == S_OK, "ReadSample(0) started source hr=0x%lx", (unsigned long)hr);
        if (samp) ((IUnknown *)samp)->lpVtbl->Release((IUnknown *)samp);
        CHECK(ms0.refs == 2 && ms1.refs == 2, "both streams pinned by reader (ms0=%ld ms1=%ld)", (long)ms0.refs, (long)ms1.refs);

        /* Arm SEH on ms1 (popped first in back-to-front drain) and deselect ALL_STREAMS */
        ms0.release_hits = 0;
        ms1.release_hits = 0;
        ms1.throw_on_drop_to_one = 1;
        g_seh_code = 0;
        if (setjmp(g_seh_jmp) == 0) {
            g_seh_armed = 1;
            reader->lpVtbl->SetStreamSelection(reader, 0xFFFFFFFEu /* MF_SOURCE_READER_ALL_STREAMS */, FALSE);
            g_seh_armed = 0;
        }
        CHECK(g_seh_code == SEH_CODE_MFR_SEL, "SetStreamSelection SEH caught (code=0x%lx)", (unsigned long)g_seh_code);
        CHECK(ms1.refs == 1 && ms1.release_hits == 1, "ms1 released once (refs=%ld hits=%ld)", (long)ms1.refs, (long)ms1.release_hits);
        CHECK(ms0.refs == 1 && ms0.release_hits == 1, "ms0 drained by UnwindUndo after ms1 SEH (refs=%ld hits=%ld)", (long)ms0.refs, (long)ms0.release_hits);

        reader->lpVtbl->Release(reader);
        CHECK(ms0.refs == 1 && ms1.refs == 1, "reader Release keeps exact stream refcounts (ms0=%ld ms1=%ld)", (long)ms0.refs, (long)ms1.refs);
    }

    if (pd) ((IUnknown *)pd)->lpVtbl->Release((IUnknown *)pd);
cleanup_mt:
    if (sd1) ((IUnknown *)sd1)->lpVtbl->Release((IUnknown *)sd1);
    if (sd0) ((IUnknown *)sd0)->lpVtbl->Release((IUnknown *)sd0);
    if (mt) ((IUnknown *)mt)->lpVtbl->Release((IUnknown *)mt);
}

/* =========================================================================
 * 4. ReadDirectoryChangesW / NtNotifyChangeDirectoryFile completion routine validation
 * ========================================================================= */
static volatile LONG g_dw_cb_hits = 0;
static void WINAPI valid_dw_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
    InterlockedIncrement(&g_dw_cb_hits);
}

typedef struct {
    union { LONG Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

typedef LONG (WINAPI *pfn_NtNotifyChangeDirectoryFile)(
    HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN);

static DWORD WINAPI sync_dir_touch_thread(void *arg)
{
    const WCHAR *fpath = (const WCHAR *)arg;
    Sleep(40);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    return 0;
}

static void test_dirwatch_completion_validation(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;
    wsprintfW(dir, L"%sh45_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    HANDLE hdir = CreateFileW(dir, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hdir != INVALID_HANDLE_VALUE, "CreateFileW temp dir");
    if (hdir == INVALID_HANDLE_VALUE) { RemoveDirectoryW(dir); return; }

    DWORD buf[256];
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);

    /* 4a0. Invalid handle precedence preserved over non-callable cb */
    SetLastError(0);
    BOOL ok = ReadDirectoryChangesW(INVALID_HANDLE_VALUE, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME,
                                    NULL, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)(uintptr_t)0xDEADu);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE,
          "ReadDirectoryChangesW bad handle precedes bad cb (ok=%d err=%lu)", (int)ok, (unsigned long)GetLastError());

    /* 4a. Unmapped/invalid completion routine rejected on ReadDirectoryChangesW */
    SetLastError(0);
    ok = ReadDirectoryChangesW(hdir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME,
                               NULL, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)(uintptr_t)0xDEADu);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "ReadDirectoryChangesW rejects unmapped cb (ok=%d err=%lu)", (int)ok, (unsigned long)GetLastError());

    /* 4b. Non-executable PAGE_READWRITE data page rejected on ReadDirectoryChangesW */
    void *rw_data = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_data != NULL, "VirtualAlloc rw_data");
    if (rw_data) {
        *(unsigned char *)rw_data = 0xC3; /* ret */
        SetLastError(0);
        ok = ReadDirectoryChangesW(hdir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME,
                                   NULL, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)rw_data);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "ReadDirectoryChangesW rejects non-exec RW cb (ok=%d err=%lu)", (int)ok, (unsigned long)GetLastError());
    }

    /* 4c. NtNotifyChangeDirectoryFile rejects unmapped and non-executable ApcRoutine */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtNotifyChangeDirectoryFile pNtNotify = nt ?
        (pfn_NtNotifyChangeDirectoryFile)(void *)GetProcAddress(nt, "NtNotifyChangeDirectoryFile") : NULL;
    CHECK(pNtNotify != NULL, "NtNotifyChangeDirectoryFile export");
    if (pNtNotify) {
        IOSB_ iosb = { { 0 }, 0 };
        LONG st = pNtNotify(hdir, NULL, (void *)(uintptr_t)0xDEADu, NULL, &iosb,
                            buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        CHECK((ULONG)st == 0xC000000Du, "NtNotifyChangeDirectoryFile rejects unmapped apc (st=0x%lx)", (unsigned long)st);
        if (rw_data) {
            st = pNtNotify(hdir, NULL, rw_data, NULL, &iosb,
                           buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
            CHECK((ULONG)st == 0xC000000Du, "NtNotifyChangeDirectoryFile rejects non-exec RW apc (st=0x%lx)", (unsigned long)st);
        }
    }

    /* 4d. Valid executable stub flipped to PAGE_READWRITE before delivery: apc_tramp skips safely */
    void *dyn_cb = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(dyn_cb != NULL, "VirtualAlloc dyn_cb");
    if (dyn_cb) {
        unsigned char *code = (unsigned char *)dyn_cb;
#ifdef _WIN64
        code[0] = 0xC3; /* ret */
#else
        code[0] = 0xC2; code[1] = 0x0C; code[2] = 0x00; /* ret 12 (stdcall 3 args) */
#endif
        memset(&ov, 0, sizeof ov);
        ok = ReadDirectoryChangesW(hdir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME,
                                   NULL, &ov, (LPOVERLAPPED_COMPLETION_ROUTINE)dyn_cb);
        CHECK(ok, "ReadDirectoryChangesW accepts valid exec stub (err=%lu)", (unsigned long)GetLastError());
        if (ok) {
            DWORD old = 0;
            VirtualProtect(dyn_cb, 4096, PAGE_READWRITE, &old); /* now non-executable! */
            wsprintfW(fpath, L"%s\\trigger1.txt", dir);
            HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            /* Pump alertable wait: apc_tramp must see !tt_code_callable and skip without crashing */
            for (int i = 0; i < 20; i++) {
                SleepEx(25, TRUE);
                if (ov.Internal != 0x103u /* STATUS_PENDING */) break;
            }
            CHECK(ov.Internal != 0x103u, "apc_tramp completed without crashing when stub flipped non-exec (Internal=0x%lx)",
                  (unsigned long)ov.Internal);
            DeleteFileW(fpath);
            /* Drain any buffered delete notification before next check */
            SleepEx(20, TRUE);
        }
        if (pNtNotify) {
            DWORD old = 0;
            VirtualProtect(dyn_cb, 4096, PAGE_EXECUTE_READWRITE, &old);
            IOSB_ iosb = { { 0x103 }, 0 };
            LONG st = pNtNotify(hdir, NULL, dyn_cb, NULL, &iosb,
                                buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
            CHECK(st == 0 || st == 0x103, "NtNotifyChangeDirectoryFile accepts valid exec stub (st=0x%lx)", (unsigned long)st);
            VirtualProtect(dyn_cb, 4096, PAGE_READWRITE, &old);
            wsprintfW(fpath, L"%s\\trigger_nt.txt", dir);
            HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            for (int i = 0; i < 20; i++) {
                SleepEx(25, TRUE);
                if (iosb.Status != 0x103) break;
            }
            CHECK(iosb.Status != 0x103, "nt_io_apc_tramp completed without crashing when stub flipped non-exec (Status=0x%lx)",
                  (unsigned long)iosb.Status);
            DeleteFileW(fpath);
            SleepEx(20, TRUE);

            /* 4d2. Synchronous NtNotifyChangeDirectoryFile queues nt_io_apc_tramp:
             * flip ApcRoutine to PAGE_READWRITE AFTER sync completion and BEFORE SleepEx(0, TRUE) */
            HANDLE hsync = CreateFileW(dir, FILE_LIST_DIRECTORY,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            CHECK(hsync != INVALID_HANDLE_VALUE, "CreateFileW sync temp dir");
            if (hsync != INVALID_HANDLE_VALUE) {
                VirtualProtect(dyn_cb, 4096, PAGE_EXECUTE_READWRITE, &old);
                wsprintfW(fpath, L"%s\\trigger_sync_nt.txt", dir);
                HANDLE th = CreateThread(NULL, 0, sync_dir_touch_thread, fpath, 0, NULL);
                IOSB_ siosb = { { 0x103 }, 0 };
                LONG sst = pNtNotify(hsync, NULL, dyn_cb, NULL, &siosb,
                                     buf, sizeof buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                CHECK(sst == 0, "sync NtNotifyChangeDirectoryFile completed (st=0x%lx)", (unsigned long)sst);
                /* Flip ApcRoutine non-exec before draining queued APC via SleepEx(0, TRUE) */
                VirtualProtect(dyn_cb, 4096, PAGE_READWRITE, &old);
                SleepEx(0, TRUE);
                CHECK(siosb.Status == 0, "sync nt_io_apc_tramp skipped non-exec stub safely (Status=0x%lx)", (unsigned long)siosb.Status);
                DeleteFileW(fpath);
                CloseHandle(hsync);
            }
        }
        VirtualFree(dyn_cb, 0, MEM_RELEASE);
    }

    /* 4e. Valid compiled completion routine still fires normally */
    g_dw_cb_hits = 0;
    memset(&ov, 0, sizeof ov);
    ok = ReadDirectoryChangesW(hdir, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME,
                               NULL, &ov, valid_dw_cb);
    CHECK(ok, "ReadDirectoryChangesW accepts valid compiled cb");
    if (ok) {
        wsprintfW(fpath, L"%s\\trigger2.txt", dir);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        for (int i = 0; i < 40 && !g_dw_cb_hits; i++) SleepEx(25, TRUE);
        CHECK(g_dw_cb_hits >= 1, "valid compiled completion routine fired (hits=%ld)", (long)g_dw_cb_hits);
        DeleteFileW(fpath);
    }

    if (rw_data) VirtualFree(rw_data, 0, MEM_RELEASE);
    CloseHandle(hdir);
    RemoveDirectoryW(dir);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    test_mft_enum_and_unregister();
    test_mfreader_set_stream_selection_unwind();
    test_dirwatch_completion_validation();
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H41_P0_MFT_MFR_DW_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H41_P0_MFT_MFR_DW_1440 OK (%d checks)\n", g_pass);
    return 0;
}
