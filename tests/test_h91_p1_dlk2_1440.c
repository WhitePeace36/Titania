/* Regression test for Bug Hunt 91 P1/P2 DLK Batch 2:
 *   1. H91-DLK-06 (src/mfformat.cpp): PresenterLookupClient::ReleaseServicePointers
 *      drops old_rgb before COM calls and holds old_c/old_t in tt::CallRefs across
 *      old_m->unpin()/old_c->Release() SEH unwinds (single and chained double-SEH),
 *      plus EvrVideoPresenter::apply_dst_to_mixer_type holds t in CallRefs across
 *      SetOutputType SEH unwind.
 *   2. H91-DLK-11 + sibling (src/dwrite_tables.cpp): dwrite_translate_color_run1
 *      SEH unwind in IDWriteFontFace::AddRef() (direct and via IDWriteTextLayout::Draw)
 *      and dwrite_run_advances_into early refs.undo(face) before adv.try_resize() on
 *      IDWriteFontFace1::Release() SEH unwind.
 *   3. H91-DLK-03 + siblings (src/mfengine.cpp): MFMediaEngine RemoveAllEffects
 *      re-arming double-SEH drain, Shutdown/gone/drop_program_objects double-SEH
 *      drain, worker-thread callback Shutdown+Release teardown, and worker ExitThread
 *      under tt_unwind_ending without deadlock or object leaks.
 *   4. x64 XMM6-15 preservation across exercised COM calls.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <d3d9.h>
#include <evr.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfmediaengine.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)

#define TEST_SEH_CODE1 0xE0009101u
#define TEST_SEH_CODE2 0xE0009102u

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_BEGIN() { xmm128_t _xmm_sv[10]; load_xmm_canary(_xmm_sv)
#define XMM_END(tag) CHECK(check_xmm_canary(_xmm_sv), "XMM6-15 clobbered in %s", (tag)); }
#else
#define XMM_BEGIN() {
#define XMM_END(tag) (void)(tag); }
#endif

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile LONG g_veh_hits = 0;
static volatile DWORD g_veh_last_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        (code == TEST_SEH_CODE1 || code == TEST_SEH_CODE2)) {
        g_veh_last_code = code;
        LONG h = InterlockedIncrement(&g_veh_hits);
        longjmp(g_veh_jmp, (int)h);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

/* =====================================================================
 * 1. H91-DLK-06 (src/mfformat.cpp): EvrVideoPresenter ReleaseServicePointers
 *    & apply_dst_to_mixer_type SEH unwind
 * ===================================================================== */

/* Tracked IMFMediaType / IMFVideoMediaType forwarding to a real IMFMediaType */
typedef struct {
    IMFMediaType iface;
    LONG refs;
    IMFMediaType *inner;
} TrackedMT;

static HRESULT STDMETHODCALLTYPE tmt_qi(IMFMediaType *self, REFIID iid, void **out)
{
    TrackedMT *m = (TrackedMT *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAttributes) ||
        IsEqualIID(iid, &IID_IMFMediaType) || IsEqualIID(iid, &IID_IMFVideoMediaType)) {
        InterlockedIncrement(&m->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tmt_addref(IMFMediaType *self) { return InterlockedIncrement(&((TrackedMT *)self)->refs); }
static ULONG STDMETHODCALLTYPE tmt_release(IMFMediaType *self) { return InterlockedDecrement(&((TrackedMT *)self)->refs); }
static HRESULT STDMETHODCALLTYPE tmt_GetItem(IMFMediaType *s, REFGUID k, PROPVARIANT *v) { return IMFMediaType_GetItem(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_GetItemType(IMFMediaType *s, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFMediaType_GetItemType(((TrackedMT *)s)->inner, k, t); }
static HRESULT STDMETHODCALLTYPE tmt_CompareItem(IMFMediaType *s, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFMediaType_CompareItem(((TrackedMT *)s)->inner, k, v, r); }
static HRESULT STDMETHODCALLTYPE tmt_Compare(IMFMediaType *s, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE t, BOOL *r) { return IMFMediaType_Compare(((TrackedMT *)s)->inner, o, t, r); }
static HRESULT STDMETHODCALLTYPE tmt_GetUINT32(IMFMediaType *s, REFGUID k, UINT32 *v) { return IMFMediaType_GetUINT32(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_GetUINT64(IMFMediaType *s, REFGUID k, UINT64 *v) { return IMFMediaType_GetUINT64(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_GetDouble(IMFMediaType *s, REFGUID k, double *v) { return IMFMediaType_GetDouble(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_GetGUID(IMFMediaType *s, REFGUID k, GUID *v) { return IMFMediaType_GetGUID(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_GetStringLength(IMFMediaType *s, REFGUID k, UINT32 *l) { return IMFMediaType_GetStringLength(((TrackedMT *)s)->inner, k, l); }
static HRESULT STDMETHODCALLTYPE tmt_GetString(IMFMediaType *s, REFGUID k, LPWSTR v, UINT32 sz, UINT32 *l) { return IMFMediaType_GetString(((TrackedMT *)s)->inner, k, v, sz, l); }
static HRESULT STDMETHODCALLTYPE tmt_GetAllocatedString(IMFMediaType *s, REFGUID k, LPWSTR *v, UINT32 *l) { return IMFMediaType_GetAllocatedString(((TrackedMT *)s)->inner, k, v, l); }
static HRESULT STDMETHODCALLTYPE tmt_GetBlobSize(IMFMediaType *s, REFGUID k, UINT32 *l) { return IMFMediaType_GetBlobSize(((TrackedMT *)s)->inner, k, l); }
static HRESULT STDMETHODCALLTYPE tmt_GetBlob(IMFMediaType *s, REFGUID k, UINT8 *b, UINT32 sz, UINT32 *l) { return IMFMediaType_GetBlob(((TrackedMT *)s)->inner, k, b, sz, l); }
static HRESULT STDMETHODCALLTYPE tmt_GetAllocatedBlob(IMFMediaType *s, REFGUID k, UINT8 **b, UINT32 *l) { return IMFMediaType_GetAllocatedBlob(((TrackedMT *)s)->inner, k, b, l); }
static HRESULT STDMETHODCALLTYPE tmt_GetUnknown(IMFMediaType *s, REFGUID k, REFIID riid, LPVOID *o) { return IMFMediaType_GetUnknown(((TrackedMT *)s)->inner, k, riid, o); }
static HRESULT STDMETHODCALLTYPE tmt_SetItem(IMFMediaType *s, REFGUID k, REFPROPVARIANT v) { return IMFMediaType_SetItem(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_DeleteItem(IMFMediaType *s, REFGUID k) { return IMFMediaType_DeleteItem(((TrackedMT *)s)->inner, k); }
static HRESULT STDMETHODCALLTYPE tmt_DeleteAllItems(IMFMediaType *s) { return IMFMediaType_DeleteAllItems(((TrackedMT *)s)->inner); }
static HRESULT STDMETHODCALLTYPE tmt_SetUINT32(IMFMediaType *s, REFGUID k, UINT32 v) { return IMFMediaType_SetUINT32(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_SetUINT64(IMFMediaType *s, REFGUID k, UINT64 v) { return IMFMediaType_SetUINT64(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_SetDouble(IMFMediaType *s, REFGUID k, double v) { return IMFMediaType_SetDouble(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_SetGUID(IMFMediaType *s, REFGUID k, REFGUID v) { return IMFMediaType_SetGUID(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_SetString(IMFMediaType *s, REFGUID k, LPCWSTR v) { return IMFMediaType_SetString(((TrackedMT *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_SetBlob(IMFMediaType *s, REFGUID k, const UINT8 *b, UINT32 sz) { return IMFMediaType_SetBlob(((TrackedMT *)s)->inner, k, b, sz); }
static HRESULT STDMETHODCALLTYPE tmt_SetUnknown(IMFMediaType *s, REFGUID k, IUnknown *u) { return IMFMediaType_SetUnknown(((TrackedMT *)s)->inner, k, u); }
static HRESULT STDMETHODCALLTYPE tmt_LockStore(IMFMediaType *s) { return IMFMediaType_LockStore(((TrackedMT *)s)->inner); }
static HRESULT STDMETHODCALLTYPE tmt_UnlockStore(IMFMediaType *s) { return IMFMediaType_UnlockStore(((TrackedMT *)s)->inner); }
static HRESULT STDMETHODCALLTYPE tmt_GetCount(IMFMediaType *s, UINT32 *c) { return IMFMediaType_GetCount(((TrackedMT *)s)->inner, c); }
static HRESULT STDMETHODCALLTYPE tmt_GetItemByIndex(IMFMediaType *s, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFMediaType_GetItemByIndex(((TrackedMT *)s)->inner, i, k, v); }
static HRESULT STDMETHODCALLTYPE tmt_CopyAllItems(IMFMediaType *s, IMFAttributes *d) { return IMFMediaType_CopyAllItems(((TrackedMT *)s)->inner, d); }
static HRESULT STDMETHODCALLTYPE tmt_GetMajorType(IMFMediaType *s, GUID *g) { return IMFMediaType_GetMajorType(((TrackedMT *)s)->inner, g); }
static HRESULT STDMETHODCALLTYPE tmt_IsCompressedFormat(IMFMediaType *s, BOOL *b) { return IMFMediaType_IsCompressedFormat(((TrackedMT *)s)->inner, b); }
static HRESULT STDMETHODCALLTYPE tmt_IsEqual(IMFMediaType *s, IMFMediaType *o, DWORD *f) { return IMFMediaType_IsEqual(((TrackedMT *)s)->inner, o, f); }
static HRESULT STDMETHODCALLTYPE tmt_GetRepresentation(IMFMediaType *s, GUID g, LPVOID *r) { return IMFMediaType_GetRepresentation(((TrackedMT *)s)->inner, g, r); }
static HRESULT STDMETHODCALLTYPE tmt_FreeRepresentation(IMFMediaType *s, GUID g, LPVOID r) { return IMFMediaType_FreeRepresentation(((TrackedMT *)s)->inner, g, r); }

static IMFMediaTypeVtbl g_tmt_vtbl = {
    tmt_qi, tmt_addref, tmt_release,
    tmt_GetItem, tmt_GetItemType, tmt_CompareItem, tmt_Compare,
    tmt_GetUINT32, tmt_GetUINT64, tmt_GetDouble, tmt_GetGUID,
    tmt_GetStringLength, tmt_GetString, tmt_GetAllocatedString,
    tmt_GetBlobSize, tmt_GetBlob, tmt_GetAllocatedBlob, tmt_GetUnknown,
    tmt_SetItem, tmt_DeleteItem, tmt_DeleteAllItems,
    tmt_SetUINT32, tmt_SetUINT64, tmt_SetDouble, tmt_SetGUID,
    tmt_SetString, tmt_SetBlob, tmt_SetUnknown,
    tmt_LockStore, tmt_UnlockStore, tmt_GetCount, tmt_GetItemByIndex, tmt_CopyAllItems,
    tmt_GetMajorType, tmt_IsCompressedFormat, tmt_IsEqual, tmt_GetRepresentation, tmt_FreeRepresentation
};

/* Custom IMFPresentationClock whose Release() can raise SEH */
typedef struct {
    IMFPresentationClock iface;
    LONG refs;
    int throw_on_release;
    DWORD seh_code;
} MockClock;

static HRESULT STDMETHODCALLTYPE mclk_qi(IMFPresentationClock *self, REFIID iid, void **out)
{
    MockClock *c = (MockClock *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFClock) || IsEqualIID(iid, &IID_IMFPresentationClock)) {
        InterlockedIncrement(&c->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mclk_addref(IMFPresentationClock *self) { return InterlockedIncrement(&((MockClock *)self)->refs); }
static ULONG STDMETHODCALLTYPE mclk_release(IMFPresentationClock *self)
{
    MockClock *c = (MockClock *)self;
    ULONG r = InterlockedDecrement(&c->refs);
    if (c->throw_on_release && r == 1) {
        c->throw_on_release = 0;
        RaiseException(c->seh_code ? c->seh_code : TEST_SEH_CODE2, 0, 0, NULL);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE mclk_GetClockCharacteristics(IMFPresentationClock *s, DWORD *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_GetCorrelatedTime(IMFPresentationClock *s, DWORD r, LONGLONG *ct, MFTIME *st) { (void)s; (void)r; if (ct) *ct = 0; if (st) *st = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_GetContinuityKey(IMFPresentationClock *s, DWORD *k) { (void)s; if (k) *k = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_GetState(IMFPresentationClock *s, DWORD r, MFCLOCK_STATE *st) { (void)s; (void)r; if (st) *st = MFCLOCK_STATE_STOPPED; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_GetProperties(IMFPresentationClock *s, MFCLOCK_PROPERTIES *p) { (void)s; if (p) memset(p, 0, sizeof *p); return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_SetTimeSource(IMFPresentationClock *s, IMFPresentationTimeSource *ts) { (void)s; (void)ts; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_GetTimeSource(IMFPresentationClock *s, IMFPresentationTimeSource **ts) { (void)s; if (ts) *ts = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mclk_GetTime(IMFPresentationClock *s, MFTIME *t) { (void)s; if (t) *t = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_AddClockStateSink(IMFPresentationClock *s, IMFClockStateSink *sk) { (void)s; (void)sk; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_RemoveClockStateSink(IMFPresentationClock *s, IMFClockStateSink *sk) { (void)s; (void)sk; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_Start(IMFPresentationClock *s, LONGLONG t) { (void)s; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_Stop(IMFPresentationClock *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mclk_Pause(IMFPresentationClock *s) { (void)s; return S_OK; }

static IMFPresentationClockVtbl g_mclk_vtbl = {
    mclk_qi, mclk_addref, mclk_release,
    mclk_GetClockCharacteristics, mclk_GetCorrelatedTime, mclk_GetContinuityKey,
    mclk_GetState, mclk_GetProperties,
    mclk_SetTimeSource, mclk_GetTimeSource, mclk_GetTime,
    mclk_AddClockStateSink, mclk_RemoveClockStateSink,
    mclk_Start, mclk_Stop, mclk_Pause
};

/* Custom IMFTransform (EVR mixer) whose Release() and SetOutputType() can raise SEH */
typedef struct {
    IMFTransform iface;
    LONG refs;
    TrackedMT *mt;
    int throw_on_release;
    int throw_on_set_output;
    DWORD seh_code;
} MockMixer;

static HRESULT STDMETHODCALLTYPE mmix_qi(IMFTransform *self, REFIID iid, void **out)
{
    MockMixer *m = (MockMixer *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFTransform)) {
        InterlockedIncrement(&m->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mmix_addref(IMFTransform *self) { return InterlockedIncrement(&((MockMixer *)self)->refs); }
static ULONG STDMETHODCALLTYPE mmix_release(IMFTransform *self)
{
    MockMixer *m = (MockMixer *)self;
    ULONG r = InterlockedDecrement(&m->refs);
    if (m->throw_on_release && r == 1) {
        m->throw_on_release = 0;
        RaiseException(m->seh_code ? m->seh_code : TEST_SEH_CODE1, 0, 0, NULL);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE mmix_GetStreamLimits(IMFTransform *s, DWORD *a, DWORD *b, DWORD *c, DWORD *d) { (void)s; if (a)*a=1; if (b)*b=1; if (c)*c=1; if (d)*d=1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_GetStreamCount(IMFTransform *s, DWORD *i, DWORD *o) { (void)s; if (i)*i=1; if (o)*o=1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_GetStreamIDs(IMFTransform *s, DWORD a, DWORD *b, DWORD c, DWORD *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_GetInputStreamInfo(IMFTransform *s, DWORD i, MFT_INPUT_STREAM_INFO *inf) { (void)s; (void)i; if (inf) memset(inf, 0, sizeof *inf); return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_GetOutputStreamInfo(IMFTransform *s, DWORD i, MFT_OUTPUT_STREAM_INFO *inf) { (void)s; (void)i; if (inf) memset(inf, 0, sizeof *inf); return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_GetAttributes(IMFTransform *s, IMFAttributes **a) { (void)s; if (a) *a = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_GetInputStreamAttributes(IMFTransform *s, DWORD i, IMFAttributes **a) { (void)s; (void)i; if (a) *a = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_GetOutputStreamAttributes(IMFTransform *s, DWORD i, IMFAttributes **a) { (void)s; (void)i; if (a) *a = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_DeleteInputStream(IMFTransform *s, DWORD i) { (void)s; (void)i; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_AddInputStreams(IMFTransform *s, DWORD n, DWORD *ids) { (void)s; (void)n; (void)ids; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_GetInputAvailableType(IMFTransform *s, DWORD i, DWORD idx, IMFMediaType **t) { (void)s; (void)i; (void)idx; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_GetOutputAvailableType(IMFTransform *self, DWORD id, DWORD idx, IMFMediaType **t)
{
    MockMixer *m = (MockMixer *)self;
    (void)id; (void)idx;
    if (!t || !m->mt) return E_NOTIMPL;
    InterlockedIncrement(&m->mt->refs);
    *t = &m->mt->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmix_SetInputType(IMFTransform *s, DWORD i, IMFMediaType *t, DWORD f) { (void)s; (void)i; (void)t; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_SetOutputType(IMFTransform *self, DWORD id, IMFMediaType *t, DWORD f)
{
    MockMixer *m = (MockMixer *)self;
    (void)id; (void)t; (void)f;
    if (m->throw_on_set_output) {
        m->throw_on_set_output = 0;
        RaiseException(TEST_SEH_CODE1, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmix_GetInputCurrentType(IMFTransform *self, DWORD id, IMFMediaType **t)
{
    MockMixer *m = (MockMixer *)self;
    (void)id;
    if (!t || !m->mt) return E_NOTIMPL;
    InterlockedIncrement(&m->mt->refs);
    *t = &m->mt->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmix_GetOutputCurrentType(IMFTransform *self, DWORD id, IMFMediaType **t)
{
    return mmix_GetInputCurrentType(self, id, t);
}
static HRESULT STDMETHODCALLTYPE mmix_GetInputStatus(IMFTransform *s, DWORD i, DWORD *f) { (void)s; (void)i; if (f) *f = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_GetOutputStatus(IMFTransform *s, DWORD *f) { (void)s; if (f) *f = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_SetOutputBounds(IMFTransform *s, LONGLONG a, LONGLONG b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_ProcessEvent(IMFTransform *s, DWORD i, IMFMediaEvent *e) { (void)s; (void)i; (void)e; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmix_ProcessMessage(IMFTransform *s, MFT_MESSAGE_TYPE m, ULONG_PTR p) { (void)s; (void)m; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_ProcessInput(IMFTransform *s, DWORD i, IMFSample *smp, DWORD f) { (void)s; (void)i; (void)smp; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmix_ProcessOutput(IMFTransform *s, DWORD f, DWORD n, MFT_OUTPUT_DATA_BUFFER *bufs, DWORD *st)
{
    (void)s; (void)f;
    if (st) *st = 0;
    if (n && bufs && bufs[0].pSample) {
        IMFMediaBuffer *b = NULL;
        if (SUCCEEDED(IMFSample_GetBufferByIndex(bufs[0].pSample, 0, &b)) && b) {
            BYTE *p = NULL; DWORD mx = 0, cl = 0;
            if (SUCCEEDED(IMFMediaBuffer_Lock(b, &p, &mx, &cl)) && p && mx) {
                memset(p, 0x5A, mx);
                IMFMediaBuffer_Unlock(b);
                IMFMediaBuffer_SetCurrentLength(b, mx);
            }
            IMFMediaBuffer_Release(b);
        }
        IMFSample_SetSampleTime(bufs[0].pSample, 12345);
    }
    return S_OK;
}

static IMFTransformVtbl g_mmix_vtbl = {
    mmix_qi, mmix_addref, mmix_release,
    mmix_GetStreamLimits, mmix_GetStreamCount, mmix_GetStreamIDs,
    mmix_GetInputStreamInfo, mmix_GetOutputStreamInfo,
    mmix_GetAttributes, mmix_GetInputStreamAttributes, mmix_GetOutputStreamAttributes,
    mmix_DeleteInputStream, mmix_AddInputStreams,
    mmix_GetInputAvailableType, mmix_GetOutputAvailableType,
    mmix_SetInputType, mmix_SetOutputType,
    mmix_GetInputCurrentType, mmix_GetOutputCurrentType,
    mmix_GetInputStatus, mmix_GetOutputStatus,
    mmix_SetOutputBounds, mmix_ProcessEvent, mmix_ProcessMessage,
    mmix_ProcessInput, mmix_ProcessOutput
};

/* Minimal IMediaEventSink + IMFTopologyServiceLookup */
typedef struct { IUnknown iface; LONG refs; } MockSink;
static HRESULT STDMETHODCALLTYPE msink_qi(IUnknown *s, REFIID iid, void **o)
{
    (void)iid;
    InterlockedIncrement(&((MockSink *)s)->refs);
    *o = s;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE msink_ar(IUnknown *s) { return InterlockedIncrement(&((MockSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE msink_rel(IUnknown *s) { return InterlockedDecrement(&((MockSink *)s)->refs); }
static IUnknownVtbl g_msink_vtbl = { msink_qi, msink_ar, msink_rel };

typedef struct {
    IMFTopologyServiceLookup iface;
    LONG refs;
    MockMixer *mixer;
    MockClock *clock;
    MockSink *events;
} MockLookup;

static HRESULT STDMETHODCALLTYPE ml_qi(IMFTopologyServiceLookup *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFTopologyServiceLookup)) {
        InterlockedIncrement(&((MockLookup *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ml_ar(IMFTopologyServiceLookup *s) { return InterlockedIncrement(&((MockLookup *)s)->refs); }
static ULONG STDMETHODCALLTYPE ml_rel(IMFTopologyServiceLookup *s) { return InterlockedDecrement(&((MockLookup *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ml_lookup(IMFTopologyServiceLookup *s, MF_SERVICE_LOOKUP_TYPE t, DWORD idx, REFGUID svc, REFIID riid, LPVOID *objs, DWORD *n)
{
    MockLookup *l = (MockLookup *)s;
    (void)t; (void)idx; (void)svc;
    if (!objs || !n || !*n) return E_INVALIDARG;
    if (IsEqualIID(riid, &IID_IMFTransform) && l->mixer) {
        InterlockedIncrement(&l->mixer->refs);
        objs[0] = &l->mixer->iface;
        *n = 1;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFClock) && l->clock) {
        InterlockedIncrement(&l->clock->refs);
        objs[0] = &l->clock->iface;
        *n = 1;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMediaEventSink) && l->events) {
        InterlockedIncrement(&l->events->refs);
        objs[0] = &l->events->iface;
        *n = 1;
        return S_OK;
    }
    *n = 0;
    return MF_E_NOT_FOUND;
}
static IMFTopologyServiceLookupVtbl g_ml_vtbl = { ml_qi, ml_ar, ml_rel, ml_lookup };

static void test_h91_dlk06_evr_presenter(void)
{
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(evr != NULL, "H91-DLK-06 LoadLibrary(evr.dll)");
    if (!evr) return;
    typedef HRESULT (WINAPI *pMFCreateVideoPresenter)(IUnknown *, REFIID, REFIID, void **);
    pMFCreateVideoPresenter fn_pres = (pMFCreateVideoPresenter)(void *)GetProcAddress(evr, "MFCreateVideoPresenter");
    CHECK(fn_pres != NULL, "H91-DLK-06 GetProcAddress(MFCreateVideoPresenter)");
    if (!fn_pres) { FreeLibrary(evr); return; }

    IMFVideoPresenter *pres = NULL;
    HRESULT hr = fn_pres(NULL, &IID_IDirect3DDevice9, &IID_IMFVideoPresenter, (void **)&pres);
    CHECK(hr == S_OK && pres, "H91-DLK-06 MFCreateVideoPresenter hr=%#lx", (unsigned long)hr);
    if (!pres) { FreeLibrary(evr); return; }

    IMFTopologyServiceLookupClient *lc = NULL;
    IMFVideoDisplayControl *dc = NULL;
    hr = IMFVideoPresenter_QueryInterface(pres, &IID_IMFTopologyServiceLookupClient, (void **)&lc);
    CHECK(hr == S_OK && lc, "H91-DLK-06 QI IMFTopologyServiceLookupClient");
    IMFVideoPresenter_QueryInterface(pres, &IID_IMFVideoDisplayControl, (void **)&dc);
    CHECK(dc != NULL, "H91-DLK-06 QI IMFVideoDisplayControl");

    IMFMediaType *inner_mt = NULL;
    hr = MFCreateMediaType(&inner_mt);
    CHECK(hr == S_OK && inner_mt, "H91-DLK-06 MFCreateMediaType");
    if (!lc || !dc || !inner_mt) { REL(inner_mt); REL(dc); REL(lc); REL(pres); FreeLibrary(evr); return; }
    IMFMediaType_SetGUID(inner_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(inner_mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    IMFMediaType_SetUINT64(inner_mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 48);

    TrackedMT mt = { { &g_tmt_vtbl }, 1, inner_mt };
    MockClock clk = { { &g_mclk_vtbl }, 1, 0, TEST_SEH_CODE2 };
    MockMixer mix = { { &g_mmix_vtbl }, 1, &mt, 0, 0, TEST_SEH_CODE1 };
    MockSink evs = { { &g_msink_vtbl }, 1 };
    MockLookup lkp = { { &g_ml_vtbl }, 1, &mix, &clk, &evs };

    /* Case A: mixer->Release() raises SEH -> old_c and old_t must BOTH still be released, old_rgb freed */
    XMM_BEGIN();
    hr = IMFTopologyServiceLookupClient_InitServicePointers(lc, &lkp.iface);
    XMM_END("EvrPresenter::InitServicePointers");
    CHECK(hr == S_OK && mix.refs == 2 && clk.refs == 2 && evs.refs == 1,
          "H91-DLK-06A InitServicePointers hr=%#lx refs mix=%ld clk=%ld ev=%ld",
          (unsigned long)hr, (long)mix.refs, (long)clk.refs, (long)evs.refs);

    CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0) == S_OK && mt.refs == 2,
          "H91-DLK-06A INVALIDATEMEDIATYPE populated media_type_ (mt.refs=%ld)", (long)mt.refs);
    CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_PROCESSINPUTNOTIFY, 0) == S_OK,
          "H91-DLK-06A PROCESSINPUTNOTIFY populated frame_rgb32_");

    mix.throw_on_release = 1;
    clk.throw_on_release = 0;
    g_veh_hits = 0;
    g_veh_last_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IMFTopologyServiceLookupClient_ReleaseServicePointers(lc);
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
    }
    CHECK(g_veh_hits == 1 && g_veh_last_code == TEST_SEH_CODE1 &&
          mix.refs == 1 && clk.refs == 1 && mt.refs == 1 &&
          IMFVideoDisplayControl_RepaintVideo(dc) == MF_E_SHUTDOWN,
          "H91-DLK-06A single-SEH ReleaseServicePointers hits=%ld mix=%ld clk=%ld mt=%ld",
          (long)g_veh_hits, (long)mix.refs, (long)clk.refs, (long)mt.refs);

    /* Case B: chained double-SEH (mixer->Release() raises SEH #1 AND clock->Release() raises SEH #2)
     * -> old_t must STILL be released via re-arming CallRefs unwind! */
    hr = IMFTopologyServiceLookupClient_InitServicePointers(lc, &lkp.iface);
    CHECK(hr == S_OK && mix.refs == 2 && clk.refs == 2, "H91-DLK-06B re-InitServicePointers");
    CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0) == S_OK && mt.refs == 2,
          "H91-DLK-06B INVALIDATEMEDIATYPE mt.refs=%ld", (long)mt.refs);
    CHECK(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_PROCESSINPUTNOTIFY, 0) == S_OK,
          "H91-DLK-06B PROCESSINPUTNOTIFY");

    mix.throw_on_release = 1;
    clk.throw_on_release = 1;
    g_veh_hits = 0;
    g_veh_last_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IMFTopologyServiceLookupClient_ReleaseServicePointers(lc);
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
    }
    CHECK(g_veh_hits == 2 && g_veh_last_code == TEST_SEH_CODE2 &&
          mix.refs == 1 && clk.refs == 1 && mt.refs == 1,
          "H91-DLK-06B double-SEH ReleaseServicePointers hits=%ld mix=%ld clk=%ld mt=%ld",
          (long)g_veh_hits, (long)mix.refs, (long)clk.refs, (long)mt.refs);

    /* Case C: apply_dst_to_mixer_type SEH inside SetOutputType must not leak t */
    hr = IMFTopologyServiceLookupClient_InitServicePointers(lc, &lkp.iface);
    CHECK(hr == S_OK && mix.refs == 2 && clk.refs == 2, "H91-DLK-06C re-InitServicePointers");
    mix.throw_on_set_output = 1;
    g_veh_hits = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0);
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
    }
    CHECK(g_veh_hits == 1 && mt.refs == 1,
          "H91-DLK-06C apply_dst_to_mixer_type SetOutputType SEH no mt leak (hits=%ld mt.refs=%ld)",
          (long)g_veh_hits, (long)mt.refs);

    XMM_BEGIN();
    hr = IMFTopologyServiceLookupClient_ReleaseServicePointers(lc);
    XMM_END("EvrPresenter::ReleaseServicePointers");
    CHECK(hr == S_OK && mix.refs == 1 && clk.refs == 1 && mt.refs == 1,
          "H91-DLK-06C clean ReleaseServicePointers hr=%#lx mix=%ld clk=%ld mt=%ld",
          (unsigned long)hr, (long)mix.refs, (long)clk.refs, (long)mt.refs);

    REL(inner_mt);
    REL(dc);
    REL(lc);
    REL(pres);
    FreeLibrary(evr);
}

/* =====================================================================
 * 2. H91-DLK-11 + sibling (src/dwrite_tables.cpp):
 *    - TranslateColorGlyphRun SEH in fontFace->AddRef() (direct + via IDWriteTextLayout)
 *    - dwrite_run_advances_into SEH in fontFace->Release() (TranslateColorGlyphRun + CreateGlyphRunAnalysis)
 * ===================================================================== */
typedef struct { IDWriteFontFileStream s; BYTE *p; UINT64 n; } DWMem;
static HRESULT STDMETHODCALLTYPE dw_st_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE dw_st_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE dw_st_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ DWMem *m = (DWMem *)s; if (off > m->n || n > m->n - off) return E_FAIL; *p = m->p + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE dw_st_rel(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE dw_st_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((DWMem *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE dw_st_time(IDWriteFontFileStream *s, UINT64 *t) { *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl g_dw_st_vtbl = { dw_st_qi, dw_st_ref, dw_st_ref, dw_st_read, dw_st_rel, dw_st_size, dw_st_time };

static HRESULT STDMETHODCALLTYPE dw_ld_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE dw_ld_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE dw_ld_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{ (void)l; if (n != sizeof(DWMem *)) return E_INVALIDARG; *s = &(*(DWMem *const *)k)->s; return S_OK; }
static IDWriteFontFileLoaderVtbl g_dw_ld_vtbl = { dw_ld_qi, dw_ld_ref, dw_ld_ref, dw_ld_create };
static IDWriteFontFileLoader g_dw_loader = { &g_dw_ld_vtbl };

static void w16be(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void w32be(BYTE *p, UINT v) { w16be(p, v >> 16); w16be(p + 2, v); }
static UINT r16be(const BYTE *p) { return ((UINT)p[0] << 8) | p[1]; }
static UINT r32be(const BYTE *p) { return (r16be(p) << 16) | r16be(p + 2); }
typedef struct { char tag[5]; const BYTE *p; UINT n; } SfntTbl;
static int tbl_cmp(const void *a, const void *b) { return memcmp(((const SfntTbl *)a)->tag, ((const SfntTbl *)b)->tag, 4); }

static BYTE *build_colr_font(const BYTE *src, UINT64 size, const BYTE *colr, UINT colr_n, const BYTE *cpal, UINT cpal_n, UINT *out_n)
{
    SfntTbl t[64];
    int n = 0;
    for (UINT i = 0; i < r16be(src + 4) && n < 60; i++) {
        const BYTE *rec = src + 12 + 16 * i;
        if (!memcmp(rec, "COLR", 4) || !memcmp(rec, "CPAL", 4)) continue;
        if ((UINT64)r32be(rec + 8) + r32be(rec + 12) > size) continue;
        memcpy(t[n].tag, rec, 4); t[n].tag[4] = 0;
        t[n].p = src + r32be(rec + 8); t[n].n = r32be(rec + 12);
        n++;
    }
    memcpy(t[n].tag, "COLR", 5); t[n].p = colr; t[n].n = colr_n; n++;
    memcpy(t[n].tag, "CPAL", 5); t[n].p = cpal; t[n].n = cpal_n; n++;
    qsort(t, (size_t)n, sizeof *t, tbl_cmp);
    UINT off = 12 + 16 * (UINT)n, total = off;
    for (int i = 0; i < n; i++) total += (t[i].n + 3) & ~3u;
    BYTE *out = (BYTE *)calloc(1, total);
    w32be(out, 0x10000); w16be(out + 4, (UINT)n);
    for (int i = 0; i < n; i++) {
        BYTE *rec = out + 12 + 16 * i;
        memcpy(rec, t[i].tag, 4); w32be(rec + 8, off); w32be(rec + 12, t[i].n);
        memcpy(out + off, t[i].p, t[i].n);
        off += (t[i].n + 3) & ~3u;
    }
    *out_n = total;
    return out;
}

static BYTE *read_arial_bytes(IDWriteFontCollection *coll, UINT64 *out_size)
{
    UINT32 idx = 0, one = 1, ks = 0;
    BOOL ex = FALSE;
    IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFontFace *face = NULL;
    IDWriteFontFile *file = NULL; IDWriteFontFileLoader *ld = NULL; IDWriteFontFileStream *s = NULL;
    const void *key = NULL, *p = NULL; void *ctx = NULL; BYTE *buf = NULL;
    IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &ex);
    if (!ex) return NULL;
    if (FAILED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) || !fam) return NULL;
    if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, 400, 5, 0, &font)) && font &&
        SUCCEEDED(IDWriteFont_CreateFontFace(font, &face)) && face &&
        SUCCEEDED(IDWriteFontFace_GetFiles(face, &one, &file)) && file &&
        SUCCEEDED(IDWriteFontFile_GetReferenceKey(file, &key, &ks)) &&
        SUCCEEDED(IDWriteFontFile_GetLoader(file, &ld)) && ld &&
        SUCCEEDED(IDWriteFontFileLoader_CreateStreamFromKey(ld, key, ks, &s)) && s) {
        IDWriteFontFileStream_GetFileSize(s, out_size);
        if (SUCCEEDED(IDWriteFontFileStream_ReadFileFragment(s, &p, 0, *out_size, &ctx))) {
            buf = (BYTE *)malloc((size_t)*out_size);
            if (buf) memcpy(buf, p, (size_t)*out_size);
            IDWriteFontFileStream_ReleaseFileFragment(s, ctx);
        }
    }
    REL(s); REL(ld); REL(file); REL(face); REL(font); REL(fam);
    return buf;
}

static ULONG (STDMETHODCALLTYPE *g_dw_orig_addref)(IDWriteFontFace2 *);
static ULONG (STDMETHODCALLTYPE *g_dw_orig_release)(IDWriteFontFace2 *);
static int g_dw_throw_addref = 0;
static int g_dw_throw_release = 0;

static ULONG STDMETHODCALLTYPE hk_dw_addref(IDWriteFontFace2 *f)
{
    if (g_dw_throw_addref) {
        g_dw_throw_addref = 0;
        RaiseException(TEST_SEH_CODE1, 0, 0, NULL);
    }
    return g_dw_orig_addref(f);
}

static ULONG STDMETHODCALLTYPE hk_dw_release(IDWriteFontFace2 *f)
{
    ULONG r = g_dw_orig_release(f);
    if (g_dw_throw_release) {
        g_dw_throw_release = 0;
        RaiseException(TEST_SEH_CODE1, 0, 0, NULL);
    }
    return r;
}

/* Custom IDWriteTextRenderer that invokes TranslateColorGlyphRun on our hooked COLR face */
typedef struct {
    IDWriteTextRenderer iface;
    LONG refs;
    IDWriteFactory4 *f4;
    IDWriteFontFace2 *colr_face;
    UINT16 gA;
    int draw_calls;
} LayoutColorRenderer;

static HRESULT STDMETHODCALLTYPE lcr_qi(IDWriteTextRenderer *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWritePixelSnapping) || IsEqualIID(r, &IID_IDWriteTextRenderer)) {
        InterlockedIncrement(&((LayoutColorRenderer *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE lcr_ar(IDWriteTextRenderer *s) { return InterlockedIncrement(&((LayoutColorRenderer *)s)->refs); }
static ULONG STDMETHODCALLTYPE lcr_rel(IDWriteTextRenderer *s) { return InterlockedDecrement(&((LayoutColorRenderer *)s)->refs); }
static HRESULT STDMETHODCALLTYPE lcr_IsPixelSnappingDisabled(IDWriteTextRenderer *s, void *c, BOOL *d) { (void)s; (void)c; *d = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE lcr_GetCurrentTransform(IDWriteTextRenderer *s, void *c, DWRITE_MATRIX *m) { (void)s; (void)c; m->m11=1;m->m12=0;m->m21=0;m->m22=1;m->dx=0;m->dy=0; return S_OK; }
static HRESULT STDMETHODCALLTYPE lcr_GetPixelsPerDip(IDWriteTextRenderer *s, void *c, FLOAT *p) { (void)s; (void)c; *p = 1.0f; return S_OK; }
static HRESULT STDMETHODCALLTYPE lcr_DrawGlyphRun(IDWriteTextRenderer *s, void *ctx, FLOAT x, FLOAT y,
    DWRITE_MEASURING_MODE mode, const DWRITE_GLYPH_RUN *gr, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, IUnknown *eff)
{
    LayoutColorRenderer *r = (LayoutColorRenderer *)s;
    (void)ctx; (void)desc; (void)eff;
    r->draw_calls++;
    DWRITE_GLYPH_RUN colr_run = *gr;
    UINT16 g = r->gA;
    colr_run.fontFace = (IDWriteFontFace *)r->colr_face;
    colr_run.glyphCount = 1;
    colr_run.glyphIndices = &g;
    colr_run.glyphAdvances = NULL;
    colr_run.glyphOffsets = NULL;
    D2D1_POINT_2F pt = { x, y };
    IDWriteColorGlyphRunEnumerator1 *en = NULL;
    HRESULT hr = IDWriteFactory4_TranslateColorGlyphRun(r->f4, pt, &colr_run, NULL,
        DWRITE_GLYPH_IMAGE_FORMATS_COLR, mode, NULL, 0, &en);
    REL(en);
    return hr;
}
static HRESULT STDMETHODCALLTYPE lcr_DrawUnderline(IDWriteTextRenderer *s, void *c, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, IUnknown *e) { (void)s;(void)c;(void)x;(void)y;(void)u;(void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE lcr_DrawStrikethrough(IDWriteTextRenderer *s, void *c, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *st, IUnknown *e) { (void)s;(void)c;(void)x;(void)y;(void)st;(void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE lcr_DrawInlineObject(IDWriteTextRenderer *s, void *c, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sv, BOOL rtl, IUnknown *e) { (void)s;(void)c;(void)x;(void)y;(void)o;(void)sv;(void)rtl;(void)e; return S_OK; }

static IDWriteTextRendererVtbl g_lcr_vtbl = {
    lcr_qi, lcr_ar, lcr_rel,
    lcr_IsPixelSnappingDisabled, lcr_GetCurrentTransform, lcr_GetPixelsPerDip,
    lcr_DrawGlyphRun, lcr_DrawUnderline, lcr_DrawStrikethrough, lcr_DrawInlineObject
};

static void test_h91_dlk11_dwrite(void)
{
    IDWriteFactory2 *f2 = NULL;
    IDWriteFactory4 *f4 = NULL;
    IDWriteFontCollection *coll = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown **)&f2);
    CHECK(hr == S_OK && f2, "H91-DLK-11 DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!f2) return;
    hr = IDWriteFactory2_QueryInterface(f2, &IID_IDWriteFactory4, (void **)&f4);
    CHECK(hr == S_OK && f4, "H91-DLK-11 QI IDWriteFactory4 hr=%#lx", (unsigned long)hr);
    IDWriteFactory2_GetSystemFontCollection(f2, &coll, FALSE);
    UINT64 arial_sz = 0;
    BYTE *arial = coll ? read_arial_bytes(coll, &arial_sz) : NULL;
    CHECK(arial && arial_sz > 12 && r32be(arial) == 0x10000, "H91-DLK-11 read Arial TTF");
    if (!arial || !f4) { free(arial); REL(coll); REL(f4); REL(f2); return; }

    IDWriteFactory2_RegisterFontFileLoader(f2, &g_dw_loader);
    DWMem mem_plain = { { &g_dw_st_vtbl }, arial, arial_sz };
    DWMem *mp = &mem_plain;
    IDWriteFontFile *ff_plain = NULL; IDWriteFontFace *face_plain = NULL;
    UINT16 gA = 0, gB = 0, gC = 0;
    if (SUCCEEDED(IDWriteFactory2_CreateCustomFontFileReference(f2, &mp, sizeof mp, &g_dw_loader, &ff_plain)) &&
        SUCCEEDED(IDWriteFactory2_CreateFontFace(f2, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &ff_plain, 0, 0, &face_plain))) {
        UINT32 cps[3] = { 'A', 'B', 'C' }; UINT16 gs[3] = { 0, 0, 0 };
        IDWriteFontFace_GetGlyphIndices(face_plain, cps, 3, gs);
        gA = gs[0]; gB = gs[1]; gC = gs[2];
    }
    REL(face_plain); REL(ff_plain);
    CHECK(gA && gB && gC, "H91-DLK-11 glyph indices %u %u %u", gA, gB, gC);

    BYTE colr[14 + 6 + 8];
    memset(colr, 0, sizeof colr);
    w16be(colr + 2, 1); w32be(colr + 4, 14); w32be(colr + 8, 20); w16be(colr + 12, 2);
    w16be(colr + 14, gA); w16be(colr + 16, 0); w16be(colr + 18, 2);
    w16be(colr + 20, gB); w16be(colr + 22, 0); w16be(colr + 24, gC); w16be(colr + 26, 0xFFFF);
    static const BYTE cpal[] = { 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 14, 0, 0, 0, 0, 255, 255 };
    UINT made_n = 0;
    BYTE *made = build_colr_font(arial, arial_sz, colr, sizeof colr, cpal, sizeof cpal, &made_n);
    DWMem mem_colr = { { &g_dw_st_vtbl }, made, made_n };
    DWMem *mc = &mem_colr;
    IDWriteFontFile *ff_colr = NULL; IDWriteFontFace *face0 = NULL; IDWriteFontFace2 *face2 = NULL;
    if (SUCCEEDED(IDWriteFactory2_CreateCustomFontFileReference(f2, &mc, sizeof mc, &g_dw_loader, &ff_colr)) &&
        SUCCEEDED(IDWriteFactory2_CreateFontFace(f2, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &ff_colr, 0, 0, &face0))) {
        IDWriteFontFace_QueryInterface(face0, &IID_IDWriteFontFace2, (void **)&face2);
    }
    REL(face0); REL(ff_colr);
    CHECK(face2 != NULL && IDWriteFontFace2_IsColorFont(face2), "H91-DLK-11 COLR face created");
    if (!face2) {
        IDWriteFactory2_UnregisterFontFileLoader(f2, &g_dw_loader);
        free(made); free(arial); REL(coll); REL(f4); REL(f2);
        return;
    }

    IDWriteFontFace2Vtbl *orig_vt = face2->lpVtbl;
    IDWriteFontFace2Vtbl hook_vt = *orig_vt;
    g_dw_orig_addref = orig_vt->AddRef;
    g_dw_orig_release = orig_vt->Release;
    hook_vt.AddRef = hk_dw_addref;
    hook_vt.Release = hk_dw_release;

    UINT16 glyphs[1] = { gA };
    DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)face2, 20.f, 1, glyphs, NULL, NULL, FALSE, 0 };
    D2D1_POINT_2F pt0 = { 0.f, 0.f };
    ULONG rc0 = get_refcount(face2);

    /* Case A: fontFace->AddRef() raises SEH in dwrite_translate_color_run1 */
    g_dw_throw_addref = 1;
    g_veh_hits = 0;
    IDWriteColorGlyphRunEnumerator1 *en = NULL;
    face2->lpVtbl = &hook_vt;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
            DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &en);
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
    }
    face2->lpVtbl = orig_vt;
    CHECK(g_veh_hits == 1 && !en && get_refcount(face2) == rc0,
          "H91-DLK-11A TranslateColorGlyphRun AddRef SEH clean (hits=%ld rc=%lu/%lu)",
          (long)g_veh_hits, (unsigned long)get_refcount(face2), (unsigned long)rc0);

    /* Case B: fontFace->Release() raises SEH inside dwrite_run_advances_into (TranslateColorGlyphRun) */
    g_dw_throw_release = 1;
    g_veh_hits = 0;
    face2->lpVtbl = &hook_vt;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
            DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &en);
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
    }
    face2->lpVtbl = orig_vt;
    CHECK(g_veh_hits == 1 && !en && get_refcount(face2) == rc0,
          "H91-DLK-11B TranslateColorGlyphRun dwrite_run_advances Release SEH clean (hits=%ld rc=%lu/%lu)",
          (long)g_veh_hits, (unsigned long)get_refcount(face2), (unsigned long)rc0);

    /* Case C: ComputeGlyphOrigins (glyphAdvances == NULL -> dwrite_run_advances) Release SEH */
    g_dw_throw_release = 1;
    g_veh_hits = 0;
    D2D1_POINT_2F origins[1] = { { 0.f, 0.f } };
    face2->lpVtbl = &hook_vt;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IDWriteFactory4_ComputeGlyphOrigins(f4, &run, DWRITE_MEASURING_MODE_NATURAL, pt0, NULL, origins);
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
    }
    face2->lpVtbl = orig_vt;
    CHECK(g_veh_hits == 1 && get_refcount(face2) == rc0,
          "H91-DLK-11C ComputeGlyphOrigins dwrite_run_advances Release SEH clean (hits=%ld rc=%lu/%lu)",
          (long)g_veh_hits, (unsigned long)get_refcount(face2), (unsigned long)rc0);

    /* Case D: IDWriteTextLayout::Draw with custom renderer -> TranslateColorGlyphRun AddRef SEH */
    IDWriteTextFormat *tf = NULL;
    IDWriteTextLayout *tl = NULL;
    hr = IDWriteFactory2_CreateTextFormat(f2, L"Arial", NULL, DWRITE_FONT_WEIGHT_REGULAR,
        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 20.f, L"en-us", &tf);
    if (SUCCEEDED(hr) && tf) {
        hr = IDWriteFactory2_CreateTextLayout(f2, L"A", 1, tf, 200.f, 100.f, &tl);
    }
    CHECK(tl != NULL, "H91-DLK-11D IDWriteTextLayout created");
    if (tl) {
        LayoutColorRenderer lcr = { { &g_lcr_vtbl }, 1, f4, face2, gA, 0 };
        g_dw_throw_addref = 1;
        g_veh_hits = 0;
        face2->lpVtbl = &hook_vt;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IDWriteTextLayout_Draw(tl, NULL, &lcr.iface, 0.f, 0.f);
            g_veh_armed = 0;
        } else {
            g_veh_armed = 0;
        }
        face2->lpVtbl = orig_vt;
        CHECK(g_veh_hits == 1 && lcr.draw_calls >= 1 && get_refcount(face2) == rc0 && lcr.refs == 1,
              "H91-DLK-11D TextLayout::Draw AddRef SEH clean (hits=%ld calls=%d rc=%lu/%lu lcr=%ld)",
              (long)g_veh_hits, lcr.draw_calls, (unsigned long)get_refcount(face2), (unsigned long)rc0, (long)lcr.refs);
        REL(tl);
    }
    REL(tf);

    /* Normal post-SEH sanity + XMM6-15 check */
    XMM_BEGIN();
    hr = IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
        DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &en);
    XMM_END("DWrite::TranslateColorGlyphRun");
    CHECK(hr == S_OK && en != NULL, "H91-DLK-11 post-SEH TranslateColorGlyphRun S_OK");
    REL(en);
    CHECK(get_refcount(face2) == rc0, "H91-DLK-11 final face2 refcount intact (%lu/%lu)",
          (unsigned long)get_refcount(face2), (unsigned long)rc0);

    REL(face2);
    IDWriteFactory2_UnregisterFontFileLoader(f2, &g_dw_loader);
    free(made);
    free(arial);
    REL(coll);
    REL(f4);
    REL(f2);
}

/* =====================================================================
 * 3. H91-DLK-03 (src/mfengine.cpp): MFMediaEngine teardown,
 *    RemoveAllEffects, drop_program_objects & worker unwind
 * ===================================================================== */
typedef struct {
    IUnknown iface;
    LONG refs;
    int throw_on_release;
    DWORD seh_code;
    HANDLE signal_on_one;
} TrackedObj;

static HRESULT STDMETHODCALLTYPE tobj_qi(IUnknown *s, REFIID iid, void **o)
{
    (void)iid;
    if (!o) return E_POINTER;
    InterlockedIncrement(&((TrackedObj *)s)->refs);
    *o = s;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE tobj_ar(IUnknown *s) { return InterlockedIncrement(&((TrackedObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE tobj_rel(IUnknown *s)
{
    TrackedObj *t = (TrackedObj *)s;
    ULONG r = InterlockedDecrement(&t->refs);
    if (r == 1 && t->signal_on_one) SetEvent(t->signal_on_one);
    if (t->throw_on_release && r == 1) {
        t->throw_on_release = 0;
        RaiseException(t->seh_code ? t->seh_code : TEST_SEH_CODE1, 0, 0, NULL);
    }
    return r;
}
static IUnknownVtbl g_tobj_vtbl = { tobj_qi, tobj_ar, tobj_rel };

typedef struct {
    IMFMediaEngineNotify iface;
    LONG refs;
    int action; /* 0 = noop, 1 = shutdown+release engine on worker, 2 = ExitThread(0) on worker */
    IMFMediaEngine *eng;
    HANDLE ev_seen;
    LONG calls;
} MockEngNotify;

static HRESULT STDMETHODCALLTYPE men_qi(IMFMediaEngineNotify *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((MockEngNotify *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE men_ar(IMFMediaEngineNotify *s) { return InterlockedIncrement(&((MockEngNotify *)s)->refs); }
static ULONG STDMETHODCALLTYPE men_rel(IMFMediaEngineNotify *s) { return InterlockedDecrement(&((MockEngNotify *)s)->refs); }
static HRESULT STDMETHODCALLTYPE men_event(IMFMediaEngineNotify *s, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    MockEngNotify *n = (MockEngNotify *)s;
    (void)ev; (void)p1; (void)p2;
    LONG c = InterlockedIncrement(&n->calls);
    if (c == 1) {
        if (n->action == 1 && n->eng) {
            IMFMediaEngine *e = n->eng;
            n->eng = NULL;
            IMFMediaEngine_Shutdown(e);
            IMFMediaEngine_Release(e);
            if (n->ev_seen) SetEvent(n->ev_seen);
        } else if (n->action == 2) {
            if (n->ev_seen) SetEvent(n->ev_seen);
            ExitThread(0);
        } else if (n->ev_seen) {
            SetEvent(n->ev_seen);
        }
    }
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_men_vtbl = { men_qi, men_ar, men_rel, men_event };

static HRESULT create_test_engine(IMFMediaEngineClassFactory *cf, MockEngNotify *notify,
    TrackedObj *ext, TrackedObj *dxgi, IMFMediaEngine **out_eng, IMFMediaEngineEx **out_ex)
{
    IMFAttributes *attrs = NULL;
    HRESULT hr = MFCreateAttributes(&attrs, 4);
    if (FAILED(hr) || !attrs) return FAILED(hr) ? hr : E_FAIL;
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify->iface);
    if (ext) IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_EXTENSION, &ext->iface);
    if (dxgi) IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_DXGI_MANAGER, &dxgi->iface);
    IMFMediaEngine *eng = NULL;
    hr = IMFMediaEngineClassFactory_CreateInstance(cf, MF_MEDIA_ENGINE_AUDIOONLY, attrs, &eng);
    IMFAttributes_Release(attrs);
    if (FAILED(hr) || !eng) return FAILED(hr) ? hr : E_FAIL;
    IMFMediaEngineEx *ex = NULL;
    if (out_ex) IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex);
    *out_eng = eng;
    if (out_ex) *out_ex = ex;
    return S_OK;
}

static void test_h91_dlk03_mfengine(void)
{
    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
        &IID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf, "H91-DLK-03 CoCreateInstance MFMediaEngineClassFactory hr=%#lx", (unsigned long)hr);
    if (!cf) return;

    /* Case A: RemoveAllEffects double-SEH drain -> all 4 effects released */
    {
        MockEngNotify notify = { { &g_men_vtbl }, 1, 0, NULL, NULL, 0 };
        IMFMediaEngine *eng = NULL; IMFMediaEngineEx *ex = NULL;
        hr = create_test_engine(cf, &notify, NULL, NULL, &eng, &ex);
        CHECK(hr == S_OK && eng && ex, "H91-DLK-03A CreateInstance hr=%#lx", (unsigned long)hr);
        if (eng && ex) {
            TrackedObj v1 = { { &g_tobj_vtbl }, 1, 1, TEST_SEH_CODE2, NULL };
            TrackedObj v2 = { { &g_tobj_vtbl }, 1, 1, TEST_SEH_CODE1, NULL };
            TrackedObj a1 = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
            TrackedObj a2 = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
            CHECK(IMFMediaEngineEx_InsertVideoEffect(ex, &v1.iface, FALSE) == S_OK && v1.refs == 2, "03A InsertV1");
            CHECK(IMFMediaEngineEx_InsertVideoEffect(ex, &v2.iface, FALSE) == S_OK && v2.refs == 2, "03A InsertV2");
            CHECK(IMFMediaEngineEx_InsertAudioEffect(ex, &a1.iface, FALSE) == S_OK && a1.refs == 2, "03A InsertA1");
            CHECK(IMFMediaEngineEx_InsertAudioEffect(ex, &a2.iface, FALSE) == S_OK && a2.refs == 2, "03A InsertA2");

            g_veh_hits = 0;
            g_veh_last_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                IMFMediaEngineEx_RemoveAllEffects(ex);
                g_veh_armed = 0;
            } else {
                g_veh_armed = 0;
            }
            CHECK(g_veh_hits == 2 && v1.refs == 1 && v2.refs == 1 && a1.refs == 1 && a2.refs == 1,
                  "H91-DLK-03A RemoveAllEffects double-SEH hits=%ld refs v1=%ld v2=%ld a1=%ld a2=%ld",
                  (long)g_veh_hits, (long)v1.refs, (long)v2.refs, (long)a1.refs, (long)a2.refs);

            XMM_BEGIN();
            hr = IMFMediaEngine_Shutdown(eng);
            XMM_END("MFMediaEngine::Shutdown");
            CHECK(hr == S_OK && notify.refs == 1, "H91-DLK-03A Shutdown hr=%#lx notify=%ld", (unsigned long)hr, (long)notify.refs);
            REL(ex);
            REL(eng);
        } else {
            REL(ex); REL(eng);
        }
    }

    /* Case B: Shutdown + final Release double-SEH in drop_program_objects/destroy -> all program objects released */
    {
        MockEngNotify notify = { { &g_men_vtbl }, 1, 0, NULL, NULL, 0 };
        TrackedObj ext = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
        TrackedObj dxgi = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
        IMFMediaEngine *eng = NULL; IMFMediaEngineEx *ex = NULL;
        hr = create_test_engine(cf, &notify, &ext, &dxgi, &eng, &ex);
        CHECK(hr == S_OK && eng && ex, "H91-DLK-03B CreateInstance hr=%#lx", (unsigned long)hr);
        if (eng && ex) {
            TrackedObj v1 = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
            TrackedObj v2 = { { &g_tobj_vtbl }, 1, 1, TEST_SEH_CODE1, NULL };
            TrackedObj a1 = { { &g_tobj_vtbl }, 1, 1, TEST_SEH_CODE2, NULL };
            CHECK(IMFMediaEngineEx_InsertVideoEffect(ex, &v1.iface, FALSE) == S_OK, "03B InsertV1");
            CHECK(IMFMediaEngineEx_InsertVideoEffect(ex, &v2.iface, FALSE) == S_OK, "03B InsertV2");
            CHECK(IMFMediaEngineEx_InsertAudioEffect(ex, &a1.iface, FALSE) == S_OK, "03B InsertA1");
            REL(ex);

            CHECK(IMFMediaEngine_Shutdown(eng) == S_OK && notify.refs == 1, "03B Shutdown");
            g_veh_hits = 0;
            g_veh_last_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                IMFMediaEngine_Release(eng);
                g_veh_armed = 0;
            } else {
                g_veh_armed = 0;
            }
            CHECK(g_veh_hits == 2 && v1.refs == 1 && v2.refs == 1 && a1.refs == 1 &&
                  ext.refs == 1 && dxgi.refs == 1 && notify.refs == 1,
                  "H91-DLK-03B drop_program_objects double-SEH hits=%ld v1=%ld v2=%ld a1=%ld ext=%ld dxgi=%ld notify=%ld",
                  (long)g_veh_hits, (long)v1.refs, (long)v2.refs, (long)a1.refs,
                  (long)ext.refs, (long)dxgi.refs, (long)notify.refs);
        } else {
            REL(ex); REL(eng);
        }
    }

    /* Case C: worker-thread callback calls Shutdown() + Release() -> worker exits and runs drop_program_objects() */
    {
        HANDLE ev_seen = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev_dxgi = CreateEventW(NULL, TRUE, FALSE, NULL);
        MockEngNotify notify = { { &g_men_vtbl }, 1, 1, NULL, ev_seen, 0 };
        TrackedObj ext = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
        TrackedObj dxgi = { { &g_tobj_vtbl }, 1, 0, 0, ev_dxgi };
        IMFMediaEngine *eng = NULL; IMFMediaEngineEx *ex = NULL;
        hr = create_test_engine(cf, &notify, &ext, &dxgi, &eng, &ex);
        CHECK(hr == S_OK && eng && ex, "H91-DLK-03C CreateInstance hr=%#lx", (unsigned long)hr);
        if (eng && ex) {
            TrackedObj v1 = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
            TrackedObj a1 = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
            CHECK(IMFMediaEngineEx_InsertVideoEffect(ex, &v1.iface, FALSE) == S_OK, "03C InsertV1");
            CHECK(IMFMediaEngineEx_InsertAudioEffect(ex, &a1.iface, FALSE) == S_OK, "03C InsertA1");
            REL(ex);
            notify.eng = eng;
            BSTR url = SysAllocString(L"http://127.0.0.1:1/nonexistent.mp4");
            IMFMediaEngine_SetSource(eng, url);
            SysFreeString(url);
            DWORD w1 = WaitForSingleObject(ev_seen, 5000);
            DWORD w2 = WaitForSingleObject(ev_dxgi, 5000);
            CHECK(w1 == WAIT_OBJECT_0 && w2 == WAIT_OBJECT_0 &&
                  v1.refs == 1 && a1.refs == 1 && ext.refs == 1 && dxgi.refs == 1 && notify.refs == 1,
                  "H91-DLK-03C worker Shutdown+Release w1=%lu w2=%lu v1=%ld a1=%ld ext=%ld dxgi=%ld notify=%ld",
                  (unsigned long)w1, (unsigned long)w2, (long)v1.refs, (long)a1.refs,
                  (long)ext.refs, (long)dxgi.refs, (long)notify.refs);
        } else {
            REL(ex); REL(eng);
        }
        if (ev_seen) CloseHandle(ev_seen);
        if (ev_dxgi) CloseHandle(ev_dxgi);
    }

    /* Case D: worker-thread ExitThread(0) inside EventNotify (tt_unwind_ending) -> main Shutdown+Release finishes cleanly */
    {
        HANDLE ev_seen = CreateEventW(NULL, TRUE, FALSE, NULL);
        MockEngNotify notify = { { &g_men_vtbl }, 1, 2, NULL, ev_seen, 0 };
        TrackedObj ext = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
        TrackedObj dxgi = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
        IMFMediaEngine *eng = NULL; IMFMediaEngineEx *ex = NULL;
        hr = create_test_engine(cf, &notify, &ext, &dxgi, &eng, &ex);
        CHECK(hr == S_OK && eng && ex, "H91-DLK-03D CreateInstance hr=%#lx", (unsigned long)hr);
        if (eng && ex) {
            TrackedObj v1 = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
            TrackedObj a1 = { { &g_tobj_vtbl }, 1, 0, 0, NULL };
            CHECK(IMFMediaEngineEx_InsertVideoEffect(ex, &v1.iface, FALSE) == S_OK, "03D InsertV1");
            CHECK(IMFMediaEngineEx_InsertAudioEffect(ex, &a1.iface, FALSE) == S_OK, "03D InsertA1");
            REL(ex);
            BSTR url = SysAllocString(L"http://127.0.0.1:1/nonexistent2.mp4");
            IMFMediaEngine_SetSource(eng, url);
            SysFreeString(url);
            DWORD w = WaitForSingleObject(ev_seen, 5000);
            CHECK(w == WAIT_OBJECT_0, "H91-DLK-03D worker entered EventNotify before ExitThread");
            Sleep(30);
            CHECK(IMFMediaEngine_Shutdown(eng) == S_OK, "H91-DLK-03D main Shutdown after worker ExitThread");
            REL(eng);
            CHECK(v1.refs == 1 && a1.refs == 1 && ext.refs == 1 && dxgi.refs == 1 && notify.refs == 1,
                  "H91-DLK-03D all refs clean after worker ExitThread v1=%ld a1=%ld ext=%ld dxgi=%ld notify=%ld",
                  (long)v1.refs, (long)a1.refs, (long)ext.refs, (long)dxgi.refs, (long)notify.refs);
        } else {
            REL(ex); REL(eng);
        }
        if (ev_seen) CloseHandle(ev_seen);
    }

    REL(cf);
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=%#lx", (unsigned long)hr);

    test_h91_dlk06_evr_presenter();
    test_h91_dlk11_dwrite();
    test_h91_dlk03_mfengine();

    MFShutdown();
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H91_P1_DLK2_1440 FAILED (%d fails, %d passes)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H91_P1_DLK2_1440 OK (%d checks)\n", g_pass);
    return 0;
}
