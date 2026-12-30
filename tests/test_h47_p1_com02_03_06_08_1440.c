/*
 * Dual-arch regression test for Bug Hunt 47 P1/P0 (non-overlapping wave):
 *   1. H47-COM-02 (src/winrt_classes_ext.cpp): validate_additional_props guards
 *      freshly-acquired IIterator<HSTRING> across iterable->Release() SEH unwind.
 *   2. H47-COM-03 (src/winrt_classes_ext.cpp, src/dxva2.cpp, src/oleaut32_typelib.cpp):
 *      Chained-SEH-rearming !tt_unwind_ending drainers in MediaTranscoderImpl::ClearEffects,
 *      ConstraintVectorImpl::Release/drop_drain, DXVA2VideoDecoder::GetCreationParameters,
 *      and oleaut32_typelib InvokeState::cleanup.
 *   3. H47-COM-06 (src/p2_web_script_classes.cpp, src/urlmon.cpp):
 *      Chained-SEH-rearming GuestVarSlice::destroy and BscMarshalProxy::free_stub_bi.
 *   4. H47-AV-01 (src/hnetcfg.cpp, src/p2_web_script_classes.cpp):
 *      Local-pointer construction + tt_probe_poke_copy publication on RO *out pointers
 *      and concurrent VirtualProtect(PAGE_READONLY <-> PAGE_READWRITE) stress.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <urlmon.h>
#include <netfw.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Chained-SEH VEH + setjmp/longjmp harness (x86_64 + i386) ---- */
#define EXC_H47_1 0xE0470001u
#define EXC_H47_2 0xE0470002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static volatile DWORD g_seh_last = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h47_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H47_1 && code != EXC_H47_2) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    g_seh_last = code;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_last = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Generic mock IInspectable / IUnknown / IDispatch / Surface ---- */
typedef struct MockObj MockObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockObj *);
    ULONG   (WINAPI *Release)(MockObj *);
    HRESULT (WINAPI *GetIids)(MockObj *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(MockObj *, void **);
    HRESULT (WINAPI *GetTrustLevel)(MockObj *, int *);
    HRESULT (WINAPI *Slot6)(MockObj *);
} MockObjVtbl;

struct MockObj {
    const MockObjVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_on_rel_code;
    DWORD raise_on_addref_code;
    int qi_disp;
};

static HRESULT WINAPI mo_qi(MockObj *m, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || (m->qi_disp && IsEqualIID(r, &IID_IDispatch))) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mo_addref(MockObj *m)
{
    if (m->raise_on_addref_code) RaiseException(m->raise_on_addref_code, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mo_release(MockObj *m)
{
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->raise_on_rel_code) {
        DWORD c = m->raise_on_rel_code;
        m->raise_on_rel_code = 0;
        RaiseException(c, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mo_getiids(MockObj *m, ULONG *c, GUID **g) { (void)m; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mo_getrcn(MockObj *m, void **s) { (void)m; if (s) *s = NULL; return S_OK; }
static HRESULT WINAPI mo_gettl(MockObj *m, int *t) { (void)m; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI mo_slot6(MockObj *m) { (void)m; return E_NOTIMPL; }

static const MockObjVtbl g_mo_vtbl = {
    mo_qi, mo_addref, mo_release, mo_getiids, mo_getrcn, mo_gettl, mo_slot6
};

/* =========================================================================
 * 1. WinRT (H47-COM-02 + H47-COM-03): winrt_classes_ext.cpp
 * ========================================================================= */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *wds_t)(HSTRING_);
typedef HRESULT (WINAPI *ro_act_t)(HSTRING_, void **);
typedef HRESULT (WINAPI *ro_gaf_t)(HSTRING_, REFIID, void **);

static const GUID kIID_IMediaTranscoder =
    { 0x190c99d2u, 0xa0aau, 0x4d34u, { 0x86, 0xbc, 0xee, 0xd1, 0xb1, 0x2c, 0x2f, 0x5b } };
static const GUID kIID_ISpeechRecognizer =
    { 0x0bc3c9cbu, 0xc26au, 0x40f2u, { 0xae, 0xb5, 0x80, 0x96, 0xb2, 0xe4, 0x80, 0x73 } };
static const GUID kIID_IVector_SpeechRecConstraint =
    { 0x2691d763u, 0x561eu, 0x5060u, { 0xbb, 0xc9, 0x7b, 0x07, 0x36, 0x1a, 0xcc, 0x95 } };
static const GUID kIID_IDeviceInformationStatics =
    { 0xc17f100eu, 0x3a46u, 0x4a78u, { 0x80, 0x13, 0x76, 0x9d, 0xc9, 0xb9, 0x73, 0x90 } };
static const GUID kIID_IIterable_HSTRING =
    { 0xe2fcc7c1u, 0x3bfcu, 0x5a0bu, { 0xb2, 0xb0, 0x72, 0xe7, 0x69, 0xd1, 0xcb, 0x7e } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *s3, *s4, *s5;
    void   *s6, *s7, *s8, *s9, *s10, *s11, *s12, *s13;
    HRESULT (WINAPI *AddAudioEffect)(void *, HSTRING_);
    HRESULT (WINAPI *AddAudioEffectWithSettings)(void *, HSTRING_, BYTE, void *);
    HRESULT (WINAPI *AddVideoEffect)(void *, HSTRING_);
    HRESULT (WINAPI *AddVideoEffectWithSettings)(void *, HSTRING_, BYTE, void *);
    HRESULT (WINAPI *ClearEffects)(void *);
} IMT_Vtbl;
typedef struct { const IMT_Vtbl *lpVtbl; } IMT;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *s3, *s4, *s5;
    HRESULT (WINAPI *get_CurrentLanguage)(void *, void **);
    HRESULT (WINAPI *get_Constraints)(void *, void **);
} ISR_Vtbl;
typedef struct { const ISR_Vtbl *lpVtbl; } ISR;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *s3, *s4, *s5;
    void   *s6, *s7, *s8, *s9, *s10, *s11, *s12;
    HRESULT (WINAPI *Append)(void *, void *);
} IVec_Vtbl;
typedef struct { const IVec_Vtbl *lpVtbl; } IVec;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *s3, *s4, *s5;
    void   *s6, *s7, *s8, *s9, *s10;
    HRESULT (WINAPI *FindAllAsyncAqsFilterAndAdditionalProperties)(void *, HSTRING_, void *, void **);
} IDIS_Vtbl;
typedef struct { const IDIS_Vtbl *lpVtbl; } IDIS;

/* Mock IIterator<HSTRING> (9 slots) */
typedef struct MockHIter MockHIter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockHIter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockHIter *);
    ULONG   (WINAPI *Release)(MockHIter *);
    HRESULT (WINAPI *GetIids)(MockHIter *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(MockHIter *, void **);
    HRESULT (WINAPI *GetTrustLevel)(MockHIter *, int *);
    HRESULT (WINAPI *get_Current)(MockHIter *, HSTRING_ *);
    HRESULT (WINAPI *get_HasCurrent)(MockHIter *, BYTE *);
    HRESULT (WINAPI *MoveNext)(MockHIter *, BYTE *);
} MockHIterVtbl;
struct MockHIter {
    const MockHIterVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
};
static HRESULT WINAPI mhi_qi(MockHIter *m, REFIID r, void **o) { (void)m; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mhi_ar(MockHIter *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mhi_rel(MockHIter *m) { InterlockedIncrement(&m->rel_calls); return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI mhi_iids(MockHIter *m, ULONG *c, GUID **g) { (void)m; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mhi_rcn(MockHIter *m, void **s) { (void)m; if (s) *s = NULL; return S_OK; }
static HRESULT WINAPI mhi_tl(MockHIter *m, int *t) { (void)m; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI mhi_cur(MockHIter *m, HSTRING_ *s) { (void)m; if (s) *s = NULL; return E_BOUNDS; }
static HRESULT WINAPI mhi_has(MockHIter *m, BYTE *b) { (void)m; if (b) *b = 0; return S_OK; }
static HRESULT WINAPI mhi_next(MockHIter *m, BYTE *b) { (void)m; if (b) *b = 0; return S_OK; }
static const MockHIterVtbl g_mhi_vtbl = { mhi_qi, mhi_ar, mhi_rel, mhi_iids, mhi_rcn, mhi_tl, mhi_cur, mhi_has, mhi_next };

/* Mock IIterable<HSTRING> (7 slots) whose Release raises SEH after First() returned MockHIter */
typedef struct MockHIterable MockHIterable;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockHIterable *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockHIterable *);
    ULONG   (WINAPI *Release)(MockHIterable *);
    HRESULT (WINAPI *GetIids)(MockHIterable *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(MockHIterable *, void **);
    HRESULT (WINAPI *GetTrustLevel)(MockHIterable *, int *);
    HRESULT (WINAPI *First)(MockHIterable *, void **);
} MockHIterableVtbl;
struct MockHIterable {
    const MockHIterableVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    MockHIter *iter;
    DWORD raise_on_rel;
};
static HRESULT WINAPI mhb_qi(MockHIterable *m, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IIterable_HSTRING)) {
        InterlockedIncrement(&m->refs);
        *o = m;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mhb_ar(MockHIterable *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mhb_rel(MockHIterable *m)
{
    InterlockedIncrement(&m->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->raise_on_rel) {
        DWORD c = m->raise_on_rel;
        m->raise_on_rel = 0;
        RaiseException(c, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mhb_iids(MockHIterable *m, ULONG *c, GUID **g) { (void)m; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mhb_rcn(MockHIterable *m, void **s) { (void)m; if (s) *s = NULL; return S_OK; }
static HRESULT WINAPI mhb_tl(MockHIterable *m, int *t) { (void)m; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI mhb_first(MockHIterable *m, void **out)
{
    InterlockedIncrement(&m->iter->refs);
    *out = m->iter;
    return S_OK;
}
static const MockHIterableVtbl g_mhb_vtbl = { mhb_qi, mhb_ar, mhb_rel, mhb_iids, mhb_rcn, mhb_tl, mhb_first };

static void test_winrt_classes_ext(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll) failed");
    if (!cb) return;
    wcs_t pWCS = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWDS = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
    ro_act_t pRoAct = (ro_act_t)GetProcAddress(cb, "RoActivateInstance");
    ro_gaf_t pRoGAF = (ro_gaf_t)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pWCS && pWDS && pRoAct && pRoGAF, "missing combase WinRT exports");
    if (!pWCS || !pWDS || !pRoAct || !pRoGAF) return;

    /* 1a. H47-COM-02: validate_additional_props guards `it` across iterable->Release() SEH */
    {
        HSTRING_ cname = NULL, aqs = NULL;
        pWCS(L"Windows.Devices.Enumeration.DeviceInformation", 45, &cname);
        pWCS(L"", 0, &aqs);
        IDIS *stat = NULL;
        HRESULT hr = pRoGAF(cname, &kIID_IDeviceInformationStatics, (void **)&stat);
        CHECK(hr == S_OK && stat != NULL, "RoGetActivationFactory(DeviceInformation) hr=0x%lx", (unsigned long)hr);
        if (stat) {
            MockHIter iter = { &g_mhi_vtbl, 1, 0 };
            MockHIterable iterable = { &g_mhb_vtbl, 1, 0, &iter, EXC_H47_1 };
            void *op = NULL;
            int caught = 0;
            RUN_CATCH(caught, {
                stat->lpVtbl->FindAllAsyncAqsFilterAndAdditionalProperties(stat, aqs, &iterable, &op);
            });
            CHECK(caught == 1 && g_seh_last == EXC_H47_1, "H47-COM-02 iterable->Release SEH not caught");
            CHECK(iterable.refs == 1 && iterable.rel_calls == 1,
                  "H47-COM-02 iterable refs=%ld rels=%ld", (long)iterable.refs, (long)iterable.rel_calls);
            CHECK(iter.refs == 1 && iter.rel_calls == 1,
                  "H47-COM-02 freshly-acquired it leaked across iterable->Release SEH: refs=%ld rels=%ld",
                  (long)iter.refs, (long)iter.rel_calls);
            if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
            stat->lpVtbl->Release(stat);
        }
        pWDS(aqs);
        pWDS(cname);
    }

    /* 1b. H47-COM-03: MediaTranscoderImpl::ClearEffects chained-SEH re-arming */
    {
        HSTRING_ cname = NULL, eid = NULL;
        pWCS(L"Windows.Media.Transcoding.MediaTranscoder", 41, &cname);
        pWCS(L"H47.Effect", 10, &eid);
        IUnknown *inst = NULL;
        HRESULT hr = pRoAct(cname, (void **)&inst);
        CHECK(hr == S_OK && inst != NULL, "RoActivateInstance(MediaTranscoder) hr=0x%lx", (unsigned long)hr);
        if (inst) {
            IMT *mt = NULL;
            hr = inst->lpVtbl->QueryInterface(inst, &kIID_IMediaTranscoder, (void **)&mt);
            CHECK(hr == S_OK && mt != NULL, "QI(IMediaTranscoder) hr=0x%lx", (unsigned long)hr);
            if (mt) {
                MockObj e0 = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
                MockObj e1 = { &g_mo_vtbl, 1, 0, EXC_H47_2, 0, 0 };
                MockObj e2 = { &g_mo_vtbl, 1, 0, EXC_H47_1, 0, 0 };
                MockObj ev = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
                CHECK(mt->lpVtbl->AddAudioEffectWithSettings(mt, eid, 1, &e0) == S_OK, "AddAudioEffect e0");
                CHECK(mt->lpVtbl->AddAudioEffectWithSettings(mt, eid, 1, &e1) == S_OK, "AddAudioEffect e1");
                CHECK(mt->lpVtbl->AddAudioEffectWithSettings(mt, eid, 1, &e2) == S_OK, "AddAudioEffect e2");
                CHECK(mt->lpVtbl->AddVideoEffectWithSettings(mt, eid, 1, &ev) == S_OK, "AddVideoEffect ev");
                CHECK(e0.refs == 2 && e1.refs == 2 && e2.refs == 2 && ev.refs == 2, "effects addref'd");
                int caught = 0;
                RUN_CATCH(caught, {
                    mt->lpVtbl->ClearEffects(mt);
                });
                CHECK(caught == 1 && g_seh_hits == 2,
                      "ClearEffects chained SEH hits=%ld (expected 2)", (long)g_seh_hits);
                CHECK(e2.refs == 1 && e2.rel_calls == 1, "e2 refs=%ld rels=%ld", (long)e2.refs, (long)e2.rel_calls);
                CHECK(e1.refs == 1 && e1.rel_calls == 1, "e1 refs=%ld rels=%ld", (long)e1.refs, (long)e1.rel_calls);
                CHECK(e0.refs == 1 && e0.rel_calls == 1, "e0 leaked on chained SEH: refs=%ld rels=%ld", (long)e0.refs, (long)e0.rel_calls);
                CHECK(ev.refs == 1 && ev.rel_calls == 1, "ev leaked on chained SEH: refs=%ld rels=%ld", (long)ev.refs, (long)ev.rel_calls);
                mt->lpVtbl->Release(mt);
            }
            inst->lpVtbl->Release(inst);
        }
        pWDS(eid);
        pWDS(cname);
    }

    /* 1c. H47-COM-03: ConstraintVectorImpl::Release chained-SEH re-arming */
    {
        HSTRING_ cname = NULL;
        pWCS(L"Windows.Media.SpeechRecognition.SpeechRecognizer", 48, &cname);
        IUnknown *inst = NULL;
        HRESULT hr = pRoAct(cname, (void **)&inst);
        CHECK(hr == S_OK && inst != NULL, "RoActivateInstance(SpeechRecognizer) hr=0x%lx", (unsigned long)hr);
        if (inst) {
            ISR *sr = NULL;
            hr = inst->lpVtbl->QueryInterface(inst, &kIID_ISpeechRecognizer, (void **)&sr);
            CHECK(hr == S_OK && sr != NULL, "QI(ISpeechRecognizer) hr=0x%lx", (unsigned long)hr);
            if (sr) {
                IUnknown *cv_unk = NULL;
                hr = sr->lpVtbl->get_Constraints(sr, (void **)&cv_unk);
                CHECK(hr == S_OK && cv_unk != NULL, "get_Constraints hr=0x%lx", (unsigned long)hr);
                sr->lpVtbl->Release(sr);
                inst->lpVtbl->Release(inst);
                inst = NULL;
                if (cv_unk) {
                    IVec *cv = NULL;
                    hr = cv_unk->lpVtbl->QueryInterface(cv_unk, &kIID_IVector_SpeechRecConstraint, (void **)&cv);
                    cv_unk->lpVtbl->Release(cv_unk);
                    CHECK(hr == S_OK && cv != NULL, "QI(ConstraintVector) hr=0x%lx", (unsigned long)hr);
                    if (cv) {
                        MockObj c0 = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
                        MockObj c1 = { &g_mo_vtbl, 1, 0, EXC_H47_2, 0, 0 };
                        MockObj c2 = { &g_mo_vtbl, 1, 0, EXC_H47_1, 0, 0 };
                        CHECK(cv->lpVtbl->Append(cv, &c0) == S_OK, "Constraint Append c0");
                        CHECK(cv->lpVtbl->Append(cv, &c1) == S_OK, "Constraint Append c1");
                        CHECK(cv->lpVtbl->Append(cv, &c2) == S_OK, "Constraint Append c2");
                        int caught = 0;
                        RUN_CATCH(caught, {
                            cv->lpVtbl->Release(cv);
                        });
                        CHECK(caught == 1 && g_seh_hits == 2,
                              "ConstraintVectorImpl::Release chained SEH hits=%ld (expected 2)", (long)g_seh_hits);
                        CHECK(c2.refs == 1 && c2.rel_calls == 1, "c2 refs=%ld rels=%ld", (long)c2.refs, (long)c2.rel_calls);
                        CHECK(c1.refs == 1 && c1.rel_calls == 1, "c1 refs=%ld rels=%ld", (long)c1.refs, (long)c1.rel_calls);
                        CHECK(c0.refs == 1 && c0.rel_calls == 1, "c0 leaked on chained SEH: refs=%ld rels=%ld", (long)c0.refs, (long)c0.rel_calls);
                    }
                }
            }
            if (inst) inst->lpVtbl->Release(inst);
        }
        pWDS(cname);
    }
}

/* =========================================================================
 * 2. DXVA2 (H47-COM-03): DXVA2VideoDecoder::GetCreationParameters free_rt_arr
 * ========================================================================= */
static const GUID kIID_IDirectXVideoDecoderService =
    { 0xfc51a551u, 0xd5e7u, 0x11d9u, { 0xaf, 0x55, 0x00, 0x05, 0x4e, 0x43, 0xff, 0x02 } };
static const GUID kDXVA2_ModeH264_E =
    { 0x1b81be68u, 0xa0c7u, 0x11d3u, { 0xb9, 0x84, 0x00, 0xc0, 0x4f, 0x2e, 0x73, 0xc5 } };

typedef struct {
    UINT SampleWidth, SampleHeight, SampleFormat, Format;
    UINT Num1, Den1, Num2, Den2, UABProtectionLevel, Reserved;
} DXVA2_VD_;
typedef struct {
    GUID guidConfigBitstreamEncryption;
    GUID guidConfigMBcontrolEncryption;
    GUID guidConfigResidDiffEncryption;
    UINT ConfigBitstreamRaw;
    UINT ConfigMBcontrolRasterOrder;
    UINT ConfigResidDiffHost;
    UINT ConfigSpatialResid8;
    UINT ConfigResid8Subtraction;
    UINT ConfigSpatialHost8or9Clipping;
    UINT ConfigSpatialResidInterlace;
    UINT ConfigIntraResidUnsigned;
    UINT ConfigResidDiffAccelerator;
    UINT ConfigHostInverseScan;
    UINT ConfigSpecificIDCT;
    UINT Config4GroupedCoefs;
    USHORT ConfigMinRenderTargetBuffCount;
    USHORT ConfigDecoderSpecific;
} DXVA2_CFG_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *CreateSurface;
    void   *GetDecoderDeviceGuids;
    void   *GetDecoderRenderTargets;
    void   *GetDecoderConfigurations;
    HRESULT (WINAPI *CreateVideoDecoder)(void *, const GUID *, const DXVA2_VD_ *, const DXVA2_CFG_ *, void **, UINT, void **);
} IDXVDS_Vtbl;
typedef struct { const IDXVDS_Vtbl *lpVtbl; } IDXVDS;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetVideoDecoderService;
    HRESULT (WINAPI *GetCreationParameters)(void *, GUID *, DXVA2_VD_ *, DXVA2_CFG_ *, void ***, UINT *);
} IDXVD_Vtbl;
typedef struct { const IDXVD_Vtbl *lpVtbl; } IDXVD;

static void test_dxva2_chained_seh(void)
{
    HMODULE dx = LoadLibraryA("dxva2.dll");
    CHECK(dx != NULL, "LoadLibrary(dxva2.dll) failed");
    if (!dx) return;
    typedef HRESULT (WINAPI *cvs_t)(void *, REFIID, void **);
    cvs_t pCVS = (cvs_t)GetProcAddress(dx, "DXVA2CreateVideoService");
    CHECK(pCVS != NULL, "GetProcAddress(DXVA2CreateVideoService) failed");
    if (!pCVS) return;

    MockObj dev = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
    IDXVDS *ds = NULL;
    HRESULT hr = pCVS(&dev, &kIID_IDirectXVideoDecoderService, (void **)&ds);
    CHECK(hr == S_OK && ds != NULL, "DXVA2CreateVideoService hr=0x%lx", (unsigned long)hr);
    if (!ds) return;

    MockObj s0 = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
    MockObj s1 = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
    MockObj s2 = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
    void *rts[3] = { &s0, &s1, &s2 };
    DXVA2_VD_ vd;
    memset(&vd, 0, sizeof(vd));
    vd.SampleWidth = 64;
    vd.SampleHeight = 48;
    vd.Format = 0x3231564Eu; /* NV12 */
    DXVA2_CFG_ cfg;
    memset(&cfg, 0, sizeof(cfg));

    IDXVD *dec = NULL;
    hr = ds->lpVtbl->CreateVideoDecoder(ds, &kDXVA2_ModeH264_E, &vd, &cfg, rts, 3, (void **)&dec);
    CHECK(hr == S_OK && dec != NULL, "CreateVideoDecoder hr=0x%lx", (unsigned long)hr);
    if (dec) {
        CHECK(s0.refs == 2 && s1.refs == 2 && s2.refs == 2, "decoder retained all 3 surfaces");
        /* s2->AddRef raises EXC_H47_1; unwind free_rt_arr releases s1 which raises EXC_H47_2;
         * chained-SEH re-arming MUST still release s0 cleanly! */
        s2.raise_on_addref_code = EXC_H47_1;
        s1.raise_on_rel_code = EXC_H47_2;
        void **out_rts = NULL;
        UINT num = 0;
        int caught = 0;
        RUN_CATCH(caught, {
            dec->lpVtbl->GetCreationParameters(dec, NULL, NULL, NULL, &out_rts, &num);
        });
        s2.raise_on_addref_code = 0;
        CHECK(caught == 1 && g_seh_hits == 2,
              "DXVA2 GetCreationParameters chained SEH hits=%ld (expected 2)", (long)g_seh_hits);
        CHECK(s0.refs == 2 && s0.rel_calls == 1,
              "DXVA2 s0 leaked across chained SEH: refs=%ld rels=%ld", (long)s0.refs, (long)s0.rel_calls);
        CHECK(s1.refs == 2 && s1.rel_calls == 1,
              "DXVA2 s1 unbalanced: refs=%ld rels=%ld", (long)s1.refs, (long)s1.rel_calls);
        CHECK(s2.refs == 2 && s2.rel_calls == 0,
              "DXVA2 s2 unbalanced: refs=%ld rels=%ld", (long)s2.refs, (long)s2.rel_calls);
        dec->lpVtbl->Release(dec);
        CHECK(s0.refs == 1 && s1.refs == 1 && s2.refs == 1,
              "DXVA2 final surface refs=%ld,%ld,%ld", (long)s0.refs, (long)s1.refs, (long)s2.refs);
    }
    ds->lpVtbl->Release(ds);
    CHECK(dev.refs == 1, "DXVA2 dev refs=%ld", (long)dev.refs);
}

/* =========================================================================
 * 3. oleaut32_typelib (H47-COM-03): InvokeState::cleanup chained SEH
 * ========================================================================= */
typedef struct TlbTarget TlbTarget;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TlbTarget *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TlbTarget *);
    ULONG   (WINAPI *Release)(TlbTarget *);
    HRESULT (WINAPI *TakeTwo)(TlbTarget *, IDispatch *, IDispatch *);
} TlbTargetVtbl;
struct TlbTarget {
    const TlbTargetVtbl *lpVtbl;
    int throw_in_call;
};
static HRESULT WINAPI tt_qi(TlbTarget *t, REFIID r, void **o) { (void)t; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tt_ar(TlbTarget *t) { (void)t; return 2; }
static ULONG WINAPI tt_rel(TlbTarget *t) { (void)t; return 1; }
static HRESULT WINAPI tt_take_two(TlbTarget *t, IDispatch *a, IDispatch *b)
{
    (void)a; (void)b;
    if (t->throw_in_call) RaiseException(EXC_H47_1, 0, 0, NULL);
    return S_OK;
}
static const TlbTargetVtbl g_tt_vtbl = { tt_qi, tt_ar, tt_rel, tt_take_two };

static void test_typelib_invoke_chained_seh(void)
{
    WCHAR tmpdir[MAX_PATH], tlb_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    if (!n) return;
    swprintf(tlb_path, MAX_PATH, L"%ls\\h47_inv_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    SYSKIND sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
    HRESULT hr = CreateTypeLib2(sk, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (!ctl) return;

    GUID lib_g = { 0x47470001u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x01 } };
    GUID if_g  = { 0x47470002u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x02 } };
    ICreateTypeLib2_SetGuid(ctl, &lib_g);
    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H47InvLib");

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IH47Two", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=0x%lx", (unsigned long)hr);
    if (cti) {
        ICreateTypeInfo_SetGuid(cti, &if_g);
        ELEMDESC params[2];
        memset(params, 0, sizeof(params));
        params[0].tdesc.vt = VT_DISPATCH;
        params[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        params[1].tdesc.vt = VT_DISPATCH;
        params[1].paramdesc.wParamFlags = PARAMFLAG_FIN;
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 1;
        fd.lprgelemdescParam = params;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.cParams = 2;
        fd.oVft = 3 * sizeof(void *);
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == S_OK, "AddFuncDesc");
        LPOLESTR names[3] = { (LPOLESTR)L"TakeTwo", (LPOLESTR)L"a", (LPOLESTR)L"b" };
        CHECK(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, names, 3) == S_OK, "SetFuncAndParamNames");
        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }
    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    ITypeLib *tlb = NULL;
    hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tlb);
    CHECK(hr == S_OK && tlb != NULL, "LoadTypeLibEx hr=0x%lx", (unsigned long)hr);
    if (tlb) {
        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tlb, 0, &ti);
        CHECK(hr == S_OK && ti != NULL, "GetTypeInfo hr=0x%lx", (unsigned long)hr);
        if (ti) {
            /* Pass VT_UNKNOWN so oleaut32_typelib QIs both to IDispatch (populating sl[0].qi & sl[1].qi).
             * Target raises EXC_H47_1; cleanup releases sl[1].qi (u1) which raises EXC_H47_2;
             * chained-SEH re-arming MUST still release sl[0].qi (u0)! */
            MockObj u0 = { &g_mo_vtbl, 1, 0, 0, 0, 1 };
            MockObj u1 = { &g_mo_vtbl, 1, 0, EXC_H47_2, 0, 1 };
            VARIANT args[2];
            VariantInit(&args[0]);
            VariantInit(&args[1]);
            V_VT(&args[0]) = VT_UNKNOWN; V_UNKNOWN(&args[0]) = (IUnknown *)&u1; /* param 1 (reverse order) */
            V_VT(&args[1]) = VT_UNKNOWN; V_UNKNOWN(&args[1]) = (IUnknown *)&u0; /* param 0 */
            DISPPARAMS dp = { args, NULL, 2, 0 };
            TlbTarget tgt = { &g_tt_vtbl, 1 };
            int caught = 0;
            RUN_CATCH(caught, {
                ITypeInfo_Invoke(ti, &tgt, 1, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
            });
            CHECK(caught == 1 && g_seh_hits == 2,
                  "typelib Invoke chained SEH hits=%ld (expected 2)", (long)g_seh_hits);
            CHECK(u1.refs == 1 && u1.rel_calls == 1,
                  "typelib u1 refs=%ld rels=%ld", (long)u1.refs, (long)u1.rel_calls);
            CHECK(u0.refs == 1 && u0.rel_calls == 1,
                  "typelib u0 leaked across chained SEH: refs=%ld rels=%ld", (long)u0.refs, (long)u0.rel_calls);
            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tlb);
    }
    DeleteFileW(tlb_path);
}

/* =========================================================================
 * 4. urlmon (H47-COM-06): BscMarshalProxy free_stub_bi chained SEH via IMallocSpy
 * ========================================================================= */
static volatile LONG g_spy_extra_threw = 0;
static volatile LONG g_spy_verb_freed = 0;
static WCHAR *g_spy_extra_ptr = NULL;
static WCHAR *g_spy_verb_ptr = NULL;

typedef struct {
    IMallocSpy iface;
    LONG refs;
} H47MallocSpy;

static HRESULT WINAPI ms_qi(IMallocSpy *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMallocSpy)) {
        InterlockedIncrement(&((H47MallocSpy *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(IMallocSpy *s) { return (ULONG)InterlockedIncrement(&((H47MallocSpy *)s)->refs); }
static ULONG WINAPI ms_rel(IMallocSpy *s) { return (ULONG)InterlockedDecrement(&((H47MallocSpy *)s)->refs); }
static SIZE_T WINAPI ms_pre_alloc(IMallocSpy *s, SIZE_T cb) { (void)s; return cb; }
static void *WINAPI ms_post_alloc(IMallocSpy *s, void *p) { (void)s; return p; }
static void *WINAPI ms_pre_free(IMallocSpy *s, void *p, BOOL fSpyed)
{
    (void)s; (void)fSpyed;
    if (p && p == g_spy_verb_ptr) {
        g_spy_verb_ptr = NULL;
        InterlockedIncrement(&g_spy_verb_freed);
    }
    if (p && p == g_spy_extra_ptr) {
        g_spy_extra_ptr = NULL;
        InterlockedIncrement(&g_spy_extra_threw);
        RaiseException(EXC_H47_1, 0, 0, NULL);
    }
    return p;
}
static void WINAPI ms_post_free(IMallocSpy *s, BOOL f) { (void)s; (void)f; }
static SIZE_T WINAPI ms_pre_realloc(IMallocSpy *s, void *p, SIZE_T cb, void **np, BOOL f) { (void)s; (void)f; *np = p; return cb; }
static void *WINAPI ms_post_realloc(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void *WINAPI ms_pre_getsz(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static SIZE_T WINAPI ms_post_getsz(IMallocSpy *s, SIZE_T cb, BOOL f) { (void)s; (void)f; return cb; }
static void *WINAPI ms_pre_did(IMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static int WINAPI ms_post_did(IMallocSpy *s, void *p, BOOL f, int r) { (void)s; (void)p; (void)f; return r; }
static void WINAPI ms_pre_hmin(IMallocSpy *s) { (void)s; }
static void WINAPI ms_post_hmin(IMallocSpy *s) { (void)s; }

static const IMallocSpyVtbl g_ms_vtbl = {
    ms_qi, ms_ar, ms_rel,
    ms_pre_alloc, ms_post_alloc, ms_pre_free, ms_post_free,
    ms_pre_realloc, ms_post_realloc, ms_pre_getsz, ms_post_getsz,
    ms_pre_did, ms_post_did, ms_pre_hmin, ms_post_hmin
};

typedef struct {
    IBindStatusCallback iface;
    volatile LONG refs;
    MockObj *stm;
} MockBsc;

static HRESULT WINAPI mbsc_qi(IBindStatusCallback *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindStatusCallback)) {
        InterlockedIncrement(&((MockBsc *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbsc_ar(IBindStatusCallback *s) { return (ULONG)InterlockedIncrement(&((MockBsc *)s)->refs); }
static ULONG WINAPI mbsc_rel(IBindStatusCallback *s) { return (ULONG)InterlockedDecrement(&((MockBsc *)s)->refs); }
static HRESULT WINAPI mbsc_osb(IBindStatusCallback *s, DWORD f, IBinding *b) { (void)s; (void)f; (void)b; return S_OK; }
static HRESULT WINAPI mbsc_gp(IBindStatusCallback *s, LONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI mbsc_olp(IBindStatusCallback *s, DWORD r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI mbsc_op(IBindStatusCallback *s, ULONG p, ULONG pm, ULONG sc, LPCWSTR st) { (void)s; (void)p; (void)pm; (void)sc; (void)st; return S_OK; }
static HRESULT WINAPI mbsc_osb2(IBindStatusCallback *s, HRESULT hr, LPCWSTR err) { (void)s; (void)hr; (void)err; return S_OK; }
static HRESULT WINAPI mbsc_gbi(IBindStatusCallback *s, DWORD *grf, BINDINFO *bi)
{
    MockBsc *m = (MockBsc *)s;
    if (grf) *grf = 0;
    if (bi) {
        WCHAR *ex = (WCHAR *)CoTaskMemAlloc(32);
        WCHAR *vb = (WCHAR *)CoTaskMemAlloc(32);
        if (ex) wcscpy(ex, L"H47_EXTRA");
        if (vb) wcscpy(vb, L"H47_VERB");
        bi->szExtraInfo = ex;
        bi->szCustomVerb = vb;
        g_spy_extra_ptr = ex;
        g_spy_verb_ptr = vb;
        bi->stgmedData.tymed = TYMED_ISTREAM;
        bi->stgmedData.pstm = (IStream *)m->stm;
        bi->stgmedData.pUnkForRelease = NULL;
        InterlockedIncrement(&m->stm->refs);
    }
    /* Return failure so proxy skips copying out and straight-cleans stub_bi via CallRefs! */
    return E_FAIL;
}
static HRESULT WINAPI mbsc_oda(IBindStatusCallback *s, DWORD f, DWORD sz, FORMATETC *fe, STGMEDIUM *sm) { (void)s; (void)f; (void)sz; (void)fe; (void)sm; return S_OK; }
static HRESULT WINAPI mbsc_ooa(IBindStatusCallback *s, REFIID r, IUnknown *u) { (void)s; (void)r; (void)u; return S_OK; }
static const IBindStatusCallbackVtbl g_mbsc_vtbl = {
    mbsc_qi, mbsc_ar, mbsc_rel, mbsc_osb, mbsc_gp, mbsc_olp, mbsc_op, mbsc_osb2, mbsc_gbi, mbsc_oda, mbsc_ooa
};

typedef struct {
    MockBsc *bsc;
    IStream *stm;
    HRESULT hr;
} MarshalArg;

static DWORD WINAPI marshal_bsc_thread(LPVOID arg)
{
    MarshalArg *ma = (MarshalArg *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ma->hr = CoMarshalInterThreadInterfaceInStream(&IID_IBindStatusCallback, (IUnknown *)ma->bsc, &ma->stm);
    CoUninitialize();
    return 0;
}

static void test_urlmon_bsc_proxy_seh(void)
{
    LoadLibraryA("urlmon.dll");
    MockObj stg_stm = { &g_mo_vtbl, 1, 0, 0, 0, 0 };
    MockBsc bsc = { { (IBindStatusCallbackVtbl *)&g_mbsc_vtbl }, 1, &stg_stm };
    MarshalArg ma = { &bsc, NULL, E_FAIL };
    HANDLE th = CreateThread(NULL, 0, marshal_bsc_thread, &ma, 0, NULL);
    CHECK(th != NULL, "CreateThread(marshal_bsc) failed");
    if (!th) return;
    WaitForSingleObject(th, 10000);
    CloseHandle(th);
    CHECK(ma.hr == S_OK && ma.stm != NULL, "CoMarshalInterThreadInterfaceInStream hr=0x%lx", (unsigned long)ma.hr);
    if (!ma.stm) return;

    IBindStatusCallback *proxy = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(ma.stm, &IID_IBindStatusCallback, (void **)&proxy);
    CHECK(hr == S_OK && proxy != NULL, "CoGetInterfaceAndReleaseStream(IBindStatusCallback) hr=0x%lx", (unsigned long)hr);
    if (!proxy) return;

    H47MallocSpy spy = { { (IMallocSpyVtbl *)&g_ms_vtbl }, 1 };
    hr = CoRegisterMallocSpy(&spy.iface);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=0x%lx", (unsigned long)hr);

    InterlockedExchange(&g_spy_extra_threw, 0);
    InterlockedExchange(&g_spy_verb_freed, 0);
    DWORD bindf = 0;
    BINDINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.cbSize = sizeof(bi);
    int caught = 0;
    RUN_CATCH(caught, {
        IBindStatusCallback_GetBindInfo(proxy, &bindf, &bi);
    });
    CoRevokeMallocSpy();
    CHECK(caught == 1 && g_spy_extra_threw == 1,
          "BscMarshalProxy IMallocSpy SEH caught=%d threw=%ld", caught, (long)g_spy_extra_threw);
    CHECK(g_spy_verb_freed == 1,
          "BscMarshalProxy szCustomVerb leaked after szExtraInfo SEH: freed=%ld", (long)g_spy_verb_freed);
    CHECK(stg_stm.refs == 1 && stg_stm.rel_calls == 1,
          "BscMarshalProxy stgmedData IStream leaked after szExtraInfo SEH: refs=%ld rels=%ld",
          (long)stg_stm.refs, (long)stg_stm.rel_calls);

    IBindStatusCallback_Release(proxy);
}

/* =========================================================================
 * 5. p2_web_script_classes (H47-COM-06 + H47-AV-01)
 * ========================================================================= */
static const GUID kCLSID_ScriptControl =
    { 0x0E59F1D5u, 0x1FBEu, 0x11D0u, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
static const GUID kIID_IScriptControl =
    { 0x0E59F1D3u, 0x1FBEu, 0x11D0u, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
static const GUID kDIID_DScriptControlSource =
    { 0x8B167D60u, 0x8605u, 0x11D0u, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetTypeInfoCount, *GetTypeInfo, *GetIDsOfNames, *Invoke;
    HRESULT (WINAPI *get_Language)(void *, BSTR *);
    HRESULT (WINAPI *put_Language)(void *, BSTR);
    void   *get_State, *put_State, *put_SitehWnd, *get_SitehWnd;
    void   *get_Timeout, *put_Timeout, *get_AllowUI, *put_AllowUI;
    void   *get_UseSafeSubset, *put_UseSafeSubset, *get_Modules, *get_Error;
    void   *get_CodeObject, *get_Procedures, *AboutBox;
    HRESULT (WINAPI *AddObject)(void *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *AddCode)(void *, BSTR);
    HRESULT (WINAPI *Eval)(void *, BSTR, VARIANT *);
    HRESULT (WINAPI *ExecuteStatement)(void *, BSTR);
    HRESULT (WINAPI *Run)(void *, BSTR, SAFEARRAY **, VARIANT *);
} ISC_Vtbl;
typedef struct { const ISC_Vtbl *lpVtbl; } ISC;

static void test_p2_web_script_classes(void *ro_page)
{
#if defined(__x86_64__)
    /* Win11 msscript.ocx is 32-bit only (WOW64); verify x64 cleanly reports CLASSNOTREG. */
    (void)ro_page;
    ISC *sc64 = NULL;
    HRESULT hr64 = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc64);
    CHECK(hr64 == REGDB_E_CLASSNOTREG && sc64 == NULL, "x64 ScriptControl hr=0x%lx", (unsigned long)hr64);
    return;
#else
    HMODULE mssc = LoadLibraryA("msscript.ocx");
    CHECK(mssc != NULL, "LoadLibrary(msscript.ocx) failed");
    ISC *sc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(ScriptControl) hr=0x%lx", (unsigned long)hr);
    if (!sc) return;

    /* 5a. H47-COM-06: ScriptModuleObj::Run -> GuestVarSlice::destroy chained SEH */
    BSTR lang = SysAllocString(L"VBScript");
    BSTR code = SysAllocString(L"Sub Foo(a, b)\r\nEnd Sub");
    BSTR proc = SysAllocString(L"Foo");
    CHECK(sc->lpVtbl->put_Language(sc, lang) == S_OK, "ScriptControl put_Language");
    CHECK(sc->lpVtbl->AddCode(sc, code) == S_OK, "ScriptControl AddCode");

    MockObj d0 = { &g_mo_vtbl, 1, 0, 0, 0, 1 };
    MockObj d1 = { &g_mo_vtbl, 1, 0, EXC_H47_1, 0, 1 };
    SAFEARRAY *psa = SafeArrayCreateVector(VT_VARIANT, 0, 2);
    CHECK(psa != NULL, "SafeArrayCreateVector failed");
    if (psa) {
        VARIANT *pv = NULL;
        SafeArrayAccessData(psa, (void **)&pv);
        VariantInit(&pv[0]);
        VariantInit(&pv[1]);
        /* rev_args reverses order into gargs: gargs[0] = pv[1] (d1), gargs[1] = pv[0] (d0).
         * Put raising object in pv[0] so gargs[1] (popped FIRST in back-to-front destroy) raises! */
        V_VT(&pv[0]) = VT_DISPATCH; V_DISPATCH(&pv[0]) = (IDispatch *)&d1; InterlockedIncrement(&d1.refs);
        V_VT(&pv[1]) = VT_DISPATCH; V_DISPATCH(&pv[1]) = (IDispatch *)&d0; InterlockedIncrement(&d0.refs);
        SafeArrayUnaccessData(psa);

        VARIANT vres;
        VariantInit(&vres);
        int caught = 0;
        RUN_CATCH(caught, {
            sc->lpVtbl->Run(sc, proc, &psa, &vres);
        });
        CHECK(caught == 1 && g_seh_last == EXC_H47_1,
              "ScriptControl Run GuestVarSlice::destroy SEH not caught");
        /* d1 and d0 each held 1 ref in psa + 1 ref in gslice; gslice MUST release both! */
        CHECK(d1.refs == 2 && d1.rel_calls >= 1,
              "GuestVarSlice d1 refs=%ld rels=%ld", (long)d1.refs, (long)d1.rel_calls);
        CHECK(d0.refs == 2 && d0.rel_calls >= 1,
              "GuestVarSlice d0 leaked across SEH: refs=%ld rels=%ld", (long)d0.refs, (long)d0.rel_calls);
        VariantClear(&vres);
        SafeArrayDestroy(psa);
        CHECK(d0.refs == 1 && d1.refs == 1, "post-SafeArrayDestroy refs=%ld,%ld", (long)d0.refs, (long)d1.refs);
    }
    SysFreeString(proc);
    SysFreeString(code);
    SysFreeString(lang);

    /* 5b. H47-AV-01: ScriptConnPointObj::EnumConnsObj::Clone RO *out poke fault */
    IConnectionPointContainer *cpc = NULL;
    hr = sc->lpVtbl->QueryInterface(sc, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(hr == S_OK && cpc != NULL, "ScriptControl QI(IConnectionPointContainer) hr=0x%lx", (unsigned long)hr);
    if (cpc) {
        IConnectionPoint *cp = NULL;
        hr = IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_DScriptControlSource, &cp);
        CHECK(hr == S_OK && cp != NULL, "FindConnectionPoint hr=0x%lx", (unsigned long)hr);
        if (cp) {
            MockObj sink = { &g_mo_vtbl, 1, 0, 0, 0, 1 };
            DWORD cookie = 0;
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie);
            CHECK(hr == S_OK && cookie != 0, "Advise hr=0x%lx", (unsigned long)hr);
            IEnumConnections *ec = NULL;
            hr = IConnectionPoint_EnumConnections(cp, &ec);
            CHECK(hr == S_OK && ec != NULL, "EnumConnections hr=0x%lx", (unsigned long)hr);
            if (ec) {
                CHECK(IEnumConnections_Clone(ec, (IEnumConnections **)ro_page) == E_POINTER,
                      "EnumConnsObj::Clone RO out must return E_POINTER");
                IEnumConnections *ec2 = NULL;
                CHECK(IEnumConnections_Clone(ec, &ec2) == S_OK && ec2 != NULL, "EnumConnsObj::Clone valid");
                if (ec2) IEnumConnections_Release(ec2);
                IEnumConnections_Release(ec);
            }
            if (cookie) IConnectionPoint_Unadvise(cp, cookie);
            CHECK(sink.refs == 1, "ScriptConnPoint sink refs=%ld", (long)sink.refs);
            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    sc->lpVtbl->Release(sc);
#endif
}

/* =========================================================================
 * 6. hnetcfg (H47-AV-01): RO *out poke faults + concurrent VirtualProtect race
 * ========================================================================= */
typedef struct {
    void *page;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI hnet_prot_race(LPVOID arg)
{
    ProtRaceCtx *c = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (flip++ & 1) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_hnetcfg_ro_poke(void *ro_page, void *na_page)
{
    INetFwPolicy2 *pol2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&pol2);
    CHECK(hr == S_OK && pol2 != NULL, "CoCreateInstance(NetFwPolicy2) hr=0x%lx", (unsigned long)hr);
    if (pol2) {
        INetFwRules *rules = NULL;
        hr = INetFwPolicy2_get_Rules(pol2, &rules);
        CHECK(hr == S_OK && rules != NULL, "get_Rules hr=0x%lx", (unsigned long)hr);
        if (rules) {
            CHECK(INetFwRules_get__NewEnum(rules, (IUnknown **)ro_page) == E_POINTER, "FwRules::get__NewEnum RO");
            CHECK(INetFwRules_get__NewEnum(rules, (IUnknown **)na_page) == E_POINTER, "FwRules::get__NewEnum NA");
            BSTR rname = SysAllocString(L"NonExistentRuleH47");
            CHECK(INetFwRules_Item(rules, rname, (INetFwRule **)ro_page) == E_POINTER, "FwRules::Item RO");
            SysFreeString(rname);

            IUnknown *en_u = NULL;
            hr = INetFwRules_get__NewEnum(rules, &en_u);
            CHECK(hr == S_OK && en_u != NULL, "FwRules::get__NewEnum valid");
            if (en_u) {
                IEnumVARIANT *ev = NULL;
                if (IUnknown_QueryInterface(en_u, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev) {
                    CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)ro_page) == E_POINTER, "DispatchEnum::Clone RO");
                    IEnumVARIANT *ev2 = NULL;
                    CHECK(IEnumVARIANT_Clone(ev, &ev2) == S_OK && ev2 != NULL, "DispatchEnum::Clone valid");
                    if (ev2) IEnumVARIANT_Release(ev2);
                    IEnumVARIANT_Release(ev);
                }
                IUnknown_Release(en_u);
            }

            /* Concurrent VirtualProtect race on get__NewEnum */
            void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (race_page) {
                ProtRaceCtx ctx = { race_page, 0 };
                HANDLE th = CreateThread(NULL, 0, hnet_prot_race, &ctx, 0, NULL);
                int ok_cnt = 0, ep_cnt = 0, bad_cnt = 0;
                for (int i = 0; i < 200; i++) {
                    IUnknown **slot = (IUnknown **)race_page;
                    HRESULT rhr = INetFwRules_get__NewEnum(rules, slot);
                    if (rhr == S_OK) {
                        ok_cnt++;
                        /* Restore RW briefly or read safely via pointer copy? Reading RO is always valid! */
                        IUnknown *got = *slot;
                        if (got) IUnknown_Release(got);
                    } else if (rhr == E_POINTER) {
                        ep_cnt++;
                    } else {
                        bad_cnt++;
                    }
                }
                InterlockedExchange(&ctx.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                VirtualFree(race_page, 0, MEM_RELEASE);
                CHECK(bad_cnt == 0 && (ok_cnt + ep_cnt) == 200,
                      "FwRules::get__NewEnum VirtualProtect race ok=%d ep=%d bad=%d", ok_cnt, ep_cnt, bad_cnt);
            }
            INetFwRules_Release(rules);
        }
        INetFwPolicy2_Release(pol2);
    }

    INetFwMgr *mgr = NULL;
    hr = CoCreateInstance(&CLSID_NetFwMgr, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwMgr, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(NetFwMgr) hr=0x%lx", (unsigned long)hr);
    if (mgr) {
        CHECK(INetFwMgr_get_LocalPolicy(mgr, (INetFwPolicy **)ro_page) == E_POINTER, "FwMgr::get_LocalPolicy RO");
        INetFwPolicy *pol = NULL;
        if (INetFwMgr_get_LocalPolicy(mgr, &pol) == S_OK && pol) {
            CHECK(INetFwPolicy_get_CurrentProfile(pol, (INetFwProfile **)ro_page) == E_POINTER, "FwPolicy::get_CurrentProfile RO");
            INetFwProfile *prof = NULL;
            if (INetFwPolicy_get_CurrentProfile(pol, &prof) == S_OK && prof) {
                CHECK(INetFwProfile_get_Services(prof, (INetFwServices **)ro_page) == E_POINTER, "FwProfile::get_Services RO");
                INetFwOpenPorts *ports = NULL;
                if (INetFwProfile_get_GloballyOpenPorts(prof, &ports) == S_OK && ports) {
                    CHECK(INetFwOpenPorts_get__NewEnum(ports, (IUnknown **)ro_page) == E_POINTER, "FwOpenPorts::get__NewEnum RO");
                    INetFwOpenPorts_Release(ports);
                }
                INetFwAuthorizedApplications *apps = NULL;
                if (INetFwProfile_get_AuthorizedApplications(prof, &apps) == S_OK && apps) {
                    CHECK(INetFwAuthorizedApplications_get__NewEnum(apps, (IUnknown **)ro_page) == E_POINTER, "FwAuthApps::get__NewEnum RO");
                    INetFwAuthorizedApplications_Release(apps);
                }
                INetFwServices *svcs = NULL;
                if (INetFwProfile_get_Services(prof, &svcs) == S_OK && svcs) {
                    CHECK(INetFwServices_get__NewEnum(svcs, (IUnknown **)ro_page) == E_POINTER, "FwServices::get__NewEnum RO");
                    CHECK(INetFwServices_Item(svcs, NET_FW_SERVICE_FILE_AND_PRINT, (INetFwService **)ro_page) == E_POINTER, "FwServices::Item RO");
                    INetFwServices_Release(svcs);
                }
                INetFwProfile_Release(prof);
            }
            INetFwPolicy_Release(pol);
        }
        INetFwMgr_Release(mgr);
    }

    INetFwProducts *prods = NULL;
    hr = CoCreateInstance(&CLSID_NetFwProducts, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwProducts, (void **)&prods);
    CHECK(hr == S_OK && prods != NULL, "CoCreateInstance(NetFwProducts) hr=0x%lx", (unsigned long)hr);
    if (prods) {
        CHECK(INetFwProducts_get__NewEnum(prods, (IUnknown **)ro_page) == E_POINTER, "FwProducts::get__NewEnum RO");
        INetFwProducts_Release(prods);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed hr=0x%lx", (unsigned long)hr);
    PVOID veh = AddVectoredExceptionHandler(1, h47_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc pages failed");
    if (ro_page && na_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

        test_winrt_classes_ext();
        test_dxva2_chained_seh();
        test_typelib_invoke_chained_seh();
        test_urlmon_bsc_proxy_seh();
        test_p2_web_script_classes(ro_page);
        test_hnetcfg_ro_poke(ro_page, na_page);

        VirtualFree(ro_page, 0, MEM_RELEASE);
        VirtualFree(na_page, 0, MEM_RELEASE);
    }

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H47_P1_COM02_03_06_08_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H47_P1_COM02_03_06_08_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
