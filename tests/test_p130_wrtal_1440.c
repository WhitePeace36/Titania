/*
 * test_p130_wrtal_1440.c — Dual-arch regression tests for Post-Push-130 Unlocked P1s:
 *   1. src/winrt_classes_ext.cpp (H17G-1, H17G-2, TT-FLAKE-DW):
 *      - AgileComPtr::{set,get,detach} SelfPin + post-AppCall tt_poke rollback
 *      - CompletedAsyncOp::put_Completed early SelfPin + get_Completed tt_poke rollback
 *      - Direct3D11CaptureFramePool::Recreate SelfPin
 *      - DeviceWatcher release-while-active callback synchronization
 *   2. src/qmgr.cpp (SIB-H17AE-21):
 *      - Heap-allocated CallbackCall / IfacePin in call_interface & notify_end (no stack &c in UnwindUndo)
 *   3. src/orpc.cpp (SIB-H17AE-5):
 *      - mta_call_end_unwind / sta_call_end_unwind safe at_end=true + retired handle drain
 *   4. src/ole32_ole.cpp & src/oleaut32_ext.cpp (H17G-7, H17G-8):
 *      - Guest-heap MedGuard in DataAdviseHolder::notify
 *      - Guest-heap VarPair + guest-stack prop names in OleFontPropBagTearOff::{Load,Save}
 *      - SelfPin + guest-heap stream staging in OlePicPersistTearOff::{Load,Save}
 *   5. src/fusion.cpp (SIB-FCAP-8) & src/p3_zero_empty.cpp (SIB-FCAP-11):
 *      - Streaming CLR metadata parser >128 MiB PE assembly
 *      - msdelta GetDeltaSignatureW/GetDeltaInfoW/CreateDeltaB(IGNORE_FILE_SIZE_LIMIT) & inseng DownloadFile >256 MiB
 *   6. src/clipboard.cpp (SIB-ALIM-11):
 *      - >16 cross-process clipboard format listeners, >256 formats, >32/64 MiB SHM payloads, >64 MiB GMEM_MOVEABLE snapshot
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

static void check_fail(int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "FAIL [test_p130_wrtal_1440:%d]: ", line);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) check_fail(__LINE__, __VA_ARGS__); } while (0)

static int ptr_is_guest_rw(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#endif
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if ((mbi.Protect & 0xFFu) != PAGE_READWRITE) return 0;
    return 1;
}

static int ptr_is_guest_heap_or_stack(const void *p)
{
    if (!ptr_is_guest_rw(p)) return 0;
    /* Guest stack: within 2 MiB of a local stack variable on this thread */
    volatile char local_anchor = 0;
    uintptr_t sp = (uintptr_t)&local_anchor;
    uintptr_t up = (uintptr_t)p;
    if ((up >= sp ? up - sp : sp - up) < (2u << 20)) return 1;
    /* Guest process heap: HeapValidate returns non-zero for tt_heap_alloc blocks, 0 for host glibc malloc/new */
    return HeapValidate(GetProcessHeap(), 0, p) != 0;
}

static void *alloc_guard_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
static void protect_noaccess(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_NOACCESS, &old);
}
static void protect_rw(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &old);
}

/* =========================================================================
 * 1. WinRT: H17G-1, H17G-2, TT-FLAKE-DW
 * ========================================================================= */
typedef void *HSTRING_T;
typedef struct { int64_t value; } EventRegTok;
typedef struct { int32_t Width, Height; } WgcSize32;

typedef HRESULT (WINAPI *PFN_Wcs)(LPCWSTR, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *PFN_Wds)(HSTRING_T);
typedef HRESULT (WINAPI *PFN_RoInit)(int);
typedef HRESULT (WINAPI *PFN_RoGet)(HSTRING_T, REFIID, void **);
typedef HRESULT (WINAPI *PFN_RoAct)(HSTRING_T, void **);

static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IBtAdvWatcher      = { 0xa6ac336f, 0xf3d3, 0x4297, { 0x8d,0x6c,0xc8,0x1e,0xa6,0x62,0x3f,0x40 } };
static const GUID kIID_IBtSigFilter       = { 0xdf7b7391, 0x6bb5, 0x4cfe, { 0x90,0xb1,0x5d,0x73,0x24,0xed,0xcf,0x7f } };
static const GUID kIID_IDevInfoStatics    = { 0xc17f100e, 0x3a46, 0x4a78, { 0x80,0x13,0x76,0x9d,0xc9,0xb9,0x73,0x90 } };
static const GUID kIID_IFramePoolStatics  = { 0x7784056a, 0x67aa, 0x4d53, { 0xae,0x54,0x10,0x88,0xd5,0xa8,0xca,0x21 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRtName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrust)(void *, int *);
    HRESULT (WINAPI *get_MinSamp)(void *, void *);
    HRESULT (WINAPI *get_MaxSamp)(void *, void *);
    HRESULT (WINAPI *get_MinOor)(void *, void *);
    HRESULT (WINAPI *get_MaxOor)(void *, void *);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *get_ScanMode)(void *, int32_t *);
    HRESULT (WINAPI *put_ScanMode)(void *, int32_t);
    HRESULT (WINAPI *get_SigFilter)(void *, void **);
    HRESULT (WINAPI *put_SigFilter)(void *, void *);
} BtAdvWatcherVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRtName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrust)(void *, int *);
    HRESULT (WINAPI *get_InRange)(void *, void **);
    HRESULT (WINAPI *put_InRange)(void *, void *);
} BtSigFilterVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRtName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrust)(void *, int *);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} AsyncOpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRtName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrust)(void *, int *);
    HRESULT (WINAPI *Create)(void *, void *, int32_t, int32_t, WgcSize32, void **);
} FramePoolStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRtName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrust)(void *, int *);
    HRESULT (WINAPI *Recreate)(void *, void *, int32_t, int32_t, WgcSize32);
} FramePoolVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRtName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrust)(void *, int *);
    HRESULT (WINAPI *CreateFromIdAsync)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *CreateFromIdAsyncAdd)(void *, HSTRING_T, void *, void **);
    HRESULT (WINAPI *FindAllAsync)(void *, void **);
    HRESULT (WINAPI *FindAllAsyncClass)(void *, int32_t, void **);
    HRESULT (WINAPI *FindAllAsyncAqs)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *FindAllAsyncAqsAdd)(void *, HSTRING_T, void *, void **);
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
} DevStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRtName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrust)(void *, int *);
    HRESULT (WINAPI *add_Added)(void *, void *, EventRegTok *);
    HRESULT (WINAPI *remove_Added)(void *, EventRegTok);
    HRESULT (WINAPI *add_Updated)(void *, void *, EventRegTok *);
    HRESULT (WINAPI *remove_Updated)(void *, EventRegTok);
    HRESULT (WINAPI *add_Removed)(void *, void *, EventRegTok *);
    HRESULT (WINAPI *remove_Removed)(void *, EventRegTok);
    HRESULT (WINAPI *add_EnumerationCompleted)(void *, void *, EventRegTok *);
    HRESULT (WINAPI *remove_EnumerationCompleted)(void *, EventRegTok);
    HRESULT (WINAPI *add_Stopped)(void *, void *, EventRegTok *);
    HRESULT (WINAPI *remove_Stopped)(void *, EventRegTok);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
} DevWatcherVtbl;

/* Re-entrant COM probe object: checks SelfPin on target_obj and optionally unprotects out_page on AddRef */
typedef struct ProbeObj ProbeObj;
typedef struct {
    HRESULT (WINAPI *QI)(ProbeObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ProbeObj *);
    ULONG   (WINAPI *Release)(ProbeObj *);
    HRESULT (WINAPI *Invoke)(ProbeObj *, void *, int32_t);
} ProbeVtbl;

struct ProbeObj {
    ProbeVtbl *lpVtbl;
    LONG refs;
    IUnknown *target_obj;
    int check_pin;
    ULONG pin_rc;
    void *noaccess_page;
    int invoked;
};

static HRESULT WINAPI probe_qi(ProbeObj *s, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI probe_addref(ProbeObj *s)
{
    LONG r = InterlockedIncrement(&s->refs);
    if (s->check_pin && s->target_obj) {
        s->check_pin = 0;
        /* Call Release() once: if SelfPin is active, rc >= 1 so we restore with AddRef().
         * If SelfPin is MISSING, rc == 0 (object freed mid-call!). */
        s->pin_rc = IUnknown_Release(s->target_obj);
        if (s->pin_rc >= 1)
            IUnknown_AddRef(s->target_obj);
    }
    if (s->noaccess_page) {
        void *pg = s->noaccess_page;
        s->noaccess_page = NULL;
        protect_noaccess(pg);
    }
    return (ULONG)r;
}
static ULONG WINAPI probe_release(ProbeObj *s)
{
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI probe_invoke(ProbeObj *s, void *op, int32_t st)
{
    (void)op; (void)st;
    s->invoked++;
    return S_OK;
}
static ProbeVtbl g_probe_vtbl = { probe_qi, probe_addref, probe_release, probe_invoke };

/* Slow DeviceWatcher handler for TT-FLAKE-DW */
typedef struct SlowWh SlowWh;
typedef struct {
    HRESULT (WINAPI *QI)(SlowWh *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(SlowWh *);
    ULONG   (WINAPI *Release)(SlowWh *);
    HRESULT (WINAPI *Invoke)(SlowWh *, void *, void *);
} SlowWhVtbl;
struct SlowWh {
    SlowWhVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
};
static HRESULT WINAPI swh_qi(SlowWh *s, REFIID riid, void **ppv) { (void)riid; *ppv = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI swh_addref(SlowWh *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI swh_release(SlowWh *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI swh_invoke(SlowWh *s, void *sender, void *args)
{
    (void)sender; (void)args;
    if (s->ev) SetEvent(s->ev);
    Sleep(20);
    return S_OK;
}
static SlowWhVtbl g_swh_vtbl = { swh_qi, swh_addref, swh_release, swh_invoke };

static void test_winrt(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;
    PFN_Wcs pWcs = (PFN_Wcs)GetProcAddress(cb, "WindowsCreateString");
    PFN_Wds pWds = (PFN_Wds)GetProcAddress(cb, "WindowsDeleteString");
    PFN_RoInit pRoInit = (PFN_RoInit)GetProcAddress(cb, "RoInitialize");
    PFN_RoGet pRoGet = (PFN_RoGet)GetProcAddress(cb, "RoGetActivationFactory");
    PFN_RoAct pRoAct = (PFN_RoAct)GetProcAddress(cb, "RoActivateInstance");
    CHECK(pWcs && pWds && pRoInit && pRoGet && pRoAct, "combase WinRT exports");
    if (!pWcs || !pWds || !pRoInit || !pRoGet || !pRoAct) { FreeLibrary(cb); return; }
    pRoInit(1);

    /* H17G-1a: AgileComPtr::{set, get} SelfPin + post-AppCall tt_poke rollback */
    {
        HSTRING_T hs = NULL;
        const WCHAR *cn = L"Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher";
        pWcs(cn, (UINT32)wcslen(cn), &hs);
        void *inst = NULL;
        HRESULT hr = pRoAct(hs, &inst);
        pWds(hs);
        CHECK(hr == S_OK && inst != NULL, "RoActivateInstance(BtAdvWatcher) hr=0x%08lx", (unsigned long)hr);
        if (inst) {
            void *w = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)inst, &kIID_IBtAdvWatcher, &w);
            IUnknown_Release((IUnknown *)inst);
            CHECK(hr == S_OK && w != NULL, "QI IBtAdvWatcher hr=0x%08lx", (unsigned long)hr);
            if (w) {
                BtAdvWatcherVtbl *wv = *(BtAdvWatcherVtbl **)w;
                void *flt = NULL;
                hr = wv->get_SigFilter(w, &flt);
                wv->Release(w);
                CHECK(hr == S_OK && flt != NULL, "get_SigFilter hr=0x%08lx", (unsigned long)hr);
                if (flt) {
                    BtSigFilterVtbl *vt = *(BtSigFilterVtbl **)flt;
                    ProbeObj po = { &g_probe_vtbl, 1, (IUnknown *)flt, 1, 99, NULL, 0 };
                    hr = vt->put_InRange(flt, &po);
                    CHECK(hr == S_OK && po.pin_rc >= 1,
                          "H17G-1 AgileComPtr::set SelfPin hr=0x%08lx pin_rc=%lu", (unsigned long)hr, (unsigned long)po.pin_rc);

                    /* If pin_rc == 0 on golden, flt was already freed; skip further calls on flt */
                    if (po.pin_rc >= 1) {
                        void *got = NULL;
                        po.check_pin = 1;
                        po.pin_rc = 99;
                        hr = vt->get_InRange(flt, &got);
                        CHECK(hr == S_OK && got == &po && po.pin_rc >= 1,
                              "H17G-1 AgileComPtr::get SelfPin hr=0x%08lx pin_rc=%lu", (unsigned long)hr, (unsigned long)po.pin_rc);
                        if (got) IUnknown_Release((IUnknown *)got);

                        /* Post-AppCall PAGE_NOACCESS on *out must return E_POINTER and rollback COM ref */
                        void *pg = alloc_guard_page();
                        CHECK(pg != NULL, "alloc_guard_page");
                        if (pg) {
                            LONG refs_before = po.refs;
                            po.noaccess_page = pg;
                            hr = vt->get_InRange(flt, (void **)pg);
                            protect_rw(pg);
                            VirtualFree(pg, 0, MEM_RELEASE);
                            CHECK(hr == E_POINTER && po.refs == refs_before,
                                  "H17G-1 AgileComPtr::get_out rollback hr=0x%08lx refs=%ld (want %ld)",
                                  (unsigned long)hr, po.refs, refs_before);
                        }
                        vt->put_InRange(flt, NULL);
                        vt->Release(flt);
                        CHECK(po.refs == 1, "H17G-1 BtSigFilter po refs=%ld", po.refs);
                    }
                }
            }
        }
    }

    /* H17G-1b: CompletedAsyncOp::put_Completed early SelfPin + get_Completed rollback + TT-FLAKE-DW */
    {
        HSTRING_T hs = NULL;
        const WCHAR *cn = L"Windows.Devices.Enumeration.DeviceInformation";
        pWcs(cn, (UINT32)wcslen(cn), &hs);
        void *fac = NULL;
        HRESULT hr = pRoGet(hs, &kIID_IActivationFactory, &fac);
        pWds(hs);
        CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory(DeviceInfo) hr=0x%08lx", (unsigned long)hr);
        if (fac) {
            void *st = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)fac, &kIID_IDevInfoStatics, &st);
            IUnknown_Release((IUnknown *)fac);
            if (hr == S_OK && st) {
                DevStaticsVtbl *sv = *(DevStaticsVtbl **)st;
                void *op = NULL;
                hr = sv->FindAllAsync(st, &op);
                CHECK(hr == S_OK && op != NULL, "FindAllAsync hr=0x%08lx", (unsigned long)hr);
                if (op) {
                    AsyncOpVtbl *av = *(AsyncOpVtbl **)op;
                    ProbeObj h = { &g_probe_vtbl, 1, (IUnknown *)op, 1, 99, NULL, 0 };
                    hr = av->put_Completed(op, &h);
                    CHECK(hr == S_OK && h.pin_rc >= 1 && h.invoked == 1,
                          "H17G-1 CompletedAsyncOp::put_Completed early SelfPin hr=0x%08lx pin_rc=%lu invoked=%d",
                          (unsigned long)hr, (unsigned long)h.pin_rc, h.invoked);
                    if (h.pin_rc >= 1) {
                        void *pg = alloc_guard_page();
                        if (pg) {
                            LONG refs_before = h.refs;
                            h.noaccess_page = pg;
                            hr = av->get_Completed(op, (void **)pg);
                            protect_rw(pg);
                            VirtualFree(pg, 0, MEM_RELEASE);
                            CHECK(hr == E_POINTER && h.refs == refs_before,
                                  "H17G-1 CompletedAsyncOp::get_Completed rollback hr=0x%08lx refs=%ld (want %ld)",
                                  (unsigned long)hr, h.refs, refs_before);
                        }
                        av->Release(op);
                        CHECK(h.refs == 1, "H17G-1 CompletedAsyncOp handler refs=%ld", h.refs);
                    }
                }

                /* TT-FLAKE-DW: Release DeviceWatcher while EnumerationCompleted callback is still executing */
                for (int iter = 0; iter < 3; iter++) {
                    void *w = NULL;
                    hr = sv->CreateWatcher(st, &w);
                    CHECK(hr == S_OK && w != NULL, "CreateWatcher iter=%d hr=0x%08lx", iter, (unsigned long)hr);
                    if (w) {
                        DevWatcherVtbl *wv = *(DevWatcherVtbl **)w;
                        SlowWh wh = { &g_swh_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL) };
                        EventRegTok tok = { 0 };
                        CHECK(wv->add_EnumerationCompleted(w, &wh, &tok) == S_OK, "add_EnumCompleted");
                        CHECK(wv->Start(w) == S_OK, "Start");
                        CHECK(WaitForSingleObject(wh.ev, 5000) == WAIT_OBJECT_0, "Wait enum_done iter=%d", iter);
                        /* Worker is still sleeping 20 ms inside swh_invoke when we Release(w) */
                        wv->Release(w);
                        CHECK(wh.refs == 1, "TT-FLAKE-DW iter=%d handler refs=%ld after Release(w)", iter, wh.refs);
                        /* If still 2 on golden, wait briefly so worker finishes before wh leaves stack */
                        if (wh.refs != 1) Sleep(60);
                        CloseHandle(wh.ev);
                    }
                }
                sv->Release(st);
            }
        }
    }

    /* H17G-2: Direct3D11CaptureFramePool::Recreate SelfPin */
    {
        HSTRING_T hs = NULL;
        const WCHAR *cn = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
        pWcs(cn, (UINT32)wcslen(cn), &hs);
        void *fac = NULL;
        HRESULT hr = pRoGet(hs, &kIID_IFramePoolStatics, &fac);
        pWds(hs);
        CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory(CaptureFramePool) hr=0x%08lx", (unsigned long)hr);
        if (fac) {
            FramePoolStaticsVtbl *fv = *(FramePoolStaticsVtbl **)fac;
            WgcSize32 sz = { 64, 64 };
            void *pool = NULL;
            hr = fv->Create(fac, NULL, 87, 2, sz, &pool);
            CHECK(hr == S_OK && pool != NULL, "CaptureFramePool::Create hr=0x%08lx", (unsigned long)hr);
            if (pool) {
                FramePoolVtbl *pv = *(FramePoolVtbl **)pool;
                ProbeObj dev = { &g_probe_vtbl, 1, (IUnknown *)pool, 1, 99, NULL, 0 };
                hr = pv->Recreate(pool, &dev, 87, 2, sz);
                CHECK(hr == S_OK && dev.pin_rc >= 1,
                      "H17G-2 CaptureFramePool::Recreate SelfPin hr=0x%08lx pin_rc=%lu",
                      (unsigned long)hr, (unsigned long)dev.pin_rc);
                if (dev.pin_rc >= 1) {
                    pv->Release(pool);
                    CHECK(dev.refs == 1, "H17G-2 Recreate device refs=%ld", dev.refs);
                }
            }
            fv->Release(fac);
        }
    }
    FreeLibrary(cb);
}

/* =========================================================================
 * 2. QMGR: SIB-H17AE-21 (no stack &c in UnwindUndo across STA ContextCallback)
 * ========================================================================= */
static const GUID kCLSID_BgCopyMgr = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
static const GUID kIID_IBgCopyMgr  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };
static const GUID kIID_IBgCopyCb   = { 0x97EA99C7, 0x0186, 0x4AD4, { 0x8D,0xF9,0xC5,0xB4,0xE0,0xED,0x6B,0x22 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateJob)(void *, LPCWSTR, int, GUID *, void **);
} BgMgrVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFileSet)(void *, ULONG, void *);
    HRESULT (WINAPI *AddFile)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *EnumFiles)(void *, void **);
    HRESULT (WINAPI *Suspend)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *Complete)(void *);
    HRESULT (WINAPI *GetId)(void *, GUID *);
    HRESULT (WINAPI *GetType)(void *, int *);
    HRESULT (WINAPI *GetProgress)(void *, void *);
    HRESULT (WINAPI *GetTimes)(void *, void *);
    HRESULT (WINAPI *GetState)(void *, int *);
    HRESULT (WINAPI *GetError)(void *, void **);
    HRESULT (WINAPI *GetOwner)(void *, LPWSTR *);
    HRESULT (WINAPI *SetDisplayName)(void *, LPCWSTR);
    HRESULT (WINAPI *GetDisplayName)(void *, LPWSTR *);
    HRESULT (WINAPI *SetDescription)(void *, LPCWSTR);
    HRESULT (WINAPI *GetDescription)(void *, LPWSTR *);
    HRESULT (WINAPI *SetPriority)(void *, int);
    HRESULT (WINAPI *GetPriority)(void *, int *);
    HRESULT (WINAPI *SetNotifyFlags)(void *, ULONG);
    HRESULT (WINAPI *GetNotifyFlags)(void *, ULONG *);
    HRESULT (WINAPI *SetNotifyInterface)(void *, IUnknown *);
} BgJobVtbl;

typedef struct BitsCb BitsCb;
typedef struct {
    HRESULT (WINAPI *QI)(BitsCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(BitsCb *);
    ULONG   (WINAPI *Release)(BitsCb *);
    HRESULT (WINAPI *JobTransferred)(BitsCb *, void *);
    HRESULT (WINAPI *JobError)(BitsCb *, void *, void *);
    HRESULT (WINAPI *JobModification)(BitsCb *, void *, DWORD);
} BitsCbVtbl;
struct BitsCb {
    BitsCbVtbl *lpVtbl;
    LONG refs;
    int fired;
    int do_jump;
    jmp_buf *jb;
};
static HRESULT WINAPI bcb_qi(BitsCb *s, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IBgCopyCb)) {
        *ppv = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bcb_addref(BitsCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI bcb_release(BitsCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI bcb_transferred(BitsCb *s, void *job)
{
    (void)job;
    s->fired++;
    if (s->do_jump && s->jb) longjmp(*s->jb, 1);
    return S_OK;
}
static HRESULT WINAPI bcb_error(BitsCb *s, void *j, void *e) { (void)j; (void)e; s->fired++; return S_OK; }
static HRESULT WINAPI bcb_mod(BitsCb *s, void *j, DWORD r) { (void)s; (void)j; (void)r; return S_OK; }
static BitsCbVtbl g_bcb_vtbl = { bcb_qi, bcb_addref, bcb_release, bcb_transferred, bcb_error, bcb_mod };

static DWORD WINAPI qmgr_sta_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    void *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_BgCopyMgr, NULL, CLSCTX_ALL, &kIID_IBgCopyMgr, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "SIB-H17AE-21 CoCreateInstance(BITS) hr=0x%08lx", (unsigned long)hr);
    if (mgr) {
        BgMgrVtbl *mv = *(BgMgrVtbl **)mgr;
        WCHAR tmpdir[MAX_PATH], srcp[MAX_PATH], dstp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(srcp, MAX_PATH, L"%sp130_qmgr_src_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        swprintf(dstp, MAX_PATH, L"%sp130_qmgr_dst_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(srcp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0; WriteFile(hf, "bits-payload", 12, &w, NULL); CloseHandle(hf);
        }
        GUID jid = { 0 };
        void *job = NULL;
        hr = mv->CreateJob(mgr, L"p130_job", 0, &jid, &job);
        CHECK(hr == S_OK && job != NULL, "BITS CreateJob hr=0x%08lx", (unsigned long)hr);
        if (job) {
            BgJobVtbl *jv = *(BgJobVtbl **)job;
            jmp_buf jb;
            BitsCb cb = { &g_bcb_vtbl, 1, 0, 1, &jb };
            jv->AddFile(job, srcp, dstp);
            jv->SetNotifyFlags(job, 1 /* BG_NOTIFY_JOB_TRANSFERRED */);
            jv->SetNotifyInterface(job, (IUnknown *)&cb);
            jv->Resume(job);

            int jumped = 0;
            if (setjmp(jb) == 0) {
                DWORD t0 = GetTickCount();
                while (!cb.fired && GetTickCount() - t0 < 3000) {
                    MSG msg;
                    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    Sleep(5);
                }
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1 && cb.fired == 1, "SIB-H17AE-21 STA longjmp out of call_interface jumped=%d fired=%d", jumped, cb.fired);
            jv->SetNotifyInterface(job, NULL);
            jv->Complete(job);
            jv->Release(job);
            /* Wait briefly for background worker to finish after Complete */
            DWORD t1 = GetTickCount();
            while (cb.refs != 1 && GetTickCount() - t1 < 2000) Sleep(5);
            CHECK(cb.refs == 1, "SIB-H17AE-21 BITS cb refs=%ld", cb.refs);
        }
        DeleteFileW(srcp);
        DeleteFileW(dstp);
        mv->Release(mgr);
    }
    CoUninitialize();
    return 0;
}

static void test_qmgr(void)
{
    HANDLE th = CreateThread(NULL, 0, qmgr_sta_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread qmgr_sta_thread");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "qmgr_sta_thread timeout");
        CloseHandle(th);
    }
}

/* =========================================================================
 * 3. ORPC: SIB-H17AE-5 (TerminateThread in call_sta MTA & STA paths)
 * ========================================================================= */
typedef struct OrpcTarget OrpcTarget;
typedef struct {
    HRESULT (WINAPI *QI)(OrpcTarget *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(OrpcTarget *);
    ULONG   (WINAPI *Release)(OrpcTarget *);
    HRESULT (WINAPI *WaitMethod)(OrpcTarget *);
} OrpcTargetVtbl;
struct OrpcTarget {
    OrpcTargetVtbl *lpVtbl;
    LONG refs;
    HANDLE entered_ev;
    HANDLE release_ev;
};
/* Reuse IStream IID with standard ole32 proxy/stub? Even simpler: use IClassFactory::LockServer! */
typedef struct CfBlock CfBlock;
typedef struct {
    HRESULT (WINAPI *QI)(CfBlock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CfBlock *);
    ULONG   (WINAPI *Release)(CfBlock *);
    HRESULT (WINAPI *CreateInstance)(CfBlock *, IUnknown *, REFIID, void **);
    HRESULT (WINAPI *LockServer)(CfBlock *, BOOL);
} CfBlockVtbl;
struct CfBlock {
    CfBlockVtbl *lpVtbl;
    LONG refs;
    HANDLE entered_ev;
    HANDLE release_ev;
    volatile LONG calls;
};
static HRESULT WINAPI cfb_qi(CfBlock *s, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) {
        *ppv = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cfb_addref(CfBlock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cfb_release(CfBlock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI cfb_create(CfBlock *s, IUnknown *o, REFIID r, void **p) { (void)s; (void)o; (void)r; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cfb_lock(CfBlock *s, BOOL fLock)
{
    InterlockedIncrement(&s->calls);
    if (fLock && s->entered_ev) {
        SetEvent(s->entered_ev);
        WaitForSingleObject(s->release_ev, 5000);
    }
    return S_OK;
}
static CfBlockVtbl g_cfb_vtbl = { cfb_qi, cfb_addref, cfb_release, cfb_create, cfb_lock };

typedef struct {
    IStream *marshal_stm;
    HANDLE ready_ev;
    HANDLE done_ev;
    int mode; /* 0 = block & get terminated, 1 = quick call */
} OrpcCallerArg;

static DWORD WINAPI orpc_sta_caller(void *p)
{
    OrpcCallerArg *a = (OrpcCallerArg *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IClassFactory *cf = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(a->marshal_stm, &IID_IClassFactory, (void **)&cf);
    if (hr == S_OK && cf) {
        if (a->ready_ev) SetEvent(a->ready_ev);
        cf->lpVtbl->LockServer(cf, a->mode == 0 ? TRUE : FALSE);
        cf->lpVtbl->Release(cf);
    }
    if (a->done_ev) SetEvent(a->done_ev);
    CoUninitialize();
    return 0;
}

typedef struct {
    CfBlock *obj;
    IStream *stm1;
    IStream *stm2;
    HANDLE ready_ev;
    HANDLE quit_ev;
} StaServerArg;

static DWORD WINAPI orpc_sta_server(void *p)
{
    StaServerArg *a = (StaServerArg *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)a->obj, &a->stm1);
    CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)a->obj, &a->stm2);
    SetEvent(a->ready_ev);
    while (WaitForSingleObject(a->quit_ev, 0) != WAIT_OBJECT_0) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(1, &a->quit_ev, FALSE, 50, QS_ALLINPUT);
    }
    CoUninitialize();
    return 0;
}

static void test_orpc_atend(void)
{
    /* 1) STA -> MTA call terminated mid-wait (mta_call_end_unwind at_end=true) */
    {
        CfBlock mta_obj = { &g_cfb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
        IStream *s1 = NULL, *s2 = NULL;
        HRESULT hr1 = CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&mta_obj, &s1);
        HRESULT hr2 = CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&mta_obj, &s2);
        CHECK(hr1 == S_OK && hr2 == S_OK, "ORPC MTA marshal hr1=0x%08lx hr2=0x%08lx", (unsigned long)hr1, (unsigned long)hr2);
        if (s1 && s2) {
            OrpcCallerArg a1 = { s1, NULL, NULL, 0 };
            HANDLE t1 = CreateThread(NULL, 0, orpc_sta_caller, &a1, 0, NULL);
            CHECK(WaitForSingleObject(mta_obj.entered_ev, 3000) == WAIT_OBJECT_0, "ORPC MTA entered");
            TerminateThread(t1, 1);
            CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "ORPC MTA terminated thread joined");
            CloseHandle(t1);
            SetEvent(mta_obj.release_ev);

            /* Follow-up call drains retired MTA call cleanly */
            OrpcCallerArg a2 = { s2, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), 1 };
            HANDLE t2 = CreateThread(NULL, 0, orpc_sta_caller, &a2, 0, NULL);
            CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "ORPC MTA follow-up call");
            CloseHandle(t2);
            CloseHandle(a2.done_ev);
            CHECK(mta_obj.calls == 2, "ORPC MTA calls=%ld", mta_obj.calls);
        }
        CloseHandle(mta_obj.entered_ev);
        CloseHandle(mta_obj.release_ev);
    }

    /* 2) STA -> STA call terminated mid-wait (sta_call_end_unwind at_end=true) */
    {
        CfBlock sta_obj = { &g_cfb_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
        StaServerArg sa = { &sta_obj, NULL, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE ts = CreateThread(NULL, 0, orpc_sta_server, &sa, 0, NULL);
        CHECK(WaitForSingleObject(sa.ready_ev, 3000) == WAIT_OBJECT_0 && sa.stm1 && sa.stm2, "ORPC STA server ready");
        if (sa.stm1 && sa.stm2) {
            OrpcCallerArg a1 = { sa.stm1, NULL, NULL, 0 };
            HANDLE t1 = CreateThread(NULL, 0, orpc_sta_caller, &a1, 0, NULL);
            CHECK(WaitForSingleObject(sta_obj.entered_ev, 3000) == WAIT_OBJECT_0, "ORPC STA entered");
            TerminateThread(t1, 1);
            CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "ORPC STA terminated thread joined");
            CloseHandle(t1);
            SetEvent(sta_obj.release_ev);

            OrpcCallerArg a2 = { sa.stm2, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), 1 };
            HANDLE t2 = CreateThread(NULL, 0, orpc_sta_caller, &a2, 0, NULL);
            CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "ORPC STA follow-up call");
            CloseHandle(t2);
            CloseHandle(a2.done_ev);
            CHECK(sta_obj.calls == 2, "ORPC STA calls=%ld", sta_obj.calls);
        }
        SetEvent(sa.quit_ev);
        WaitForSingleObject(ts, 3000);
        CloseHandle(ts);
        CloseHandle(sa.ready_ev);
        CloseHandle(sa.quit_ev);
        CloseHandle(sta_obj.entered_ev);
        CloseHandle(sta_obj.release_ev);
    }
}

/* =========================================================================
 * 4. OLE32 & OLEAUT32: H17G-7 & H17G-8
 * ========================================================================= */
/* 4a: DataAdviseHolder::notify MedGuard guest-heap check */
typedef struct GuestDataObj {
    IDataObjectVtbl *lpVtbl;
    LONG refs;
    int getdata_called;
    int med_is_guest;
} GuestDataObj;

static HRESULT WINAPI gdo_qi(IDataObject *s, REFIID r, void **p) { (void)r; *p = s; InterlockedIncrement(&((GuestDataObj *)s)->refs); return S_OK; }
static ULONG WINAPI gdo_ar(IDataObject *s) { return (ULONG)InterlockedIncrement(&((GuestDataObj *)s)->refs); }
static ULONG WINAPI gdo_rel(IDataObject *s) { return (ULONG)InterlockedDecrement(&((GuestDataObj *)s)->refs); }
static HRESULT WINAPI gdo_getdata(IDataObject *s, FORMATETC *fe, STGMEDIUM *med)
{
    (void)fe;
    GuestDataObj *o = (GuestDataObj *)s;
    o->getdata_called++;
    o->med_is_guest = ptr_is_guest_heap_or_stack(med);
    memset(med, 0, sizeof(*med));
    med->tymed = TYMED_HGLOBAL;
    med->hGlobal = GlobalAlloc(GMEM_MOVEABLE, 16);
    return S_OK;
}
static HRESULT WINAPI gdo_stub1(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI gdo_qgd(IDataObject *s, FORMATETC *f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI gdo_gcfe(IDataObject *s, FORMATETC *f, FORMATETC *o) { (void)s; (void)f; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI gdo_set(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI gdo_enum(IDataObject *s, DWORD d, IEnumFORMATETC **e) { (void)s; (void)d; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gdo_adv(IDataObject *s, FORMATETC *f, DWORD a, IAdviseSink *k, DWORD *c) { (void)s; (void)f; (void)a; (void)k; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gdo_unadv(IDataObject *s, DWORD c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI gdo_eadv(IDataObject *s, IEnumSTATDATA **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static IDataObjectVtbl g_gdo_vtbl = { gdo_qi, gdo_ar, gdo_rel, gdo_getdata, gdo_stub1, gdo_qgd, gdo_gcfe, gdo_set, gdo_enum, gdo_adv, gdo_unadv, gdo_eadv };

typedef struct GuestAdvSink {
    IAdviseSinkVtbl *lpVtbl;
    LONG refs;
    int changed_called;
    int med_is_guest;
} GuestAdvSink;
static HRESULT WINAPI gas_qi(IAdviseSink *s, REFIID r, void **p) { (void)r; *p = s; InterlockedIncrement(&((GuestAdvSink *)s)->refs); return S_OK; }
static ULONG WINAPI gas_ar(IAdviseSink *s) { return (ULONG)InterlockedIncrement(&((GuestAdvSink *)s)->refs); }
static ULONG WINAPI gas_rel(IAdviseSink *s) { return (ULONG)InterlockedDecrement(&((GuestAdvSink *)s)->refs); }
static void WINAPI gas_ondc(IAdviseSink *s, FORMATETC *f, STGMEDIUM *m)
{
    (void)f;
    GuestAdvSink *o = (GuestAdvSink *)s;
    o->changed_called++;
    o->med_is_guest = ptr_is_guest_heap_or_stack(m);
}
static void WINAPI gas_onvc(IAdviseSink *s, DWORD a, LONG l) { (void)s; (void)a; (void)l; }
static void WINAPI gas_onren(IAdviseSink *s, IMoniker *m) { (void)s; (void)m; }
static void WINAPI gas_onsave(IAdviseSink *s) { (void)s; }
static void WINAPI gas_onclose(IAdviseSink *s) { (void)s; }
static IAdviseSinkVtbl g_gas_vtbl = { gas_qi, gas_ar, gas_rel, gas_ondc, gas_onvc, gas_onren, gas_onsave, gas_onclose };

/* 4b: OleFontPropBagTearOff::{Load, Save} VarPair + prop name guest check */
typedef struct GuestPropBag {
    IPropertyBagVtbl *lpVtbl;
    LONG refs;
    int read_calls, read_name_guest, read_var_guest;
    int write_calls, write_name_guest, write_var_guest;
} GuestPropBag;
static HRESULT WINAPI gpb_qi(IPropertyBag *s, REFIID r, void **p) { (void)r; *p = s; InterlockedIncrement(&((GuestPropBag *)s)->refs); return S_OK; }
static ULONG WINAPI gpb_ar(IPropertyBag *s) { return (ULONG)InterlockedIncrement(&((GuestPropBag *)s)->refs); }
static ULONG WINAPI gpb_rel(IPropertyBag *s) { return (ULONG)InterlockedDecrement(&((GuestPropBag *)s)->refs); }
static HRESULT WINAPI gpb_read(IPropertyBag *s, LPCOLESTR name, VARIANT *v, IErrorLog *e)
{
    (void)e;
    GuestPropBag *b = (GuestPropBag *)s;
    b->read_calls++;
    if (ptr_is_guest_heap_or_stack(name)) b->read_name_guest++;
    if (ptr_is_guest_heap_or_stack(v)) b->read_var_guest++;
    return E_INVALIDARG;
}
static HRESULT WINAPI gpb_write(IPropertyBag *s, LPCOLESTR name, VARIANT *v)
{
    GuestPropBag *b = (GuestPropBag *)s;
    b->write_calls++;
    if (ptr_is_guest_heap_or_stack(name)) b->write_name_guest++;
    if (ptr_is_guest_heap_or_stack(v)) b->write_var_guest++;
    return S_OK;
}
static IPropertyBagVtbl g_gpb_vtbl = { gpb_qi, gpb_ar, gpb_rel, gpb_read, gpb_write };

/* 4c: OlePicPersistTearOff::{Load, Save} SelfPin + guest stream buffer check */
typedef struct GuestPicStream {
    IStreamVtbl *lpVtbl;
    LONG refs;
    IUnknown *pic_obj;
    int check_pin;
    ULONG pin_rc;
    int read_calls, read_buf_guest;
    int write_calls, write_buf_guest;
    const BYTE *src;
    ULONG src_len;
    ULONG pos;
} GuestPicStream;
static HRESULT WINAPI gps_qi(IStream *s, REFIID r, void **p) { (void)r; *p = s; InterlockedIncrement(&((GuestPicStream *)s)->refs); return S_OK; }
static ULONG WINAPI gps_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((GuestPicStream *)s)->refs); }
static ULONG WINAPI gps_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((GuestPicStream *)s)->refs); }
static HRESULT WINAPI gps_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestPicStream *st = (GuestPicStream *)s;
    st->read_calls++;
    if (ptr_is_guest_heap_or_stack(pv)) st->read_buf_guest++;
    if (st->check_pin && st->pic_obj) {
        st->check_pin = 0;
        st->pin_rc = IUnknown_Release(st->pic_obj);
        if (st->pin_rc >= 1) IUnknown_AddRef(st->pic_obj);
    }
    ULONG avail = st->pos < st->src_len ? st->src_len - st->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) { memcpy(pv, st->src + st->pos, n); st->pos += n; }
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI gps_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    GuestPicStream *st = (GuestPicStream *)s;
    st->write_calls++;
    if (ptr_is_guest_heap_or_stack(pv)) st->write_buf_guest++;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI gps_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI gps_setsz(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI gps_copy(IStream *s, IStream *t, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)t; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI gps_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI gps_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI gps_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gps_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)s; (void)o; (void)c; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI gps_stat(IStream *s, STATSTG *st, DWORD f) { (void)s; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI gps_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_gps_vtbl = {
    gps_qi, gps_ar, gps_rel, gps_read, gps_write, gps_seek, gps_setsz, gps_copy, gps_commit, gps_revert, gps_lock, gps_unlock, gps_stat, gps_clone
};

static void test_ole(void)
{
    /* H17G-7a: DataAdviseHolder::notify MedGuard on guest heap */
    {
        IDataAdviseHolder *dah = NULL;
        HRESULT hr = CreateDataAdviseHolder(&dah);
        CHECK(hr == S_OK && dah != NULL, "CreateDataAdviseHolder hr=0x%08lx", (unsigned long)hr);
        if (dah) {
            GuestDataObj dobj = { &g_gdo_vtbl, 1, 0, 0 };
            GuestAdvSink sink = { &g_gas_vtbl, 1, 0, 0 };
            FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            DWORD conn = 0;
            hr = IDataAdviseHolder_Advise(dah, (IDataObject *)&dobj, &fe, 0, (IAdviseSink *)&sink, &conn);
            CHECK(hr == S_OK, "DataAdviseHolder::Advise hr=0x%08lx", (unsigned long)hr);
            hr = IDataAdviseHolder_SendOnDataChange(dah, (IDataObject *)&dobj, 0, 0);
            CHECK(hr == S_OK && dobj.getdata_called == 1 && dobj.med_is_guest == 1,
                  "H17G-7 DataAdviseHolder GetData med_is_guest=%d called=%d", dobj.med_is_guest, dobj.getdata_called);
            CHECK(sink.changed_called == 1 && sink.med_is_guest == 1,
                  "H17G-7 DataAdviseHolder OnDataChange med_is_guest=%d called=%d", sink.med_is_guest, sink.changed_called);
            IDataAdviseHolder_Release(dah);
        }
    }

    /* H17G-7b: OleFontPropBagTearOff::{Load, Save} guest VarPair + guest-stack prop names */
    {
        FONTDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.cbSizeofstruct = sizeof(fd);
        fd.lpstrName = L"Arial";
        fd.cySize.int64 = 100000;
        fd.sWeight = 400;
        IFont *font = NULL;
        HRESULT hr = OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font);
        CHECK(hr == S_OK && font != NULL, "OleCreateFontIndirect hr=0x%08lx", (unsigned long)hr);
        if (font) {
            IPersistPropertyBag *ppb = NULL;
            hr = IFont_QueryInterface(font, &IID_IPersistPropertyBag, (void **)&ppb);
            CHECK(hr == S_OK && ppb != NULL, "QI IPersistPropertyBag hr=0x%08lx", (unsigned long)hr);
            if (ppb) {
                GuestPropBag bag = { &g_gpb_vtbl, 1, 0, 0, 0, 0, 0, 0 };
                hr = IPersistPropertyBag_Load(ppb, (IPropertyBag *)&bag, NULL);
                CHECK(hr == S_OK && bag.read_calls == 7 && bag.read_name_guest == 7 && bag.read_var_guest == 7,
                      "H17G-7 OleFont::Load calls=%d name_guest=%d var_guest=%d",
                      bag.read_calls, bag.read_name_guest, bag.read_var_guest);
                hr = IPersistPropertyBag_Save(ppb, (IPropertyBag *)&bag, FALSE, FALSE);
                CHECK(hr == S_OK && bag.write_calls == 7 && bag.write_name_guest == 7 && bag.write_var_guest == 7,
                      "H17G-7 OleFont::Save calls=%d name_guest=%d var_guest=%d",
                      bag.write_calls, bag.write_name_guest, bag.write_var_guest);
                IPersistPropertyBag_Release(ppb);
            }
            IFont_Release(font);
        }
    }

    /* H17G-8: OlePicPersistTearOff::{Load, Save} SelfPin + guest stream buffers */
    {
        /* Minimal valid 1x1 24-bit BMP (58 bytes) */
        static const BYTE kBmp1x1[58] = {
            'B','M', 58,0,0,0, 0,0,0,0, 54,0,0,0,
            40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 24,0, 0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
            0xFF,0x00,0x00,0x00
        };
        BYTE pic_blob[8 + sizeof(kBmp1x1)];
        pic_blob[0] = 'l'; pic_blob[1] = 't'; pic_blob[2] = 0; pic_blob[3] = 0;
        *(uint32_t *)(pic_blob + 4) = sizeof(kBmp1x1);
        memcpy(pic_blob + 8, kBmp1x1, sizeof(kBmp1x1));

        PICTDESC pd;
        memset(&pd, 0, sizeof(pd));
        pd.cbSizeofstruct = sizeof(pd);
        pd.picType = PICTYPE_NONE;
        IPersistStream *ps = NULL;
        HRESULT hr = OleCreatePictureIndirect(&pd, &IID_IPersistStream, FALSE, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "OleCreatePictureIndirect hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            GuestPicStream stm = { &g_gps_vtbl, 1, (IUnknown *)ps, 1, 99, 0, 0, 0, 0, pic_blob, sizeof(pic_blob), 0 };
            hr = IPersistStream_Load(ps, (IStream *)&stm);
            CHECK(hr == S_OK && stm.pin_rc >= 1,
                  "H17G-8 OlePicPersist::Load SelfPin hr=0x%08lx pin_rc=%lu", (unsigned long)hr, (unsigned long)stm.pin_rc);
            CHECK(stm.read_calls > 0 && stm.read_buf_guest == stm.read_calls,
                  "H17G-8 OlePicPersist::Load guest read buf=%d/%d", stm.read_buf_guest, stm.read_calls);
            if (stm.pin_rc >= 1) {
                stm.write_calls = stm.write_buf_guest = 0;
                hr = IPersistStream_Save(ps, (IStream *)&stm, FALSE);
                CHECK(hr == S_OK && stm.write_calls >= 2 && stm.write_buf_guest == stm.write_calls,
                      "H17G-8 OlePicPersist::Save guest write buf=%d/%d hr=0x%08lx",
                      stm.write_buf_guest, stm.write_calls, (unsigned long)hr);
                IPersistStream_Release(ps);
            }
        }
    }
}

/* =========================================================================
 * 5. Fusion (SIB-FCAP-8) & msdelta / inseng (SIB-FCAP-11)
 * ========================================================================= */
static BOOL write_sparse_clr_assembly(const WCHAR *path, uint64_t total_size)
{
    BYTE img[4096];
    memset(img, 0, sizeof(img));
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 60) = 0x80;
    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
    *(WORD *)(nt + 4)  = 0x014c;
    *(WORD *)(nt + 6)  = 1;
    *(WORD *)(nt + 20) = 0xE0;
    *(WORD *)(nt + 22) = 0x2102;
    BYTE *opt = nt + 24;
    *(WORD *)(opt + 0) = 0x010b;
    *(DWORD *)(opt + 32) = 0x1000;
    *(DWORD *)(opt + 36) = 0x200;
    *(DWORD *)(opt + 56) = 0x4000;
    *(DWORD *)(opt + 60) = 0x200;
    *(DWORD *)(opt + 92) = 16;
    *(DWORD *)(opt + 96 + 14 * 8)     = 0x1000;
    *(DWORD *)(opt + 96 + 14 * 8 + 4) = 72;
    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".text\0\0\0", 8);
    *(DWORD *)(sec + 8)  = 0xC00;
    *(DWORD *)(sec + 12) = 0x1000;
    *(DWORD *)(sec + 16) = 0xC00;
    *(DWORD *)(sec + 20) = 0x200;

    BYTE *clr = img + 0x200;
    *(DWORD *)(clr + 0)  = 72;
    *(WORD *)(clr + 4)   = 2;
    *(WORD *)(clr + 6)   = 5;
    *(DWORD *)(clr + 8)  = 0x1050;
    *(DWORD *)(clr + 12) = 0x800;
    *(DWORD *)(clr + 16) = 1;

    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0)  = 0x424A5342u;
    *(WORD *)(md + 4)   = 1;
    *(WORD *)(md + 6)   = 1;
    const char *cver = "v4.0.30319";
    DWORD vlen = 12;
    *(DWORD *)(md + 12) = vlen;
    memcpy(md + 16, cver, strlen(cver));
    *(WORD *)(md + 16 + vlen + 2) = 3;

    BYTE *sh = md + 16 + vlen + 4;
    *(DWORD *)(sh + 0) = 0x100; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#~", 3); sh += 12;
    *(DWORD *)(sh + 0) = 0x300; *(DWORD *)(sh + 4) = 0x200; memcpy(sh + 8, "#Strings", 9); sh += 20;
    *(DWORD *)(sh + 0) = 0x500; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#Blob", 6);

    BYTE *strs = md + 0x300;
    memcpy(strs + 1, "BigAsm1440", 11);

    BYTE *tbl = md + 0x100;
    tbl[4] = 2; tbl[5] = 0; tbl[6] = 0;
    uint64_t mask = (1ULL << 0x20);
    memcpy(tbl + 8, &mask, 8);
    *(DWORD *)(tbl + 24) = 1; /* 1 Assembly row */
    BYTE *arow = tbl + 28;
    *(DWORD *)(arow + 0) = 0x8004;
    *(WORD *)(arow + 4) = 1; *(WORD *)(arow + 6) = 2; *(WORD *)(arow + 8) = 3; *(WORD *)(arow + 10) = 4;
    *(DWORD *)(arow + 12) = 0;
    *(WORD *)(arow + 16) = 0; /* pk_idx */
    *(WORD *)(arow + 18) = 1; /* name_idx */
    *(WORD *)(arow + 20) = 0; /* cult_idx */

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, img, sizeof(img), &w, NULL) && w == sizeof(img);
    if (ok && total_size > sizeof(img)) {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)total_size;
        ok = SetFilePointerEx(h, li, NULL, FILE_BEGIN) && SetEndOfFile(h);
    }
    CloseHandle(h);
    return ok;
}

typedef int64_t DELTA_FT;
typedef int64_t DELTA_FL;
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } DELTA_IN;
typedef struct { void *lpStart; SIZE_T uSize; } DELTA_OUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } DELTA_H;
typedef struct {
    DELTA_FT FileTypeSet;
    DELTA_FT FileType;
    DELTA_FL Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    DELTA_H TargetHash;
} DELTA_HDR_INFO;

static void test_fusion_and_msdelta(void)
{
    WCHAR tmpdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    DWORD pid = GetCurrentProcessId();

    /* SIB-FCAP-8: fusion.dll GetAssemblyIdentityFromFile on a 150 MiB sparse .NET assembly */
    {
        WCHAR asmp[MAX_PATH];
        swprintf(asmp, MAX_PATH, L"%sp130_bigasm_%lu.dll", tmpdir, (unsigned long)pid);
        CHECK(write_sparse_clr_assembly(asmp, 150ULL * 1024ULL * 1024ULL), "write_sparse_clr_assembly");
        HMODULE fus = LoadLibraryA("fusion.dll");
        CHECK(fus != NULL, "LoadLibrary(fusion.dll)");
        if (fus) {
            typedef HRESULT (WINAPI *PFN_GAIF)(LPCWSTR, REFIID, IUnknown **);
            PFN_GAIF pGAIF = (PFN_GAIF)GetProcAddress(fus, "GetAssemblyIdentityFromFile");
            CHECK(pGAIF != NULL, "GetProcAddress(GetAssemblyIdentityFromFile)");
            if (pGAIF) {
                IUnknown *id = NULL;
                HRESULT hr = pGAIF(asmp, &IID_IUnknown, &id);
                CHECK(hr == S_OK && id != NULL, "SIB-FCAP-8 fusion 150MiB assembly hr=0x%08lx", (unsigned long)hr);
                if (id) IUnknown_Release(id);

                /* R1 #8: CLR header/metadata at RVA < SizeOfHeaders (header-mapped RVA parity) */
                WCHAR hdrp[MAX_PATH];
                swprintf(hdrp, MAX_PATH, L"%sp130_hdrasm_%lu.dll", tmpdir, (unsigned long)pid);
                if (write_sparse_clr_assembly(hdrp, 4096)) {
                    HANDLE hf = CreateFileW(hdrp, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        BYTE buf[4096];
                        DWORD n = 0;
                        if (ReadFile(hf, buf, sizeof(buf), &n, NULL) && n == sizeof(buf)) {
                            /* Expand SizeOfHeaders to 0x1000 and point DataDirectory[14] & MetaData RVA directly into header (< 0x1000) */
                            BYTE *opt = buf + 0x80 + 24;
                            *(DWORD *)(opt + 60) = 0x1000;          /* SizeOfHeaders */
                            *(DWORD *)(opt + 96 + 14 * 8) = 0x200;  /* CLR RVA < SizeOfHeaders */
                            *(DWORD *)(buf + 0x200 + 8)   = 0x250;  /* MetaData RVA < SizeOfHeaders */
                            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                            WriteFile(hf, buf, sizeof(buf), &n, NULL);
                        }
                        CloseHandle(hf);
                    }
                    IUnknown *id2 = NULL;
                    HRESULT hr2 = pGAIF(hdrp, &IID_IUnknown, &id2);
                    CHECK(hr2 == S_OK && id2 != NULL, "R1 #8 fusion RVA < SizeOfHeaders hr=0x%08lx", (unsigned long)hr2);
                    if (id2) IUnknown_Release(id2);
                    DeleteFileW(hdrp);
                }
            }
            FreeLibrary(fus);
        }
        DeleteFileW(asmp);
    }

    /* SIB-FCAP-11: msdelta.dll & inseng.dll >256 MiB & DELTA_FLAG_IGNORE_FILE_SIZE_LIMIT */
    {
        HMODULE md = LoadLibraryA("msdelta.dll");
        CHECK(md != NULL, "LoadLibrary(msdelta.dll)");
        if (md) {
            typedef BOOL (WINAPI *PFN_GetSigB)(DELTA_FT, DWORD, DELTA_IN, DELTA_H *);
            typedef BOOL (WINAPI *PFN_GetSigW)(DELTA_FT, DWORD, LPCWSTR, DELTA_H *);
            typedef BOOL (WINAPI *PFN_GetInfoW)(LPCWSTR, DELTA_HDR_INFO *);
            typedef BOOL (WINAPI *PFN_CreateB)(DELTA_FT, DELTA_FL, DELTA_FL, DELTA_IN, DELTA_IN, DELTA_IN, DELTA_IN, DELTA_IN, const FILETIME *, DWORD, DELTA_OUT *);
            typedef BOOL (WINAPI *PFN_ApplyB)(DELTA_FL, DELTA_IN, DELTA_IN, DELTA_OUT *);
            typedef BOOL (WINAPI *PFN_Free)(void *);
            PFN_GetSigB pGetSigB = (PFN_GetSigB)GetProcAddress(md, "GetDeltaSignatureB");
            PFN_GetSigW pGetSigW = (PFN_GetSigW)GetProcAddress(md, "GetDeltaSignatureW");
            PFN_GetInfoW pGetInfoW = (PFN_GetInfoW)GetProcAddress(md, "GetDeltaInfoW");
            PFN_CreateB pCreateB = (PFN_CreateB)GetProcAddress(md, "CreateDeltaB");
            PFN_ApplyB pApplyB = (PFN_ApplyB)GetProcAddress(md, "ApplyDeltaB");
            PFN_Free pFree = (PFN_Free)GetProcAddress(md, "DeltaFree");
            CHECK(pGetSigB && pGetSigW && pGetInfoW && pCreateB && pApplyB && pFree, "msdelta exports");

            /* R1 #5: GetDeltaSignatureW on PE with e_lfanew = 0x12000 (>64 KiB) must normalize TimeDateStamp & CheckSum identically to GetDeltaSignatureB */
            {
                const SIZE_T pe_sz = 0x13000;
                BYTE *pe = (BYTE *)calloc(1, pe_sz);
                if (pe) {
                    pe[0] = 'M'; pe[1] = 'Z';
                    *(DWORD *)(pe + 60) = 0x12000;
                    BYTE *nt = pe + 0x12000;
                    nt[0] = 'P'; nt[1] = 'E';
                    *(WORD *)(nt + 4) = 0x014C;      /* i386 */
                    *(DWORD *)(nt + 8) = 0x12345678; /* TimeDateStamp */
                    *(WORD *)(nt + 20) = 0xE0;       /* SizeOfOptionalHeader */
                    *(WORD *)(nt + 24) = 0x010B;     /* PE32 */
                    *(DWORD *)(nt + 24 + 64) = 0x9ABCDEF0; /* CheckSum */
                    WCHAR lpep[MAX_PATH];
                    swprintf(lpep, MAX_PATH, L"%sp130_lfanew_%lu.exe", tmpdir, (unsigned long)pid);
                    HANDLE hf = CreateFileW(lpep, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        DWORD w = 0; WriteFile(hf, pe, (DWORD)pe_sz, &w, NULL); CloseHandle(hf);
                    }
                    DELTA_H hb, hw;
                    memset(&hb, 0, sizeof(hb)); memset(&hw, 0, sizeof(hw));
                    DELTA_IN pin = { pe, pe_sz, FALSE };
                    BOOL ob = pGetSigB(2 /* I386 */, 0x8004, pin, &hb);
                    BOOL ow = pGetSigW(2 /* I386 */, 0x8004, lpep, &hw);
                    CHECK(ob && ow && hb.HashSize == 20 && hw.HashSize == 20 &&
                          memcmp(hb.HashValue, hw.HashValue, 20) == 0,
                          "R1 #5 GetDeltaSignatureW e_lfanew>64K matches GetDeltaSignatureB ob=%d ow=%d", ob, ow);
                    DeleteFileW(lpep);
                    free(pe);
                }
            }

            /* 1) GetDeltaSignatureW on 260 MiB sparse file */
            WCHAR bigp[MAX_PATH];
            swprintf(bigp, MAX_PATH, L"%sp130_big260_%lu.bin", tmpdir, (unsigned long)pid);
            HANDLE h = CreateFileW(bigp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                DWORD w = 0;
                WriteFile(h, "DELTA260", 8, &w, NULL);
                LARGE_INTEGER li;
                li.QuadPart = 260LL * 1024LL * 1024LL;
                SetFilePointerEx(h, li, NULL, FILE_BEGIN);
                SetEndOfFile(h);
                CloseHandle(h);
            }
            DELTA_H dh;
            memset(&dh, 0, sizeof(dh));
            BOOL ok = pGetSigW(1 /* RAW */, 0x8004 /* CALG_SHA1 */, bigp, &dh);
            CHECK(ok && dh.HashSize == 20, "SIB-FCAP-11 GetDeltaSignatureW 260MiB ok=%d hsz=%lu err=%lu",
                  ok, (unsigned long)dh.HashSize, (unsigned long)GetLastError());

            /* 2) GetDeltaInfoW on valid PA30 delta padded sparsely to 260 MiB */
            const char ssrc[] = "hello-world-source-data";
            const char stgt[] = "hello-world-target-data!!";
            DELTA_IN in_s = { ssrc, sizeof(ssrc) - 1, FALSE };
            DELTA_IN in_t = { stgt, sizeof(stgt) - 1, FALSE };
            DELTA_IN empty = { NULL, 0, FALSE };
            DELTA_OUT dout = { NULL, 0 };
            ok = pCreateB(1, 0, 0, in_s, in_t, empty, empty, empty, NULL, 0x8004, &dout);
            CHECK(ok && dout.lpStart && dout.uSize >= 128, "CreateDeltaB small");
            if (ok && dout.lpStart) {
                WCHAR delp[MAX_PATH];
                swprintf(delp, MAX_PATH, L"%sp130_bigdelta_%lu.dlt", tmpdir, (unsigned long)pid);
                HANDLE hd = CreateFileW(delp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hd != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hd, dout.lpStart, (DWORD)dout.uSize, &w, NULL);
                    LARGE_INTEGER li;
                    li.QuadPart = 260LL * 1024LL * 1024LL;
                    SetFilePointerEx(hd, li, NULL, FILE_BEGIN);
                    SetEndOfFile(hd);
                    CloseHandle(hd);
                }
                DELTA_HDR_INFO dhi;
                memset(&dhi, 0, sizeof(dhi));
                BOOL iok = pGetInfoW(delp, &dhi);
                CHECK(iok && dhi.TargetSize == sizeof(stgt) - 1,
                      "SIB-FCAP-11 GetDeltaInfoW 260MiB ok=%d tsz=%lu", iok, (unsigned long)dhi.TargetSize);
                DeleteFileW(delp);
                pFree(dout.lpStart);
            }

            /* 3) CreateDeltaB / ApplyDeltaB: >32 MiB rejected without IGNORE_SZ, accepted with 0x20000 */
            {
                SIZE_T sz33 = 33u * 1024u * 1024u;
                BYTE *b1 = (BYTE *)VirtualAlloc(NULL, sz33, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(b1 != NULL, "VirtualAlloc 33MiB");
                if (b1) {
                    b1[0] = 'A'; b1[sz33 - 1] = 'Z';
                    DELTA_IN bi = { b1, sz33, FALSE };
                    DELTA_OUT bo = { NULL, 0 };
                    SetLastError(0);
                    BOOL no_flag = pCreateB(1, 0, 0, empty, bi, empty, empty, empty, NULL, 0x8004, &bo);
                    CHECK(!no_flag && GetLastError() == ERROR_INVALID_DATA,
                          "msdelta 33MiB without IGNORE_SZ ok=%d err=%lu", no_flag, (unsigned long)GetLastError());
                    if (bo.lpStart) pFree(bo.lpStart);

                    bo.lpStart = NULL; bo.uSize = 0;
                    BOOL with_flag = pCreateB(1, 0x20000 /* IGNORE_FILE_SIZE_LIMIT */, 0, bi, bi, empty, empty, empty, NULL, 0x8004, &bo);
                    CHECK(with_flag && bo.lpStart && bo.uSize >= 128,
                          "SIB-FCAP-11 CreateDeltaB 33MiB with IGNORE_SZ ok=%d err=%lu", with_flag, (unsigned long)GetLastError());
                    if (with_flag && bo.lpStart) {
                        DELTA_IN di = { bo.lpStart, bo.uSize, FALSE };
                        DELTA_OUT ao = { NULL, 0 };
                        BOOL aok = pApplyB(0, bi, di, &ao);
                        CHECK(aok && ao.lpStart && ao.uSize == sz33 &&
                              ((BYTE *)ao.lpStart)[0] == 'A' && ((BYTE *)ao.lpStart)[sz33 - 1] == 'Z',
                              "SIB-FCAP-11 ApplyDeltaB 33MiB ok=%d sz=%lu", aok, (unsigned long)ao.uSize);
                        if (ao.lpStart) pFree(ao.lpStart);
                        pFree(bo.lpStart);
                    }
                    VirtualFree(b1, 0, MEM_RELEASE);
                }
            }

            /* 4) inseng!DownloadFile streaming >256 MiB file */
            HMODULE ins = LoadLibraryA("inseng.dll");
            CHECK(ins != NULL, "LoadLibrary(inseng.dll)");
            if (ins) {
                typedef HRESULT (WINAPI *PFN_DL)(const char *, const char *, HWND, BOOL);
                PFN_DL pDL = (PFN_DL)GetProcAddress(ins, "DownloadFile");
                CHECK(pDL != NULL, "GetProcAddress(DownloadFile)");
                if (pDL) {
                    char tmpa[MAX_PATH], srca[MAX_PATH], dsta[MAX_PATH];
                    GetTempPathA(MAX_PATH, tmpa);
                    snprintf(srca, sizeof(srca), "%sp130_big260_%lu.bin", tmpa, (unsigned long)pid);
                    snprintf(dsta, sizeof(dsta), "%sp130_dl260_%lu.bin", tmpa, (unsigned long)pid);
                    HRESULT hr = pDL(srca, dsta, NULL, FALSE);
                    LARGE_INTEGER dsz; dsz.QuadPart = 0;
                    HANDLE hd = CreateFileA(dsta, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                    if (hd != INVALID_HANDLE_VALUE) {
                        GetFileSizeEx(hd, &dsz);
                        CloseHandle(hd);
                    }
                    CHECK(hr == S_OK && dsz.QuadPart == 260LL * 1024LL * 1024LL,
                          "SIB-FCAP-11 inseng!DownloadFile 260MiB hr=0x%08lx sz=%lld",
                          (unsigned long)hr, (long long)dsz.QuadPart);
                    DeleteFileA(dsta);
                }
                FreeLibrary(ins);
            }

            DeleteFileW(bigp);
            FreeLibrary(md);
        }
    }
}

/* =========================================================================
 * 6. Clipboard: SIB-ALIM-11 (>16 listeners, >256 formats, >32/64 MiB SHM & moveable)
 * ========================================================================= */
#define N_LISTENERS 20
#define N_FORMATS   270
#define BIG_CLIP_SZ (34u * 1024u * 1024u)
#define MOV_CLIP_SZ (66u * 1024u * 1024u)

static volatile LONG g_clip_upd_hits[N_LISTENERS];
static volatile LONG g_clip_upd_total = 0;

static LRESULT CALLBACK clip_wnd_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CLIPBOARDUPDATE) {
        LONG_PTR idx = GetWindowLongPtrW(h, GWLP_USERDATA);
        if (idx >= 0 && idx < N_LISTENERS) {
            if (InterlockedIncrement(&g_clip_upd_hits[idx]) == 1)
                InterlockedIncrement(&g_clip_upd_total);
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static int run_clip_child(const char *ev_ready_name, const char *ev_done_name)
{
    HANDLE ev_ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_ready_name);
    HANDLE ev_done  = OpenEventA(EVENT_ALL_ACCESS, FALSE, ev_done_name);
    if (!ev_ready || !ev_done) return 10;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = clip_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P130ClipLstCls";
    RegisterClassW(&wc);

    HWND wnds[N_LISTENERS];
    for (int i = 0; i < N_LISTENERS; i++) {
        wnds[i] = CreateWindowW(wc.lpszClassName, L"", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        if (!wnds[i]) return 11;
        SetWindowLongPtrW(wnds[i], GWLP_USERDATA, (LONG_PTR)i);
        if (!AddClipboardFormatListener(wnds[i])) return 12;
    }

    SetEvent(ev_ready);

    DWORD t0 = GetTickCount();
    while (g_clip_upd_total < N_LISTENERS && GetTickCount() - t0 < 3500) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(5);
    }

    int rc = 0;
    if (g_clip_upd_total != N_LISTENERS) {
        fprintf(stderr, "FAIL [clip-child]: got WM_CLIPBOARDUPDATE on %ld/%d listeners\n",
                g_clip_upd_total, N_LISTENERS);
        rc = 20;
    }

    /* Verify cross-process >256 formats AND two 34 MiB items (=68 MiB > 64 MiB SHM cap) */
    if (!OpenClipboard(wnds[0])) {
        fprintf(stderr, "FAIL [clip-child]: OpenClipboard failed err=%lu\n", (unsigned long)GetLastError());
        rc = 21;
    } else {
        UINT fmt_last = RegisterClipboardFormatA("P130_FMT_269");
        UINT fmt_big1 = RegisterClipboardFormatA("P130_BIG_1");
        UINT fmt_big2 = RegisterClipboardFormatA("P130_BIG_2");
        HANDLE hl = GetClipboardData(fmt_last);
        if (!hl) {
            fprintf(stderr, "FAIL [clip-child]: format #269 (>256 cap) missing\n");
            rc = 22;
        }
        HANDLE hb1 = GetClipboardData(fmt_big1);
        HANDLE hb2 = GetClipboardData(fmt_big2);
        if (!hb1 || GlobalSize(hb1) < BIG_CLIP_SZ) {
            fprintf(stderr, "FAIL [clip-child]: BIG_1 (>32MiB) missing/short sz=%lu\n",
                    hb1 ? (unsigned long)GlobalSize(hb1) : 0ul);
            rc = 23;
        } else {
            BYTE *p = (BYTE *)GlobalLock(hb1);
            if (!p || p[0] != 0x5A || p[BIG_CLIP_SZ - 1] != 0xA5) {
                fprintf(stderr, "FAIL [clip-child]: BIG_1 data mismatch\n");
                rc = 24;
            }
            if (p) GlobalUnlock(hb1);
        }
        if (!hb2 || GlobalSize(hb2) < BIG_CLIP_SZ) {
            fprintf(stderr, "FAIL [clip-child]: BIG_2 (>64MiB total SHM) missing/short sz=%lu\n",
                    hb2 ? (unsigned long)GlobalSize(hb2) : 0ul);
            rc = 25;
        } else {
            BYTE *p = (BYTE *)GlobalLock(hb2);
            if (!p || p[0] != 0x3C || p[BIG_CLIP_SZ - 1] != 0xC3) {
                fprintf(stderr, "FAIL [clip-child]: BIG_2 data mismatch\n");
                rc = 26;
            }
            if (p) GlobalUnlock(hb2);
        }
        CloseClipboard();
    }

    for (int i = 0; i < N_LISTENERS; i++) {
        RemoveClipboardFormatListener(wnds[i]);
        DestroyWindow(wnds[i]);
    }
    SetEvent(ev_done);
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
    return rc;
}

static void test_clipboard(void)
{
    DWORD pid = GetCurrentProcessId();
    char ev_ready_name[64], ev_done_name[64];
    snprintf(ev_ready_name, sizeof(ev_ready_name), "Local\\P130ClipReady_%lu", (unsigned long)pid);
    snprintf(ev_done_name, sizeof(ev_done_name), "Local\\P130ClipDone_%lu", (unsigned long)pid);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_done  = CreateEventA(NULL, TRUE, FALSE, ev_done_name);

    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 160];
    swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%s\" --clip-child %hs %hs", exe, ev_ready_name, ev_done_name);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess clip-child err=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 4000) == WAIT_OBJECT_0, "clip-child ready timeout");

        /* Put 270 formats + two 34 MiB items (68 MiB total) onto clipboard */
        CHECK(OpenClipboard(NULL), "parent OpenClipboard");
        EmptyClipboard();
        for (int i = 0; i < N_FORMATS; i++) {
            char fname[32];
            snprintf(fname, sizeof(fname), "P130_FMT_%d", i);
            UINT f = RegisterClipboardFormatA(fname);
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 8);
            if (hg) {
                DWORD *p = (DWORD *)GlobalLock(hg);
                if (p) { p[0] = (DWORD)i; GlobalUnlock(hg); }
                SetClipboardData(f, hg);
            }
        }
        UINT f1 = RegisterClipboardFormatA("P130_BIG_1");
        UINT f2 = RegisterClipboardFormatA("P130_BIG_2");
        HGLOBAL h1 = GlobalAlloc(GMEM_MOVEABLE, BIG_CLIP_SZ);
        HGLOBAL h2 = GlobalAlloc(GMEM_MOVEABLE, BIG_CLIP_SZ);
        CHECK(h1 && h2, "GlobalAlloc 2x34MiB");
        if (h1) {
            BYTE *p = (BYTE *)GlobalLock(h1);
            p[0] = 0x5A; p[BIG_CLIP_SZ - 1] = 0xA5;
            GlobalUnlock(h1);
            SetClipboardData(f1, h1);
        }
        if (h2) {
            BYTE *p = (BYTE *)GlobalLock(h2);
            p[0] = 0x3C; p[BIG_CLIP_SZ - 1] = 0xC3;
            GlobalUnlock(h2);
            SetClipboardData(f2, h2);
        }
        CloseClipboard();

        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "clip-child exit timeout");
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "SIB-ALIM-11 clip-child failed rc=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_done);

    /* OpenClipboard(NULL) >64 MiB GMEM_MOVEABLE handle snapshot -> GMEM_FIXED on reopen */
    {
        UINT fmov = RegisterClipboardFormatA("P130_MOV_66M");
        CHECK(OpenClipboard(NULL), "OpenClipboard(NULL) for 66MiB moveable");
        EmptyClipboard();
        HGLOBAL hm = GlobalAlloc(GMEM_MOVEABLE, MOV_CLIP_SZ);
        CHECK(hm != NULL, "GlobalAlloc 66MiB moveable");
        if (hm) {
            BYTE *p = (BYTE *)GlobalLock(hm);
            p[0] = 0x7E; p[MOV_CLIP_SZ - 1] = 0xE7;
            GlobalUnlock(hm);
            CHECK(SetClipboardData(fmov, hm) != NULL, "SetClipboardData 66MiB moveable");
        }
        CloseClipboard();

        CHECK(OpenClipboard(NULL), "re-OpenClipboard(NULL)");
        HANDLE got = GetClipboardData(fmov);
        CHECK(got != NULL && GlobalSize(got) >= MOV_CLIP_SZ,
              "SIB-ALIM-11 66MiB moveable reopen sz=%lu", got ? (unsigned long)GlobalSize(got) : 0ul);
        if (got) {
            BYTE *p = (BYTE *)GlobalLock(got);
            CHECK(p != NULL && (void *)p == (void *)got && p[0] == 0x7E && p[MOV_CLIP_SZ - 1] == 0xE7,
                  "SIB-ALIM-11 66MiB moveable converted to GMEM_FIXED p=%p got=%p", (void *)p, (void *)got);
            if (p) GlobalUnlock(got);
        }
        EmptyClipboard();
        CloseClipboard();
    }
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--clip-child") == 0)
        return run_clip_child(argv[2], argv[3]);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_winrt();
    test_qmgr();
    test_orpc_atend();
    test_ole();
    test_fusion_and_msdelta();
    test_clipboard();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_P130_WRTAL_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_P130_WRTAL_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
