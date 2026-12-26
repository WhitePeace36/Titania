/* Regression test for P4STORY-XA2-MTA-1 (P0) and P4STORY-COM-DIAG-1 (P3):
 *   1. P4STORY-XA2-MTA-1: XAudio2 Engine must hold the process COM MTA alive
 *      (tt_com_mta_hold) for its lifetime so uninitialized worker threads (such as
 *      P4StoryEN's WIC/DirectXTK asset thread when the main thread is STA) and
 *      XAudio2 engine callbacks execute in the implicit MTA, and release cleanly
 *      on normal Release(), stacked engines, failed XAudio2Create, and callback
 *      self_delete without leaking the MTA refcount.
 *   2. P4STORY-COM-DIAG-1: CoGetClassObject, CoCreateInstance, and CoCreateInstanceEx
 *      record CO_E_NOTINITIALIZED in the TITANIA_DEBUG=1 flight-recorder while
 *      preserving E_INVALIDARG argument-check precedence.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincodec.h>
#include <xaudio2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
static int g_checks;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fail++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef HRESULT (WINAPI *XAudio2Create_fn)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
typedef HRESULT (WINAPI *CoGetApartmentType_fn)(int *, int *);

static XAudio2Create_fn pXAudio2Create;
static CoGetApartmentType_fn pCoGetApartmentType;

enum {
    TT_APTTYPE_MTA = 1,
    TT_APTTYPEQUALIFIER_IMPLICIT_MTA = 1
};

/* Distinct sentinel CLSIDs for P4STORY-COM-DIAG-1 flight-recorder assertions */
static const GUID CLSID_DiagGco =
    { 0x1440aa01, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xaa, 0x01 } };
static const GUID CLSID_DiagCci =
    { 0x1440bb02, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xbb, 0x02 } };
static const GUID CLSID_DiagCciEx =
    { 0x1440cc03, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xcc, 0x03 } };

typedef struct {
    int check_all_com;
    HRESULT hr_apt;
    int apt;
    int qual;
    HRESULT hr_wic;
    int wic_nonnull;
    HRESULT hr_gco;
    HRESULT hr_cciex;
} WorkerProbe;

static DWORD WINAPI uninit_worker_proc(void *arg)
{
    WorkerProbe *p = (WorkerProbe *)arg;
    p->apt = -99;
    p->qual = -99;
    p->hr_apt = pCoGetApartmentType(&p->apt, &p->qual);

    IWICImagingFactory2 *wic = (IWICImagingFactory2 *)(uintptr_t)0x1;
    p->hr_wic = CoCreateInstance(&CLSID_WICImagingFactory2, NULL, CLSCTX_INPROC_SERVER,
                                 &IID_IWICImagingFactory2, (void **)&wic);
    p->wic_nonnull = (wic != NULL && wic != (IWICImagingFactory2 *)(uintptr_t)0x1);
    if (p->hr_wic == S_OK && wic) IWICImagingFactory2_Release(wic);

    if (p->check_all_com) {
        void *cf = (void *)(uintptr_t)0x1;
        p->hr_gco = CoGetClassObject(&CLSID_WICImagingFactory2, CLSCTX_INPROC_SERVER,
                                     NULL, &IID_IClassFactory, &cf);
        if (p->hr_gco == S_OK && cf) IUnknown_Release((IUnknown *)cf);

        MULTI_QI mqi = { &IID_IWICImagingFactory2, NULL, E_FAIL };
        p->hr_cciex = CoCreateInstanceEx(&CLSID_WICImagingFactory2, NULL, CLSCTX_INPROC_SERVER,
                                         NULL, 1, &mqi);
        if (mqi.pItf) IUnknown_Release(mqi.pItf);
    }
    return 0;
}

static void run_worker_probe(WorkerProbe *p, int check_all_com)
{
    memset(p, 0, sizeof *p);
    p->check_all_com = check_all_com;
    HANDLE h = CreateThread(NULL, 0, uninit_worker_proc, p, 0, NULL);
    CHECK(h != NULL, "CreateThread failed gle=%lu", GetLastError());
    if (!h) return;
    DWORD w = WaitForSingleObject(h, 5000);
    CHECK(w == WAIT_OBJECT_0, "worker wait=%lu", w);
    CloseHandle(h);
}

/* ---- IXAudio2EngineCallback for engine-thread MTA verification ---- */
typedef struct {
    IXAudio2EngineCallback iface;
    HANDLE ev;
    volatile LONG done;
    HRESULT hr_apt;
    int apt;
    int qual;
    HRESULT hr_wic;
    int wic_nonnull;
} PassCb;

static void WINAPI pass_cb_start(IXAudio2EngineCallback *This)
{
    PassCb *c = (PassCb *)This;
    if (InterlockedCompareExchange(&c->done, 1, 0) != 0) return;
    c->apt = -99;
    c->qual = -99;
    c->hr_apt = pCoGetApartmentType(&c->apt, &c->qual);
    IWICImagingFactory2 *wic = NULL;
    c->hr_wic = CoCreateInstance(&CLSID_WICImagingFactory2, NULL, CLSCTX_INPROC_SERVER,
                                 &IID_IWICImagingFactory2, (void **)&wic);
    c->wic_nonnull = (wic != NULL);
    if (c->hr_wic == S_OK && wic) IWICImagingFactory2_Release(wic);
    SetEvent(c->ev);
}
static void WINAPI pass_cb_end(IXAudio2EngineCallback *This) { (void)This; }
static void WINAPI pass_cb_err(IXAudio2EngineCallback *This, HRESULT hr) { (void)This; (void)hr; }
static IXAudio2EngineCallbackVtbl g_pass_vtbl = {
    pass_cb_start, pass_cb_end, pass_cb_err
};

/* ---- IXAudio2EngineCallback for self_delete Release() inside callback ---- */
typedef struct {
    IXAudio2EngineCallback iface;
    IXAudio2 *xa;
    HANDLE ev;
    volatile LONG done;
} SelfDelCb;

static void WINAPI sd_cb_start(IXAudio2EngineCallback *This)
{
    SelfDelCb *c = (SelfDelCb *)This;
    if (InterlockedCompareExchange(&c->done, 1, 0) != 0) return;
    IXAudio2_Release(c->xa);
    c->xa = NULL;
    SetEvent(c->ev);
}
static IXAudio2EngineCallbackVtbl g_sd_vtbl = {
    sd_cb_start, pass_cb_end, pass_cb_err
};

static int run_diag_mode(void)
{
    /* Deliberately do NOT initialize COM on this thread. */
    void *p = (void *)(uintptr_t)0x1;
    HRESULT hr;

    /* Invalid-arg checks must still precede CO_E_NOTINITIALIZED. */
    hr = CoGetClassObject(&CLSID_DiagGco, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, NULL);
    if (hr != E_INVALIDARG) ExitProcess(11);
    hr = CoCreateInstance(NULL, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &p);
    if (hr != E_INVALIDARG) ExitProcess(12);
    hr = CoCreateInstanceEx(&CLSID_DiagCciEx, NULL, CLSCTX_INPROC_SERVER, NULL, 0, NULL);
    if (hr != E_INVALIDARG) ExitProcess(13);

    /* Three CO_E_NOTINITIALIZED paths that must be logged to flight-recorder under TITANIA_DEBUG=1. */
    hr = CoGetClassObject(&CLSID_DiagGco, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, &p);
    if (hr != CO_E_NOTINITIALIZED || p != NULL) ExitProcess(14);

    p = (void *)(uintptr_t)0x1;
    hr = CoCreateInstance(&CLSID_DiagCci, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &p);
    if (hr != CO_E_NOTINITIALIZED || p != NULL) ExitProcess(15);

    MULTI_QI mqi = { &IID_IUnknown, NULL, S_OK };
    hr = CoCreateInstanceEx(&CLSID_DiagCciEx, NULL, CLSCTX_INPROC_SERVER, NULL, 1, &mqi);
    if (hr != CO_E_NOTINITIALIZED) ExitProcess(16);

    /* Non-zero exit triggers flight-recorder dump when TITANIA_DEBUG=1. */
    ExitProcess(7);
    return 7;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "diag") == 0)
        return run_diag_mode();

    HMODULE ole32 = LoadLibraryA("ole32.dll");
    HMODULE xa2mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(ole32 != NULL, "LoadLibrary(ole32.dll)");
    CHECK(xa2mod != NULL, "LoadLibrary(xaudio2_9.dll)");
    pCoGetApartmentType = ole32 ? (CoGetApartmentType_fn)(void *)GetProcAddress(ole32, "CoGetApartmentType") : NULL;
    pXAudio2Create = xa2mod ? (XAudio2Create_fn)(void *)GetProcAddress(xa2mod, "XAudio2Create") : NULL;
    CHECK(pCoGetApartmentType != NULL, "GetProcAddress(CoGetApartmentType)");
    CHECK(pXAudio2Create != NULL, "GetProcAddress(XAudio2Create)");
    if (!pCoGetApartmentType || !pXAudio2Create) return 1;

    /* Main thread is STA (like MFC TClient.exe) so process MTA is NOT held yet. */
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK, "CoInitializeEx(STA) hr=0x%08lx", (unsigned long)hr);

    /* 1. Baseline before XAudio2: uninitialized worker has no apartment. */
    WorkerProbe wp;
    run_worker_probe(&wp, 1);
    CHECK(wp.hr_apt == CO_E_NOTINITIALIZED, "pre-xa2 CoGetApartmentType hr=0x%08lx", (unsigned long)wp.hr_apt);
    CHECK(wp.hr_wic == CO_E_NOTINITIALIZED && !wp.wic_nonnull, "pre-xa2 WIC hr=0x%08lx nonnull=%d", (unsigned long)wp.hr_wic, wp.wic_nonnull);
    CHECK(wp.hr_gco == CO_E_NOTINITIALIZED, "pre-xa2 CoGetClassObject hr=0x%08lx", (unsigned long)wp.hr_gco);
    CHECK(wp.hr_cciex == CO_E_NOTINITIALIZED, "pre-xa2 CoCreateInstanceEx hr=0x%08lx", (unsigned long)wp.hr_cciex);

    /* 2. Failed XAudio2Create (bad flags) must not leak MTA refcount. */
    IXAudio2 *xa_bad = (IXAudio2 *)(uintptr_t)0x1;
    hr = pXAudio2Create(&xa_bad, 0xDEADBEEF, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == XAUDIO2_E_INVALID_CALL && xa_bad == NULL, "bad-flags hr=0x%08lx ptr=%p", (unsigned long)hr, (void *)xa_bad);
    run_worker_probe(&wp, 0);
    CHECK(wp.hr_apt == CO_E_NOTINITIALIZED, "post-bad-flags CoGetApartmentType hr=0x%08lx", (unsigned long)wp.hr_apt);

    /* 3. XAudio2Create on STA thread: immediately holds implicit MTA (zero startup race). */
    IXAudio2 *xa1 = NULL;
    hr = pXAudio2Create(&xa1, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa1 != NULL, "XAudio2Create(xa1) hr=0x%08lx", (unsigned long)hr);

    run_worker_probe(&wp, 0);
    CHECK(wp.hr_apt == S_OK && wp.apt == TT_APTTYPE_MTA && wp.qual == TT_APTTYPEQUALIFIER_IMPLICIT_MTA,
          "immediate-xa2 CoGetApartmentType hr=0x%08lx apt=%d qual=%d", (unsigned long)wp.hr_apt, wp.apt, wp.qual);
    CHECK(wp.hr_wic == S_OK && wp.wic_nonnull,
          "immediate-xa2 CoCreateInstance(WIC2) hr=0x%08lx nonnull=%d", (unsigned long)wp.hr_wic, wp.wic_nonnull);

    /* 4. CreateMasteringVoice + IXAudio2EngineCallback::OnProcessingPassStart on engine thread. */
    PassCb pcb;
    memset(&pcb, 0, sizeof pcb);
    pcb.iface.lpVtbl = &g_pass_vtbl;
    pcb.ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(pcb.ev != NULL, "CreateEvent(pcb)");

    hr = IXAudio2_RegisterForCallbacks(xa1, &pcb.iface);
    CHECK(hr == S_OK, "RegisterForCallbacks hr=0x%08lx", (unsigned long)hr);

    IXAudio2MasteringVoice *mv1 = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa1, &mv1, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && mv1 != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);

    /* Exact P4StoryEN sequence: uninitialized worker right after CreateMasteringVoice. */
    run_worker_probe(&wp, 0);
    CHECK(wp.hr_apt == S_OK && wp.apt == TT_APTTYPE_MTA && wp.qual == TT_APTTYPEQUALIFIER_IMPLICIT_MTA,
          "post-mv CoGetApartmentType hr=0x%08lx apt=%d qual=%d", (unsigned long)wp.hr_apt, wp.apt, wp.qual);
    CHECK(wp.hr_wic == S_OK && wp.wic_nonnull,
          "post-mv CoCreateInstance(WIC2) hr=0x%08lx nonnull=%d", (unsigned long)wp.hr_wic, wp.wic_nonnull);

    DWORD wait_r = WaitForSingleObject(pcb.ev, 5000);
    CHECK(wait_r == WAIT_OBJECT_0, "engine callback wait=%lu", wait_r);
    CHECK(pcb.hr_apt == S_OK && pcb.apt == TT_APTTYPE_MTA && pcb.qual == TT_APTTYPEQUALIFIER_IMPLICIT_MTA,
          "engine-cb CoGetApartmentType hr=0x%08lx apt=%d qual=%d", (unsigned long)pcb.hr_apt, pcb.apt, pcb.qual);
    CHECK(pcb.hr_wic == S_OK && pcb.wic_nonnull,
          "engine-cb CoCreateInstance(WIC2) hr=0x%08lx nonnull=%d", (unsigned long)pcb.hr_wic, pcb.wic_nonnull);

    IXAudio2_UnregisterForCallbacks(xa1, &pcb.iface);
    if (mv1) IXAudio2MasteringVoice_DestroyVoice(mv1);
    CloseHandle(pcb.ev);

    /* 5. Two stacked IXAudio2 instances: releasing first keeps MTA, releasing second drops it. */
    IXAudio2 *xa2 = NULL;
    hr = pXAudio2Create(&xa2, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa2 != NULL, "XAudio2Create(xa2) hr=0x%08lx", (unsigned long)hr);

    ULONG rc1 = IXAudio2_Release(xa1);
    CHECK(rc1 == 0, "Release(xa1)=%lu", (unsigned long)rc1);

    run_worker_probe(&wp, 0);
    CHECK(wp.hr_apt == S_OK && wp.apt == TT_APTTYPE_MTA && wp.qual == TT_APTTYPEQUALIFIER_IMPLICIT_MTA,
          "after-xa1-release CoGetApartmentType hr=0x%08lx apt=%d qual=%d", (unsigned long)wp.hr_apt, wp.apt, wp.qual);
    CHECK(wp.hr_wic == S_OK && wp.wic_nonnull,
          "after-xa1-release WIC2 hr=0x%08lx nonnull=%d", (unsigned long)wp.hr_wic, wp.wic_nonnull);

    ULONG rc2 = IXAudio2_Release(xa2);
    CHECK(rc2 == 0, "Release(xa2)=%lu", (unsigned long)rc2);

    run_worker_probe(&wp, 0);
    CHECK(wp.hr_apt == CO_E_NOTINITIALIZED,
          "after-xa2-release CoGetApartmentType hr=0x%08lx (MTA leak?)", (unsigned long)wp.hr_apt);
    CHECK(wp.hr_wic == CO_E_NOTINITIALIZED && !wp.wic_nonnull,
          "after-xa2-release WIC2 hr=0x%08lx nonnull=%d (MTA leak?)", (unsigned long)wp.hr_wic, wp.wic_nonnull);

    /* 6. self_delete path: IXAudio2::Release() from inside OnProcessingPassStart drops MTA cleanly. */
    IXAudio2 *xa3 = NULL;
    hr = pXAudio2Create(&xa3, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(hr == S_OK && xa3 != NULL, "XAudio2Create(xa3) hr=0x%08lx", (unsigned long)hr);

    SelfDelCb sdcb;
    memset(&sdcb, 0, sizeof sdcb);
    sdcb.iface.lpVtbl = &g_sd_vtbl;
    sdcb.xa = xa3;
    sdcb.ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(sdcb.ev != NULL, "CreateEvent(sdcb)");
    hr = IXAudio2_RegisterForCallbacks(xa3, &sdcb.iface);
    CHECK(hr == S_OK, "RegisterForCallbacks(sdcb) hr=0x%08lx", (unsigned long)hr);

    IXAudio2MasteringVoice *mv3 = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa3, &mv3, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(hr == S_OK && mv3 != NULL, "CreateMasteringVoice(mv3) hr=0x%08lx", (unsigned long)hr);

    wait_r = WaitForSingleObject(sdcb.ev, 5000);
    CHECK(wait_r == WAIT_OBJECT_0, "self_delete callback wait=%lu", wait_r);
    CloseHandle(sdcb.ev);

    /* Engine thread runs `delete e;` immediately after returning from run(). */
    HRESULT sd_hr = S_OK;
    for (int i = 0; i < 400; i++) {
        run_worker_probe(&wp, 0);
        sd_hr = wp.hr_apt;
        if (sd_hr == CO_E_NOTINITIALIZED) break;
        Sleep(5);
    }
    CHECK(sd_hr == CO_E_NOTINITIALIZED, "after-self-delete CoGetApartmentType hr=0x%08lx (MTA leak?)", (unsigned long)sd_hr);

    CoUninitialize();

    if (g_fail) {
        printf("TEST_P4STORY_XA2MTA_1440 FAILED (%d/%d)\n", g_fail, g_checks);
        return 1;
    }
    printf("TEST_P4STORY_XA2MTA_1440 CORE OK (%d checks)\n", g_checks);
    return 0;
}
