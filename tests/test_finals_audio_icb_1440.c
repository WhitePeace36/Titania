/* Regression test for THE FINALS P0 audio silence + siblings (w1440-finals-audio-p0):
 *  1. kernel32_vm.cpp (`vm_prot_code_callable`): MEM_COMMIT | PAGE_NOACCESS pages in an
 *     originally-executable allocation (AllocationProtect & 0xF0) are accepted by
 *     tt_vm_code_executable / tt_code_callable ONLY while ProcessInstrumentationCallback
 *     is installed (Denuvo on-demand execute-fault decryption), while PAGE_NOACCESS without
 *     ICB, PAGE_NOACCESS in non-exec allocations, PAGE_READWRITE, and PAGE_GUARD stay rejected.
 *  2. d3d10.cpp (`d3d10_vtable_ok`): routes through tt_probe_com_iface(obj, slots, true) for
 *     both 2-slot non-IUnknown ID3D10Include and 3-slot IUnknown devices.
 *  3. winmm_timer.cpp (`CbCache`): keys cached executability on ICB presence so toggling
 *     ProcessInstrumentationCallback (NULL -> non-NULL -> NULL) never serves a stale result
 *     even when vm_gen has not changed.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <xaudio2.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
static int g_checks;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return 1; } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *nt_sip_t)(HANDLE, ULONG, void *, ULONG);
static nt_sip_t pNtSetInformationProcess;

/* Minimal pass-through ProcessInstrumentationCallback for x86_64 and i386 */
extern void icb_pass(void);
#ifdef _WIN64
__asm__(".text\n.globl icb_pass\nicb_pass:\n    jmp *%r10\n");
#else
__asm__(".text\n.globl _icb_pass\n_icb_pass:\n    jmp *%ecx\n");
#endif

static NTSTATUS set_icb(void *cb)
{
#ifdef _WIN64
    struct { ULONG version, reserved; void *callback; } info = { 0, 0, cb };
    return pNtSetInformationProcess(GetCurrentProcess(), 40, &info, sizeof(info));
#else
    return pNtSetInformationProcess(GetCurrentProcess(), 40, &cb, sizeof(cb));
#endif
}

/* ---- Cold PAGE_NOACCESS trampoline pool + on-demand fault-decrypt VEH ---- */
#define MAX_COLD 32
struct ColdSlot {
    BYTE *page;
    void *target;
    int redirect_only;       /* 1: redirect Rip/Eip without VirtualProtect (keeps vm_gen unchanged) */
    volatile LONG faults;
};
static struct ColdSlot g_cold[MAX_COLD];
static volatile LONG g_cold_n;

static void write_jump_stub(BYTE *dst, void *target)
{
#ifdef _WIN64
    uintptr_t a = (uintptr_t)target;
    dst[0] = 0x48; dst[1] = 0xB8;
    memcpy(dst + 2, &a, 8);
    dst[10] = 0xFF; dst[11] = 0xE0;
#else
    uintptr_t a = (uintptr_t)target;
    dst[0] = 0xB8;
    memcpy(dst + 1, &a, 4);
    dst[5] = 0xFF; dst[6] = 0xE0;
#endif
}

/* Allocates one 4 KiB page with alloc_prot, writes trampoline to target, protects to cur_prot. */
static struct ColdSlot *make_cold_stub(DWORD alloc_prot, DWORD cur_prot, void *target, int redirect_only)
{
    LONG idx = InterlockedIncrement(&g_cold_n) - 1;
    if (idx < 0 || idx >= MAX_COLD) return NULL;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, alloc_prot);
    if (!p) return NULL;
    if (target) {
        DWORD old = 0;
        if (!(alloc_prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)))
            VirtualProtect(p, 4096, PAGE_READWRITE, &old);
        write_jump_stub(p, target);
    }
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, cur_prot, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    g_cold[idx].page = p;
    g_cold[idx].target = target;
    g_cold[idx].redirect_only = redirect_only;
    g_cold[idx].faults = 0;
    return &g_cold[idx];
}

static LONG WINAPI decrypt_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r->NumberParameters < 2 || r->ExceptionInformation[0] != 8)
        return EXCEPTION_CONTINUE_SEARCH;
    uintptr_t addr = (uintptr_t)r->ExceptionInformation[1];
    LONG n = g_cold_n;
    if (n > MAX_COLD) n = MAX_COLD;
    for (LONG i = 0; i < n; i++) {
        BYTE *pg = g_cold[i].page;
        if (!pg) continue;
        if (addr == (uintptr_t)pg) {
            InterlockedIncrement(&g_cold[i].faults);
            if (g_cold[i].redirect_only) {
#ifdef _WIN64
                ep->ContextRecord->Rip = (DWORD64)(uintptr_t)g_cold[i].target;
#else
                ep->ContextRecord->Eip = (DWORD)(uintptr_t)g_cold[i].target;
#endif
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            DWORD old = 0;
            VirtualProtect(pg, 4096, PAGE_EXECUTE_READ, &old);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int wait_ge(volatile LONG *p, LONG want, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(GetTickCount() - end) < 0) {
        if (InterlockedCompareExchange(p, 0, 0) >= want) return 1;
        Sleep(5);
    }
    return InterlockedCompareExchange(p, 0, 0) >= want;
}

/* ---- Callback implementations ---- */
static volatile LONG g_sess_addref, g_sess_release, g_sess_disp;
static HRESULT WINAPI sess_qi(void *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAudioSessionEvents)) {
        *out = This;
        InterlockedIncrement(&g_sess_addref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sess_addref(void *This) { (void)This; return (ULONG)InterlockedIncrement(&g_sess_addref); }
static ULONG WINAPI sess_release(void *This) { (void)This; return (ULONG)InterlockedIncrement(&g_sess_release); }
static HRESULT WINAPI sess_disp(void *This, LPCWSTR name, LPCGUID ctx)
{
    (void)This; (void)name; (void)ctx;
    InterlockedIncrement(&g_sess_disp);
    return S_OK;
}
static HRESULT WINAPI sess_nop1(void *This, LPCWSTR a, LPCGUID b) { (void)This; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI sess_nop_vol(void *This, float v, BOOL m, LPCGUID c) { (void)This; (void)v; (void)m; (void)c; return S_OK; }
static HRESULT WINAPI sess_nop_ch(void *This, DWORD n, float *a, DWORD i, LPCGUID c) { (void)This; (void)n; (void)a; (void)i; (void)c; return S_OK; }
static HRESULT WINAPI sess_nop_grp(void *This, LPCGUID g, LPCGUID c) { (void)This; (void)g; (void)c; return S_OK; }
static HRESULT WINAPI sess_nop_st(void *This, AudioSessionState s) { (void)This; (void)s; return S_OK; }
static HRESULT WINAPI sess_nop_disc(void *This, AudioSessionDisconnectReason r) { (void)This; (void)r; return S_OK; }

static HRESULT WINAPI endp_nop_state(void *This, LPCWSTR id, DWORD st) { (void)This; (void)id; (void)st; return S_OK; }
static HRESULT WINAPI endp_nop_id(void *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT WINAPI endp_nop_def(void *This, EDataFlow f, ERole r, LPCWSTR id) { (void)This; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT WINAPI endp_nop_prop(void *This, LPCWSTR id, const PROPERTYKEY k) { (void)This; (void)id; (void)k; return S_OK; }

static volatile LONG g_xa_pass, g_xa_buf_start, g_xa_buf_end;
static void WINAPI xa_pass_start(void *This, UINT32 req) { (void)This; (void)req; InterlockedIncrement(&g_xa_pass); }
static void WINAPI xa_nop0(void *This) { (void)This; }
static void WINAPI xa_buf_start(void *This, void *ctx) { (void)This; (void)ctx; InterlockedIncrement(&g_xa_buf_start); }
static void WINAPI xa_buf_end(void *This, void *ctx) { (void)This; (void)ctx; InterlockedIncrement(&g_xa_buf_end); }
static void WINAPI xa_loop_end(void *This, void *ctx) { (void)This; (void)ctx; }
static void WINAPI xa_err(void *This, void *ctx, HRESULT hr) { (void)This; (void)ctx; (void)hr; }

static volatile LONG g_inc_open, g_inc_close;
static const char g_inc_body[] = "#define COLD_VAL float4(1, 0, 0, 1)\n";
static HRESULT WINAPI inc_open(void *This, int type, const char *name, const void *parent, const void **data, UINT *bytes)
{
    (void)This; (void)type; (void)name; (void)parent;
    InterlockedIncrement(&g_inc_open);
    *data = g_inc_body;
    *bytes = (UINT)(sizeof(g_inc_body) - 1);
    return S_OK;
}
static HRESULT WINAPI inc_close(void *This, const void *data)
{
    (void)This; (void)data;
    InterlockedIncrement(&g_inc_close);
    return S_OK;
}

/* Mock IUnknown for D3D10GetVertexShaderProfile (slots=3) */
static const GUID IID_ID3D10Device1_test = { 0x9b7e4c8f, 0x342c, 0x4106, { 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0 } };
static volatile LONG g_dev_qi, g_dev_rel;
static HRESULT WINAPI dev_qi(void *This, REFIID riid, void **out)
{
    InterlockedIncrement(&g_dev_qi);
    if (IsEqualIID(riid, &IID_ID3D10Device1_test)) {
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dev_addref(void *This) { (void)This; return 2; }
static ULONG WINAPI dev_release(void *This) { (void)This; return (ULONG)InterlockedIncrement(&g_dev_rel); }

static volatile LONG g_timer_decrypt_hits;
static void WINAPI timer_decrypt_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR d1, DWORD_PTR d2)
{
    (void)id; (void)msg; (void)user; (void)d1; (void)d2;
    InterlockedIncrement(&g_timer_decrypt_hits);
}

static volatile LONG g_timer_cache_hits;
static void WINAPI timer_cache_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR d1, DWORD_PTR d2)
{
    (void)id; (void)msg; (void)user; (void)d1; (void)d2;
    InterlockedIncrement(&g_timer_cache_hits);
}

typedef HRESULT (WINAPI *d3d10_compile_t)(const char *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, void **, void **);
typedef const char *(WINAPI *d3d10_prof_t)(void *);

/* Helper to check that a bad callback object (all slots pointing to bad_fn) is rejected by all 5 APIs */
static void check_rejected_all(const char *tag, void *bad_fn,
                               IMMDeviceEnumerator *en, IAudioSessionControl *sc,
                               IXAudio2 *xa, d3d10_compile_t d3d10_compile)
{
    void *vtbl[16];
    for (int i = 0; i < 16; i++) vtbl[i] = bad_fn;
    struct { void **vtbl; } obj = { vtbl };

    HRESULT hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, (IMMNotificationClient *)&obj);
    CHECK(hr == E_POINTER, "%s: RegisterEndpointNotificationCallback hr=0x%lx", tag, (unsigned long)hr);

    hr = IAudioSessionControl_RegisterAudioSessionNotification(sc, (IAudioSessionEvents *)&obj);
    CHECK(hr == E_POINTER, "%s: RegisterAudioSessionNotification hr=0x%lx", tag, (unsigned long)hr);

    if (xa) {
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
        IXAudio2SourceVoice *sv = (IXAudio2SourceVoice *)(uintptr_t)0x1;
        hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, (IXAudio2VoiceCallback *)&obj, NULL, NULL);
        CHECK(hr == XAUDIO2_E_INVALID_CALL && sv == NULL, "%s: CreateSourceVoice hr=0x%lx", tag, (unsigned long)hr);
    }

    if (d3d10_compile) {
        static const char sh[] = "float4 main() : SV_Target { return float4(1,0,0,1); }";
        void *blob = NULL, *errs = NULL;
        hr = d3d10_compile(sh, sizeof(sh) - 1, "t.hlsl", NULL, &obj, "main", "ps_4_0", 0, &blob, &errs);
        CHECK(hr == (HRESULT)0x8876086cu, "%s: D3D10CompileShader hr=0x%lx", tag, (unsigned long)hr);
        if (blob) IUnknown_Release((IUnknown *)blob);
        if (errs) IUnknown_Release((IUnknown *)errs);
    }

    /* timeSetEvent: timer thread must reject bad_fn without invoking it and auto-retire the timer */
    UINT tid = timeSetEvent(10, 1, (LPTIMECALLBACK)bad_fn, 0, TIME_ONESHOT);
    CHECK(tid != 0, "%s: timeSetEvent returned 0", tag);
    if (tid) {
        Sleep(50);
        MMRESULT kr = timeKillEvent(tid);
        CHECK(kr == TIMERR_NOCANDO, "%s: timeKillEvent expected TIMERR_NOCANDO (auto-killed), got %u", tag, (unsigned)kr);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtSetInformationProcess = (nt_sip_t)GetProcAddress(nt, "NtSetInformationProcess");
    NEED(pNtSetInformationProcess != NULL, "resolve NtSetInformationProcess");

    PVOID veh = AddVectoredExceptionHandler(1, decrypt_veh);
    NEED(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    NEED(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioSessionManager2 *sm = NULL;
    IAudioSessionControl *sc = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    NEED(hr == S_OK && en, "CoCreateInstance MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    NEED(hr == S_OK && dev, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
    hr = IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm);
    NEED(hr == S_OK && sm, "Activate IAudioSessionManager2 hr=0x%lx", (unsigned long)hr);
    hr = IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc);
    NEED(hr == S_OK && sc, "GetAudioSessionControl hr=0x%lx", (unsigned long)hr);

    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *mv = NULL;
    HMODULE hxa = LoadLibraryA("xaudio2_9.dll");
    if (hxa) {
        typedef HRESULT (WINAPI *xa2c_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
        xa2c_t xa2c = (xa2c_t)GetProcAddress(hxa, "XAudio2Create");
        if (xa2c && xa2c(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa) {
            hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
            CHECK(hr == S_OK && mv, "CreateMasteringVoice hr=0x%lx", (unsigned long)hr);
        }
    }
    CHECK(xa != NULL && mv != NULL, "xaudio2_9.dll initialized");

    HMODULE hd3d10 = LoadLibraryA("d3d10.dll");
    d3d10_compile_t d3d10_compile = hd3d10 ? (d3d10_compile_t)GetProcAddress(hd3d10, "D3D10CompileShader") : NULL;
    d3d10_prof_t d3d10_vs_prof = hd3d10 ? (d3d10_prof_t)GetProcAddress(hd3d10, "D3D10GetVertexShaderProfile") : NULL;
    CHECK(d3d10_compile != NULL && d3d10_vs_prof != NULL, "d3d10.dll exports resolved");

    /* ==================================================================
     * 1. WITHOUT ICB: PAGE_NOACCESS in PAGE_EXECUTE_READWRITE allocation MUST be rejected
     * ================================================================== */
    struct ColdSlot *noicb_slot = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)timer_decrypt_cb, 0);
    NEED(noicb_slot != NULL, "alloc noicb_slot");
    check_rejected_all("no-ICB PAGE_NOACCESS(alloc RWX)", noicb_slot->page, en, sc, xa, d3d10_compile);
    CHECK(noicb_slot->faults == 0 && g_timer_decrypt_hits == 0,
          "no-ICB must reject without executing (faults=%ld hits=%ld)", (long)noicb_slot->faults, (long)g_timer_decrypt_hits);

    /* ==================================================================
     * 2. INSTALL ProcessInstrumentationCallback -> cold PAGE_NOACCESS(alloc RWX) accepted & fault-decrypted
     * ================================================================== */
    NTSTATUS st = set_icb((void *)icb_pass);
    NEED(st == 0, "set_icb(icb_pass) st=0x%lx", (unsigned long)st);

    /* 2a. IMMDeviceEnumerator::RegisterEndpointNotificationCallback */
    struct ColdSlot *ep_state = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)endp_nop_state, 0);
    struct ColdSlot *ep_added = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)endp_nop_id, 0);
    struct ColdSlot *ep_rem   = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)endp_nop_id, 0);
    struct ColdSlot *ep_def   = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)endp_nop_def, 0);
    struct ColdSlot *ep_prop  = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)endp_nop_prop, 0);
    NEED(ep_state && ep_added && ep_rem && ep_def && ep_prop, "alloc ep cold slots");
    void *ep_vtbl[8] = {
        (void *)sess_qi, (void *)sess_addref, (void *)sess_release,
        ep_state->page, ep_added->page, ep_rem->page, ep_def->page, ep_prop->page
    };
    struct { void **vtbl; } ep_obj = { ep_vtbl };
    hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, (IMMNotificationClient *)&ep_obj);
    CHECK(hr == S_OK, "ICB RegisterEndpointNotificationCallback hr=0x%lx", (unsigned long)hr);
    if (hr == S_OK) {
        hr = IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, (IMMNotificationClient *)&ep_obj);
        CHECK(hr == S_OK, "ICB UnregisterEndpointNotificationCallback hr=0x%lx", (unsigned long)hr);
    }

    /* 2b. IAudioSessionControl::RegisterAudioSessionNotification + cold fault-decrypt on AddRef & OnDisplayNameChanged */
    struct ColdSlot *s_addref = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)sess_addref, 0);
    struct ColdSlot *s_rel    = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)sess_release, 0);
    struct ColdSlot *s_disp   = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)sess_disp, 0);
    struct ColdSlot *s_other  = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)sess_nop1, 0);
    NEED(s_addref && s_rel && s_disp && s_other, "alloc session cold slots");
    void *sc_vtbl[10] = {
        (void *)sess_qi, s_addref->page, s_rel->page, s_disp->page,
        s_other->page, (void *)sess_nop_vol, (void *)sess_nop_ch,
        (void *)sess_nop_grp, (void *)sess_nop_st, (void *)sess_nop_disc
    };
    struct { void **vtbl; } sc_obj = { sc_vtbl };
    g_sess_addref = g_sess_release = g_sess_disp = 0;
    hr = IAudioSessionControl_RegisterAudioSessionNotification(sc, (IAudioSessionEvents *)&sc_obj);
    CHECK(hr == S_OK, "ICB RegisterAudioSessionNotification hr=0x%lx", (unsigned long)hr);
    CHECK(s_addref->faults == 1 && g_sess_addref == 1,
          "RegisterAudioSessionNotification cold AddRef faults=%ld addref=%ld", (long)s_addref->faults, (long)g_sess_addref);
    if (hr == S_OK) {
        hr = IAudioSessionControl_SetDisplayName(sc, L"FinalsAudioICB", NULL);
        CHECK(hr == S_OK, "SetDisplayName hr=0x%lx", (unsigned long)hr);
        CHECK(wait_ge(&g_sess_disp, 1, 2000), "OnDisplayNameChanged cold callback did not run");
        CHECK(s_disp->faults == 1 && g_sess_disp >= 1,
              "OnDisplayNameChanged cold faults=%ld disp=%ld", (long)s_disp->faults, (long)g_sess_disp);
        hr = IAudioSessionControl_UnregisterAudioSessionNotification(sc, (IAudioSessionEvents *)&sc_obj);
        CHECK(hr == S_OK && s_rel->faults == 1 && g_sess_release == 1,
              "UnregisterAudioSessionNotification hr=0x%lx faults=%ld rel=%ld",
              (unsigned long)hr, (long)s_rel->faults, (long)g_sess_release);
    }

    /* 2c. IXAudio2::CreateSourceVoice + cold fault-decrypt on XAudio2 engine thread */
    if (xa && mv) {
        struct ColdSlot *x_pass = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)xa_pass_start, 0);
        struct ColdSlot *x_nop  = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)xa_nop0, 0);
        struct ColdSlot *x_bs   = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)xa_buf_start, 0);
        struct ColdSlot *x_be   = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)xa_buf_end, 0);
        struct ColdSlot *x_le   = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)xa_loop_end, 0);
        struct ColdSlot *x_err  = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)xa_err, 0);
        NEED(x_pass && x_nop && x_bs && x_be && x_le && x_err, "alloc xaudio2 cold slots");
        void *xa_vtbl[7] = {
            x_pass->page, x_nop->page, x_nop->page,
            x_bs->page, x_be->page, x_le->page, x_err->page
        };
        struct { void **vtbl; } xa_cb = { xa_vtbl };
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
        IXAudio2SourceVoice *sv = NULL;
        g_xa_pass = g_xa_buf_start = g_xa_buf_end = 0;
        hr = IXAudio2_CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, (IXAudio2VoiceCallback *)&xa_cb, NULL, NULL);
        CHECK(hr == S_OK && sv != NULL, "ICB CreateSourceVoice hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && sv) {
            static short pcm[256 * 2]; /* ~5.3 ms of silence at 48 kHz stereo */
            XAUDIO2_BUFFER buf;
            memset(&buf, 0, sizeof(buf));
            buf.Flags = XAUDIO2_END_OF_STREAM;
            buf.AudioBytes = sizeof(pcm);
            buf.pAudioData = (const BYTE *)pcm;
            hr = IXAudio2SourceVoice_SubmitSourceBuffer(sv, &buf, NULL);
            CHECK(hr == S_OK, "SubmitSourceBuffer hr=0x%lx", (unsigned long)hr);
            hr = IXAudio2SourceVoice_Start(sv, 0, XAUDIO2_COMMIT_NOW);
            CHECK(hr == S_OK, "Start hr=0x%lx", (unsigned long)hr);
            CHECK(wait_ge(&g_xa_buf_end, 1, 3000), "XAudio2 cold OnBufferEnd did not run");
            CHECK(x_be->faults == 1 && g_xa_buf_end >= 1 && x_bs->faults == 1 && g_xa_buf_start >= 1,
                  "XAudio2 cold faults bs=%ld/%ld be=%ld/%ld pass=%ld/%ld",
                  (long)x_bs->faults, (long)g_xa_buf_start, (long)x_be->faults, (long)g_xa_buf_end,
                  (long)x_pass->faults, (long)g_xa_pass);
            IXAudio2SourceVoice_Stop(sv, 0, XAUDIO2_COMMIT_NOW);
            IXAudio2Voice_DestroyVoice((IXAudio2Voice *)sv);
        }
    }

    /* 2d. D3D10CompileShader ID3D10Include (2-slot vtable at end of page before guard!) & D3D10GetVertexShaderProfile (3-slot) */
    if (d3d10_compile && d3d10_vs_prof) {
        struct ColdSlot *i_open  = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)inc_open, 0);
        struct ColdSlot *i_close = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)inc_close, 0);
        NEED(i_open && i_close, "alloc d3d10 include cold slots");
        /* Place 2-slot vtable right before a PAGE_NOACCESS guard page so reading slot 2 would fail! */
        BYTE *twopg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        NEED(twopg != NULL, "alloc 2-page vtable guard");
        DWORD old = 0;
        VirtualProtect(twopg + 4096, 4096, PAGE_NOACCESS, &old);
        void **inc_vtbl = (void **)(twopg + 4096 - 2 * sizeof(void *));
        inc_vtbl[0] = i_open->page;
        inc_vtbl[1] = i_close->page;
        struct { void **vtbl; } inc_obj = { inc_vtbl };

        static const char hlsl[] = "#include \"cold.hlsl\"\nfloat4 main() : SV_Target { return COLD_VAL; }";
        void *blob = NULL, *errs = NULL;
        g_inc_open = g_inc_close = 0;
        hr = d3d10_compile(hlsl, sizeof(hlsl) - 1, "main.hlsl", NULL, &inc_obj, "main", "ps_4_0", 0, &blob, &errs);
        if (hr == (HRESULT)0x8007007Eu /* NO_VKD3D: libvkd3d-utils absent on this arch */) {
            /* Passing d3d10_vtable_ok(inc, 2) reaches D3DCompile -> NO_VKD3D (never 0x8876086c D3DERR_INVALIDCALL). */
            CHECK(hr == (HRESULT)0x8007007Eu, "ICB D3D10CompileShader NO_VKD3D");
        } else {
            CHECK(hr == S_OK && blob != NULL, "ICB D3D10CompileShader cold ID3D10Include hr=0x%lx", (unsigned long)hr);
            CHECK(i_open->faults == 1 && g_inc_open >= 1 && i_close->faults == 1 && g_inc_close >= 1,
                  "D3D10CompileShader cold Open=%ld/%ld Close=%ld/%ld",
                  (long)i_open->faults, (long)g_inc_open, (long)i_close->faults, (long)g_inc_close);
        }
        if (blob) IUnknown_Release((IUnknown *)blob);
        if (errs) IUnknown_Release((IUnknown *)errs);
        VirtualFree(twopg, 0, MEM_RELEASE);

        /* Also exercise d3d10_vtable_ok(..., 3) via D3D10GetVertexShaderProfile */
        struct ColdSlot *d_qi  = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)dev_qi, 0);
        struct ColdSlot *d_add = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)dev_addref, 0);
        struct ColdSlot *d_rel = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)dev_release, 0);
        NEED(d_qi && d_add && d_rel, "alloc d3d10 dev cold slots");
        void *dev_vtbl[3] = { d_qi->page, d_add->page, d_rel->page };
        struct { void **vtbl; } dev_obj = { dev_vtbl };
        g_dev_qi = g_dev_rel = 0;
        const char *prof = d3d10_vs_prof(&dev_obj);
        CHECK(prof && strcmp(prof, "vs_4_1") == 0, "ICB D3D10GetVertexShaderProfile=%s", prof ? prof : "(null)");
        CHECK(d_qi->faults == 1 && g_dev_qi == 1 && d_rel->faults == 1 && g_dev_rel == 1,
              "D3D10GetVertexShaderProfile cold qi=%ld/%ld rel=%ld/%ld",
              (long)d_qi->faults, (long)g_dev_qi, (long)d_rel->faults, (long)g_dev_rel);
    }

    /* 2e. timeSetEvent cold fault-decrypt + CbCache invalidation across ICB toggle (NULL -> non-NULL -> NULL) */
    struct ColdSlot *t_dec = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)timer_decrypt_cb, 0);
    NEED(t_dec != NULL, "alloc timer decrypt slot");
    g_timer_decrypt_hits = 0;
    UINT tid_dec = timeSetEvent(10, 1, (LPTIMECALLBACK)t_dec->page, 0, TIME_ONESHOT);
    CHECK(tid_dec != 0, "ICB timeSetEvent decrypt");
    CHECK(wait_ge(&g_timer_decrypt_hits, 1, 2000), "ICB timeSetEvent decrypt callback did not run");
    CHECK(t_dec->faults == 1 && g_timer_decrypt_hits == 1,
          "ICB timeSetEvent decrypt faults=%ld hits=%ld", (long)t_dec->faults, (long)g_timer_decrypt_hits);

    /* CbCache test: redirect_only=1 avoids VirtualProtect so vm_gen stays identical while ICB toggles ON -> OFF! */
    struct ColdSlot *t_cache = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, (void *)timer_cache_cb, 1);
    NEED(t_cache != NULL, "alloc timer cache slot");
    g_timer_cache_hits = 0;
    UINT tid_c = timeSetEvent(10, 1, (LPTIMECALLBACK)t_cache->page, 0, TIME_PERIODIC);
    CHECK(tid_c != 0, "ICB periodic timeSetEvent for CbCache");
    CHECK(wait_ge(&g_timer_cache_hits, 3, 2000), "ICB periodic timer did not hit >=3 ticks (hits=%ld)", (long)g_timer_cache_hits);

    /* Clear ICB WITHOUT any VM mutation: CbCache must miss (cc.icb != icb) and retire the timer! */
    st = set_icb(NULL);
    CHECK(st == 0, "set_icb(NULL) st=0x%lx", (unsigned long)st);
    Sleep(80);
    LONG after_clear = InterlockedCompareExchange(&g_timer_cache_hits, 0, 0);
    Sleep(60);
    LONG later = InterlockedCompareExchange(&g_timer_cache_hits, 0, 0);
    CHECK(later == after_clear, "CbCache stale hit after ICB cleared: after=%ld later=%ld", (long)after_clear, (long)later);
    MMRESULT kr = timeKillEvent(tid_c);
    CHECK(kr == TIMERR_NOCANDO, "CbCache timer should be auto-killed after ICB cleared, timeKillEvent=%u", (unsigned)kr);

    /* Re-enable ICB (NULL -> non-NULL) and verify a fresh timer on the same PAGE_NOACCESS page fires again */
    st = set_icb((void *)icb_pass);
    NEED(st == 0, "re-enable set_icb st=0x%lx", (unsigned long)st);
    LONG before_re = InterlockedCompareExchange(&g_timer_cache_hits, 0, 0);
    UINT tid_re = timeSetEvent(10, 1, (LPTIMECALLBACK)t_cache->page, 0, TIME_ONESHOT);
    CHECK(tid_re != 0, "re-enabled ICB timeSetEvent");
    CHECK(wait_ge(&g_timer_cache_hits, before_re + 1, 2000), "re-enabled ICB timer did not fire");

    /* ==================================================================
     * 3. EVEN WITH ICB INSTALLED: PAGE_READWRITE, PAGE_NOACCESS(alloc RW), and PAGE_GUARD MUST stay rejected!
     * ================================================================== */
    struct ColdSlot *bad_rw      = make_cold_stub(PAGE_READWRITE, PAGE_READWRITE, (void *)timer_decrypt_cb, 0);
    struct ColdSlot *bad_rwx_rw  = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_READWRITE, (void *)timer_decrypt_cb, 0);
    struct ColdSlot *bad_na_rw   = make_cold_stub(PAGE_READWRITE, PAGE_NOACCESS, (void *)timer_decrypt_cb, 0);
    struct ColdSlot *bad_guard   = make_cold_stub(PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_READ | PAGE_GUARD, (void *)timer_decrypt_cb, 0);
    NEED(bad_rw && bad_rwx_rw && bad_na_rw && bad_guard, "alloc negative ICB slots");

    check_rejected_all("ICB PAGE_READWRITE(alloc RW)", bad_rw->page, en, sc, xa, d3d10_compile);
    check_rejected_all("ICB PAGE_READWRITE(alloc RWX)", bad_rwx_rw->page, en, sc, xa, d3d10_compile);
    check_rejected_all("ICB PAGE_NOACCESS(alloc RW)", bad_na_rw->page, en, sc, xa, d3d10_compile);
    check_rejected_all("ICB PAGE_EXECUTE_READ|PAGE_GUARD", bad_guard->page, en, sc, xa, d3d10_compile);

    /* Confirm PAGE_GUARD was never tripped during validation */
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(bad_guard->page, &mbi, sizeof(mbi)) == sizeof(mbi) &&
          (mbi.Protect & PAGE_GUARD) != 0,
          "PAGE_GUARD bit was tripped during validation: Protect=0x%lx", (unsigned long)mbi.Protect);

    /* Cleanup */
    CHECK(set_icb(NULL) == 0, "final set_icb(NULL)");
    for (LONG i = 0; i < g_cold_n && i < MAX_COLD; i++) {
        if (g_cold[i].page) VirtualFree(g_cold[i].page, 0, MEM_RELEASE);
    }
    if (mv) IXAudio2Voice_DestroyVoice((IXAudio2Voice *)mv);
    if (xa) IXAudio2_Release(xa);
    IAudioSessionControl_Release(sc);
    IAudioSessionManager2_Release(sm);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
    RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_FINALS_AUDIO_ICB_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_FINALS_AUDIO_ICB_1440 OK (%d checks)\n", g_checks);
    return 0;
}
