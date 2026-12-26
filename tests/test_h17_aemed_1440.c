/*
 * Regression test for Hunt-17 H17S-ATEND media/HTTP/web/tt_heap_free + H17G-7/8 guest staging:
 *  1. src/audio.cpp (SIB-H17AE-12 + SIB-H16CB2-19):
 *     - post_device_event IMMNotificationClient::OnDevice* receives guest-staged LPCWSTR id
 *     - session_notify IAudioSessionEvents::OnDisplayNameChanged/OnIconPathChanged/OnGroupingParamChanged
 *       receive guest-staged strings & GUIDs, and drain_audio_boxes releases boxes cleanly off tt_nosuspend
 *  2. src/oleclip.cpp (H17G-7):
 *     - render_one passes guest-heap STGMEDIUM* to guest IDataObject::GetData (not host new MedGuard)
 *     - SEH/longjmp unwind out of IDataObject::GetData and IEnumFORMATETC::Next cleanly unwinds
 *  3. src/shell32_pidl.cpp (H17G-7 + SIB-H16CB2-15):
 *     - TransferStub_s32::ApplyPropertiesToItem passes guest-addressable IIDs and guest-heap PROPVARIANT*
 *     - ShellDataObject::GetDataHere(TYMED_ISTREAM) passes guest-heap buffer to guest IStream::Write
 *  4. src/msxml_http.cpp + src/http.cpp (SIB-H17AE-18):
 *     - SyncSendGuard SEH/longjmp unwind out of synchronous IXMLHTTPRequest::send and TerminateThread
 *       cancel path (tt_http_cancel_plain) leave thread suspendable and allow subsequent requests
 *  5. src/p2_web_mshtml_classes.cpp (SIB-H17AE-17):
 *     - MonProtSink::ReportData SEH/longjmp unwind and concurrent detach_proto complete cleanly
 *  6. src/mpr.cpp, src/ntdll_trace_ext.cpp, src/wldap32.cpp (SIB-H17AE-20):
 *     - WNetEnumCachedPasswords SEH/longjmp unwind + TerminateThread in callback
 *     - RtlTraceDatabaseAdd custom hash callback Destroy + SEH/longjmp unwind + TerminateThread
 *     - wldap32 StartTLS / session ref SEH/longjmp unwind + TerminateThread
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fail = 0;

static void check(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail++;
    }
}

static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#if !defined(_WIN64)
    if ((uintptr_t)p >= 0x7FFEFFFFu) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

static int is_guest_heap(const void *p)
{
    if (!is_guest_addr(p)) return 0;
    return HeapValidate(GetProcessHeap(), 0, p) != FALSE;
}

static int guid_eq(const GUID *a, const GUID *b)
{
    return a && b && memcmp(a, b, sizeof(GUID)) == 0;
}

/* Verify current thread has not leaked tt_nosuspend >= 1 */
struct SuspProbe {
    HANDLE target;
    volatile LONG done;
    volatile LONG ok;
};

static DWORD WINAPI susp_probe_proc(void *arg)
{
    struct SuspProbe *sp = (struct SuspProbe *)arg;
    DWORD r = SuspendThread(sp->target);
    if (r != (DWORD)-1) {
        ResumeThread(sp->target);
        __atomic_store_n(&sp->ok, 1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&sp->done, 1, __ATOMIC_RELEASE);
    return 0;
}

static int can_suspend_self(void)
{
    struct SuspProbe sp;
    memset(&sp, 0, sizeof(sp));
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                         GetCurrentProcess(), &sp.target,
                         THREAD_SUSPEND_RESUME, FALSE, 0))
        return 0;
    HANDLE th = CreateThread(NULL, 0, susp_probe_proc, &sp, 0, NULL);
    if (!th) { CloseHandle(sp.target); return 0; }
    DWORD t0 = GetTickCount();
    while (!__atomic_load_n(&sp.done, __ATOMIC_ACQUIRE) && GetTickCount() - t0 < 500)
        SwitchToThread();
    int ok = __atomic_load_n(&sp.ok, __ATOMIC_ACQUIRE) != 0;
    if (__atomic_load_n(&sp.done, __ATOMIC_ACQUIRE))
        WaitForSingleObject(th, 500);
    CloseHandle(th);
    CloseHandle(sp.target);
    return ok;
}

/* Common GUIDs */
static const GUID kIID_IUnknown            = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory       = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch           = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream             = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDataObject         = { 0x0000010E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IEnumFORMATETC      = { 0x00000103, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static const GUID kCLSID_MMDeviceEnumerator = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E } };
static const GUID kIID_IMMDeviceEnumerator  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7,0x46,0xDE,0x8D,0xB6,0x36,0x17,0xE6 } };
static const GUID kIID_IMMNotificationClient= { 0x7991EEC9, 0x7E89, 0x4D85, { 0x83,0x90,0x6C,0x70,0x3C,0xEC,0x60,0xC0 } };
static const GUID kIID_IAudioSessionManager2= { 0x77AA99A0, 0x1BD6, 0x484F, { 0x8B,0xC7,0x2C,0x65,0x4C,0x9A,0x9B,0x6F } };
static const GUID kIID_IAudioSessionEvents  = { 0x24918ACC, 0x64B3, 0x37C1, { 0x8C,0xA9,0x74,0xA6,0x6E,0x99,0x57,0xA8 } };

static const GUID kIID_IShellItem           = { 0x43826D1E, 0xE718, 0x42EE, { 0xBC,0x55,0xA1,0xE2,0x61,0xC3,0x7B,0xFE } };
static const GUID kIID_IShellItem2          = { 0x7E9FB0D3, 0x919F, 0x4307, { 0xAB,0x2E,0x9B,0x18,0x60,0x31,0x0C,0x93 } };
static const GUID kIID_IPropertyStore       = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID kIID_ITransferSource      = { 0x00ADB003, 0xBDE9, 0x45C6, { 0x8E,0x29,0xD0,0x9F,0x93,0x53,0xE1,0x08 } };
static const GUID kBHID_Transfer            = { 0xD5E346A1, 0xF753, 0x4932, { 0xB4,0x03,0x45,0x74,0x80,0x0E,0x24,0x98 } };
static const GUID kBHID_DataObject          = { 0xB8C0BD9F, 0xED24, 0x455C, { 0x83,0xE6,0xD5,0x39,0x0C,0x4F,0xE8,0xC4 } };

static const GUID kCLSID_XMLHTTP60          = { 0x88D96A0A, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_IXMLHTTPRequest      = { 0xED8C108D, 0x4349, 0x11D2, { 0x91,0xA4,0x00,0xC0,0x4F,0x79,0x69,0xE8 } };

static const GUID kCLSID_HTMLDocument       = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IPersistMoniker      = { 0x79EAC9C9, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocol    = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocolEx  = { 0xC7A98E66, 0x1010, 0x492C, { 0xA1,0xC8,0xC8,0x09,0xE1,0xF7,0x59,0x05 } };
static const GUID kCLSID_TestAe17Proto      = { 0x17AE1440, 0x1122, 0x3344, { 0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC } };

/* Dynamic OLE/OLEAUT entry points */
typedef HRESULT (WINAPI *pOleInitialize)(void *);
typedef void    (WINAPI *pOleUninitialize)(void);
typedef HRESULT (WINAPI *pCoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *pOleSetClipboard)(void *);
typedef HRESULT (WINAPI *pOleFlushClipboard)(void);
typedef HRESULT (WINAPI *pCreateBindCtx)(DWORD, void **);
typedef void   *(WINAPI *pSysAllocString)(const WCHAR *);
typedef void    (WINAPI *pSysFreeString)(void *);

static pOleInitialize     fnOleInitialize;
static pOleUninitialize   fnOleUninitialize;
static pCoCreateInstance  fnCoCreateInstance;
static pOleSetClipboard   fnOleSetClipboard;
static pOleFlushClipboard fnOleFlushClipboard;
static pCreateBindCtx     fnCreateBindCtx;
static pSysAllocString    fnSysAllocString;
static pSysFreeString     fnSysFreeString;

/* =========================================================================
 * TEST 1: src/audio.cpp (SIB-H16CB2-19 + SIB-H17AE-12)
 * ========================================================================= */
typedef struct { GUID fmtid; DWORD pid; } T_PROPKEY;

struct AudDevClientVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnDeviceStateChanged)(void *, LPCWSTR, DWORD);
    HRESULT (WINAPI *OnDeviceAdded)(void *, LPCWSTR);
    HRESULT (WINAPI *OnDeviceRemoved)(void *, LPCWSTR);
    HRESULT (WINAPI *OnDefaultDeviceChanged)(void *, int, int, LPCWSTR);
    HRESULT (WINAPI *OnPropertyValueChanged)(void *, LPCWSTR, T_PROPKEY);
};

typedef struct {
    const struct AudDevClientVtbl *vtbl;
    HANDLE ev;
    volatile LONG got_added;
    volatile LONG id_guest_ok;
} AudDevClient;

static HRESULT WINAPI adc_qi(void *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IMMNotificationClient)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI adc_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI adc_release(void *self) { (void)self; return 1; }
static void adc_check_id(AudDevClient *c, LPCWSTR id)
{
    if (id) {
        if (is_guest_addr(id) && is_guest_heap(id) && id[0] != 0)
            __atomic_store_n(&c->id_guest_ok, 1, __ATOMIC_RELEASE);
        else
            __atomic_store_n(&c->id_guest_ok, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&c->got_added, 1, __ATOMIC_RELEASE);
        SetEvent(c->ev);
    }
}
static HRESULT WINAPI adc_state(void *s, LPCWSTR id, DWORD st) { (void)st; adc_check_id((AudDevClient *)s, id); return S_OK; }
static HRESULT WINAPI adc_added(void *s, LPCWSTR id) { adc_check_id((AudDevClient *)s, id); return S_OK; }
static HRESULT WINAPI adc_removed(void *s, LPCWSTR id) { adc_check_id((AudDevClient *)s, id); return S_OK; }
static HRESULT WINAPI adc_def(void *s, int f, int r, LPCWSTR id) { (void)f; (void)r; adc_check_id((AudDevClient *)s, id); return S_OK; }
static HRESULT WINAPI adc_prop(void *s, LPCWSTR id, T_PROPKEY k) { (void)k; adc_check_id((AudDevClient *)s, id); return S_OK; }

static const struct AudDevClientVtbl g_adc_vtbl = {
    adc_qi, adc_addref, adc_release, adc_state, adc_added, adc_removed, adc_def, adc_prop
};

struct SessEvVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnDisplayNameChanged)(void *, LPCWSTR, const GUID *);
    HRESULT (WINAPI *OnIconPathChanged)(void *, LPCWSTR, const GUID *);
    HRESULT (WINAPI *OnSimpleVolumeChanged)(void *, float, BOOL, const GUID *);
    HRESULT (WINAPI *OnChannelVolumeChanged)(void *, DWORD, float *, DWORD, const GUID *);
    HRESULT (WINAPI *OnGroupingParamChanged)(void *, const GUID *, const GUID *);
    HRESULT (WINAPI *OnStateChanged)(void *, int);
    HRESULT (WINAPI *OnSessionDisconnected)(void *, int);
};

typedef struct {
    const struct SessEvVtbl *vtbl;
    volatile LONG refs;
    HANDLE ev_name;
    HANDLE ev_icon;
    HANDLE ev_grp;
    volatile LONG name_ok;
    volatile LONG icon_ok;
    volatile LONG grp_ok;
    volatile LONG rel_count;
} SessEv;

static HRESULT WINAPI sev_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IAudioSessionEvents)) {
        InterlockedIncrement(&((SessEv *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sev_addref(void *s) { return (ULONG)InterlockedIncrement(&((SessEv *)s)->refs); }
static ULONG WINAPI sev_release(void *s)
{
    SessEv *e = (SessEv *)s;
    InterlockedIncrement(&e->rel_count);
    return (ULONG)InterlockedDecrement(&e->refs);
}
static HRESULT WINAPI sev_name(void *s, LPCWSTR name, const GUID *ctx)
{
    SessEv *e = (SessEv *)s;
    int ok = name && ctx && is_guest_heap(name) && is_guest_addr(ctx) && wcscmp(name, L"H17Test") == 0;
    __atomic_store_n(&e->name_ok, ok ? 1 : -1, __ATOMIC_RELEASE);
    SetEvent(e->ev_name);
    return S_OK;
}
static HRESULT WINAPI sev_icon(void *s, LPCWSTR path, const GUID *ctx)
{
    SessEv *e = (SessEv *)s;
    int ok = path && ctx && is_guest_heap(path) && is_guest_addr(ctx) && wcscmp(path, L"C:\\h17.ico") == 0;
    __atomic_store_n(&e->icon_ok, ok ? 1 : -1, __ATOMIC_RELEASE);
    SetEvent(e->ev_icon);
    return S_OK;
}
static HRESULT WINAPI sev_vol(void *s, float v, BOOL m, const GUID *ctx) { (void)s; (void)v; (void)m; (void)ctx; return S_OK; }
static HRESULT WINAPI sev_chvol(void *s, DWORD n, float *v, DWORD ch, const GUID *ctx) { (void)s; (void)n; (void)v; (void)ch; (void)ctx; return S_OK; }
static HRESULT WINAPI sev_grp(void *s, const GUID *g, const GUID *ctx)
{
    SessEv *e = (SessEv *)s;
    int ok = g && ctx && is_guest_addr(g) && is_guest_addr(ctx);
    __atomic_store_n(&e->grp_ok, ok ? 1 : -1, __ATOMIC_RELEASE);
    SetEvent(e->ev_grp);
    return S_OK;
}
static HRESULT WINAPI sev_state(void *s, int st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI sev_disc(void *s, int r) { (void)s; (void)r; return S_OK; }

static const struct SessEvVtbl g_sev_vtbl = {
    sev_qi, sev_addref, sev_release, sev_name, sev_icon, sev_vol, sev_chvol, sev_grp, sev_state, sev_disc
};

static void test_audio(void)
{
    typedef HRESULT (WINAPI *fn_get_def)(void *, int, int, void **);
    typedef HRESULT (WINAPI *fn_reg_cb)(void *, void *);
    typedef HRESULT (WINAPI *fn_unreg_cb)(void *, void *);
    typedef HRESULT (WINAPI *fn_activate)(void *, const GUID *, DWORD, void *, void **);
    typedef HRESULT (WINAPI *fn_get_ctrl)(void *, const GUID *, DWORD, void **);
    typedef HRESULT (WINAPI *fn_set_str)(void *, LPCWSTR, const GUID *);
    typedef HRESULT (WINAPI *fn_set_grp)(void *, const GUID *, const GUID *);
    typedef ULONG   (WINAPI *fn_rel)(void *);
    typedef int64_t (WINAPI *fn_aud_test)(int);

    void *de = NULL;
    HRESULT hr = fnCoCreateInstance(&kCLSID_MMDeviceEnumerator, NULL, 1, &kIID_IMMDeviceEnumerator, &de);
    check(hr == S_OK && de != NULL, "audio: CoCreateInstance MMDeviceEnumerator");
    if (!de) return;
    void **de_vt = *(void ***)de;

    /* 1a. IMMNotificationClient::OnDevice* guest-staged WCHAR* (SIB-H16CB2-19) */
    HMODULE h_mm = LoadLibraryA("mmdevapi.dll");
    fn_aud_test aud_test = h_mm ? (fn_aud_test)GetProcAddress(h_mm, "TitaniaAudioTest") : NULL;
    if (aud_test) {
        AudDevClient adc;
        memset(&adc, 0, sizeof(adc));
        adc.vtbl = &g_adc_vtbl;
        adc.ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        hr = ((fn_reg_cb)de_vt[6])(de, &adc);
        check(hr == S_OK, "audio: RegisterEndpointNotificationCallback");
        int64_t tr = aud_test(5);
        if (tr == 0) {
            WaitForSingleObject(adc.ev, 2000);
            check(__atomic_load_n(&adc.got_added, __ATOMIC_ACQUIRE) == 1, "audio: IMMNotificationClient callback fired");
            check(__atomic_load_n(&adc.id_guest_ok, __ATOMIC_ACQUIRE) == 1, "audio: SIB-H16CB2-19 IMMNotificationClient id is guest-heap");
            aud_test(7);
        }
        ((fn_unreg_cb)de_vt[7])(de, &adc);
        CloseHandle(adc.ev);
    }

    /* 1b. IAudioSessionEvents guest-staged strings/GUIDs + drain_audio_boxes release */
    void *dev = NULL;
    hr = ((fn_get_def)de_vt[4])(de, 0, 0, &dev);
    check(hr == S_OK && dev != NULL, "audio: GetDefaultAudioEndpoint");
    if (dev) {
        void **dev_vt = *(void ***)dev;
        void *mgr = NULL;
        hr = ((fn_activate)dev_vt[3])(dev, &kIID_IAudioSessionManager2, 1, NULL, &mgr);
        check(hr == S_OK && mgr != NULL, "audio: Activate IAudioSessionManager2");
        if (mgr) {
            void **mgr_vt = *(void ***)mgr;
            void *ctrl = NULL;
            hr = ((fn_get_ctrl)mgr_vt[3])(mgr, NULL, 0, &ctrl);
            check(hr == S_OK && ctrl != NULL, "audio: GetAudioSessionControl");
            if (ctrl) {
                void **ctrl_vt = *(void ***)ctrl;
                SessEv ev;
                memset(&ev, 0, sizeof(ev));
                ev.vtbl = &g_sev_vtbl;
                ev.refs = 1;
                ev.ev_name = CreateEventA(NULL, TRUE, FALSE, NULL);
                ev.ev_icon = CreateEventA(NULL, TRUE, FALSE, NULL);
                ev.ev_grp  = CreateEventA(NULL, TRUE, FALSE, NULL);

                hr = ((fn_reg_cb)ctrl_vt[10])(ctrl, &ev);
                check(hr == S_OK, "audio: RegisterAudioSessionNotification");
                GUID ctx = { 0x11112222, 0x3333, 0x4444, { 1,2,3,4,5,6,7,8 } };
                ((fn_set_str)ctrl_vt[5])(ctrl, L"H17Test", &ctx);
                ((fn_set_str)ctrl_vt[7])(ctrl, L"C:\\h17.ico", &ctx);
                ((fn_set_grp)ctrl_vt[9])(ctrl, &ctx, &ctx);

                WaitForSingleObject(ev.ev_name, 2000);
                WaitForSingleObject(ev.ev_icon, 2000);
                WaitForSingleObject(ev.ev_grp, 2000);
                check(__atomic_load_n(&ev.name_ok, __ATOMIC_ACQUIRE) == 1, "audio: OnDisplayNameChanged guest-staged name & ctx");
                check(__atomic_load_n(&ev.icon_ok, __ATOMIC_ACQUIRE) == 1, "audio: OnIconPathChanged guest-staged path & ctx");
                check(__atomic_load_n(&ev.grp_ok,  __ATOMIC_ACQUIRE) == 1, "audio: OnGroupingParamChanged guest-staged GUIDs");

                ((fn_unreg_cb)ctrl_vt[11])(ctrl, &ev);
                check(ev.refs == 1 && ev.rel_count >= 1, "audio: session event box unpinned cleanly");
                CloseHandle(ev.ev_name);
                CloseHandle(ev.ev_icon);
                CloseHandle(ev.ev_grp);
                ((fn_rel)ctrl_vt[2])(ctrl);
            }
            ((fn_rel)mgr_vt[2])(mgr);
        }
        ((fn_rel)dev_vt[2])(dev);
    }
    ((fn_rel)de_vt[2])(de);
}

/* =========================================================================
 * TEST 2: src/oleclip.cpp (H17G-7: MedGuard guest heap + vector unwind)
 * ========================================================================= */
typedef struct {
    WORD  cfFormat;
    void *ptd;
    DWORD dwAspect;
    LONG  lindex;
    DWORD tymed;
} T_FORMATETC;

typedef struct {
    DWORD  tymed;
    HANDLE hGlobal;
    void  *pUnkForRelease;
} T_STGMEDIUM;

struct EnumFmtVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Next)(void *, ULONG, T_FORMATETC *, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
};

typedef struct {
    const struct EnumFmtVtbl *vtbl;
    LONG refs;
    int pos;
    int throw_on_next;
    jmp_buf *jb;
} ClipEnum;

static HRESULT WINAPI ce_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IEnumFORMATETC)) {
        InterlockedIncrement(&((ClipEnum *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ce_addref(void *s) { return (ULONG)InterlockedIncrement(&((ClipEnum *)s)->refs); }
static ULONG WINAPI ce_release(void *s)
{
    ClipEnum *e = (ClipEnum *)s;
    LONG r = InterlockedDecrement(&e->refs);
    if (r == 0) HeapFree(GetProcessHeap(), 0, e);
    return (ULONG)r;
}
static HRESULT WINAPI ce_next(void *s, ULONG celt, T_FORMATETC *rgelt, ULONG *fetched)
{
    ClipEnum *e = (ClipEnum *)s;
    if (e->throw_on_next && e->jb) longjmp(*e->jb, 1);
    if (celt == 0 || e->pos > 0) { if (fetched) *fetched = 0; return S_FALSE; }
    rgelt[0].cfFormat = CF_UNICODETEXT;
    rgelt[0].ptd = NULL;
    rgelt[0].dwAspect = 1;
    rgelt[0].lindex = -1;
    rgelt[0].tymed = 1; /* TYMED_HGLOBAL */
    e->pos = 1;
    if (fetched) *fetched = 1;
    return S_OK;
}
static HRESULT WINAPI ce_skip(void *s, ULONG c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ce_reset(void *s) { ((ClipEnum *)s)->pos = 0; return S_OK; }
static HRESULT WINAPI ce_clone(void *s, void **out) { (void)s; (void)out; return E_NOTIMPL; }
static const struct EnumFmtVtbl g_ce_vtbl = { ce_qi, ce_addref, ce_release, ce_next, ce_skip, ce_reset, ce_clone };

struct DataObjVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetData)(void *, T_FORMATETC *, T_STGMEDIUM *);
    HRESULT (WINAPI *GetDataHere)(void *, T_FORMATETC *, T_STGMEDIUM *);
    HRESULT (WINAPI *QueryGetData)(void *, T_FORMATETC *);
    HRESULT (WINAPI *GetCanonicalFormatEtc)(void *, T_FORMATETC *, T_FORMATETC *);
    HRESULT (WINAPI *SetData)(void *, T_FORMATETC *, T_STGMEDIUM *, BOOL);
    HRESULT (WINAPI *EnumFormatEtc)(void *, DWORD, void **);
    HRESULT (WINAPI *DAdvise)(void *, T_FORMATETC *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *DUnadvise)(void *, DWORD);
    HRESULT (WINAPI *EnumDAdvise)(void *, void **);
};

typedef struct {
    const struct DataObjVtbl *vtbl;
    LONG refs;
    int getdata_called;
    int med_guest_heap;
    int throw_on_getdata;
    int throw_on_next;
    jmp_buf *jb;
} ClipDataObj;

static HRESULT WINAPI cd_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IDataObject)) {
        InterlockedIncrement(&((ClipDataObj *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cd_addref(void *s) { return (ULONG)InterlockedIncrement(&((ClipDataObj *)s)->refs); }
static ULONG WINAPI cd_release(void *s) { return (ULONG)InterlockedDecrement(&((ClipDataObj *)s)->refs); }
static HRESULT WINAPI cd_getdata(void *s, T_FORMATETC *f, T_STGMEDIUM *m)
{
    ClipDataObj *o = (ClipDataObj *)s;
    o->getdata_called++;
    if (is_guest_heap(m) && is_guest_addr(f))
        o->med_guest_heap = 1;
    if (o->throw_on_getdata && o->jb) longjmp(*o->jb, 1);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
    if (!hg) return E_OUTOFMEMORY;
    WCHAR *p = (WCHAR *)GlobalLock(hg);
    memcpy(p, L"H17CLIP", 16);
    GlobalUnlock(hg);
    m->tymed = 1;
    m->hGlobal = hg;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI cd_getdatahere(void *s, T_FORMATETC *f, T_STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI cd_qgd(void *s, T_FORMATETC *f) { (void)s; return f && f->cfFormat == CF_UNICODETEXT ? S_OK : (HRESULT)0x80040064; }
static HRESULT WINAPI cd_canon(void *s, T_FORMATETC *a, T_FORMATETC *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI cd_setdata(void *s, T_FORMATETC *f, T_STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI cd_enum(void *s, DWORD dir, void **out)
{
    ClipDataObj *o = (ClipDataObj *)s;
    if (dir != 1 || !out) return E_NOTIMPL;
    ClipEnum *e = (ClipEnum *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ClipEnum));
    e->vtbl = &g_ce_vtbl;
    e->refs = 1;
    e->throw_on_next = o->throw_on_next;
    e->jb = o->jb;
    *out = e;
    return S_OK;
}
static HRESULT WINAPI cd_dadv(void *s, T_FORMATETC *f, DWORD a, void *b, DWORD *c) { (void)s; (void)f; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI cd_dunadv(void *s, DWORD c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI cd_edadv(void *s, void **o) { (void)s; (void)o; return E_NOTIMPL; }
static const struct DataObjVtbl g_cd_vtbl = {
    cd_qi, cd_addref, cd_release, cd_getdata, cd_getdatahere, cd_qgd, cd_canon, cd_setdata, cd_enum, cd_dadv, cd_dunadv, cd_edadv
};

static void test_oleclip(void)
{
    ClipDataObj obj;
    memset(&obj, 0, sizeof(obj));
    obj.vtbl = &g_cd_vtbl;
    obj.refs = 1;

    HRESULT hr = fnOleSetClipboard(&obj);
    check(hr == S_OK, "oleclip: OleSetClipboard");
    hr = fnOleFlushClipboard();
    check(hr == S_OK, "oleclip: OleFlushClipboard");
    check(obj.getdata_called >= 1, "oleclip: GetData called during OleFlushClipboard");
    check(obj.med_guest_heap == 1, "oleclip: H17G-7 MedGuard STGMEDIUM* is guest-heap");

    /* Unwind out of GetData during OleFlushClipboard */
    jmp_buf jb;
    obj.getdata_called = 0;
    obj.throw_on_getdata = 1;
    obj.jb = &jb;
    hr = fnOleSetClipboard(&obj);
    check(hr == S_OK, "oleclip: OleSetClipboard (unwind test)");
    int caught = 0;
    if (setjmp(jb) == 0) {
        fnOleFlushClipboard();
    } else {
        caught = 1;
    }
    check(caught == 1, "oleclip: longjmp unwind out of GetData caught");
    obj.throw_on_getdata = 0;
    /* Unwind out of EnumFormatEtc::Next during OleSetClipboard */
    obj.throw_on_next = 1;
    caught = 0;
    if (setjmp(jb) == 0) {
        fnOleSetClipboard(&obj);
    } else {
        caught = 1;
    }
    check(caught == 1, "oleclip: longjmp unwind out of EnumFormatEtc::Next caught");
    obj.throw_on_next = 0;
    hr = fnOleSetClipboard(NULL);
    check(hr == S_OK, "oleclip: OleSetClipboard(NULL) after unwinds");
}

/* =========================================================================
 * TEST 3: src/shell32_pidl.cpp (H17G-7 + SIB-H16CB2-15)
 * ========================================================================= */
typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    uint64_t val;
    uint64_t pad;
} T_PROPVAR;

struct PropStoreVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, DWORD *);
    HRESULT (WINAPI *GetAt)(void *, DWORD, T_PROPKEY *);
    HRESULT (WINAPI *GetValue)(void *, const T_PROPKEY *, T_PROPVAR *);
    HRESULT (WINAPI *SetValue)(void *, const T_PROPKEY *, const T_PROPVAR *);
    HRESULT (WINAPI *Commit)(void *);
};

typedef struct {
    const struct PropStoreVtbl *vtbl;
    LONG refs;
    int qi_iid_ok;
    int getval_called;
    int getval_pv_ok;
    int setval_called;
    int setval_pv_ok;
} FakePropStore;

static HRESULT WINAPI fps_qi(void *s, const GUID *riid, void **out)
{
    FakePropStore *p = (FakePropStore *)s;
    if (is_guest_addr(riid)) p->qi_iid_ok = 1;
    else p->qi_iid_ok = -1;
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IPropertyStore)) {
        InterlockedIncrement(&p->refs);
        *out = p;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fps_addref(void *s) { return (ULONG)InterlockedIncrement(&((FakePropStore *)s)->refs); }
static ULONG WINAPI fps_release(void *s) { return (ULONG)InterlockedDecrement(&((FakePropStore *)s)->refs); }
static HRESULT WINAPI fps_getcount(void *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT WINAPI fps_getat(void *s, DWORD i, T_PROPKEY *k)
{
    (void)s;
    if (i != 0) return E_INVALIDARG;
    memset(k, 0, sizeof(*k));
    k->pid = 42;
    return S_OK;
}
static HRESULT WINAPI fps_getval(void *s, const T_PROPKEY *k, T_PROPVAR *pv)
{
    FakePropStore *p = (FakePropStore *)s;
    (void)k;
    p->getval_called++;
    p->getval_pv_ok = is_guest_heap(pv) ? 1 : -1;
    pv->vt = 19; /* VT_UI4 */
    pv->val = 0x12345678u;
    return S_OK;
}
static HRESULT WINAPI fps_setval(void *s, const T_PROPKEY *k, const T_PROPVAR *pv)
{
    FakePropStore *p = (FakePropStore *)s;
    (void)k;
    p->setval_called++;
    p->setval_pv_ok = (is_guest_heap(pv) && pv->vt == 19 && (DWORD)pv->val == 0x12345678u) ? 1 : -1;
    return S_OK;
}
static HRESULT WINAPI fps_commit(void *s) { (void)s; return S_OK; }
static const struct PropStoreVtbl g_fps_vtbl = {
    fps_qi, fps_addref, fps_release, fps_getcount, fps_getat, fps_getval, fps_setval, fps_commit
};

struct ShellItem2Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BindToHandler)(void *, void *, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *GetParent)(void *, void **);
    HRESULT (WINAPI *GetDisplayName)(void *, DWORD, WCHAR **);
    HRESULT (WINAPI *GetAttributes)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *Compare)(void *, void *, DWORD, int *);
    HRESULT (WINAPI *GetPropertyStore)(void *, DWORD, const GUID *, void **);
};

typedef struct {
    const struct ShellItem2Vtbl *vtbl;
    LONG refs;
    FakePropStore *dst_ps;
    int qi_all_guest;
    int gps_iid_ok;
} FakeShellItem2;

static HRESULT WINAPI fsi_qi(void *s, const GUID *riid, void **out)
{
    FakeShellItem2 *it = (FakeShellItem2 *)s;
    if (!is_guest_addr(riid)) it->qi_all_guest = -1;
    else if (it->qi_all_guest == 0) it->qi_all_guest = 1;
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IShellItem) || guid_eq(riid, &kIID_IShellItem2)) {
        InterlockedIncrement(&it->refs);
        *out = it;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fsi_addref(void *s) { return (ULONG)InterlockedIncrement(&((FakeShellItem2 *)s)->refs); }
static ULONG WINAPI fsi_release(void *s) { return (ULONG)InterlockedDecrement(&((FakeShellItem2 *)s)->refs); }
static HRESULT WINAPI fsi_bth(void *s, void *b, const GUID *bh, const GUID *r, void **o) { (void)s; (void)b; (void)bh; (void)r; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fsi_parent(void *s, void **o) { (void)s; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fsi_dn(void *s, DWORD sig, WCHAR **o) { (void)s; (void)sig; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fsi_attr(void *s, DWORD m, DWORD *o) { (void)s; (void)m; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fsi_cmp(void *s, void *a, DWORD h, int *o) { (void)s; (void)a; (void)h; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI fsi_gps(void *s, DWORD flags, const GUID *riid, void **out)
{
    FakeShellItem2 *it = (FakeShellItem2 *)s;
    (void)flags;
    it->gps_iid_ok = is_guest_addr(riid) ? 1 : -1;
    if (!out) return E_POINTER;
    InterlockedIncrement(&it->dst_ps->refs);
    *out = it->dst_ps;
    return S_OK;
}
static const struct ShellItem2Vtbl g_fsi_vtbl = {
    fsi_qi, fsi_addref, fsi_release, fsi_bth, fsi_parent, fsi_dn, fsi_attr, fsi_cmp, fsi_gps
};

struct StreamVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
};

typedef struct {
    const struct StreamVtbl *vtbl;
    LONG refs;
    int write_called;
    int buf_guest_heap;
    ULONG total_bytes;
} FakeStream;

static HRESULT WINAPI fst_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IStream)) {
        InterlockedIncrement(&((FakeStream *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fst_addref(void *s) { return (ULONG)InterlockedIncrement(&((FakeStream *)s)->refs); }
static ULONG WINAPI fst_release(void *s) { return (ULONG)InterlockedDecrement(&((FakeStream *)s)->refs); }
static HRESULT WINAPI fst_read(void *s, void *pv, ULONG cb, ULONG *r) { (void)s; (void)pv; (void)cb; if (r) *r = 0; return S_FALSE; }
static HRESULT WINAPI fst_write(void *s, const void *pv, ULONG cb, ULONG *w)
{
    FakeStream *st = (FakeStream *)s;
    st->write_called++;
    st->total_bytes += cb;
    st->buf_guest_heap = (cb > 0 && is_guest_heap(pv)) ? 1 : -1;
    if (w) *w = cb;
    return S_OK;
}
static const struct StreamVtbl g_fst_vtbl = { fst_qi, fst_addref, fst_release, fst_read, fst_write };

static void test_shell32_pidl(void)
{
    typedef HRESULT (WINAPI *pSHCreateItemFromParsingName)(LPCWSTR, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_bth)(void *, void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_set_props)(void *, void *);
    typedef HRESULT (WINAPI *fn_apply_props)(void *, void *, void **);
    typedef HRESULT (WINAPI *fn_getdatahere)(void *, T_FORMATETC *, T_STGMEDIUM *);
    typedef ULONG   (WINAPI *fn_rel)(void *);

    HMODULE h_sh = LoadLibraryA("shell32.dll");
    pSHCreateItemFromParsingName fnCreate = h_sh ? (pSHCreateItemFromParsingName)GetProcAddress(h_sh, "SHCreateItemFromParsingName") : NULL;
    check(fnCreate != NULL, "shell32: SHCreateItemFromParsingName loaded");
    if (!fnCreate) return;

    void *si = NULL;
    HRESULT hr = fnCreate(L"C:\\", NULL, &kIID_IShellItem, &si);
    check(hr == S_OK && si != NULL, "shell32: SHCreateItemFromParsingName(C:\\)");
    if (!si) return;
    void **si_vt = *(void ***)si;

    /* 3a. ITransferSource::ApplyPropertiesToItem (H17G-7) */
    void *ts = NULL;
    hr = ((fn_bth)si_vt[3])(si, NULL, &kBHID_Transfer, &kIID_ITransferSource, &ts);
    check(hr == S_OK && ts != NULL, "shell32: BindToHandler(BHID_Transfer)");
    if (ts) {
        void **ts_vt = *(void ***)ts;
        FakePropStore src_ps, dst_ps;
        memset(&src_ps, 0, sizeof(src_ps)); src_ps.vtbl = &g_fps_vtbl; src_ps.refs = 1;
        memset(&dst_ps, 0, sizeof(dst_ps)); dst_ps.vtbl = &g_fps_vtbl; dst_ps.refs = 1;
        FakeShellItem2 item;
        memset(&item, 0, sizeof(item)); item.vtbl = &g_fsi_vtbl; item.refs = 1; item.dst_ps = &dst_ps;

        typedef HRESULT (WINAPI *fn_advise)(void *, void *, DWORD *);
        typedef HRESULT (WINAPI *fn_unadvise)(void *, DWORD);
        FakePropStore adv_sink;
        memset(&adv_sink, 0, sizeof(adv_sink)); adv_sink.vtbl = &g_fps_vtbl; adv_sink.refs = 1;
        DWORD adv_cookie = 0;
        hr = ((fn_advise)ts_vt[3])(ts, &adv_sink, &adv_cookie);
        check(hr == S_OK && adv_cookie != 0, "shell32: ITransferSource::Advise");
        check(adv_sink.qi_iid_ok == 1, "shell32: R1 ITransferSource::Advise IID is guest-addressable");
        if (adv_cookie) ((fn_unadvise)ts_vt[4])(ts, adv_cookie);

        hr = ((fn_set_props)ts_vt[5])(ts, &src_ps);
        check(hr == S_OK, "shell32: ITransferSource::SetProperties");
        void *out_item = NULL;
        hr = ((fn_apply_props)ts_vt[12])(ts, &item, &out_item);
        check(hr == S_OK && out_item == &item, "shell32: ApplyPropertiesToItem succeeded");
        if (out_item) fsi_release(out_item);
        check(src_ps.qi_iid_ok == 1, "shell32: H17G-7 src_ps QI IID is guest-addressable");
        check(item.qi_all_guest == 1, "shell32: H17G-7 item QI IIDs are guest-addressable");
        check(item.gps_iid_ok == 1, "shell32: H17G-7 GetPropertyStore IID is guest-addressable");
        check(src_ps.getval_called == 1 && src_ps.getval_pv_ok == 1, "shell32: H17G-7 GetValue PROPVARIANT* is guest-heap");
        check(dst_ps.setval_called == 1 && dst_ps.setval_pv_ok == 1, "shell32: H17G-7 SetValue PROPVARIANT* is guest-heap");
        ((fn_rel)ts_vt[2])(ts);
    }

    /* 3b. ShellDataObject::GetDataHere(TYMED_ISTREAM) (SIB-H16CB2-15) */
    void *dobj = NULL;
    hr = ((fn_bth)si_vt[3])(si, NULL, &kBHID_DataObject, &kIID_IDataObject, &dobj);
    check(hr == S_OK && dobj != NULL, "shell32: BindToHandler(BHID_DataObject)");
    if (dobj) {
        void **do_vt = *(void ***)dobj;
        FakeStream stm;
        memset(&stm, 0, sizeof(stm)); stm.vtbl = &g_fst_vtbl; stm.refs = 1;
        T_FORMATETC fmt = { CF_HDROP, NULL, 1, -1, 4 /* TYMED_ISTREAM */ };
        T_STGMEDIUM med = { 4 /* TYMED_ISTREAM */, (HANDLE)&stm, NULL };
        hr = ((fn_getdatahere)do_vt[4])(dobj, &fmt, &med);
        check(hr == S_OK, "shell32: ShellDataObject::GetDataHere(TYMED_ISTREAM)");
        check(stm.write_called == 1 && stm.buf_guest_heap == 1, "shell32: SIB-H16CB2-15 IStream::Write buffer is guest-heap");
        ((fn_rel)do_vt[2])(dobj);
    }

    ((fn_rel)si_vt[2])(si);
}

/* =========================================================================
 * TEST 4: src/msxml_http.cpp + src/http.cpp (SIB-H17AE-18)
 * ========================================================================= */
typedef uintptr_t T_SOCKET;
typedef struct { WORD sin_family; WORD sin_port; DWORD sin_addr; char sin_zero[8]; } T_SOCKADDR_IN;
typedef int      (WINAPI *pWSAStartup)(WORD, void *);
typedef T_SOCKET (WINAPI *psocket)(int, int, int);
typedef int      (WINAPI *pbind)(T_SOCKET, const void *, int);
typedef int      (WINAPI *plisten)(T_SOCKET, int);
typedef int      (WINAPI *pgetsockname)(T_SOCKET, void *, int *);
typedef T_SOCKET (WINAPI *paccept)(T_SOCKET, void *, int *);
typedef int      (WINAPI *precv)(T_SOCKET, char *, int, int);
typedef int      (WINAPI *psend)(T_SOCKET, const char *, int, int);
typedef int      (WINAPI *pclosesocket)(T_SOCKET);
typedef WORD     (WINAPI *pntohs)(WORD);

static psocket fn_socket; static pbind fn_bind; static plisten fn_listen;
static pgetsockname fn_getsockname; static paccept fn_accept;
static precv fn_recv; static psend fn_send; static pclosesocket fn_closesocket; static pntohs fn_ntohs;

struct HttpSrv {
    T_SOCKET lsock;
    WORD port;
    HANDLE ev_accepted;
    HANDLE ev_release_body;
    volatile LONG stop;
    int hold_body;
};

static DWORD WINAPI http_srv_proc(void *arg)
{
    struct HttpSrv *srv = (struct HttpSrv *)arg;
    while (!__atomic_load_n(&srv->stop, __ATOMIC_ACQUIRE)) {
        T_SOCKET c = fn_accept(srv->lsock, NULL, NULL);
        if (c == (T_SOCKET)-1) break;
        char req[512];
        fn_recv(c, req, sizeof(req), 0);
        if (srv->hold_body) {
            const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
            fn_send(c, hdr, (int)strlen(hdr), 0);
            SetEvent(srv->ev_accepted);
            WaitForSingleObject(srv->ev_release_body, 2000);
            fn_send(c, "DONE", 4, 0);
        } else {
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            fn_send(c, resp, (int)strlen(resp), 0);
        }
        fn_closesocket(c);
    }
    return 0;
}

typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    union {
        int16_t boolVal;
        int32_t lVal;
        void   *ptrVal;
        uint64_t raw[2];
    };
} T_VARIANT;

struct DispVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, DWORD, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, DWORD, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, DWORD, WORD, void *, T_VARIANT *, void *, UINT *);
};

typedef struct {
    const struct DispVtbl *vtbl;
    LONG refs;
    void *xhr;
    int throw_on_loaded;
    jmp_buf *jb;
} ReadyDisp;

static HRESULT WINAPI rd_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IDispatch)) {
        InterlockedIncrement(&((ReadyDisp *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rd_addref(void *s) { return (ULONG)InterlockedIncrement(&((ReadyDisp *)s)->refs); }
static ULONG WINAPI rd_release(void *s) { return (ULONG)InterlockedDecrement(&((ReadyDisp *)s)->refs); }
static HRESULT WINAPI rd_gtic(void *s, UINT *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI rd_gti(void *s, UINT i, DWORD l, void **o) { (void)s; (void)i; (void)l; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI rd_gids(void *s, const GUID *r, WCHAR **n, UINT c, DWORD l, LONG *id) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI rd_invoke(void *s, LONG id, const GUID *r, DWORD l, WORD f, void *dp, T_VARIANT *vr, void *ei, UINT *ae)
{
    ReadyDisp *d = (ReadyDisp *)s;
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)vr; (void)ei; (void)ae;
    if (d->throw_on_loaded && d->xhr && d->jb) {
        typedef HRESULT (WINAPI *fn_get_rs)(void *, LONG *);
        void **vt = *(void ***)d->xhr;
        LONG st = 0;
        if (((fn_get_rs)vt[19])(d->xhr, &st) == S_OK && st == 2 /* LOADED */) {
            d->throw_on_loaded = 0;
            longjmp(*d->jb, 1);
        }
    }
    return S_OK;
}
static const struct DispVtbl g_rd_vtbl = { rd_qi, rd_addref, rd_release, rd_gtic, rd_gti, rd_gids, rd_invoke };

struct XhrTermArg {
    WCHAR url[128];
};

static DWORD WINAPI xhr_term_worker(void *arg)
{
    struct XhrTermArg *a = (struct XhrTermArg *)arg;
    typedef HRESULT (WINAPI *fn_open)(void *, void *, void *, T_VARIANT, T_VARIANT, T_VARIANT);
    typedef HRESULT (WINAPI *fn_send)(void *, T_VARIANT);
    fnOleInitialize(NULL);
    void *xhr = NULL;
    if (fnCoCreateInstance(&kCLSID_XMLHTTP60, NULL, 1, &kIID_IXMLHTTPRequest, &xhr) == S_OK && xhr) {
        void **vt = *(void ***)xhr;
        void *bm = fnSysAllocString(L"GET");
        void *bu = fnSysAllocString(a->url);
        T_VARIANT vfalse, vempty;
        memset(&vfalse, 0, sizeof(vfalse)); vfalse.vt = 11 /* VT_BOOL */; vfalse.boolVal = 0;
        memset(&vempty, 0, sizeof(vempty)); vempty.vt = 0;
        if (((fn_open)vt[7])(xhr, bm, bu, vfalse, vempty, vempty) == S_OK) {
            ((fn_send)vt[11])(xhr, vempty);
        }
        fnSysFreeString(bm);
        fnSysFreeString(bu);
    }
    return 0;
}

static void test_msxml_http(void)
{
    HMODULE h_ws = LoadLibraryA("ws2_32.dll");
    if (!h_ws) { check(0, "ws2_32 load"); return; }
    pWSAStartup fn_wsa = (pWSAStartup)GetProcAddress(h_ws, "WSAStartup");
    fn_socket      = (psocket)GetProcAddress(h_ws, "socket");
    fn_bind        = (pbind)GetProcAddress(h_ws, "bind");
    fn_listen      = (plisten)GetProcAddress(h_ws, "listen");
    fn_getsockname = (pgetsockname)GetProcAddress(h_ws, "getsockname");
    fn_accept      = (paccept)GetProcAddress(h_ws, "accept");
    fn_recv        = (precv)GetProcAddress(h_ws, "recv");
    fn_send        = (psend)GetProcAddress(h_ws, "send");
    fn_closesocket = (pclosesocket)GetProcAddress(h_ws, "closesocket");
    fn_ntohs       = (pntohs)GetProcAddress(h_ws, "ntohs");
    char wsadata[512];
    fn_wsa(0x0202, wsadata);

    T_SOCKET ls = fn_socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6);
    check(ls != (T_SOCKET)-1, "msxml_http: loopback socket");
    if (ls == (T_SOCKET)-1) return;
    T_SOCKADDR_IN sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_addr = 0x0100007Fu; /* 127.0.0.1 */
    sa.sin_port = 0;
    check(fn_bind(ls, &sa, sizeof(sa)) == 0 && fn_listen(ls, 8) == 0, "msxml_http: bind/listen");
    int slen = sizeof(sa);
    fn_getsockname(ls, &sa, &slen);
    WORD port = fn_ntohs(sa.sin_port);

    struct HttpSrv srv;
    memset(&srv, 0, sizeof(srv));
    srv.lsock = ls;
    srv.port = port;
    srv.ev_accepted = CreateEventA(NULL, TRUE, FALSE, NULL);
    srv.ev_release_body = CreateEventA(NULL, TRUE, FALSE, NULL);
    srv.hold_body = 0;
    HANDLE sth = CreateThread(NULL, 0, http_srv_proc, &srv, 0, NULL);

    typedef HRESULT (WINAPI *fn_open)(void *, void *, void *, T_VARIANT, T_VARIANT, T_VARIANT);
    typedef HRESULT (WINAPI *fn_send)(void *, T_VARIANT);
    typedef HRESULT (WINAPI *fn_put_rs)(void *, void *);
    typedef HRESULT (WINAPI *fn_get_status)(void *, LONG *);
    typedef ULONG   (WINAPI *fn_rel)(void *);

    void *xhr = NULL;
    HRESULT hr = fnCoCreateInstance(&kCLSID_XMLHTTP60, NULL, 1, &kIID_IXMLHTTPRequest, &xhr);
    check(hr == S_OK && xhr != NULL, "msxml_http: CoCreateInstance XMLHTTP60");
    if (xhr) {
        void **vt = *(void ***)xhr;
        WCHAR wurl[128];
        wsprintfW(wurl, L"http://127.0.0.1:%u/ae18", (unsigned)port);
        void *bm = fnSysAllocString(L"GET");
        void *bu = fnSysAllocString(wurl);
        T_VARIANT vfalse, vempty;
        memset(&vfalse, 0, sizeof(vfalse)); vfalse.vt = 11; vfalse.boolVal = 0;
        memset(&vempty, 0, sizeof(vempty)); vempty.vt = 0;

        /* 4a. Unwind out of synchronous send() via onreadystatechange */
        jmp_buf jb;
        ReadyDisp disp;
        memset(&disp, 0, sizeof(disp));
        disp.vtbl = &g_rd_vtbl;
        disp.refs = 1;
        disp.xhr = xhr;
        disp.throw_on_loaded = 1;
        disp.jb = &jb;
        ((fn_put_rs)vt[20])(xhr, &disp);

        hr = ((fn_open)vt[7])(xhr, bm, bu, vfalse, vempty, vempty);
        check(hr == S_OK, "msxml_http: open sync");
        int caught = 0;
        if (setjmp(jb) == 0) {
            ((fn_send)vt[11])(xhr, vempty);
        } else {
            caught = 1;
        }
        check(caught == 1, "msxml_http: SIB-H17AE-18 longjmp unwind out of sync send caught");
        check(can_suspend_self(), "msxml_http: SIB-H17AE-18 thread still suspendable after send_undo");

        /* Follow-up request on same XHR must work cleanly */
        ((fn_put_rs)vt[20])(xhr, NULL);
        hr = ((fn_open)vt[7])(xhr, bm, bu, vfalse, vempty, vempty);
        check(hr == S_OK, "msxml_http: open after unwind");
        hr = ((fn_send)vt[11])(xhr, vempty);
        LONG st = 0;
        ((fn_get_status)vt[13])(xhr, &st);
        check(hr == S_OK && st == 200, "msxml_http: subsequent sync send returned 200");

        /* 4b. TerminateThread during blocked sync send -> exercises tt_http_cancel_plain */
        srv.hold_body = 1;
        ResetEvent(srv.ev_accepted);
        ResetEvent(srv.ev_release_body);
        struct XhrTermArg targ;
        lstrcpyW(targ.url, wurl);
        HANDLE wth = CreateThread(NULL, 0, xhr_term_worker, &targ, 0, NULL);
        DWORD wr = WaitForSingleObject(srv.ev_accepted, 2000);
        check(wr == WAIT_OBJECT_0, "msxml_http: terminate-worker reached server");
        TerminateThread(wth, 0);
        WaitForSingleObject(wth, 2000);
        CloseHandle(wth);
        SetEvent(srv.ev_release_body);

        /* Verify host_slots/http still healthy after tt_http_cancel_plain */
        srv.hold_body = 0;
        hr = ((fn_open)vt[7])(xhr, bm, bu, vfalse, vempty, vempty);
        hr = (hr == S_OK) ? ((fn_send)vt[11])(xhr, vempty) : hr;
        st = 0;
        if (hr == S_OK) ((fn_get_status)vt[13])(xhr, &st);
        check(hr == S_OK && st == 200, "msxml_http: SIB-H17AE-18 HTTP healthy after TerminateThread cancel_plain");

        fnSysFreeString(bm);
        fnSysFreeString(bu);
        ((fn_rel)vt[2])(xhr);
    }

    __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
    fn_closesocket(ls);
    SetEvent(srv.ev_release_body);
    WaitForSingleObject(sth, 2000);
    CloseHandle(sth);
    CloseHandle(srv.ev_accepted);
    CloseHandle(srv.ev_release_body);
}

/* =========================================================================
 * TEST 5: src/p2_web_mshtml_classes.cpp (SIB-H17AE-17: MonProtSink::ReportData)
 * ========================================================================= */
struct ProtoExVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Start)(void *, LPCWSTR, void *, void *, DWORD, HANDLE);
    HRESULT (WINAPI *Continue)(void *, void *);
    HRESULT (WINAPI *Abort)(void *, HRESULT, DWORD);
    HRESULT (WINAPI *Terminate)(void *, DWORD);
    HRESULT (WINAPI *Suspend)(void *);
    HRESULT (WINAPI *Resume)(void *);
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, int64_t, DWORD, uint64_t *);
    HRESULT (WINAPI *LockRequest)(void *, DWORD);
    HRESULT (WINAPI *UnlockRequest)(void *);
    HRESULT (WINAPI *StartEx)(void *, void *, void *, void *, DWORD, HANDLE);
};

typedef struct {
    const struct ProtoExVtbl *vtbl;
    LONG refs;
    int start_called;
    int read_unwound;
    int release_saw_unwind;
    jmp_buf jb;
} Ae17Proto;

static Ae17Proto g_ae17_proto;

static HRESULT WINAPI ap_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IInternetProtocol) || guid_eq(riid, &kIID_IInternetProtocolEx)) {
        InterlockedIncrement(&((Ae17Proto *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ap_addref(void *s) { return (ULONG)InterlockedIncrement(&((Ae17Proto *)s)->refs); }
static ULONG WINAPI ap_release(void *s) { return (ULONG)InterlockedDecrement(&((Ae17Proto *)s)->refs); }
static HRESULT WINAPI ap_start(void *s, LPCWSTR u, void *sk, void *bi, DWORD f, HANDLE r) { (void)s; (void)u; (void)sk; (void)bi; (void)f; (void)r; return S_OK; }
static HRESULT WINAPI ap_cont(void *s, void *pd) { (void)s; (void)pd; return S_OK; }
static HRESULT WINAPI ap_abort(void *s, HRESULT hr, DWORD o) { (void)s; (void)hr; (void)o; return S_OK; }
static HRESULT WINAPI ap_term(void *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT WINAPI ap_susp(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ap_res(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ap_read(void *s, void *pv, ULONG cb, ULONG *r)
{
    Ae17Proto *p = (Ae17Proto *)s;
    (void)pv; (void)cb; (void)r;
    if (!p->read_unwound) {
        p->read_unwound = 1;
        longjmp(p->jb, 1);
    }
    if (r) *r = 0;
    return S_FALSE;
}
static HRESULT WINAPI ap_seek(void *s, int64_t m, DWORD o, uint64_t *n) { (void)s; (void)m; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ap_lock(void *s, DWORD o) { (void)s; (void)o; return S_OK; }
static HRESULT WINAPI ap_unlock(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ap_startex(void *s, void *uri, void *sink, void *bi, DWORD f, HANDLE r)
{
    Ae17Proto *p = (Ae17Proto *)s;
    typedef HRESULT (WINAPI *fn_repdata)(void *, DWORD, ULONG, ULONG);
    (void)uri; (void)bi; (void)f; (void)r;
    p->start_called = 1;
    if (sink) {
        void **svt = *(void ***)sink;
        if (setjmp(p->jb) == 0) {
            ((fn_repdata)svt[5])(sink, 0, 0, 0);
        }
    }
    return S_OK;
}
static const struct ProtoExVtbl g_ap_vtbl = {
    ap_qi, ap_addref, ap_release, ap_start, ap_cont, ap_abort, ap_term, ap_susp, ap_res, ap_read, ap_seek, ap_lock, ap_unlock, ap_startex
};

struct CfVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(void *, BOOL);
};
typedef struct { const struct CfVtbl *vtbl; } Ae17Cf;
static HRESULT WINAPI cf_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_IClassFactory)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(void *s) { (void)s; return 2; }
static ULONG WINAPI cf_release(void *s) { (void)s; return 1; }
static HRESULT WINAPI cf_create(void *s, void *outer, const GUID *riid, void **out)
{
    (void)s; (void)outer;
    return ap_qi(&g_ae17_proto, riid, out);
}
static HRESULT WINAPI cf_lock(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const struct CfVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };

static void test_mshtml_monprotsink(void)
{
    typedef HRESULT (WINAPI *pCoInternetGetSession)(DWORD, void **, DWORD);
    typedef HRESULT (WINAPI *pCreateURLMoniker)(void *, LPCWSTR, void **);
    typedef HRESULT (WINAPI *fn_reg_ns)(void *, void *, const GUID *, LPCWSTR, ULONG, const LPCWSTR *, DWORD);
    typedef HRESULT (WINAPI *fn_unreg_ns)(void *, void *, LPCWSTR);
    typedef HRESULT (WINAPI *fn_pm_load)(void *, BOOL, void *, void *, DWORD);
    typedef ULONG   (WINAPI *fn_rel)(void *);

    HMODULE h_um = LoadLibraryA("urlmon.dll");
    pCoInternetGetSession fnGetSess = h_um ? (pCoInternetGetSession)GetProcAddress(h_um, "CoInternetGetSession") : NULL;
    pCreateURLMoniker fnCreateMon = h_um ? (pCreateURLMoniker)GetProcAddress(h_um, "CreateURLMoniker") : NULL;
    check(fnGetSess && fnCreateMon, "mshtml: urlmon exports loaded");
    if (!fnGetSess || !fnCreateMon) return;

    void *sess = NULL;
    HRESULT hr = fnGetSess(0, &sess, 0);
    check(hr == S_OK && sess != NULL, "mshtml: CoInternetGetSession");
    if (!sess) return;
    void **svt = *(void ***)sess;

    memset(&g_ae17_proto, 0, sizeof(g_ae17_proto));
    g_ae17_proto.vtbl = &g_ap_vtbl;
    g_ae17_proto.refs = 1;
    Ae17Cf cf = { &g_cf_vtbl };

    hr = ((fn_reg_ns)svt[3])(sess, &cf, &kCLSID_TestAe17Proto, L"http", 0, NULL, 0);
    check(hr == S_OK, "mshtml: RegisterNameSpace(http)");

    void *pmk = NULL, *bctx = NULL, *pm = NULL;
    fnCreateMon(NULL, L"http://testae17.invalid/doc", &pmk);
    fnCreateBindCtx(0, &bctx);
    hr = fnCoCreateInstance(&kCLSID_HTMLDocument, NULL, 1, &kIID_IPersistMoniker, &pm);
    check(hr == S_OK && pm != NULL && pmk != NULL && bctx != NULL, "mshtml: HTMLDocument IPersistMoniker");
    if (pm && pmk && bctx) {
        void **pm_vt = *(void ***)pm;
        ((fn_pm_load)pm_vt[5])(pm, FALSE, pmk, bctx, 0);
        check(g_ae17_proto.start_called == 1 && g_ae17_proto.read_unwound == 1,
              "mshtml: SIB-H17AE-17 MonProtSink::ReportData unwind exercised");
        check(can_suspend_self(), "mshtml: SIB-H17AE-17 thread suspendable after MonProtSink unwind");
    }
    if (pm)   ((fn_rel)(*(void ***)pm)[2])(pm);
    if (bctx) ((fn_rel)(*(void ***)bctx)[2])(bctx);
    if (pmk)  ((fn_rel)(*(void ***)pmk)[2])(pmk);
    ((fn_unreg_ns)svt[4])(sess, &cf, L"http");
    ((fn_rel)svt[2])(sess);
}

/* =========================================================================
 * TEST 6: SIB-H17AE-20 (mpr.cpp, ntdll_trace_ext.cpp, wldap32.cpp)
 * ========================================================================= */
static jmp_buf g_mpr_jb;
static HANDLE g_mpr_ev_in;
static volatile LONG g_mpr_seen;

static BOOL WINAPI mpr_cb_unwind(void *pce, DWORD param)
{
    (void)pce; (void)param;
    longjmp(g_mpr_jb, 1);
    return TRUE;
}
static BOOL WINAPI mpr_cb_wait(void *pce, DWORD param)
{
    (void)pce; (void)param;
    SetEvent(g_mpr_ev_in);
    Sleep(5000);
    return TRUE;
}
static BOOL WINAPI mpr_cb_ok(void *pce, DWORD param)
{
    (void)pce; (void)param;
    InterlockedIncrement(&g_mpr_seen);
    return TRUE;
}

typedef DWORD (WINAPI *pWNetCachePassword)(LPSTR, WORD, LPSTR, WORD, BYTE, WORD);
typedef UINT  (WINAPI *pWNetEnumCachedPasswords)(LPSTR, WORD, BYTE, BOOL (WINAPI *)(void *, DWORD), DWORD);

static pWNetEnumCachedPasswords fn_wnet_enum;

static DWORD WINAPI mpr_term_worker(void *arg)
{
    (void)arg;
    fn_wnet_enum(NULL, 0, 0xFF, mpr_cb_wait, 0);
    return 0;
}

static void test_mpr_ae20(void)
{
    HMODULE h = LoadLibraryA("mpr.dll");
    pWNetCachePassword fn_cache = h ? (pWNetCachePassword)GetProcAddress(h, "WNetCachePassword") : NULL;
    fn_wnet_enum = h ? (pWNetEnumCachedPasswords)GetProcAddress(h, "WNetEnumCachedPasswords") : NULL;
    check(fn_cache && fn_wnet_enum, "mpr: exports loaded");
    if (!fn_cache || !fn_wnet_enum) return;

    char res[] = "h17res";
    char pw[]  = "h17pw";
    check(fn_cache(res, 6, pw, 5, 1, 0) == 0, "mpr: WNetCachePassword");

    int caught = 0;
    if (setjmp(g_mpr_jb) == 0) {
        fn_wnet_enum(NULL, 0, 0xFF, mpr_cb_unwind, 0);
    } else {
        caught = 1;
    }
    check(caught == 1, "mpr: SIB-H17AE-20 longjmp unwind out of WNetEnumCachedPasswords");
    check(can_suspend_self(), "mpr: thread suspendable after WNetEnumCachedPasswords unwind");

    g_mpr_ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wth = CreateThread(NULL, 0, mpr_term_worker, NULL, 0, NULL);
    check(WaitForSingleObject(g_mpr_ev_in, 2000) == WAIT_OBJECT_0, "mpr: worker entered callback");
    TerminateThread(wth, 0);
    WaitForSingleObject(wth, 2000);
    CloseHandle(wth);
    CloseHandle(g_mpr_ev_in);

    g_mpr_seen = 0;
    check(fn_wnet_enum(NULL, 0, 0xFF, mpr_cb_ok, 0) == 0 && g_mpr_seen >= 1,
          "mpr: SIB-H17AE-20 WNetEnumCachedPasswords healthy after TerminateThread");
}

/* ntdll_trace_ext.cpp */
typedef ULONG   (WINAPI *pTraceHashFn)(ULONG, void **);
typedef void   *(WINAPI *pRtlTraceDatabaseCreate)(ULONG, SIZE_T, ULONG, ULONG, pTraceHashFn);
typedef BOOLEAN (WINAPI *pRtlTraceDatabaseDestroy)(void *);
typedef BOOLEAN (WINAPI *pRtlTraceDatabaseAdd)(void *, ULONG, void **, void **);

static pRtlTraceDatabaseDestroy fn_tdb_destroy;
static pRtlTraceDatabaseAdd     fn_tdb_add;
static jmp_buf g_tdb_jb;
static void *g_tdb_cur;
static HANDLE g_tdb_ev_in;

static ULONG WINAPI tdb_hash_unwind(ULONG count, void **trace)
{
    (void)count; (void)trace;
    if (g_tdb_cur) {
        void *d = g_tdb_cur;
        g_tdb_cur = NULL;
        fn_tdb_destroy(d);
    }
    longjmp(g_tdb_jb, 1);
    return 1;
}
static ULONG WINAPI tdb_hash_wait(ULONG count, void **trace)
{
    (void)count; (void)trace;
    SetEvent(g_tdb_ev_in);
    Sleep(5000);
    return 1;
}
static DWORD WINAPI tdb_term_worker(void *arg)
{
    void *frames[2] = { (void *)0x1000, (void *)0x2000 };
    fn_tdb_add(arg, 2, frames, NULL);
    return 0;
}

static void test_ntdll_trace_ae20(void)
{
    HMODULE h = GetModuleHandleA("ntdll.dll");
    pRtlTraceDatabaseCreate fn_create = (pRtlTraceDatabaseCreate)GetProcAddress(h, "RtlTraceDatabaseCreate");
    fn_tdb_destroy = (pRtlTraceDatabaseDestroy)GetProcAddress(h, "RtlTraceDatabaseDestroy");
    fn_tdb_add     = (pRtlTraceDatabaseAdd)GetProcAddress(h, "RtlTraceDatabaseAdd");
    check(fn_create && fn_tdb_destroy && fn_tdb_add, "ntdll_trace: exports loaded");
    if (!fn_create || !fn_tdb_destroy || !fn_tdb_add) return;

    /* Unwind on last ref (Destroy inside hash callback + longjmp) */
    void *db = fn_create(16, 0, 0, 0, tdb_hash_unwind);
    check(db != NULL, "ntdll_trace: RtlTraceDatabaseCreate (unwind)");
    g_tdb_cur = db;
    void *frames[2] = { (void *)0x1111, (void *)0x2222 };
    int caught = 0;
    if (setjmp(g_tdb_jb) == 0) {
        fn_tdb_add(db, 2, frames, NULL);
    } else {
        caught = 1;
    }
    check(caught == 1, "ntdll_trace: SIB-H17AE-20 last-ref destroy + longjmp unwind");
    check(can_suspend_self(), "ntdll_trace: thread suspendable after db_guard unwind");

    /* TerminateThread on last ref */
    void *db2 = fn_create(16, 0, 0, 0, tdb_hash_wait);
    check(db2 != NULL, "ntdll_trace: RtlTraceDatabaseCreate (terminate)");
    g_tdb_ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wth = CreateThread(NULL, 0, tdb_term_worker, db2, 0, NULL);
    check(WaitForSingleObject(g_tdb_ev_in, 2000) == WAIT_OBJECT_0, "ntdll_trace: worker in hash_fn");
    check(fn_tdb_destroy(db2) != 0, "ntdll_trace: Destroy while worker in hash_fn");
    TerminateThread(wth, 0);
    WaitForSingleObject(wth, 2000);
    CloseHandle(wth);
    CloseHandle(g_tdb_ev_in);

    /* Sanity check heap still healthy */
    void *db3 = fn_create(16, 0, 0, 0, NULL);
    check(db3 != NULL && fn_tdb_add(db3, 2, frames, NULL) != 0 && fn_tdb_destroy(db3) != 0,
          "ntdll_trace: SIB-H17AE-20 TraceDatabase healthy after TerminateThread");
}

/* wldap32.cpp */
typedef void  *(__cdecl *p_ldap_initW)(const WCHAR *, ULONG);
typedef ULONG  (__cdecl *p_ldap_unbind)(void *);
typedef ULONG  (__cdecl *p_ldap_set_optionW)(void *, int, const void *);
typedef ULONG  (__cdecl *p_ldap_connect)(void *, void *);
typedef ULONG  (__cdecl *p_ldap_start_tls_sW)(void *, ULONG *, void **, void *, void *);

struct LdapSrv {
    T_SOCKET lsock;
    HANDLE ev_got_starttls;
    volatile LONG stop;
};

static DWORD WINAPI ldap_srv_proc(void *arg)
{
    struct LdapSrv *srv = (struct LdapSrv *)arg;
    while (!__atomic_load_n(&srv->stop, __ATOMIC_ACQUIRE)) {
        T_SOCKET c = fn_accept(srv->lsock, NULL, NULL);
        if (c == (T_SOCKET)-1) break;
        char buf[256];
        int n = fn_recv(c, buf, sizeof(buf), 0);
        if (n > 0) {
            /* Minimal LDAPv3 ExtendedResponse (msgid=1, resultCode=0 success) */
            static const unsigned char resp[] = { 0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00 };
            fn_send(c, (const char *)resp, (int)sizeof(resp), 0);
            SetEvent(srv->ev_got_starttls);
            /* Hold open briefly while client stalls in TLS handshake */
            Sleep(1500);
        }
        fn_closesocket(c);
    }
    return 0;
}

static p_ldap_start_tls_sW fn_ldap_start_tls;
static DWORD WINAPI ldap_term_worker(void *arg)
{
    ULONG srv_rc = 0;
    void *msg = NULL;
    fn_ldap_start_tls(arg, &srv_rc, &msg, NULL, NULL);
    return 0;
}

static void test_wldap32_ae20(void)
{
    HMODULE h = LoadLibraryA("wldap32.dll");
    p_ldap_initW fn_init       = h ? (p_ldap_initW)GetProcAddress(h, "ldap_initW") : NULL;
    p_ldap_unbind fn_unbind    = h ? (p_ldap_unbind)GetProcAddress(h, "ldap_unbind") : NULL;
    p_ldap_set_optionW fn_opt  = h ? (p_ldap_set_optionW)GetProcAddress(h, "ldap_set_optionW") : NULL;
    p_ldap_connect fn_conn     = h ? (p_ldap_connect)GetProcAddress(h, "ldap_connect") : NULL;
    fn_ldap_start_tls          = h ? (p_ldap_start_tls_sW)GetProcAddress(h, "ldap_start_tls_sW") : NULL;
    check(fn_init && fn_unbind && fn_opt && fn_conn && fn_ldap_start_tls, "wldap32: exports loaded");
    if (!fn_init || !fn_unbind || !fn_opt || !fn_conn || !fn_ldap_start_tls) return;

    T_SOCKET ls = fn_socket(2, 1, 6);
    if (ls == (T_SOCKET)-1) { check(0, "wldap32: socket"); return; }
    T_SOCKADDR_IN sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_addr = 0x0100007Fu;
    fn_bind(ls, &sa, sizeof(sa));
    fn_listen(ls, 4);
    int slen = sizeof(sa);
    fn_getsockname(ls, &sa, &slen);
    WORD port = fn_ntohs(sa.sin_port);

    struct LdapSrv srv;
    memset(&srv, 0, sizeof(srv));
    srv.lsock = ls;
    srv.ev_got_starttls = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE sth = CreateThread(NULL, 0, ldap_srv_proc, &srv, 0, NULL);

    void *ld = fn_init(L"127.0.0.1", port);
    check(ld != NULL, "wldap32: ldap_initW");
    if (ld) {
        ULONG v3 = 3;
        fn_opt(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &v3);
        check(fn_conn(ld, NULL) == 0, "wldap32: ldap_connect");

        /* Worker enters do_start_tls (holds UnwindSessionRef + msg_undo), then main unbinds & terminates worker */
        HANDLE wth = CreateThread(NULL, 0, ldap_term_worker, ld, 0, NULL);
        check(WaitForSingleObject(srv.ev_got_starttls, 2000) == WAIT_OBJECT_0, "wldap32: StartTLS handshake entered");
        Sleep(30);
        fn_unbind(ld);
        TerminateThread(wth, 0);
        WaitForSingleObject(wth, 2000);
        CloseHandle(wth);
    }

    __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
    fn_closesocket(ls);
    WaitForSingleObject(sth, 2000);
    CloseHandle(sth);
    CloseHandle(srv.ev_got_starttls);

    /* Verify wldap32 allocator/session table healthy after TerminateThread */
    void *ld2 = fn_init(L"127.0.0.1", 389);
    check(ld2 != NULL && fn_unbind(ld2) == 0, "wldap32: SIB-H17AE-20 healthy after TerminateThread");
}

int main(void)
{
    HMODULE h_ole = LoadLibraryA("ole32.dll");
    HMODULE h_oa  = LoadLibraryA("oleaut32.dll");
    fnOleInitialize     = h_ole ? (pOleInitialize)GetProcAddress(h_ole, "OleInitialize") : NULL;
    fnOleUninitialize   = h_ole ? (pOleUninitialize)GetProcAddress(h_ole, "OleUninitialize") : NULL;
    fnCoCreateInstance  = h_ole ? (pCoCreateInstance)GetProcAddress(h_ole, "CoCreateInstance") : NULL;
    fnOleSetClipboard   = h_ole ? (pOleSetClipboard)GetProcAddress(h_ole, "OleSetClipboard") : NULL;
    fnOleFlushClipboard = h_ole ? (pOleFlushClipboard)GetProcAddress(h_ole, "OleFlushClipboard") : NULL;
    fnCreateBindCtx     = h_ole ? (pCreateBindCtx)GetProcAddress(h_ole, "CreateBindCtx") : NULL;
    fnSysAllocString    = h_oa  ? (pSysAllocString)GetProcAddress(h_oa, "SysAllocString") : NULL;
    fnSysFreeString     = h_oa  ? (pSysFreeString)GetProcAddress(h_oa, "SysFreeString") : NULL;

    check(fnOleInitialize && fnCoCreateInstance && fnOleSetClipboard && fnOleFlushClipboard, "ole32 loaded");
    if (fnOleInitialize) fnOleInitialize(NULL);

    test_audio();
    test_oleclip();
    test_shell32_pidl();
    test_msxml_http();
    test_mshtml_monprotsink();
    test_mpr_ae20();
    test_ntdll_trace_ae20();
    test_wldap32_ae20();

    if (fnOleUninitialize) fnOleUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H17_AEMED_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H17_AEMED_1440 OK\n");
    return 0;
}
