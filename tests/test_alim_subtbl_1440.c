/*
 * Regression tests for SIB-ALIM-16 (xaudio2_voice), SIB-ALIM-19 (gamingtcui,
 * kbdlayout, ntdll_proc_rtl, ntdll_propset, p2_security_ext, profile,
 * shlwapi_ext, wpcap, propsheet), and SIB-ALIM-20 (wmiutils).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. xaudio2_voice (SIB-ALIM-16) */

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IXAPO = { 0xA410B984, 0x9839, 0x4819, { 0xA0,0xBE,0x28,0x56,0xAE,0x6B,0x3A,0xDB } };
static const GUID kIID_IXAPOParameters = { 0x26D95C66, 0x80F2, 0x499A, { 0xAD,0x54,0x5A,0xE7,0xF0,0x1C,0x6D,0x98 } };

typedef struct {
    GUID clsid;
    WCHAR FriendlyName[256];
    WCHAR CopyrightInfo[256];
    UINT32 MajorVersion, MinorVersion, Flags;
    UINT32 MinInputBufferCount, MaxInputBufferCount;
    UINT32 MinOutputBufferCount, MaxOutputBufferCount;
} MY_XAPO_REG_PROPS;

typedef struct { const WAVEFORMATEX *pFormat; UINT32 MaxFrameCount; } MY_XAPO_LOCK_PARAMS;
typedef struct { void *pBuffer; int BufferFlags; UINT32 ValidFrameCount; } MY_XAPO_PROC_PARAMS;

typedef struct MockXapo MockXapo;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetRegistrationProperties)(void *, MY_XAPO_REG_PROPS **);
    HRESULT (WINAPI *IsInputFormatSupported)(void *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *IsOutputFormatSupported)(void *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *Initialize)(void *, const void *, UINT32);
    void    (WINAPI *Reset)(void *);
    HRESULT (WINAPI *LockForProcess)(void *, UINT32, const MY_XAPO_LOCK_PARAMS *, UINT32, const MY_XAPO_LOCK_PARAMS *);
    void    (WINAPI *UnlockForProcess)(void *);
    void    (WINAPI *Process)(void *, UINT32, const MY_XAPO_PROC_PARAMS *, UINT32, MY_XAPO_PROC_PARAMS *, BOOL);
    UINT32  (WINAPI *CalcInputFrames)(void *, UINT32);
    UINT32  (WINAPI *CalcOutputFrames)(void *, UINT32);
} MockXapoVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *SetParameters)(void *, const void *, UINT32);
    void    (WINAPI *GetParameters)(void *, void *, UINT32);
} MockXapoParamsVtbl;

struct MockXapo {
    const MockXapoVtbl *xapo_vtbl;
    const MockXapoParamsVtbl *params_vtbl;
    LONG refs;
    UINT32 last_param_size;
    BYTE first_byte;
    BYTE last_byte;
};

static MockXapo *mock_from_params(void *p)
{
    return (MockXapo *)((BYTE *)p - offsetof(MockXapo, params_vtbl));
}

static HRESULT WINAPI mx_qi(void *self, REFIID riid, void **ppv)
{
    MockXapo *m = (MockXapo *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IXAPO)) {
        InterlockedIncrement(&m->refs);
        *ppv = &m->xapo_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IXAPOParameters)) {
        InterlockedIncrement(&m->refs);
        *ppv = &m->params_vtbl;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mx_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockXapo *)self)->refs); }
static ULONG WINAPI mx_release(void *self) { return (ULONG)InterlockedDecrement(&((MockXapo *)self)->refs); }
static HRESULT WINAPI mx_get_reg(void *self, MY_XAPO_REG_PROPS **pp)
{
    (void)self;
    MY_XAPO_REG_PROPS *r = (MY_XAPO_REG_PROPS *)CoTaskMemAlloc(sizeof(*r));
    if (!r) return E_OUTOFMEMORY;
    memset(r, 0, sizeof(*r));
    r->Flags = 0x10; /* XAPO_FLAG_INPLACE_SUPPORTED */
    r->MinInputBufferCount = r->MaxInputBufferCount = 1;
    r->MinOutputBufferCount = r->MaxOutputBufferCount = 1;
    *pp = r;
    return S_OK;
}
static HRESULT WINAPI mx_fmt_ok(void *s, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **o)
{ (void)s; (void)a; (void)b; if (o) *o = NULL; return S_OK; }
static HRESULT WINAPI mx_init(void *s, const void *d, UINT32 sz) { (void)s; (void)d; (void)sz; return S_OK; }
static void WINAPI mx_reset(void *s) { (void)s; }
static HRESULT WINAPI mx_lock(void *s, UINT32 a, const MY_XAPO_LOCK_PARAMS *b, UINT32 c, const MY_XAPO_LOCK_PARAMS *d)
{ (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static void WINAPI mx_unlock(void *s) { (void)s; }
static void WINAPI mx_proc(void *s, UINT32 a, const MY_XAPO_PROC_PARAMS *b, UINT32 c, MY_XAPO_PROC_PARAMS *d, BOOL e)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; }
static UINT32 WINAPI mx_frames(void *s, UINT32 f) { (void)s; return f; }

static HRESULT WINAPI mxp_qi(void *self, REFIID riid, void **ppv) { return mx_qi(mock_from_params(self), riid, ppv); }
static ULONG WINAPI mxp_addref(void *self) { return mx_addref(mock_from_params(self)); }
static ULONG WINAPI mxp_release(void *self) { return mx_release(mock_from_params(self)); }
static void WINAPI mxp_set(void *self, const void *p, UINT32 sz)
{
    MockXapo *m = mock_from_params(self);
    m->last_param_size = sz;
    if (p && sz > 0) {
        const BYTE *b = (const BYTE *)p;
        m->first_byte = b[0];
        m->last_byte = b[sz - 1];
    }
}
static void WINAPI mxp_get(void *self, void *p, UINT32 sz) { (void)self; (void)p; (void)sz; }

static const MockXapoVtbl g_mx_vtbl = {
    mx_qi, mx_addref, mx_release, mx_get_reg, mx_fmt_ok, mx_fmt_ok,
    mx_init, mx_reset, mx_lock, mx_unlock, mx_proc, mx_frames, mx_frames
};
static const MockXapoParamsVtbl g_mxp_vtbl = {
    mxp_qi, mxp_addref, mxp_release, mxp_set, mxp_get
};

#pragma pack(push, 1)
typedef struct { void *pEffect; BOOL InitialState; UINT32 OutputChannels; } MY_XA2_FX_DESC;
typedef struct { UINT32 EffectCount; MY_XA2_FX_DESC *pEffectDescriptors; } MY_XA2_FX_CHAIN;
#pragma pack(pop)

typedef struct {
    void *GetVoiceDetails;
    void *SetOutputVoices;
    HRESULT (WINAPI *SetEffectChain)(void *, const MY_XA2_FX_CHAIN *);
    void *EnableEffect;
    void *DisableEffect;
    void *GetEffectState;
    HRESULT (WINAPI *SetEffectParameters)(void *, UINT32, const void *, UINT32, UINT32);
    HRESULT (WINAPI *GetEffectParameters)(void *, UINT32, void *, UINT32);
    void *pad[10];
    void (WINAPI *DestroyVoice)(void *);
} MY_XA2_VOICE_VTBL;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *RegisterForCallbacks;
    void *UnregisterForCallbacks;
    HRESULT (WINAPI *CreateSourceVoice)(void *, void **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const MY_XA2_FX_CHAIN *);
    void *CreateSubmixVoice;
    HRESULT (WINAPI *CreateMasteringVoice)(void *, void **, UINT32, UINT32, UINT32, LPCWSTR, const MY_XA2_FX_CHAIN *, int);
    HRESULT (WINAPI *StartEngine)(void *);
    void    (WINAPI *StopEngine)(void *);
    HRESULT (WINAPI *CommitChanges)(void *, UINT32);
} MY_XA2_VTBL;

static void test_xaudio2_voice(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibraryA(xaudio2_9.dll) failed (%lu)", GetLastError());
    if (!mod) return;
    typedef HRESULT (WINAPI *xa2_create_t)(void **, UINT32, UINT32);
    xa2_create_t pCreate = (xa2_create_t)GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create missing");
    if (!pCreate) { FreeLibrary(mod); return; }

    void *xa2 = NULL;
    HRESULT hr = pCreate(&xa2, 0, 1);
    CHECK(SUCCEEDED(hr) && xa2 != NULL, "XAudio2Create failed hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !xa2) { FreeLibrary(mod); return; }

    const MY_XA2_VTBL *vt = *(const MY_XA2_VTBL **)xa2;
    void *master = NULL;
    hr = vt->CreateMasteringVoice(xa2, &master, 2, 48000, 0, NULL, NULL, 0);
    CHECK(SUCCEEDED(hr) && master != NULL, "CreateMasteringVoice failed hr=0x%08lx", (unsigned long)hr);

    MockXapo fx;
    memset(&fx, 0, sizeof(fx));
    fx.xapo_vtbl = &g_mx_vtbl;
    fx.params_vtbl = &g_mxp_vtbl;
    fx.refs = 1;
    MY_XA2_FX_DESC desc = { &fx, TRUE, 2 };
    MY_XA2_FX_CHAIN chain = { 1, &desc };
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 192000;

    void *src = NULL;
    hr = vt->CreateSourceVoice(xa2, &src, &wf, 0, 2.0f, NULL, NULL, &chain);
    CHECK(SUCCEEDED(hr) && src != NULL, "CreateSourceVoice failed hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && src) {
        const UINT32 sz = 17u * 1024u * 1024u;
        BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(buf != NULL, "VirtualAlloc 17 MiB failed");
        if (buf) {
            buf[0] = 0x5A;
            buf[sz - 1] = 0xA5;
            const MY_XA2_VOICE_VTBL *svt = *(const MY_XA2_VOICE_VTBL **)src;
            hr = svt->SetEffectParameters(src, 0, buf, sz, 0 /* XAUDIO2_COMMIT_NOW */);
            CHECK(hr == S_OK, "SetEffectParameters(17 MiB) failed hr=0x%08lx", (unsigned long)hr);
            CHECK(fx.last_param_size == sz && fx.first_byte == 0x5A && fx.last_byte == 0xA5,
                  "SetEffectParameters payload mismatch size=%u first=0x%02x last=0x%02x",
                  fx.last_param_size, fx.first_byte, fx.last_byte);
            /* Also pin deferred SetEffectParameters via tt::TryBuf bbig */
            fx.last_param_size = 0; fx.first_byte = 0; fx.last_byte = 0;
            buf[0] = 0x3C; buf[sz - 1] = 0xC3;
            hr = svt->SetEffectParameters(src, 0, buf, sz, 1 /* opset */);
            CHECK(hr == S_OK, "deferred SetEffectParameters(17 MiB) failed hr=0x%08lx", (unsigned long)hr);
            hr = vt->CommitChanges(xa2, 1);
            CHECK(hr == S_OK && fx.last_param_size == sz && fx.first_byte == 0x3C && fx.last_byte == 0xC3,
                  "CommitChanges(17 MiB) mismatch hr=0x%08lx sz=%u", (unsigned long)hr, fx.last_param_size);
            VirtualFree(buf, 0, MEM_RELEASE);
        }
        (*(const MY_XA2_VOICE_VTBL **)src)->DestroyVoice(src);
    }
    if (master) (*(const MY_XA2_VOICE_VTBL **)master)->DestroyVoice(master);
    vt->Release(xa2);
    FreeLibrary(mod);
}

/* ================================================================== 2. gamingtcui (SIB-ALIM-19) */

static LONG g_ui_cb_count = 0;
static void WINAPI ui_done_cb(HRESULT hr, void *ctx)
{
    (void)ctx;
    if (SUCCEEDED(hr)) InterlockedIncrement(&g_ui_cb_count);
}

static void test_gamingtcui(void)
{
    HMODULE mod = LoadLibraryA("gamingtcui.dll");
    CHECK(mod != NULL, "LoadLibraryA(gamingtcui.dll) failed (%lu)", GetLastError());
    if (!mod) return;
    typedef HRESULT (WINAPI *show_t)(void (WINAPI *)(HRESULT, void *), void *);
    typedef HRESULT (WINAPI *proc_t)(BOOL);
    show_t pShow = (show_t)GetProcAddress(mod, "ShowCustomizeUserProfileUI");
    proc_t pProc = (proc_t)GetProcAddress(mod, "ProcessPendingGameUI");
    CHECK(pShow && pProc, "gamingtcui exports missing");
    if (pShow && pProc) {
        const int N = 4105;
        g_ui_cb_count = 0;
        int ok = 0;
        for (int i = 0; i < N; i++) {
            HRESULT hr = pShow(ui_done_cb, NULL);
            if (hr == S_OK) ok++;
            else {
                CHECK(0, "ShowCustomizeUserProfileUI failed at %d hr=0x%08lx", i, (unsigned long)hr);
                break;
            }
        }
        CHECK(ok == N, "enqueued %d/%d", ok, N);
        HRESULT hr = pProc(TRUE);
        CHECK(hr == S_OK, "ProcessPendingGameUI(TRUE) failed hr=0x%08lx", (unsigned long)hr);
        CHECK(g_ui_cb_count == ok, "ProcessPendingGameUI drained %ld/%d callbacks", (long)g_ui_cb_count, ok);
    }
    FreeLibrary(mod);
}

/* ================================================================== 3. kbdlayout (SIB-ALIM-19) */

static void test_kbdlayout(void)
{
    static const WCHAR *klids[20] = {
        L"00000409", L"00000407", L"0000040C", L"00000809", L"0000040A",
        L"00000410", L"00000413", L"0000041D", L"00000414", L"00000406",
        L"0000040B", L"00000415", L"00000405", L"0000041B", L"0000040E",
        L"00000418", L"00000402", L"00000408", L"0000041F", L"00000419"
    };
    HKL loaded[20];
    int n_ok = 0;
    for (int i = 0; i < 20; i++) {
        loaded[i] = LoadKeyboardLayoutW(klids[i], 0);
        if (loaded[i]) n_ok++;
        else CHECK(0, "LoadKeyboardLayoutW(%ls) failed at index %d", klids[i], i);
    }
    CHECK(n_ok == 20, "loaded %d/20 keyboard layouts", n_ok);
    int total = GetKeyboardLayoutList(0, NULL);
    CHECK(total >= 20, "GetKeyboardLayoutList(0, NULL) = %d (want >= 20)", total);
    HKL list[32];
    int got = GetKeyboardLayoutList(32, list);
    CHECK(got >= 20, "GetKeyboardLayoutList(32, list) = %d (want >= 20)", got);
    for (int i = 0; i < 20; i++) {
        if (loaded[i]) UnloadKeyboardLayout(loaded[i]);
    }
}

/* ================================================================== 4. ntdll_proc_rtl (SIB-ALIM-19) */

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } MY_UNICODE_STRING;

static void test_ntdll_proc_rtl(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *pub_wnf_t)(ULONGLONG, const void *, const void *, ULONG, const void *);
    typedef LONG (WINAPI *qreg_fb_t)(HANDLE, HANDLE, const MY_UNICODE_STRING *, ULONG, ULONG *, void *, ULONG *);
    pub_wnf_t pPub = (pub_wnf_t)GetProcAddress(ntdll, "RtlPublishWnfStateData");
    qreg_fb_t pQfb = (qreg_fb_t)GetProcAddress(ntdll, "RtlQueryRegistryValueWithFallback");
    CHECK(pPub && pQfb, "ntdll_proc_rtl exports missing");

    if (pPub) {
        DWORD val = 0x12345678u;
        const int N = 4105;
        int ok = 0;
        for (int i = 0; i < N; i++) {
            ULONGLONG name = 0x41C6000000010000ULL + (ULONGLONG)i;
            LONG st = pPub(name, NULL, &val, sizeof(val), NULL);
            if (st == 0) ok++;
            else {
                CHECK(0, "RtlPublishWnfStateData failed at %d st=0x%08lx", i, (unsigned long)st);
                break;
            }
        }
        CHECK(ok == N, "WNF published %d/%d", ok, N);
    }

    if (pQfb) {
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestAlim1440", 0, NULL, 0,
                                  KEY_READ | KEY_WRITE, NULL, &hk, NULL);
        CHECK(rc == 0 && hk != NULL, "RegCreateKeyExW failed rc=%ld", rc);
        if (rc == 0 && hk) {
            const DWORD sz = 1536u * 1024u; /* 1.5 MiB > 1 MiB */
            BYTE *src = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *dst = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(src && dst, "VirtualAlloc 1.5 MiB failed");
            if (src && dst) {
                src[0] = 0xDE; src[sz / 2] = 0xAD; src[sz - 1] = 0xBE;
                rc = RegSetValueExW(hk, L"BigBin", 0, REG_BINARY, src, sz);
                CHECK(rc == 0, "RegSetValueExW(1.5 MiB) failed rc=%ld", rc);
                WCHAR vn[] = L"BigBin";
                MY_UNICODE_STRING us = { (USHORT)(6 * sizeof(WCHAR)), (USHORT)(7 * sizeof(WCHAR)), vn };
                ULONG vt = 0, ret = 0;
                LONG st = pQfb(hk, NULL, &us, sz, &vt, dst, &ret);
                CHECK(st == 0 && vt == REG_BINARY && ret == sz &&
                      dst[0] == 0xDE && dst[sz / 2] == 0xAD && dst[sz - 1] == 0xBE,
                      "RtlQueryRegistryValueWithFallback(1.5 MiB) st=0x%08lx vt=%lu ret=%lu",
                      (unsigned long)st, (unsigned long)vt, (unsigned long)ret);
            }
            if (src) VirtualFree(src, 0, MEM_RELEASE);
            if (dst) VirtualFree(dst, 0, MEM_RELEASE);
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestAlim1440");
        }
    }
}

/* ================================================================== 5. ntdll_propset (SIB-ALIM-19) */

typedef struct {
    HANDLE RootRegistryKey;
    HANDLE RXactKey;
    BOOLEAN HandlesValid;
    void *RXactLog;
    ULONG KeyCount;
    HANDLE *KeyHandles;
} MY_RTL_RXACT_CONTEXT;

typedef struct {
    USHORT vt;
    WORD wReserved1, wReserved2, wReserved3;
    union {
        struct { ULONG cbSize; BYTE *pBlobData; } blob;
        ULONGLONG raw;
    };
} MY_PROPVARIANT;

static void test_ntdll_propset(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *start_rx_t)(MY_RTL_RXACT_CONTEXT *);
    typedef LONG (WINAPI *abort_rx_t)(MY_RTL_RXACT_CONTEXT *);
    typedef LONG (WINAPI *add_rx_t)(MY_RTL_RXACT_CONTEXT *, ULONG, const MY_UNICODE_STRING *, ULONG, const void *, ULONG);
    typedef void *(WINAPI *v2p_t)(const MY_PROPVARIANT *, USHORT, void *, ULONG *, ULONG, BOOLEAN, ULONG *);
    typedef BOOLEAN (WINAPI *p2v_t)(const void *, USHORT, MY_PROPVARIANT *, void *);
    start_rx_t pStart = (start_rx_t)GetProcAddress(ntdll, "RtlStartRXact");
    abort_rx_t pAbort = (abort_rx_t)GetProcAddress(ntdll, "RtlAbortRXact");
    add_rx_t pAddRx = (add_rx_t)GetProcAddress(ntdll, "RtlAddActionToRXact");
    v2p_t pV2P = (v2p_t)GetProcAddress(ntdll, "RtlConvertVariantToProperty");
    p2v_t pP2V = (p2v_t)GetProcAddress(ntdll, "RtlConvertPropertyToVariant");
    CHECK(pStart && pAbort && pAddRx && pV2P && pP2V, "ntdll_propset exports missing");

    if (pStart && pAbort && pAddRx) {
        const int N = 4105;
        MY_RTL_RXACT_CONTEXT *ctxs = (MY_RTL_RXACT_CONTEXT *)calloc((size_t)N, sizeof(*ctxs));
        CHECK(ctxs != NULL, "calloc rxact contexts failed");
        if (ctxs) {
            int ok = 0;
            for (int i = 0; i < N; i++) {
                ctxs[i].RootRegistryKey = HKEY_CURRENT_USER;
                ctxs[i].RXactKey = HKEY_CURRENT_USER;
                ctxs[i].HandlesValid = TRUE;
                LONG st = pStart(&ctxs[i]);
                if (st == 0) ok++;
                else {
                    CHECK(0, "RtlStartRXact failed at %d st=0x%08lx", i, (unsigned long)st);
                    break;
                }
            }
            CHECK(ok == N, "RtlStartRXact succeeded %d/%d", ok, N);
            /* Pin rxact_add_common: >16 MiB value succeeds via TryBuf and updates LogSizeInUse without wrap */
            if (ok > 0) {
                const ULONG vsz = 17u * 1024u * 1024u;
                BYTE *vbuf = (BYTE *)VirtualAlloc(NULL, vsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (vbuf) {
                    WCHAR sub[] = L"Sub";
                    MY_UNICODE_STRING sub_us = { 6, 8, sub };
                    LONG ast = pAddRx(&ctxs[0], 2 /* RXACT_OP_SET_VALUE */, &sub_us, REG_BINARY, vbuf, vsz);
                    CHECK(ast == 0, "RtlAddActionToRXact(17 MiB) failed st=0x%08lx", (unsigned long)ast);
                    /* Pin unsigned wrap/underflow guard on LogSizeInUse when near 0x7FFFFFFF */
                    ULONG *log_fields = (ULONG *)ctxs[0].RXactLog;
                    CHECK(log_fields && log_fields[2] >= vsz, "RXactLog LogSizeInUse not updated");
                    if (log_fields) {
                        log_fields[2] = 0x7FFFFF00u;
                        LONG ast2 = pAddRx(&ctxs[0], 2, &sub_us, REG_BINARY, vbuf, 4096u);
                        CHECK(ast2 == 0 && log_fields[2] == 0x7FFFFF00u,
                              "RXactLog LogSizeInUse overflowed: 0x%08lx", (unsigned long)log_fields[2]);
                    }
                    VirtualFree(vbuf, 0, MEM_RELEASE);
                }
            }
            for (int i = 0; i < ok; i++) pAbort(&ctxs[i]);
            free(ctxs);
        }
    }

    if (pV2P && pP2V) {
        const ULONG sz = 17u * 1024u * 1024u;
        BYTE *blob = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(blob != NULL, "VirtualAlloc 17 MiB blob failed");
        if (blob) {
            blob[0] = 0x33;
            blob[sz - 1] = 0xCC;
            MY_PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = 65; /* VT_BLOB */
            pv.blob.cbSize = sz;
            pv.blob.pBlobData = blob;
            ULONG cb = 0;
            pV2P(&pv, 1200, NULL, &cb, 2, FALSE, NULL);
            CHECK(cb >= sz + 8u, "RtlConvertVariantToProperty(17 MiB) size query cb=%lu", (unsigned long)cb);
            if (cb >= sz + 8u) {
                void *ser = VirtualAlloc(NULL, cb, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(ser != NULL, "VirtualAlloc serialized prop failed");
                if (ser) {
                    void *res = pV2P(&pv, 1200, ser, &cb, 2, FALSE, NULL);
                    CHECK(res != NULL, "RtlConvertVariantToProperty(17 MiB) failed");
                    if (res) {
                        MY_PROPVARIANT out;
                        memset(&out, 0, sizeof(out));
                        BOOLEAN ok = pP2V(ser, 1200, &out, NULL);
                        CHECK(ok && out.vt == 65 && out.blob.cbSize == sz && out.blob.pBlobData &&
                              out.blob.pBlobData[0] == 0x33 && out.blob.pBlobData[sz - 1] == 0xCC,
                              "RtlConvertPropertyToVariant(17 MiB) failed ok=%u cb=%lu",
                              (unsigned)ok, (unsigned long)out.blob.cbSize);
                        if (out.blob.pBlobData) HeapFree(GetProcessHeap(), 0, out.blob.pBlobData);
                    }
                    VirtualFree(ser, 0, MEM_RELEASE);
                }
            }
            VirtualFree(blob, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== 6. p2_security_ext (SIB-ALIM-19) */

static void test_p2_security_ext(void)
{
    HMODULE authz = LoadLibraryA("authz.dll");
    CHECK(authz != NULL, "LoadLibraryA(authz.dll) failed");
    if (authz) {
        typedef BOOL (WINAPI *init_et_t)(DWORD, USHORT, USHORT, USHORT, HANDLE *);
        typedef BOOL (WINAPI *free_et_t)(HANDLE);
        typedef BOOL (WINAPI *reg_src_t)(DWORD, const WCHAR *, HANDLE *);
        typedef BOOL (WINAPI *unreg_src_t)(DWORD, HANDLE *);
        init_et_t pInitET = (init_et_t)GetProcAddress(authz, "AuthziInitializeAuditEventType");
        free_et_t pFreeET = (free_et_t)GetProcAddress(authz, "AuthziFreeAuditEventType");
        reg_src_t pReg = (reg_src_t)GetProcAddress(authz, "AuthzRegisterSecurityEventSource");
        unreg_src_t pUnreg = (unreg_src_t)GetProcAddress(authz, "AuthzUnregisterSecurityEventSource");
        CHECK(pInitET && pFreeET && pReg && pUnreg, "authz exports missing");
        const int N = 4105;
        if (pInitET && pFreeET) {
            HANDLE *hs = (HANDLE *)calloc((size_t)N, sizeof(HANDLE));
            int ok = 0;
            for (int i = 0; i < N; i++) {
                if (pInitET(0, 1, 1, 0, &hs[i]) && hs[i]) ok++;
                else { CHECK(0, "AuthziInitializeAuditEventType failed at %d err=%lu", i, GetLastError()); break; }
            }
            CHECK(ok == N, "AuthziInitializeAuditEventType %d/%d", ok, N);
            for (int i = 0; i < ok; i++) pFreeET(hs[i]);
            free(hs);
        }
        if (pReg && pUnreg) {
            HANDLE *hs = (HANDLE *)calloc((size_t)N, sizeof(HANDLE));
            int ok = 0;
            for (int i = 0; i < N; i++) {
                if (pReg(0, L"TestSrc", &hs[i]) && hs[i]) ok++;
                else { CHECK(0, "AuthzRegisterSecurityEventSource failed at %d err=%lu", i, GetLastError()); break; }
            }
            CHECK(ok == N, "AuthzRegisterSecurityEventSource %d/%d", ok, N);
            for (int i = 0; i < ok; i++) pUnreg(0, &hs[i]);
            free(hs);
        }
        FreeLibrary(authz);
    }

    HMODULE ntds = LoadLibraryA("ntdsapi.dll");
    CHECK(ntds != NULL, "LoadLibraryA(ntdsapi.dll) failed");
    if (ntds) {
        typedef DWORD (WINAPI *quote_w_t)(DWORD, const WCHAR *, DWORD *, WCHAR *);
        quote_w_t pQuote = (quote_w_t)GetProcAddress(ntds, "DsQuoteRdnValueW");
        CHECK(pQuote != NULL, "DsQuoteRdnValueW missing");
        if (pQuote) {
            const DWORD N = 70000u; /* > 65536 */
            WCHAR *in = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
            WCHAR *out = (WCHAR *)malloc((N + 16) * sizeof(WCHAR));
            CHECK(in && out, "malloc RDN buffers failed");
            if (in && out) {
                for (DWORD i = 0; i < N; i++) in[i] = L'a';
                in[10] = L',';
                in[N] = 0;
                DWORD qlen = 0;
                DWORD rc = pQuote(N, in, &qlen, NULL);
                CHECK(rc == ERROR_BUFFER_OVERFLOW && qlen == N + 2u,
                      "DsQuoteRdnValueW(70000) size query rc=%lu qlen=%lu", (unsigned long)rc, (unsigned long)qlen);
                if (rc == ERROR_BUFFER_OVERFLOW && qlen == N + 2u) {
                    DWORD cap = qlen;
                    rc = pQuote(N, in, &cap, out);
                    CHECK(rc == ERROR_SUCCESS && cap == N + 2u && out[0] == L'"' && out[cap - 1] == L'"',
                          "DsQuoteRdnValueW(70000) write rc=%lu cap=%lu", (unsigned long)rc, (unsigned long)cap);
                }
            }
            free(in);
            free(out);
        }
        /* Pin DsIsMangledDnA > 4096 chars */
        typedef BOOL (WINAPI *mangled_a_t)(const char *, DWORD);
        mangled_a_t pMangledA = (mangled_a_t)GetProcAddress(ntds, "DsIsMangledDnA");
        CHECK(pMangledA != NULL, "DsIsMangledDnA missing");
        if (pMangledA) {
            const size_t pad = 4500u;
            const char *tail = ",CN=obj\nDEL:12345678-1234-1234-1234-123456789abc";
            char *dn = (char *)malloc(pad + strlen(tail) + 8);
            if (dn) {
                memcpy(dn, "CN=", 3);
                memset(dn + 3, 'x', pad);
                strcpy(dn + 3 + pad, tail);
                CHECK(pMangledA(dn, 1 /* DS_MANGLE_OBJECT_RDN_FOR_DELETION */) == TRUE,
                      "DsIsMangledDnA(>4096 chars) returned FALSE");
                free(dn);
            }
        }
        FreeLibrary(ntds);
    }
}

/* ================================================================== 7. profile (SIB-ALIM-19) */

static void test_profile(void)
{
    WCHAR tmp_dir[MAX_PATH], ini_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW failed");
    wsprintfW(ini_path, L"%salim_prof_%lu.ini", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(ini_path);

    const UINT sz = 1536u * 1024u; /* 1.5 MiB > 1 MiB MAX_STRUCT_BYTES */
    BYTE *src = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *dst = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(src && dst, "VirtualAlloc profile struct failed");
    if (src && dst) {
        src[0] = 0x11; src[sz / 2] = 0x77; src[sz - 1] = 0xEE;
        BOOL wok = WritePrivateProfileStructW(L"Sec", L"BigStruct", src, sz, ini_path);
        CHECK(wok, "WritePrivateProfileStructW(1.5 MiB) failed err=%lu", GetLastError());
        if (wok) {
            BOOL rok = GetPrivateProfileStructW(L"Sec", L"BigStruct", dst, sz, ini_path);
            CHECK(rok && dst[0] == 0x11 && dst[sz / 2] == 0x77 && dst[sz - 1] == 0xEE,
                  "GetPrivateProfileStructW(1.5 MiB) failed rok=%d err=%lu", rok, GetLastError());
        }
    }
    if (src) VirtualFree(src, 0, MEM_RELEASE);
    if (dst) VirtualFree(dst, 0, MEM_RELEASE);
    DeleteFileW(ini_path);
}

/* ================================================================== 8. shlwapi_ext (SIB-ALIM-19) */

static const GUID kIID_IPropertyBag = { 0x55272A00, 0x42CB, 0x11CE, { 0x81,0x35,0x00,0xAA,0x00,0x4B,0xB8,0x51 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, LPCOLESTR, VARIANT *, void *);
    HRESULT (WINAPI *Write)(void *, LPCOLESTR, VARIANT *);
} MY_IPROPBAG_VTBL;

static void test_shlwapi_ext(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibraryA(shlwapi.dll) failed");
    if (!shl) return;

    typedef HRESULT (WINAPI *pb_reg_t)(HKEY, const WCHAR *, DWORD, REFIID, void **);
    typedef HRESULT (WINAPI *reg_tpl_t)(const WCHAR *, DWORD);
    pb_reg_t pPbReg = (pb_reg_t)GetProcAddress(shl, "SHCreatePropertyBagOnRegKey");
    reg_tpl_t pRegTpl = (reg_tpl_t)GetProcAddress(shl, "SHRegisterValidateTemplate");
    CHECK(pPbReg && pRegTpl, "shlwapi_ext exports missing");

    /* (a) PropertyBag::Read on > 4 MiB REG_SZ value */
    if (pPbReg) {
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestShlAlim1440", 0, NULL, 0,
                                  KEY_READ | KEY_WRITE, NULL, &hk, NULL);
        CHECK(rc == 0 && hk, "RegCreateKeyExW shlwapi test failed");
        if (rc == 0 && hk) {
            const DWORD wchars = 2600000u; /* ~5.2 MiB > 4 MiB */
            WCHAR *big = (WCHAR *)VirtualAlloc(NULL, (wchars + 1) * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big != NULL, "VirtualAlloc 5.2 MiB REG_SZ failed");
            if (big) {
                for (DWORD i = 0; i < wchars; i++) big[i] = L'Q';
                big[wchars] = 0;
                rc = RegSetValueExW(hk, L"BigVal", 0, REG_SZ, (const BYTE *)big, (wchars + 1) * sizeof(WCHAR));
                CHECK(rc == 0, "RegSetValueExW(5.2 MiB) failed rc=%ld", rc);
                void *bag = NULL;
                HRESULT hr = pPbReg(hk, NULL, 0 /* STGM_READ */, &kIID_IPropertyBag, &bag);
                CHECK(SUCCEEDED(hr) && bag, "SHCreatePropertyBagOnRegKey failed hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && bag) {
                    VARIANT v;
                    VariantInit(&v);
                    v.vt = VT_BSTR;
                    const MY_IPROPBAG_VTBL *vt = *(const MY_IPROPBAG_VTBL **)bag;
                    hr = vt->Read(bag, L"BigVal", &v, NULL);
                    CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && SysStringLen(v.bstrVal) == wchars,
                          "IPropertyBag::Read(5.2 MiB) failed hr=0x%08lx len=%u",
                          (unsigned long)hr, (v.vt == VT_BSTR && v.bstrVal) ? (unsigned)SysStringLen(v.bstrVal) : 0u);
                    VariantClear(&v);
                    vt->Release(bag);
                }
                VirtualFree(big, 0, MEM_RELEASE);
            }
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestShlAlim1440");
        }
    }

    /* (b) SHRegisterValidateTemplate on > 16 MiB file (sparse 17 MiB) */
    if (pRegTpl) {
        WCHAR tmp_dir[MAX_PATH], tpl_path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        wsprintfW(tpl_path, L"%salim_tpl_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(tpl_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW template failed");
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER li;
            li.QuadPart = 17LL * 1024LL * 1024LL;
            SetFilePointerEx(hf, li, NULL, FILE_BEGIN);
            SetEndOfFile(hf);
            CloseHandle(hf);
            HRESULT hr = pRegTpl(tpl_path, 0x00000001u /* SHRVT_REGISTER */);
            CHECK(hr == S_OK, "SHRegisterValidateTemplate(17 MiB, REGISTER) failed hr=0x%08lx", (unsigned long)hr);
            hr = pRegTpl(tpl_path, 0x00000002u /* SHRVT_VALIDATE */);
            CHECK(hr == S_OK, "SHRegisterValidateTemplate(17 MiB, VALIDATE) failed hr=0x%08lx", (unsigned long)hr);
            DeleteFileW(tpl_path);
        }
    }
    FreeLibrary(shl);
}

/* ================================================================== 9. wpcap (SIB-ALIM-19) */

typedef struct {
    struct { int32_t tv_sec; int32_t tv_usec; } ts;
    uint32_t caplen;
    uint32_t len;
} MY_PCAP_PKTHDR;

static void test_wpcap(void)
{
    HMODULE wp = LoadLibraryA("wpcap.dll");
    CHECK(wp != NULL, "LoadLibraryA(wpcap.dll) failed");
    if (!wp) return;

    typedef void *(__cdecl *open_dead_t)(int, int);
    typedef void *(__cdecl *dump_open_t)(void *, const char *);
    typedef void  (__cdecl *dump_t)(BYTE *, const MY_PCAP_PKTHDR *, const BYTE *);
    typedef void  (__cdecl *dump_close_t)(void *);
    typedef void *(__cdecl *open_off_t)(const char *, char *);
    typedef int   (__cdecl *next_ex_t)(void *, MY_PCAP_PKTHDR **, const BYTE **);
    typedef void  (__cdecl *close_t)(void *);
    typedef void *(__cdecl *sq_alloc_t)(uint32_t);
    typedef int   (__cdecl *sq_queue_t)(void *, const MY_PCAP_PKTHDR *, const BYTE *);
    typedef void  (__cdecl *sq_destroy_t)(void *);

    open_dead_t pDead = (open_dead_t)GetProcAddress(wp, "pcap_open_dead");
    dump_open_t pDOpen = (dump_open_t)GetProcAddress(wp, "pcap_dump_open");
    dump_t pDump = (dump_t)GetProcAddress(wp, "pcap_dump");
    dump_close_t pDClose = (dump_close_t)GetProcAddress(wp, "pcap_dump_close");
    open_off_t pOff = (open_off_t)GetProcAddress(wp, "pcap_open_offline");
    next_ex_t pNext = (next_ex_t)GetProcAddress(wp, "pcap_next_ex");
    close_t pClose = (close_t)GetProcAddress(wp, "pcap_close");
    sq_alloc_t pSqAlloc = (sq_alloc_t)GetProcAddress(wp, "pcap_sendqueue_alloc");
    sq_queue_t pSqQueue = (sq_queue_t)GetProcAddress(wp, "pcap_sendqueue_queue");
    sq_destroy_t pSqDestroy = (sq_destroy_t)GetProcAddress(wp, "pcap_sendqueue_destroy");
    CHECK(pDead && pDOpen && pDump && pDClose && pOff && pNext && pClose && pSqAlloc && pSqQueue && pSqDestroy,
          "wpcap exports missing");

    if (pDead && pDOpen && pDump && pDClose && pOff && pNext && pClose) {
        char tmp_dir[MAX_PATH], pcap_path[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp_dir);
        wsprintfA(pcap_path, "%salim_pkt_%lu.pcap", tmp_dir, (unsigned long)GetCurrentProcessId());
        const uint32_t sz = 17u * 1024u * 1024u;
        BYTE *pkt = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pkt != NULL, "VirtualAlloc 17 MiB pkt failed");
        if (pkt) {
            pkt[0] = 0x42; pkt[sz - 1] = 0x24;
            void *dead = pDead(1 /* DLT_EN10MB */, (int)sz);
            CHECK(dead != NULL, "pcap_open_dead failed");
            if (dead) {
                void *d = pDOpen(dead, pcap_path);
                CHECK(d != NULL, "pcap_dump_open failed");
                if (d) {
                    MY_PCAP_PKTHDR h = { { 100, 200 }, sz, sz };
                    pDump((BYTE *)d, &h, pkt);
                    pDClose(d);
                }
                pClose(dead);
            }
            char errbuf[256] = "";
            void *off = pOff(pcap_path, errbuf);
            CHECK(off != NULL, "pcap_open_offline failed: %s", errbuf);
            if (off) {
                MY_PCAP_PKTHDR *rh = NULL;
                const BYTE *rd = NULL;
                int r = pNext(off, &rh, &rd);
                CHECK(r == 1 && rh && rd && rh->caplen == sz && rd[0] == 0x42 && rd[sz - 1] == 0x24,
                      "pcap_next_ex(17 MiB) failed r=%d caplen=%u", r, rh ? rh->caplen : 0u);
                pClose(off);
            }
            VirtualFree(pkt, 0, MEM_RELEASE);
        }
        DeleteFileA(pcap_path);
    }

    if (pSqAlloc && pSqQueue && pSqDestroy) {
        typedef struct { uint32_t maxlen; uint32_t len; char *buffer; } MY_SEND_QUEUE;
        typedef uint32_t (__cdecl *sq_tx_t)(void *, void *, int);
        sq_tx_t pSqTx = (sq_tx_t)GetProcAddress(wp, "pcap_sendqueue_transmit");
        const uint32_t qsz = 65u * 1024u * 1024u;
        MY_SEND_QUEUE *sq = (MY_SEND_QUEUE *)pSqAlloc(qsz);
        CHECK(sq != NULL, "pcap_sendqueue_alloc(65 MiB) failed");
        if (sq) {
            BYTE small_pkt[64];
            memset(small_pkt, 0xAB, sizeof(small_pkt));
            MY_PCAP_PKTHDR h = { { 1, 2 }, 64, 64 };
            int qr = pSqQueue(sq, &h, small_pkt);
            CHECK(qr == 0, "pcap_sendqueue_queue failed r=%d", qr);
            /* Pin protected guest buffer fault-safety under ScopedLock (no tt_host_fault_fatal) */
            if (sq->buffer) {
                DWORD oldp = 0;
                if (VirtualProtect(sq->buffer, 4096, PAGE_NOACCESS, &oldp)) {
                    int bad_q = pSqQueue(sq, &h, small_pkt);
                    CHECK(bad_q == -1, "pcap_sendqueue_queue on PAGE_NOACCESS buffer returned %d", bad_q);
                    void *dead2 = pDead(1, 65535);
                    if (dead2 && pSqTx) {
                        uint32_t bad_tx = pSqTx(dead2, sq, 0);
                        CHECK(bad_tx == 0, "pcap_sendqueue_transmit on PAGE_NOACCESS returned %u", bad_tx);
                    }
                    VirtualProtect(sq->buffer, 4096, oldp, &oldp);
                    /* Pin caplen > INT_MAX guard in pcap_sendqueue_transmit */
                    if (dead2 && pSqTx) {
                        MY_PCAP_PKTHDR big_h = { { 1, 2 }, 0x80000001u, 0x80000001u };
                        memcpy(sq->buffer, &big_h, sizeof(big_h));
                        sq->len = sizeof(big_h) + 64u;
                        uint32_t neg_tx = pSqTx(dead2, sq, 0);
                        CHECK(neg_tx == 0, "pcap_sendqueue_transmit(caplen>INT_MAX) returned %u", neg_tx);
                    }
                    if (dead2) pClose(dead2);
                }
            }
            pSqDestroy(sq);
        }
    }
    FreeLibrary(wp);
}

/* ================================================================== 10. propsheet */

static void test_propsheet(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibraryA(comctl32.dll) failed");
    if (!cc) return;
    typedef HPROPSHEETPAGE (WINAPI *cpsp_w_t)(LPCPROPSHEETPAGEW);
    typedef BOOL (WINAPI *dpsp_t)(HPROPSHEETPAGE);
    typedef INT_PTR (WINAPI *ps_w_t)(LPCPROPSHEETHEADERW);
    cpsp_w_t pCreate = (cpsp_w_t)GetProcAddress(cc, "CreatePropertySheetPageW");
    dpsp_t pDestroy = (dpsp_t)GetProcAddress(cc, "DestroyPropertySheetPage");
    ps_w_t pSheet = (ps_w_t)GetProcAddress(cc, "PropertySheetW");
    CHECK(pCreate && pDestroy && pSheet, "propsheet exports missing");
    if (pCreate && pDestroy && pSheet) {
        const DWORD sz = 70000u; /* > 65536 */
        BYTE *buf = (BYTE *)calloc(1, sz);
        CHECK(buf != NULL, "calloc PROPSHEETPAGEW failed");
        if (buf) {
            static const struct {
                DLGTEMPLATE dt;
                WORD menu, cls, title;
            } dlg = { { WS_CHILD, 0, 0, 0, 0, 100, 60 }, 0, 0, 0 };
            PROPSHEETPAGEW *psp = (PROPSHEETPAGEW *)buf;
            psp->dwSize = sz;
            psp->dwFlags = PSP_DLGINDIRECT;
            psp->pResource = &dlg.dt;
            HPROPSHEETPAGE hp = pCreate(psp);
            CHECK(hp != NULL, "CreatePropertySheetPageW(dwSize=70000) returned NULL");
            if (hp) pDestroy(hp);
            /* Pin PropertySheetW accepting header & inline page dwSize > 65536 */
            BYTE *hbuf = (BYTE *)calloc(1, sz);
            if (hbuf) {
                PROPSHEETHEADERW *psh = (PROPSHEETHEADERW *)hbuf;
                psh->dwSize = sz;
                psh->dwFlags = PSH_MODELESS | PSH_PROPSHEETPAGE;
                psh->nPages = 1;
                psh->ppsp = psp;
                INT_PTR r = pSheet(psh);
                CHECK(r != -1 && r != 0, "PropertySheetW(dwSize=70000) failed r=%Id", (intptr_t)r);
                if (r != -1 && r != 0) DestroyWindow((HWND)r);
                free(hbuf);
            }
            free(buf);
        }
    }
    FreeLibrary(cc);
}

/* ================================================================== 11. wmiutils (SIB-ALIM-20) */

static const GUID kCLSID_WbemDefPath = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3,0xce,0x5e,0x75,0x82,0xd8,0xc9,0xfa } };
static const GUID kIID_IWbemPath = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e,0x51,0x23,0x8a,0xf8,0x66,0x7d,0xcc } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, ULONG *);
    HRESULT (WINAPI *SetKey)(void *, LPCWSTR, ULONG, ULONG, void *);
    HRESULT (WINAPI *SetKey2)(void *, LPCWSTR, ULONG, ULONG, VARIANT *);
    HRESULT (WINAPI *GetKey)(void *, ULONG, ULONG, ULONG *, LPWSTR, ULONG *, void *, ULONG *);
} MY_WBEM_KEYLIST_VTBL;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetText)(void *, ULONG, LPCWSTR);
    HRESULT (WINAPI *GetText)(void *, LONG, ULONG *, LPWSTR);
    void *pad1[17];
    HRESULT (WINAPI *GetKeyList)(void *, void **);
} MY_WBEM_PATH_VTBL;

static void test_wmiutils(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx failed hr=0x%08lx", (unsigned long)hr);
    void *path = NULL;
    hr = CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, &path);
    CHECK(SUCCEEDED(hr) && path != NULL, "CoCreateInstance(CLSID_WbemDefPath) failed hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && path) {
        const MY_WBEM_PATH_VTBL *pvt = *(const MY_WBEM_PATH_VTBL **)path;
        const ULONG N = 40000u; /* > 32768 default tt_read_guest_wstr cap */
        WCHAR *big = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
        WCHAR *out = (WCHAR *)malloc((N + 64) * sizeof(WCHAR));
        CHECK(big && out, "malloc wmiutils strings failed");
        if (big && out) {
            for (ULONG i = 0; i < N; i++) big[i] = L'W';
            big[N] = 0;

            hr = pvt->SetText(path, 4 /* WBEMPATH_CREATE_ACCEPT_ALL */, L"TestClass");
            CHECK(hr == S_OK, "IWbemPath::SetText(TestClass) failed hr=0x%08lx", (unsigned long)hr);
            void *kl = NULL;
            hr = pvt->GetKeyList(path, &kl);
            CHECK(hr == S_OK && kl != NULL, "IWbemPath::GetKeyList failed hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && kl) {
                const MY_WBEM_KEYLIST_VTBL *kvt = *(const MY_WBEM_KEYLIST_VTBL **)kl;
                hr = kvt->SetKey(kl, L"LongProp", 0, 8 /* CIM_STRING */, big);
                CHECK(hr == S_OK, "IWbemPathKeyList::SetKey(40000 WCHARs) failed hr=0x%08lx", (unsigned long)hr);
                ULONG nlen = 0, vlen = (N + 64) * sizeof(WCHAR), cim = 0;
                hr = kvt->GetKey(kl, 0, 0, &nlen, NULL, &vlen, out, &cim);
                CHECK(hr == S_OK && vlen == (N + 1) * sizeof(WCHAR) && out[0] == L'W' && out[N - 1] == L'W',
                      "IWbemPathKeyList::GetKey(40000 WCHARs) failed hr=0x%08lx vlen=%lu",
                      (unsigned long)hr, (unsigned long)vlen);
                kvt->Release(kl);
            }

            /* Also test SetText with a > 32768 WCHAR path literal */
            WCHAR *full = (WCHAR *)malloc((N + 32) * sizeof(WCHAR));
            if (full) {
                memcpy(full, L"TestClass.K=\"", 13 * sizeof(WCHAR));
                memcpy(full + 13, big, N * sizeof(WCHAR));
                full[13 + N] = L'"';
                full[14 + N] = 0;
                hr = pvt->SetText(path, 4, full);
                CHECK(hr == S_OK, "IWbemPath::SetText(>32768 WCHARs) failed hr=0x%08lx", (unsigned long)hr);
                free(full);
            }
        }
        free(big);
        free(out);
        pvt->Release(path);
    }
    CoUninitialize();
}

int main(void)
{
    test_xaudio2_voice();
    test_gamingtcui();
    test_kbdlayout();
    test_ntdll_proc_rtl();
    test_ntdll_propset();
    test_p2_security_ext();
    test_profile();
    test_shlwapi_ext();
    test_wpcap();
    test_propsheet();
    test_wmiutils();

    if (g_fail) {
        fprintf(stderr, "TEST_ALIM_SUBTBL_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_ALIM_SUBTBL_1440 OK\n");
    return 0;
}
