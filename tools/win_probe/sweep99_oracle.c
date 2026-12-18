/*
 * sweep99_oracle.c - Wave #20 Sweep Pack 99:
 *                    Zero-Probe P1 Runtime/Media/USB/Input & P2 Crypto/Licensing/Signing Oracle
 *                    (5 domains x 200 steps = 1,000 stateful transitions)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s99_rtwq_evr_media    (200 steps): rtworkq.dll (~32 exports), evr.dll (~19 exports),
 *                                  quartz.dll (5/5), wmvcore.dll (~14), hrtfapo.dll (5/5),
 *                                  ksuser.dll (8/8).
 *   2. fuzz.s99_winusb_ninput_shcore (200 steps): winusb.dll (22/22), ninput.dll (23/24),
 *                                  shcore.dll (~21).
 *   3. fuzz.s99_bcp_rsaenh_sspi   (200 steps): bcryptprimitives.dll (11/11),
 *                                  rsaenh.dll (26/26, CRYPT_VERIFYCONTEXT only), sspicli.dll (~23).
 *   4. fuzz.s99_sppc_slc_wldp     (200 steps): sppc.dll (~20 read-only), slc.dll (~20 read-only),
 *                                  wldp.dll (~21 read-only). Zero mutating/ReArm/Install/Set APIs.
 *   5. fuzz.s99_sign_sip_cryptnet (200 steps): mssign32.dll (~18, CBT-guarded, no modal UI),
 *                                  mssip32.dll (7/7), softpub.dll (19/22, no trust dialogs),
 *                                  cryptnet.dll (14 offline/cache-only, zero network).
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define SECURITY_WIN32
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <sspi.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
/* Keep frame pointers on x86 so any undocumented stdcall delta cannot corrupt caller ESP on return. */
#pragma optimize("y", off)
#endif

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    size_t i;
    for (i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))

/* ---- Shared globals, COM helpers, & anti-UI CBT guard ---- */
static WCHAR g_tmp[MAX_PATH];
static HMODULE g_user32;
static HMODULE g_ole32;
static HMODULE g_advapi32;
static HMODULE g_crypt32;

static HHOOK   (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL    (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
static BOOL    (WINAPI *p_CryptAcquireContextW)(HCRYPTPROV *, LPCWSTR, LPCWSTR, DWORD, DWORD);
static BOOL    (WINAPI *p_CryptReleaseContext)(HCRYPTPROV, DWORD);
static BOOL    (WINAPI *p_CryptGenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
static BOOL    (WINAPI *p_CryptDestroyKey)(HCRYPTKEY);
static PCCERT_CONTEXT (WINAPI *p_CertCreateCertificateContext)(DWORD, const BYTE *, DWORD);
static BOOL    (WINAPI *p_CertFreeCertificateContext)(PCCERT_CONTEXT);
static HCERTSTORE (WINAPI *p_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
static BOOL    (WINAPI *p_CertCloseStore)(HCERTSTORE, DWORD);

static HHOOK g_cbt_hook;

static LRESULT CALLBACK sw99_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw99_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static void tmp_pathW(WCHAR *o, size_t on, const WCHAR *name)
{
    if (!g_tmp[0]) { o[0] = 0; return; }
    _snwprintf(o, on, L"%ls%ls", g_tmp, name);
    o[on - 1] = 0;
}

static int write_temp_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

/* Build a minimal valid PE32/PE32+ file on disk (copying our own running exe) */
static int copy_self_pe(const WCHAR *dst)
{
    WCHAR self[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!n || n >= MAX_PATH) return 0;
    return CopyFileW(self, dst, FALSE) ? 1 : 0;
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 64) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }

    g_user32   = LoadLibraryA("user32.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    g_advapi32 = LoadLibraryA("advapi32.dll");
    g_crypt32  = LoadLibraryA("crypt32.dll");

    LOAD(g_user32,   SetWindowsHookExW);
    LOAD(g_user32,   UnhookWindowsHookEx);
    LOAD(g_user32,   CallNextHookEx);
    LOAD(g_ole32,    CoInitializeEx);
    LOAD(g_ole32,    CoUninitialize);
    LOAD(g_ole32,    CoTaskMemFree);
    LOAD(g_ole32,    CreateStreamOnHGlobal);
    LOAD(g_advapi32, CryptAcquireContextW);
    LOAD(g_advapi32, CryptReleaseContext);
    LOAD(g_advapi32, CryptGenKey);
    LOAD(g_advapi32, CryptDestroyKey);
    LOAD(g_crypt32,  CertCreateCertificateContext);
    LOAD(g_crypt32,  CertFreeCertificateContext);
    LOAD(g_crypt32,  CertOpenStore);
    LOAD(g_crypt32,  CertCloseStore);
}

static void common_cleanup(void)
{
    cbt_disarm();
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[56], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
            cbt_disarm();
        }
    }
}

/* =========================================================================
 * Domain 1: fuzz.s99_rtwq_evr_media (200 steps)
 *   rtworkq.dll (~32), evr.dll (~19), quartz.dll (5/5), wmvcore.dll (~14),
 *   hrtfapo.dll (5/5), ksuser.dll (8/8).
 * ========================================================================= */

/* Minimal COM IRtwqAsyncCallback */
typedef struct sw99_rtwq_cb_vtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *This, REFIID riid, void **ppv);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *This);
    ULONG   (STDMETHODCALLTYPE *Release)(void *This);
    HRESULT (STDMETHODCALLTYPE *GetParameters)(void *This, DWORD *pdwFlags, DWORD *pdwQueue);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *This, void *pAsyncResult);
} sw99_rtwq_cb_vtbl;

typedef struct sw99_rtwq_cb_ {
    const sw99_rtwq_cb_vtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG invoked;
    HANDLE ev;
} sw99_rtwq_cb;

static const GUID kIID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IStream =
    { 0x0000000c, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IRtwqAsyncCallback =
    { 0xa27003d0, 0x2354, 0x4f2a, { 0x8d, 0x6a, 0xab, 0x7c, 0xff, 0x15, 0x43, 0x7e } };
static const GUID kIID_IRtwqPlatformEvents =
    { 0x63d9255a, 0x7ff1, 0x4b61, { 0x8f, 0xaf, 0xed, 0x64, 0x60, 0xd1, 0xaf, 0x53 } };
static const GUID kMFVideoFormat_NV12 =
    { 0x3231564E, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID kMFVideoFormat_RGB32 =
    { 0x00000016, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID kMFVideoFormat_YUY2 =
    { 0x32595559, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };

static HRESULT STDMETHODCALLTYPE rtwq_cb_qi(void *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IRtwqAsyncCallback)) {
        *ppv = This;
        InterlockedIncrement(&((sw99_rtwq_cb *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE rtwq_cb_addref(void *This)
{
    return (ULONG)InterlockedIncrement(&((sw99_rtwq_cb *)This)->refs);
}

static ULONG STDMETHODCALLTYPE rtwq_cb_release(void *This)
{
    return (ULONG)InterlockedDecrement(&((sw99_rtwq_cb *)This)->refs);
}

static HRESULT STDMETHODCALLTYPE rtwq_cb_getparams(void *This, DWORD *pdwFlags, DWORD *pdwQueue)
{
    (void)This;
    if (pdwFlags) *pdwFlags = 0;
    if (pdwQueue) *pdwQueue = 0;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE rtwq_cb_invoke(void *This, void *pAsyncResult)
{
    sw99_rtwq_cb *cb = (sw99_rtwq_cb *)This;
    (void)pAsyncResult;
    InterlockedIncrement(&cb->invoked);
    if (cb->ev) SetEvent(cb->ev);
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE rtwq_bg_invoke(void *This, void *pAsyncResult)
{
    (void)This; (void)pAsyncResult;
    return S_OK;
}

static const sw99_rtwq_cb_vtbl kRtwqCbVtbl = {
    rtwq_cb_qi, rtwq_cb_addref, rtwq_cb_release, rtwq_cb_getparams, rtwq_cb_invoke
};

static const sw99_rtwq_cb_vtbl kRtwqBgVtbl = {
    rtwq_cb_qi, rtwq_cb_addref, rtwq_cb_release, rtwq_cb_getparams, rtwq_bg_invoke
};

/* Minimal COM IRtwqPlatformEvents */
typedef struct sw99_rtwq_pev_vtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *This, REFIID riid, void **ppv);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *This);
    ULONG   (STDMETHODCALLTYPE *Release)(void *This);
    HRESULT (STDMETHODCALLTYPE *InitializationComplete)(void *This);
    HRESULT (STDMETHODCALLTYPE *ShutdownStart)(void *This);
    HRESULT (STDMETHODCALLTYPE *ShutdownComplete)(void *This);
} sw99_rtwq_pev_vtbl;

typedef struct sw99_rtwq_pev_ {
    const sw99_rtwq_pev_vtbl *lpVtbl;
    volatile LONG refs;
} sw99_rtwq_pev;

static HRESULT STDMETHODCALLTYPE rtwq_pev_qi(void *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kIID_IUnknown) || IsEqualGUID(riid, &kIID_IRtwqPlatformEvents)) {
        *ppv = This;
        InterlockedIncrement(&((sw99_rtwq_pev *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rtwq_pev_addref(void *This) { return (ULONG)InterlockedIncrement(&((sw99_rtwq_pev *)This)->refs); }
static ULONG STDMETHODCALLTYPE rtwq_pev_release(void *This) { return (ULONG)InterlockedDecrement(&((sw99_rtwq_pev *)This)->refs); }
static HRESULT STDMETHODCALLTYPE rtwq_pev_noop(void *This) { (void)This; return S_OK; }

static const sw99_rtwq_pev_vtbl kRtwqPevVtbl = {
    rtwq_pev_qi, rtwq_pev_addref, rtwq_pev_release, rtwq_pev_noop, rtwq_pev_noop, rtwq_pev_noop
};

static void CALLBACK rtwq_periodic_noop(IUnknown *ctx) { (void)ctx; }

/* rtworkq function pointers */
static HRESULT (WINAPI *p_RtwqStartup)(void);
static HRESULT (WINAPI *p_RtwqShutdown)(void);
static HRESULT (WINAPI *p_RtwqLockPlatform)(void);
static HRESULT (WINAPI *p_RtwqUnlockPlatform)(void);
static HRESULT (WINAPI *p_RtwqAllocateWorkQueue)(DWORD, DWORD *);
static HRESULT (WINAPI *p_RtwqAllocateSerialWorkQueue)(DWORD, DWORD *);
static HRESULT (WINAPI *p_RtwqLockWorkQueue)(DWORD);
static HRESULT (WINAPI *p_RtwqLockSharedWorkQueue)(LPCWSTR, LONG, DWORD *, DWORD *);
static HRESULT (WINAPI *p_RtwqUnlockWorkQueue)(DWORD);
static HRESULT (WINAPI *p_RtwqCreateAsyncResult)(IUnknown *, void *, IUnknown *, void **);
static HRESULT (WINAPI *p_RtwqPutWorkItem)(DWORD, LONG, void *);
static HRESULT (WINAPI *p_RtwqInvokeCallback)(void *);
static HRESULT (WINAPI *p_RtwqScheduleWorkItem)(void *, INT64, UINT64 *);
static HRESULT (WINAPI *p_RtwqCancelWorkItem)(UINT64);
static HRESULT (WINAPI *p_RtwqPutWaitingWorkItem)(HANDLE, LONG, void *, UINT64 *);
static HRESULT (WINAPI *p_RtwqAddPeriodicCallback)(void (CALLBACK *)(IUnknown *), IUnknown *, DWORD *);
static HRESULT (WINAPI *p_RtwqRemovePeriodicCallback)(DWORD);
static HRESULT (WINAPI *p_RtwqSetDeadline)(DWORD, LONGLONG, HANDLE *);
static HRESULT (WINAPI *p_RtwqSetDeadline2)(DWORD, LONGLONG, LONGLONG, HANDLE *);
static HRESULT (WINAPI *p_RtwqCancelDeadline)(HANDLE);
static HRESULT (WINAPI *p_RtwqSetLongRunning)(DWORD, BOOL);
static HRESULT (WINAPI *p_RtwqBeginRegisterWorkQueueWithMMCSS)(DWORD, LPCWSTR, DWORD, LONG, void *, IUnknown *);
static HRESULT (WINAPI *p_RtwqEndRegisterWorkQueueWithMMCSS)(void *, DWORD *);
static HRESULT (WINAPI *p_RtwqBeginUnregisterWorkQueueWithMMCSS)(DWORD, void *, IUnknown *);
static HRESULT (WINAPI *p_RtwqEndUnregisterWorkQueueWithMMCSS)(void *);
static HRESULT (WINAPI *p_RtwqGetWorkQueueMMCSSClass)(DWORD, LPWSTR, DWORD *);
static HRESULT (WINAPI *p_RtwqGetWorkQueueMMCSSPriority)(DWORD, LONG *);
static HRESULT (WINAPI *p_RtwqGetWorkQueueMMCSSTaskId)(DWORD, DWORD *);
static HRESULT (WINAPI *p_RtwqJoinWorkQueue)(DWORD, HANDLE, HANDLE *);
static HRESULT (WINAPI *p_RtwqUnjoinWorkQueue)(DWORD, HANDLE);
static HRESULT (WINAPI *p_RtwqRegisterPlatformEvents)(void *);
static HRESULT (WINAPI *p_RtwqUnregisterPlatformEvents)(void *);

/* evr function pointers */
static HRESULT (WINAPI *p_MFGetStrideForBitmapInfoHeader)(DWORD, DWORD, LONG *);
static HRESULT (WINAPI *p_MFGetPlaneSize)(DWORD, DWORD, DWORD, DWORD *);
static BOOL    (WINAPI *p_MFIsFormatYUV)(DWORD);
static DWORD   (WINAPI *p_MFGetUncompressedVideoFormat)(const void *);
static HRESULT (WINAPI *p_MFInitVideoFormat)(void *, DWORD);
static HRESULT (WINAPI *p_MFInitVideoFormat_RGB)(void *, DWORD, DWORD, DWORD);
static HRESULT (WINAPI *p_MFConvertColorInfoToDXVA)(DWORD *, const void *);
static HRESULT (WINAPI *p_MFConvertColorInfoFromDXVA)(void *, DWORD);
static HRESULT (WINAPI *p_MFConvertToFP16Array)(WORD *, const float *, DWORD);
static HRESULT (WINAPI *p_MFConvertFromFP16Array)(float *, const WORD *, DWORD);
static HRESULT (WINAPI *p_MFCopyImage)(BYTE *, LONG, const BYTE *, LONG, DWORD, DWORD);
static HRESULT (WINAPI *p_MFCreateVideoMediaType)(const void *, void **);
static HRESULT (WINAPI *p_MFCreateVideoMediaTypeFromSubtype)(const GUID *, void **);
static HRESULT (WINAPI *p_MFCreateVideoMediaTypeFromBitMapInfoHeader)(const BITMAPINFOHEADER *, DWORD, DWORD, DWORD, UINT64, UINT64, UINT64, DWORD, void **);
static HRESULT (WINAPI *p_MFCreateVideoMediaTypeFromVideoInfoHeader)(const void *, DWORD, DWORD, DWORD, DWORD, UINT64, const GUID *, void **);
static HRESULT (WINAPI *p_MFCreateVideoMediaTypeFromVideoInfoHeader2)(const void *, DWORD, UINT64, const GUID *, void **);
static HRESULT (WINAPI *p_MFCreateVideoSampleAllocator)(REFIID, void **);
static HRESULT (WINAPI *p_MFCreateDXSurfaceBuffer)(REFIID, IUnknown *, BOOL, void **);
static HRESULT (WINAPI *p_MFCreateVideoSampleFromSurface)(IUnknown *, void **);

/* quartz function pointers */
static DWORD (WINAPI *p_AMGetErrorTextA)(HRESULT, LPSTR, DWORD);
static DWORD (WINAPI *p_AMGetErrorTextW)(HRESULT, LPWSTR, DWORD);
static LONG  (WINAPI *p_AmpFactorToDB)(LONG);
static LONG  (WINAPI *p_DBToAmpFactor)(LONG);
static void  (WINAPI *p_GetProxyDllInfo)(const void ***, const CLSID **);

/* wmvcore function pointers */
static HRESULT (WINAPI *p_WMCheckURLScheme)(LPCWSTR);
static HRESULT (WINAPI *p_WMCheckURLExtension)(LPCWSTR);
static HRESULT (WINAPI *p_WMValidateData)(BYTE *, DWORD *);
static HRESULT (WINAPI *p_WMIsAvailableOffline)(LPCWSTR, LPCWSTR, BOOL *);
static HRESULT (WINAPI *p_WMIsContentProtected)(LPCWSTR, BOOL *);
static HRESULT (WINAPI *p_WMCreateProfileManager)(void **);
static HRESULT (WINAPI *p_WMCreateEditor)(void **);
static HRESULT (WINAPI *p_WMCreateIndexer)(void **);
static HRESULT (WINAPI *p_WMCreateReader)(IUnknown *, DWORD, void **);
static HRESULT (WINAPI *p_WMCreateSyncReader)(IUnknown *, DWORD, void **);
static HRESULT (WINAPI *p_WMCreateWriter)(IUnknown *, void **);
static HRESULT (WINAPI *p_WMCreateWriterFileSink)(void **);
static HRESULT (WINAPI *p_WMCreateWriterNetworkSink)(void **);
static HRESULT (WINAPI *p_WMCreateWriterPushSink)(void **);

/* hrtfapo function pointers */
static BOOL    (WINAPI *p_IsHrtfApoAvailable)(void);
static UINT32  (WINAPI *p_GetHrtfEngineMinFrameCount)(void);
static HRESULT (WINAPI *p_CreateHrtfApo)(const void *, void **);
static HRESULT (WINAPI *p_CreateHrtfApoWithDatasetType)(const void *, UINT32, void **);
static HRESULT (WINAPI *p_CreateHrtfEngineFactory)(REFIID, void **);

/* ksuser function pointers */
static DWORD   (WINAPI *p_KsCreateAllocator)(HANDLE, void *, HANDLE *);
static HRESULT (WINAPI *p_KsCreateAllocator2)(HANDLE, void *, HANDLE *);
static DWORD   (WINAPI *p_KsCreateClock)(HANDLE, void *, HANDLE *);
static HRESULT (WINAPI *p_KsCreateClock2)(HANDLE, void *, HANDLE *);
static DWORD   (WINAPI *p_KsCreatePin)(HANDLE, void *, DWORD, HANDLE *);
static HRESULT (WINAPI *p_KsCreatePin2)(HANDLE, void *, DWORD, HANDLE *);
static DWORD   (WINAPI *p_KsCreateTopologyNode)(HANDLE, void *, DWORD, HANDLE *);
static HRESULT (WINAPI *p_KsCreateTopologyNode2)(HANDLE, void *, DWORD, HANDLE *);

static struct {
    HMODULE m_rtwq, m_evr, m_quartz, m_wmv, m_hrtf, m_ks;
    int com_inited;
    int rtwq_started;
    DWORD q_id;
    DWORD serial_q_id;
    sw99_rtwq_cb cb;
    sw99_rtwq_cb cb_bg;
    sw99_rtwq_pev pev;
} D1;

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    switch (op) {
    case 0: { /* rtworkq: platform/queue lock, allocate, serial queue, shared queue */
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL, h4 = E_NOTIMPL, h5 = E_NOTIMPL;
        DWORD q = 0, sq = 0, shq = 0, tid = 0;
        if (p_RtwqLockPlatform && p_RtwqUnlockPlatform) {
            h1 = p_RtwqLockPlatform();
            if (SUCCEEDED(h1)) p_RtwqUnlockPlatform();
        }
        if (p_RtwqAllocateWorkQueue && p_RtwqUnlockWorkQueue) {
            h2 = p_RtwqAllocateWorkQueue((a & 1u) ? 4u : 0u /* STANDARD/MULTITHREADED */, (a & 2u) ? &q : NULL);
            if (SUCCEEDED(h2) && q) {
                if (p_RtwqLockWorkQueue) {
                    h3 = p_RtwqLockWorkQueue(q);
                    if (SUCCEEDED(h3)) p_RtwqUnlockWorkQueue(q);
                }
                if (p_RtwqAllocateSerialWorkQueue) {
                    h4 = p_RtwqAllocateSerialWorkQueue(q, &sq);
                    if (SUCCEEDED(h4) && sq) p_RtwqUnlockWorkQueue(sq);
                }
                p_RtwqUnlockWorkQueue(q);
            }
        }
        if (p_RtwqLockSharedWorkQueue && p_RtwqUnlockWorkQueue) {
            h5 = p_RtwqLockSharedWorkQueue((b & 1u) ? L"Playback" : L"", 0, &tid, &shq);
            if (SUCCEEDED(h5) && shq) p_RtwqUnlockWorkQueue(shq);
        }
        snprintf(out, on, "rtwq_q:%08lX,%08lX,%08lX,%08lX,%08lX,q=%d,sq=%d,sh=%d",
                 H(h1), H(h2), H(h3), H(h4), H(h5), q != 0, sq != 0, shq != 0);
        break;
    }
    case 1: { /* rtworkq: async result, invoke, put/schedule/cancel/waiting work items */
        HRESULT h_cr = E_NOTIMPL, h_inv = E_NOTIMPL, h_put = E_NOTIMPL, h_sch = E_NOTIMPL, h_can = E_NOTIMPL, h_wait = E_NOTIMPL;
        void *ar = NULL;
        UINT64 key = 0, wkey = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        int is_sync = ((b & 3u) == 0 || (b & 3u) == 1);
        void *use_cb = (a & 1u) ? (is_sync ? (void *)&D1.cb : (void *)&D1.cb_bg) : NULL;
        int inv_seen = 0;
        if (p_RtwqCreateAsyncResult) {
            if (is_sync) {
                InterlockedExchange(&D1.cb.invoked, 0);
                if (D1.cb.ev) ResetEvent(D1.cb.ev);
            }
            h_cr = p_RtwqCreateAsyncResult(NULL, use_cb, NULL, (a & 2u) ? NULL : &ar);
            if (SUCCEEDED(h_cr) && ar) {
                if (use_cb) {
                    if ((b & 3u) == 0 && p_RtwqInvokeCallback) {
                        h_inv = p_RtwqInvokeCallback(ar);
                        if (SUCCEEDED(h_inv) && D1.cb.ev) {
                            WaitForSingleObject(D1.cb.ev, 2000);
                            inv_seen = (D1.cb.invoked > 0);
                        }
                    } else if ((b & 3u) == 1 && p_RtwqPutWorkItem && D1.q_id) {
                        h_put = p_RtwqPutWorkItem(D1.q_id, 0, ar);
                        if (SUCCEEDED(h_put) && D1.cb.ev) {
                            WaitForSingleObject(D1.cb.ev, 2000);
                            inv_seen = (D1.cb.invoked > 0);
                        }
                    } else if ((b & 3u) == 2 && p_RtwqScheduleWorkItem && p_RtwqCancelWorkItem) {
                        h_sch = p_RtwqScheduleWorkItem(ar, -60000, &key);
                        if (SUCCEEDED(h_sch) && key) h_can = p_RtwqCancelWorkItem(key);
                    } else if (p_RtwqPutWaitingWorkItem && p_RtwqCancelWorkItem && ev) {
                        h_wait = p_RtwqPutWaitingWorkItem(ev, 0, ar, &wkey);
                        if (SUCCEEDED(h_wait) && wkey) h_can = p_RtwqCancelWorkItem(wkey);
                    }
                }
                IUnknown_Release((IUnknown *)ar);
            }
        }
        if (ev) CloseHandle(ev);
        snprintf(out, on, "rtwq_wi:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,inv=%d",
                 H(h_cr), H(h_inv), H(h_put), H(h_sch), H(h_wait), H(h_can), inv_seen);
        break;
    }
    case 2: { /* rtworkq: periodic, deadline, long-running, MMCSS query/reg, join, platform events */
        HRESULT h_per = E_NOTIMPL, h_rper = E_NOTIMPL, h_dl = E_NOTIMPL, h_dl2 = E_NOTIMPL, h_lr = E_NOTIMPL;
        HRESULT h_mc = E_NOTIMPL, h_mp = E_NOTIMPL, h_mt = E_NOTIMPL, h_j = E_NOTIMPL, h_pe = E_NOTIMPL;
        DWORD pkey = 0, clen = 32, tid = 0;
        LONG prio = 0;
        WCHAR cls[32];
        HANDLE dreq = NULL, dreq2 = NULL, jcookie = NULL;
        if (p_RtwqAddPeriodicCallback && p_RtwqRemovePeriodicCallback) {
            h_per = p_RtwqAddPeriodicCallback((a & 1u) ? rtwq_periodic_noop : NULL, NULL, &pkey);
            if (SUCCEEDED(h_per) && pkey) h_rper = p_RtwqRemovePeriodicCallback(pkey);
        }
        if (D1.q_id) {
            if (p_RtwqSetDeadline && p_RtwqCancelDeadline) {
                h_dl = p_RtwqSetDeadline((b & 1u) ? D1.q_id : 0xDEADu, 5000000LL, &dreq);
                if (SUCCEEDED(h_dl) && dreq) p_RtwqCancelDeadline(dreq);
            }
            if (p_RtwqSetDeadline2 && p_RtwqCancelDeadline) {
                h_dl2 = p_RtwqSetDeadline2(D1.q_id, 5000000LL, 1000000LL, &dreq2);
                if (SUCCEEDED(h_dl2) && dreq2) p_RtwqCancelDeadline(dreq2);
            }
            if (p_RtwqSetLongRunning) h_lr = p_RtwqSetLongRunning(D1.q_id, (c & 1u) ? TRUE : FALSE);
            if (p_RtwqGetWorkQueueMMCSSClass) h_mc = p_RtwqGetWorkQueueMMCSSClass(D1.q_id, cls, &clen);
            if (p_RtwqGetWorkQueueMMCSSPriority) h_mp = p_RtwqGetWorkQueueMMCSSPriority(D1.q_id, &prio);
            if (p_RtwqGetWorkQueueMMCSSTaskId) h_mt = p_RtwqGetWorkQueueMMCSSTaskId(D1.q_id, &tid);
            if (p_RtwqJoinWorkQueue && p_RtwqUnjoinWorkQueue) {
                WCHAR jpath[MAX_PATH];
                if (GetTempPathW(MAX_PATH - 32, jpath) > 0) {
                    wcscat(jpath, L"sw99_rtwq_join.tmp");
                    HANDLE jhf = CreateFileW(jpath, GENERIC_READ | GENERIC_WRITE,
                                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                             NULL, CREATE_ALWAYS,
                                             FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE,
                                             NULL);
                    if (jhf != INVALID_HANDLE_VALUE) {
                        h_j = p_RtwqJoinWorkQueue(D1.q_id, jhf, &jcookie);
                        if (SUCCEEDED(h_j) && jcookie) p_RtwqUnjoinWorkQueue(D1.q_id, jcookie);
                        CloseHandle(jhf);
                    }
                }
            }
        }
        if (p_RtwqRegisterPlatformEvents && p_RtwqUnregisterPlatformEvents) {
            h_pe = p_RtwqRegisterPlatformEvents((d & 1u) ? (void *)&D1.pev : NULL);
            if (SUCCEEDED(h_pe)) p_RtwqUnregisterPlatformEvents((void *)&D1.pev);
        }
        if ((a & 7u) == 0 && p_RtwqBeginRegisterWorkQueueWithMMCSS && p_RtwqEndRegisterWorkQueueWithMMCSS &&
            p_RtwqBeginUnregisterWorkQueueWithMMCSS && p_RtwqEndUnregisterWorkQueueWithMMCSS) {
            /* Invalid-arg checks for async MMCSS begin/end without stalling */
            HRESULT hr_b1 = p_RtwqBeginRegisterWorkQueueWithMMCSS(0xDEADu, L"", 0, 0, NULL, NULL);
            HRESULT hr_e1 = p_RtwqEndRegisterWorkQueueWithMMCSS(NULL, &tid);
            HRESULT hr_b2 = p_RtwqBeginUnregisterWorkQueueWithMMCSS(0xDEADu, NULL, NULL);
            HRESULT hr_e2 = p_RtwqEndUnregisterWorkQueueWithMMCSS(NULL);
            snprintf(out, on, "rtwq_mm:%08lX,%08lX,%08lX,%08lX,mc=%08lX,mp=%08lX,mt=%08lX",
                     H(hr_b1), H(hr_e1), H(hr_b2), H(hr_e2), H(h_mc), H(h_mp), H(h_mt));
            break;
        }
        snprintf(out, on, "rtwq_ex:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
                 H(h_per), H(h_rper), H(h_dl), H(h_dl2), H(h_lr), H(h_mc), H(h_mp), H(h_mt), H(h_j), H(h_pe));
        break;
    }
    case 3: { /* evr.dll: stride, plane size, YUV check, FP16 conversions, MFCopyImage */
        static const DWORD fmts[] = { 0x3231564Eu /* NV12 */, 0x32595559u /* YUY2 */, 22u /* D3DFMT_X8R8G8B8 */, 21u /* A8R8G8B8 */, 0x30323449u /* I420 */, 0u };
        DWORD fmt = fmts[a % 6u];
        DWORD w = (b % 4u == 0) ? 0u : (16u * (1u + (b % 8u)));
        DWORD h = (c % 4u == 0) ? 0u : (16u * (1u + (c % 8u)));
        LONG stride = 0;
        DWORD plane = 0;
        BOOL is_yuv = p_MFIsFormatYUV ? p_MFIsFormatYUV(fmt) : -1;
        HRESULT h_st = p_MFGetStrideForBitmapInfoHeader ? p_MFGetStrideForBitmapInfoHeader(fmt, w, (d & 1u) ? &stride : NULL) : E_NOTIMPL;
        HRESULT h_pl = p_MFGetPlaneSize ? p_MFGetPlaneSize(fmt, w, h, &plane) : E_NOTIMPL;
        float fin[4] = { 0.0f, 1.0f, -2.5f, 0.25f };
        WORD fp16[4] = { 0, 0, 0, 0 };
        float fout[4] = { 0, 0, 0, 0 };
        HRESULT h_to = p_MFConvertToFP16Array ? p_MFConvertToFP16Array(fp16, fin, 4) : E_NOTIMPL;
        HRESULT h_fr = p_MFConvertFromFP16Array ? p_MFConvertFromFP16Array(fout, fp16, 4) : E_NOTIMPL;
        BYTE src[32], dst[32];
        memset(src, (int)(0x10u + (a & 0x3Fu)), sizeof(src));
        memset(dst, 0, sizeof(dst));
        HRESULT h_cp = p_MFCopyImage ? p_MFCopyImage(dst, 8, src, 8, 8, 4) : E_NOTIMPL;
        snprintf(out, on, "evr_math:%08lX,st=%ld,%08lX,pl=%lu,yuv=%d,fp=%08lX,%08lX,%04X,%04X,cp=%08lX,%08X",
                 H(h_st), (long)stride, H(h_pl), H(plane), is_yuv != 0, H(h_to), H(h_fr),
                 (unsigned)fp16[1], (unsigned)fp16[2], H(h_cp), afnv(dst, sizeof(dst)));
        break;
    }
    case 4: { /* evr.dll: MFInitVideoFormat*, DXVA color info, MFCreateVideoMediaType* */
        uint64_t vf_buf[32]; /* 256 bytes, 8-byte aligned for MFVIDEOFORMAT (168 bytes) */
        memset(vf_buf, 0, sizeof(vf_buf));
        HRESULT h_init = E_NOTIMPL, h_rgb = E_NOTIMPL, h_to = E_NOTIMPL, h_fr = E_NOTIMPL;
        HRESULT h_mt1 = E_NOTIMPL, h_mt2 = E_NOTIMPL, h_mt3 = E_NOTIMPL;
        DWORD dxva = 0, uncomp = 0;
        void *mt = NULL;
        if (p_MFInitVideoFormat) h_init = p_MFInitVideoFormat(vf_buf, 1u + (a % 3u));
        if (p_MFInitVideoFormat_RGB) h_rgb = p_MFInitVideoFormat_RGB(vf_buf, 64, 48, 22u /* X8R8G8B8 */);
        if (p_MFGetUncompressedVideoFormat) uncomp = p_MFGetUncompressedVideoFormat(vf_buf);
        if (p_MFConvertColorInfoToDXVA) h_to = p_MFConvertColorInfoToDXVA(&dxva, vf_buf);
        if (p_MFConvertColorInfoFromDXVA) h_fr = p_MFConvertColorInfoFromDXVA(vf_buf, dxva);
        if (p_MFCreateVideoMediaType) {
            h_mt1 = p_MFCreateVideoMediaType((b & 1u) ? vf_buf : NULL, &mt);
            if (SUCCEEDED(h_mt1) && mt) { IUnknown_Release((IUnknown *)mt); mt = NULL; }
        }
        if (p_MFCreateVideoMediaTypeFromSubtype) {
            const GUID *sg = (c & 1u) ? &kMFVideoFormat_NV12 : ((c & 2u) ? &kMFVideoFormat_RGB32 : &kMFVideoFormat_YUY2);
            h_mt2 = p_MFCreateVideoMediaTypeFromSubtype(sg, &mt);
            if (SUCCEEDED(h_mt2) && mt) { IUnknown_Release((IUnknown *)mt); mt = NULL; }
        }
        if (p_MFCreateVideoMediaTypeFromBitMapInfoHeader) {
            BITMAPINFOHEADER bmi;
            memset(&bmi, 0, sizeof(bmi));
            bmi.biSize = sizeof(bmi);
            bmi.biWidth = 64;
            bmi.biHeight = 48;
            bmi.biPlanes = 1;
            bmi.biBitCount = 32;
            bmi.biCompression = BI_RGB;
            h_mt3 = p_MFCreateVideoMediaTypeFromBitMapInfoHeader(&bmi, 1, 1, 2, 0, 30, 1, 0, &mt);
            if (SUCCEEDED(h_mt3) && mt) { IUnknown_Release((IUnknown *)mt); mt = NULL; }
        }
        snprintf(out, on, "evr_fmt:%08lX,%08lX,u=%lu,dx=%08lX,%08lX,mt=%08lX,%08lX,%08lX",
                 H(h_init), H(h_rgb), H(uncomp), H(h_to), H(h_fr), H(h_mt1), H(h_mt2), H(h_mt3));
        break;
    }
    case 5: { /* evr.dll: VideoInfoHeader/2, SampleAllocator, DXSurfaceBuffer, VideoSampleFromSurface */
        HRESULT h_v1 = E_NOTIMPL, h_v2 = E_NOTIMPL, h_sa = E_NOTIMPL, h_dx = E_NOTIMPL, h_vs = E_NOTIMPL;
        void *obj = NULL;
        if (p_MFCreateVideoMediaTypeFromVideoInfoHeader) {
            h_v1 = p_MFCreateVideoMediaTypeFromVideoInfoHeader(NULL, 0, 1, 1, 2, 0, &kMFVideoFormat_RGB32, &obj);
            if (SUCCEEDED(h_v1) && obj) { IUnknown_Release((IUnknown *)obj); obj = NULL; }
        }
        if (p_MFCreateVideoMediaTypeFromVideoInfoHeader2) {
            h_v2 = p_MFCreateVideoMediaTypeFromVideoInfoHeader2(NULL, 0, 0, &kMFVideoFormat_RGB32, &obj);
            if (SUCCEEDED(h_v2) && obj) { IUnknown_Release((IUnknown *)obj); obj = NULL; }
        }
        if (p_MFCreateVideoSampleAllocator) {
            h_sa = p_MFCreateVideoSampleAllocator(&kIID_IUnknown, (a & 1u) ? &obj : NULL);
            if (SUCCEEDED(h_sa) && obj) { IUnknown_Release((IUnknown *)obj); obj = NULL; }
        }
        if (p_MFCreateDXSurfaceBuffer) {
            h_dx = p_MFCreateDXSurfaceBuffer(&kIID_IUnknown, NULL, FALSE, (b & 1u) ? &obj : NULL);
            if (SUCCEEDED(h_dx) && obj) { IUnknown_Release((IUnknown *)obj); obj = NULL; }
        }
        if (p_MFCreateVideoSampleFromSurface) {
            h_vs = p_MFCreateVideoSampleFromSurface(NULL, (c & 1u) ? &obj : NULL);
            if (SUCCEEDED(h_vs) && obj) { IUnknown_Release((IUnknown *)obj); obj = NULL; }
        }
        snprintf(out, on, "evr_obj:%08lX,%08lX,%08lX,%08lX,%08lX", H(h_v1), H(h_v2), H(h_sa), H(h_dx), H(h_vs));
        break;
    }
    case 6: { /* quartz.dll: all 5 exports */
        static const HRESULT hrs[] = { S_OK, S_FALSE, E_FAIL, E_INVALIDARG, (HRESULT)0x80040200u, (HRESULT)0x80040217u };
        HRESULT hrq = hrs[a % 6u];
        char ba[128];
        WCHAR bw[128];
        DWORD na = 0, nw = 0;
        LONG db = 0, amp = 0;
        const void **pinfo = NULL;
        const CLSID *pclsid = NULL;
        memset(ba, 0, sizeof(ba));
        memset(bw, 0, sizeof(bw));
        if (p_AMGetErrorTextA) na = p_AMGetErrorTextA(hrq, (b & 1u) ? ba : NULL, (b & 1u) ? 128 : 0);
        if (p_AMGetErrorTextW) nw = p_AMGetErrorTextW(hrq, (b & 2u) ? bw : NULL, (b & 2u) ? 128 : 0);
        if (p_AmpFactorToDB) db = p_AmpFactorToDB((LONG)(c % 20000u) - 5000);
        if (p_DBToAmpFactor) amp = p_DBToAmpFactor((LONG)(d % 12000u) - 10000);
        if (p_GetProxyDllInfo) p_GetProxyDllInfo(&pinfo, &pclsid);
        snprintf(out, on, "quartz:na=%d,nw=%d,db=%ld,amp=%ld,pi=%d,cl=%d",
                 na > 0, nw > 0, (long)db, (long)amp, pinfo != NULL, pclsid != NULL);
        break;
    }
    case 7: { /* wmvcore.dll: URL scheme/ext, ValidateData, Offline, ContentProtected */
        static const WCHAR *schemes[] = { L"http", L"mms", L"file", L"invalidscheme", L"", NULL };
        static const WCHAR *exts[]    = { L"test.wmv", L"test.asf", L"test.wma", L"test.mp3", L"test.xyz", NULL };
        HRESULT h_sc = p_WMCheckURLScheme ? p_WMCheckURLScheme(schemes[a % 6u]) : E_NOTIMPL;
        HRESULT h_ex = p_WMCheckURLExtension ? p_WMCheckURLExtension(exts[b % 6u]) : E_NOTIMPL;
        BYTE buf[32];
        DWORD sz = (c & 1u) ? 32u : 0u;
        memset(buf, (int)(c & 0xFFu), sizeof(buf));
        HRESULT h_vd = p_WMValidateData ? p_WMValidateData((c & 2u) ? buf : NULL, (c & 4u) ? &sz : NULL) : E_NOTIMPL;
        BOOL off = FALSE, prot = FALSE;
        HRESULT h_of = p_WMIsAvailableOffline ? p_WMIsAvailableOffline(L"file://C:/nonexistent_w20.wmv", NULL, (d & 1u) ? &off : NULL) : E_NOTIMPL;
        HRESULT h_pr = p_WMIsContentProtected ? p_WMIsContentProtected((d & 2u) ? L"C:\\nonexistent_w20.wmv" : NULL, &prot) : E_NOTIMPL;
        snprintf(out, on, "wmv_q:%08lX,%08lX,%08lX,sz=%lu,%08lX,o=%d,%08lX,p=%d",
                 H(h_sc), H(h_ex), H(h_vd), H(sz), H(h_of), off != 0, H(h_pr), prot != 0);
        break;
    }
    case 8: { /* wmvcore.dll: COM object creators (ProfileManager, Editor, Indexer, Reader, SyncReader, Writer, Sinks) */
        void *o = NULL;
        HRESULT hr = E_NOTIMPL;
        uint32_t which = a % 9u;
        int pass_null = (b & 3u) == 0;
        switch (which) {
        case 0: if (p_WMCreateProfileManager)    hr = p_WMCreateProfileManager(pass_null ? NULL : &o); break;
        case 1: if (p_WMCreateEditor)            hr = p_WMCreateEditor(pass_null ? NULL : &o); break;
        case 2: if (p_WMCreateIndexer)           hr = p_WMCreateIndexer(pass_null ? NULL : &o); break;
        case 3: if (p_WMCreateReader)            hr = p_WMCreateReader(NULL, 0, pass_null ? NULL : &o); break;
        case 4: if (p_WMCreateSyncReader)        hr = p_WMCreateSyncReader(NULL, 0, pass_null ? NULL : &o); break;
        case 5: if (p_WMCreateWriter)            hr = p_WMCreateWriter(NULL, pass_null ? NULL : &o); break;
        case 6: if (p_WMCreateWriterFileSink)    hr = p_WMCreateWriterFileSink(pass_null ? NULL : &o); break;
        case 7: if (p_WMCreateWriterNetworkSink) hr = p_WMCreateWriterNetworkSink(pass_null ? NULL : &o); break;
        case 8: if (p_WMCreateWriterPushSink)    hr = p_WMCreateWriterPushSink(pass_null ? NULL : &o); break;
        }
        int nonnull = (o != NULL);
        if (SUCCEEDED(hr) && o) IUnknown_Release((IUnknown *)o);
        snprintf(out, on, "wmv_cr:w=%u,n=%d,%08lX,o=%d", which, pass_null, H(hr), nonnull);
        break;
    }
    default: { /* hrtfapo.dll (5/5) + ksuser.dll (8/8) */
        BOOL avail = p_IsHrtfApoAvailable ? p_IsHrtfApoAvailable() : -1;
        UINT32 minf = p_GetHrtfEngineMinFrameCount ? p_GetHrtfEngineMinFrameCount() : 0;
        void *apo = NULL;
        HRESULT h_a1 = E_NOTIMPL, h_a2 = E_NOTIMPL, h_ef = E_NOTIMPL;
        if (p_CreateHrtfApo) {
            h_a1 = p_CreateHrtfApo(NULL, (a & 1u) ? &apo : NULL);
            if (SUCCEEDED(h_a1) && apo) { IUnknown_Release((IUnknown *)apo); apo = NULL; }
        }
        if (p_CreateHrtfApoWithDatasetType) {
            h_a2 = p_CreateHrtfApoWithDatasetType(NULL, (b & 1u), &apo);
            if (SUCCEEDED(h_a2) && apo) { IUnknown_Release((IUnknown *)apo); apo = NULL; }
        }
        if (p_CreateHrtfEngineFactory) {
            h_ef = p_CreateHrtfEngineFactory(&kIID_IUnknown, (c & 1u) ? &apo : NULL);
            if (SUCCEEDED(h_ef) && apo) { IUnknown_Release((IUnknown *)apo); apo = NULL; }
        }
        HANDLE kh = NULL;
        DWORD ks1 = 0xFFFFFFFFu, ks3 = 0xFFFFFFFFu;
        HRESULT ks2 = E_NOTIMPL, ks4 = E_NOTIMPL;
        switch (d & 3u) {
        case 0:
            if (p_KsCreateAllocator)  ks1 = p_KsCreateAllocator(NULL, NULL, &kh);
            if (p_KsCreateAllocator2) ks2 = p_KsCreateAllocator2(NULL, NULL, &kh);
            break;
        case 1:
            if (p_KsCreateClock)  ks1 = p_KsCreateClock(NULL, NULL, &kh);
            if (p_KsCreateClock2) ks2 = p_KsCreateClock2(NULL, NULL, &kh);
            break;
        case 2:
            if (p_KsCreatePin)  ks3 = p_KsCreatePin(NULL, NULL, 0, &kh);
            if (p_KsCreatePin2) ks4 = p_KsCreatePin2(NULL, NULL, 0, &kh);
            break;
        default:
            if (p_KsCreateTopologyNode)  ks3 = p_KsCreateTopologyNode(NULL, NULL, 0, &kh);
            if (p_KsCreateTopologyNode2) ks4 = p_KsCreateTopologyNode2(NULL, NULL, 0, &kh);
            break;
        }
        snprintf(out, on, "hrtf_ks:av=%d,mf=%u,%08lX,%08lX,%08lX,ks=%lu,%08lX,%lu,%08lX",
                 avail != 0, (unsigned)minf, H(h_a1), H(h_a2), H(h_ef), H(ks1), H(ks2), H(ks3), H(ks4));
        break;
    }
    }
}

static void fuzz_s99_rtwq_evr_media(void)
{
    int ok = 0;
    memset(&D1, 0, sizeof(D1));
    D1.cb.lpVtbl    = &kRtwqCbVtbl;
    D1.cb.refs      = 1;
    D1.cb_bg.lpVtbl = &kRtwqBgVtbl;
    D1.cb_bg.refs   = 1;
    D1.pev.lpVtbl   = &kRtwqPevVtbl;
    D1.pev.refs   = 1;

    GUARD_TRY
    if (p_CoInitializeEx) {
        HRESULT hci = p_CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(hci)) D1.com_inited = 1;
    }
    D1.m_rtwq   = LoadLibraryA("rtworkq.dll");
    D1.m_evr    = LoadLibraryA("evr.dll");
    D1.m_quartz = LoadLibraryA("quartz.dll");
    D1.m_wmv    = LoadLibraryA("wmvcore.dll");
    D1.m_hrtf   = LoadLibraryA("hrtfapo.dll");
    D1.m_ks     = LoadLibraryA("ksuser.dll");

    LOAD(D1.m_rtwq, RtwqStartup);
    LOAD(D1.m_rtwq, RtwqShutdown);
    LOAD(D1.m_rtwq, RtwqLockPlatform);
    LOAD(D1.m_rtwq, RtwqUnlockPlatform);
    LOAD(D1.m_rtwq, RtwqAllocateWorkQueue);
    LOAD(D1.m_rtwq, RtwqAllocateSerialWorkQueue);
    LOAD(D1.m_rtwq, RtwqLockWorkQueue);
    LOAD(D1.m_rtwq, RtwqLockSharedWorkQueue);
    LOAD(D1.m_rtwq, RtwqUnlockWorkQueue);
    LOAD(D1.m_rtwq, RtwqCreateAsyncResult);
    LOAD(D1.m_rtwq, RtwqPutWorkItem);
    LOAD(D1.m_rtwq, RtwqInvokeCallback);
    LOAD(D1.m_rtwq, RtwqScheduleWorkItem);
    LOAD(D1.m_rtwq, RtwqCancelWorkItem);
    LOAD(D1.m_rtwq, RtwqPutWaitingWorkItem);
    LOAD(D1.m_rtwq, RtwqAddPeriodicCallback);
    LOAD(D1.m_rtwq, RtwqRemovePeriodicCallback);
    LOAD(D1.m_rtwq, RtwqSetDeadline);
    LOAD(D1.m_rtwq, RtwqSetDeadline2);
    LOAD(D1.m_rtwq, RtwqCancelDeadline);
    LOAD(D1.m_rtwq, RtwqSetLongRunning);
    LOAD(D1.m_rtwq, RtwqBeginRegisterWorkQueueWithMMCSS);
    LOAD(D1.m_rtwq, RtwqEndRegisterWorkQueueWithMMCSS);
    LOAD(D1.m_rtwq, RtwqBeginUnregisterWorkQueueWithMMCSS);
    LOAD(D1.m_rtwq, RtwqEndUnregisterWorkQueueWithMMCSS);
    LOAD(D1.m_rtwq, RtwqGetWorkQueueMMCSSClass);
    LOAD(D1.m_rtwq, RtwqGetWorkQueueMMCSSPriority);
    LOAD(D1.m_rtwq, RtwqGetWorkQueueMMCSSTaskId);
    LOAD(D1.m_rtwq, RtwqJoinWorkQueue);
    LOAD(D1.m_rtwq, RtwqUnjoinWorkQueue);
    LOAD(D1.m_rtwq, RtwqRegisterPlatformEvents);
    LOAD(D1.m_rtwq, RtwqUnregisterPlatformEvents);

    LOAD(D1.m_evr, MFGetStrideForBitmapInfoHeader);
    LOAD(D1.m_evr, MFGetPlaneSize);
    LOAD(D1.m_evr, MFIsFormatYUV);
    LOAD(D1.m_evr, MFGetUncompressedVideoFormat);
    LOAD(D1.m_evr, MFInitVideoFormat);
    LOAD(D1.m_evr, MFInitVideoFormat_RGB);
    LOAD(D1.m_evr, MFConvertColorInfoToDXVA);
    LOAD(D1.m_evr, MFConvertColorInfoFromDXVA);
    LOAD(D1.m_evr, MFConvertToFP16Array);
    LOAD(D1.m_evr, MFConvertFromFP16Array);
    LOAD(D1.m_evr, MFCopyImage);
    LOAD(D1.m_evr, MFCreateVideoMediaType);
    LOAD(D1.m_evr, MFCreateVideoMediaTypeFromSubtype);
    LOAD(D1.m_evr, MFCreateVideoMediaTypeFromBitMapInfoHeader);
    LOAD(D1.m_evr, MFCreateVideoMediaTypeFromVideoInfoHeader);
    LOAD(D1.m_evr, MFCreateVideoMediaTypeFromVideoInfoHeader2);
    LOAD(D1.m_evr, MFCreateVideoSampleAllocator);
    LOAD(D1.m_evr, MFCreateDXSurfaceBuffer);
    LOAD(D1.m_evr, MFCreateVideoSampleFromSurface);

    LOAD(D1.m_quartz, AMGetErrorTextA);
    LOAD(D1.m_quartz, AMGetErrorTextW);
    LOAD(D1.m_quartz, AmpFactorToDB);
    LOAD(D1.m_quartz, DBToAmpFactor);
    LOAD(D1.m_quartz, GetProxyDllInfo);

    LOAD(D1.m_wmv, WMCheckURLScheme);
    LOAD(D1.m_wmv, WMCheckURLExtension);
    LOAD(D1.m_wmv, WMValidateData);
    LOAD(D1.m_wmv, WMIsAvailableOffline);
    LOAD(D1.m_wmv, WMIsContentProtected);
    LOAD(D1.m_wmv, WMCreateProfileManager);
    LOAD(D1.m_wmv, WMCreateEditor);
    LOAD(D1.m_wmv, WMCreateIndexer);
    LOAD(D1.m_wmv, WMCreateReader);
    LOAD(D1.m_wmv, WMCreateSyncReader);
    LOAD(D1.m_wmv, WMCreateWriter);
    LOAD(D1.m_wmv, WMCreateWriterFileSink);
    LOAD(D1.m_wmv, WMCreateWriterNetworkSink);
    LOAD(D1.m_wmv, WMCreateWriterPushSink);

    LOAD(D1.m_hrtf, IsHrtfApoAvailable);
    LOAD(D1.m_hrtf, GetHrtfEngineMinFrameCount);
    LOAD(D1.m_hrtf, CreateHrtfApo);
    LOAD(D1.m_hrtf, CreateHrtfApoWithDatasetType);
    LOAD(D1.m_hrtf, CreateHrtfEngineFactory);

    LOAD(D1.m_ks, KsCreateAllocator);
    LOAD(D1.m_ks, KsCreateAllocator2);
    LOAD(D1.m_ks, KsCreateClock);
    LOAD(D1.m_ks, KsCreateClock2);
    LOAD(D1.m_ks, KsCreatePin);
    LOAD(D1.m_ks, KsCreatePin2);
    LOAD(D1.m_ks, KsCreateTopologyNode);
    LOAD(D1.m_ks, KsCreateTopologyNode2);

    D1.cb.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (p_RtwqStartup && SUCCEEDED(p_RtwqStartup())) {
        D1.rtwq_started = 1;
        if (p_RtwqAllocateWorkQueue) p_RtwqAllocateWorkQueue(0, &D1.q_id);
    }
    GUARD_END

    ok = (D1.m_rtwq || D1.m_evr || D1.m_quartz || D1.m_wmv || D1.m_hrtf || D1.m_ks);
    run_domain("s99_rtwq_evr_media", 0x99010101ULL, 10, ok, "nodll", d1_step);

    GUARD_TRY
    if (D1.q_id && p_RtwqUnlockWorkQueue) p_RtwqUnlockWorkQueue(D1.q_id);
    if (D1.rtwq_started && p_RtwqShutdown) p_RtwqShutdown();
    if (D1.cb.ev) CloseHandle(D1.cb.ev);
    if (D1.com_inited && p_CoUninitialize) p_CoUninitialize();
    GUARD_END
}

/* =========================================================================
 * Domain 2: fuzz.s99_winusb_ninput_shcore (200 steps)
 *   winusb.dll (22/22), ninput.dll (23/24), shcore.dll (~21).
 * ========================================================================= */

#pragma pack(push, 1)
typedef struct sw99_winusb_setup_ {
    UCHAR  RequestType;
    UCHAR  Request;
    USHORT Value;
    USHORT Index;
    USHORT Length;
} sw99_winusb_setup;

typedef struct sw99_usb_common_desc_ {
    UCHAR bLength;
    UCHAR bDescriptorType;
} sw99_usb_common_desc;

typedef struct sw99_usb_config_desc_ {
    UCHAR  bLength;
    UCHAR  bDescriptorType;
    USHORT wTotalLength;
    UCHAR  bNumInterfaces;
    UCHAR  bConfigurationValue;
    UCHAR  iConfiguration;
    UCHAR  bmAttributes;
    UCHAR  MaxPower;
} sw99_usb_config_desc;

typedef struct sw99_usb_iface_desc_ {
    UCHAR bLength;
    UCHAR bDescriptorType;
    UCHAR bInterfaceNumber;
    UCHAR bAlternateSetting;
    UCHAR bNumEndpoints;
    UCHAR bInterfaceClass;
    UCHAR bInterfaceSubClass;
    UCHAR bInterfaceProtocol;
    UCHAR iInterface;
} sw99_usb_iface_desc;

typedef struct sw99_usb_ep_desc_ {
    UCHAR  bLength;
    UCHAR  bDescriptorType;
    UCHAR  bEndpointAddress;
    UCHAR  bmAttributes;
    USHORT wMaxPacketSize;
    UCHAR  bInterval;
} sw99_usb_ep_desc;
#pragma pack(pop)

/* winusb.dll (22 exports) */
static void *(WINAPI *p_WinUsb_ParseDescriptors)(void *, ULONG, void *, LONG);
static void *(WINAPI *p_WinUsb_ParseConfigurationDescriptor)(void *, void *, LONG, LONG, LONG, LONG, LONG);
static BOOL  (WINAPI *p_WinUsb_Initialize)(HANDLE, void **);
static BOOL  (WINAPI *p_WinUsb_Free)(void *);
static BOOL  (WINAPI *p_WinUsb_GetDescriptor)(void *, UCHAR, UCHAR, USHORT, PUCHAR, ULONG, PULONG);
static BOOL  (WINAPI *p_WinUsb_QueryDeviceInformation)(void *, ULONG, PULONG, PVOID);
static BOOL  (WINAPI *p_WinUsb_QueryInterfaceSettings)(void *, UCHAR, void *);
static BOOL  (WINAPI *p_WinUsb_QueryPipe)(void *, UCHAR, UCHAR, void *);
static BOOL  (WINAPI *p_WinUsb_GetAssociatedInterface)(void *, UCHAR, void **);
static BOOL  (WINAPI *p_WinUsb_GetCurrentAlternateSetting)(void *, PUCHAR);
static BOOL  (WINAPI *p_WinUsb_SetCurrentAlternateSetting)(void *, UCHAR);
static BOOL  (WINAPI *p_WinUsb_GetPipePolicy)(void *, UCHAR, ULONG, PULONG, PVOID);
static BOOL  (WINAPI *p_WinUsb_SetPipePolicy)(void *, UCHAR, ULONG, ULONG, PVOID);
static BOOL  (WINAPI *p_WinUsb_GetPowerPolicy)(void *, ULONG, PULONG, PVOID);
static BOOL  (WINAPI *p_WinUsb_SetPowerPolicy)(void *, ULONG, ULONG, PVOID);
static BOOL  (WINAPI *p_WinUsb_ReadPipe)(void *, UCHAR, PUCHAR, ULONG, PULONG, LPOVERLAPPED);
static BOOL  (WINAPI *p_WinUsb_WritePipe)(void *, UCHAR, PUCHAR, ULONG, PULONG, LPOVERLAPPED);
static BOOL  (WINAPI *p_WinUsb_ControlTransfer)(void *, sw99_winusb_setup, PUCHAR, ULONG, PULONG, LPOVERLAPPED);
static BOOL  (WINAPI *p_WinUsb_AbortPipe)(void *, UCHAR);
static BOOL  (WINAPI *p_WinUsb_FlushPipe)(void *, UCHAR);
static BOOL  (WINAPI *p_WinUsb_ResetPipe)(void *, UCHAR);
static BOOL  (WINAPI *p_WinUsb_GetOverlappedResult)(void *, LPOVERLAPPED, LPDWORD, BOOL);

/* ninput.dll (23 exports) */
typedef struct sw99_ic_cfg_ { UINT32 interactionId; UINT32 enable; } sw99_ic_cfg;
typedef struct sw99_cs_param_ { UINT32 threshold; float distance; } sw99_cs_param;
typedef struct sw99_ptr_info_ {
    UINT32 pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND   hwndTarget;
    POINT  ptPixelLocation;
    POINT  ptHimetricLocation;
    POINT  ptPixelLocationRaw;
    POINT  ptHimetricLocationRaw;
    DWORD  dwTime;
    UINT32 historyCount;
    INT32  InputData;
    DWORD  dwKeyStates;
    UINT64 PerformanceCount;
    UINT32 ButtonChangeType;
} sw99_ptr_info;

static void CALLBACK sw99_ic_cb(void *clientData, const void *output)
{
    (void)output;
    if (clientData) (*(LONG *)clientData)++;
}

static HRESULT (WINAPI *p_CreateInteractionContext)(HANDLE *);
static HRESULT (WINAPI *p_DestroyInteractionContext)(HANDLE);
static HRESULT (WINAPI *p_SetPropertyInteractionContext)(HANDLE, UINT32, UINT32);
static HRESULT (WINAPI *p_GetPropertyInteractionContext)(HANDLE, UINT32, UINT32 *);
static HRESULT (WINAPI *p_SetInteractionConfigurationInteractionContext)(HANDLE, UINT32, const sw99_ic_cfg *);
static HRESULT (WINAPI *p_GetInteractionConfigurationInteractionContext)(HANDLE, UINT32, sw99_ic_cfg *);
static HRESULT (WINAPI *p_SetInertiaParameterInteractionContext)(HANDLE, UINT32, float);
static HRESULT (WINAPI *p_GetInertiaParameterInteractionContext)(HANDLE, UINT32, float *);
static HRESULT (WINAPI *p_SetCrossSlideParametersInteractionContext)(HANDLE, UINT32, sw99_cs_param *);
static HRESULT (WINAPI *p_GetCrossSlideParameterInteractionContext)(HANDLE, UINT32, float *);
static HRESULT (WINAPI *p_SetMouseWheelParameterInteractionContext)(HANDLE, UINT32, float);
static HRESULT (WINAPI *p_GetMouseWheelParameterInteractionContext)(HANDLE, UINT32, float *);
static HRESULT (WINAPI *p_SetPivotInteractionContext)(HANDLE, float, float, float);
static HRESULT (WINAPI *p_RegisterOutputCallbackInteractionContext)(HANDLE, void (CALLBACK *)(void *, const void *), void *);
static HRESULT (WINAPI *p_GetStateInteractionContext)(HANDLE, const sw99_ptr_info *, UINT32 *);
static HRESULT (WINAPI *p_AddPointerInteractionContext)(HANDLE, UINT32);
static HRESULT (WINAPI *p_RemovePointerInteractionContext)(HANDLE, UINT32);
static HRESULT (WINAPI *p_ProcessPointerFramesInteractionContext)(HANDLE, UINT32, UINT32, const sw99_ptr_info *);
static HRESULT (WINAPI *p_BufferPointerPacketsInteractionContext)(HANDLE, UINT32, const sw99_ptr_info *);
static HRESULT (WINAPI *p_ProcessBufferedPacketsInteractionContext)(HANDLE);
static HRESULT (WINAPI *p_ProcessInertiaInteractionContext)(HANDLE);
static HRESULT (WINAPI *p_ResetInteractionContext)(HANDLE);
static HRESULT (WINAPI *p_StopInteractionContext)(HANDLE);

/* shcore.dll (~21 exports) */
static int     (WINAPI *p_GetScaleFactorForDevice)(int);
static UINT    (WINAPI *p_GetDpiForShellUIComponent)(int);
static HRESULT (WINAPI *p_CreateRandomAccessStreamOnFile)(PCWSTR, DWORD, REFIID, void **);
static HRESULT (WINAPI *p_CreateRandomAccessStreamOverStream)(IStream *, int, REFIID, void **);
static HRESULT (WINAPI *p_CreateStreamOverRandomAccessStream)(IUnknown *, REFIID, void **);
static HRESULT (WINAPI *p_IStream_ReadStr)(IStream *, PWSTR *);
static HRESULT (WINAPI *p_IStream_WriteStr)(IStream *, PCWSTR);
static HRESULT (WINAPI *p_IStream_Copy)(IStream *, IStream *, DWORD);
static LSTATUS (WINAPI *p_SHRegGetValueFromHKCUHKLM)(PCWSTR, PCWSTR, DWORD, DWORD *, void *, DWORD *);
static void    (WINAPI *p_SetProcessReference)(IUnknown *);
static HRESULT (WINAPI *p_GetProcessReference)(IUnknown **);
static HRESULT (WINAPI *p_IsProcessInIsolatedContainer)(BOOL *);
static HRESULT (WINAPI *p_IsProcessInWDAGContainer)(void *, BOOL *);
static BOOL    (WINAPI *p_SHCreateThreadWithHandle)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE, HANDLE *);
static DWORD   (WINAPI *p_SHTaskPoolGetUniqueContext)(void);
static HRESULT (WINAPI *p_SHTaskPoolQueueTask)(DWORD, DWORD, DWORD, DWORD, void *, void **);
static void    (WINAPI *p_SHTaskPoolAllowThreadReuse)(void);
static void    (WINAPI *p_SHTaskPoolSetThreadReuseAllowed)(BOOL);
static DWORD   (WINAPI *p_SHTaskPoolGetCurrentThreadLifetime)(void);
static HRESULT (WINAPI *p_RegisterScaleChangeEvent)(HANDLE, DWORD_PTR *);
static HRESULT (WINAPI *p_UnregisterScaleChangeEvent)(DWORD_PTR);

static DWORD WINAPI sw99_sh_thread_proc(void *p)
{
    if (p) InterlockedIncrement((volatile LONG *)p);
    return 0;
}

static struct {
    HMODULE m_winusb, m_ninput, m_shcore;
    int com_inited;
    HANDLE ic;
    LONG ic_cb_cnt;
    WCHAR ras_file[MAX_PATH];
} D2;

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    switch (op) {
    case 0: { /* winusb: synthetic USB descriptor chain parsing (valid + edge cases) */
        BYTE chain[64];
        memset(chain, 0, sizeof(chain));
        sw99_usb_config_desc *cfg = (sw99_usb_config_desc *)chain;
        sw99_usb_iface_desc  *if0 = (sw99_usb_iface_desc *)(chain + 9);
        sw99_usb_ep_desc     *ep0 = (sw99_usb_ep_desc *)(chain + 18);
        sw99_usb_iface_desc  *if1 = (sw99_usb_iface_desc *)(chain + 25);
        cfg->bLength = 9; cfg->bDescriptorType = 2; cfg->wTotalLength = 34; cfg->bNumInterfaces = 2; cfg->bConfigurationValue = 1;
        if0->bLength = 9; if0->bDescriptorType = 4; if0->bInterfaceNumber = 0; if0->bAlternateSetting = 0; if0->bNumEndpoints = 1; if0->bInterfaceClass = 0xFF;
        ep0->bLength = 7; ep0->bDescriptorType = 5; ep0->bEndpointAddress = 0x81; ep0->bmAttributes = 2; ep0->wMaxPacketSize = 64;
        if1->bLength = 9; if1->bDescriptorType = 4; if1->bInterfaceNumber = 1; if1->bAlternateSetting = 1; if1->bNumEndpoints = 0; if1->bInterfaceClass = 0x03;

        int mode = (int)(a % 5u);
        ULONG tot = 34;
        if (mode == 1) if0->bLength = 0;          /* zero-length corruption */
        else if (mode == 2) tot = 12;             /* truncated mid-interface */
        else if (mode == 3) cfg->wTotalLength = 9;/* config only */
        else if (mode == 4) ep0->bLength = 200;   /* oversized entry */

        sw99_usb_common_desc *p1 = NULL, *p2 = NULL;
        sw99_usb_iface_desc *pi = NULL;
        if (p_WinUsb_ParseDescriptors) {
            LONG dtype = (b % 3u == 0) ? 4 : ((b % 3u == 1) ? 5 : 99);
            p1 = (sw99_usb_common_desc *)p_WinUsb_ParseDescriptors(chain, tot, chain, dtype);
            if (p1) p2 = (sw99_usb_common_desc *)p_WinUsb_ParseDescriptors(chain, tot, (BYTE *)p1 + p1->bLength, dtype);
        }
        if (p_WinUsb_ParseConfigurationDescriptor) {
            LONG inum = (c & 1u) ? 1 : -1;
            LONG icls = (c & 2u) ? 0x03 : -1;
            pi = (sw99_usb_iface_desc *)p_WinUsb_ParseConfigurationDescriptor(cfg, cfg, inum, -1, icls, -1, -1);
        }
        snprintf(out, on, "wusb_p:m=%d,o1=%ld,o2=%ld,oi=%ld,ic=%u",
                 mode, p1 ? (long)((BYTE *)p1 - chain) : -1L,
                 p2 ? (long)((BYTE *)p2 - chain) : -1L,
                 pi ? (long)((BYTE *)pi - chain) : -1L,
                 pi ? (unsigned)pi->bInterfaceClass : 0u);
        break;
    }
    case 1: { /* winusb: Initialize/Free/GetDescriptor/QueryDeviceInfo/QueryInterface/QueryPipe/Assoc (NULL/invalid handle) */
        void *ih = NULL;
        BYTE buf[32];
        ULONG blen = sizeof(buf), xfer = 0;
        SetLastError(0);
        BOOL r1 = p_WinUsb_Initialize ? p_WinUsb_Initialize(INVALID_HANDLE_VALUE, (a & 1u) ? &ih : NULL) : -1;
        DWORD e1 = r1 ? 0 : GetLastError();
        BOOL r2 = p_WinUsb_Free ? p_WinUsb_Free(NULL) : -1;
        BOOL r3 = p_WinUsb_GetDescriptor ? p_WinUsb_GetDescriptor(NULL, 1, 0, 0, buf, sizeof(buf), &xfer) : -1;
        BOOL r4 = p_WinUsb_QueryDeviceInformation ? p_WinUsb_QueryDeviceInformation(NULL, 1, &blen, buf) : -1;
        BOOL r5 = p_WinUsb_QueryInterfaceSettings ? p_WinUsb_QueryInterfaceSettings(NULL, 0, buf) : -1;
        BOOL r6 = p_WinUsb_QueryPipe ? p_WinUsb_QueryPipe(NULL, 0, 0, buf) : -1;
        BOOL r7 = p_WinUsb_GetAssociatedInterface ? p_WinUsb_GetAssociatedInterface(NULL, 0, &ih) : -1;
        snprintf(out, on, "wusb_q:%d/%lu,%d,%d,%d,%d,%d,%d", r1 != 0, H(e1), r2 != 0, r3 != 0, r4 != 0, r5 != 0, r6 != 0, r7 != 0);
        break;
    }
    case 2: { /* winusb: AltSetting, PipePolicy, PowerPolicy, Read/Write/Control/Abort/Flush/Reset/Overlapped (NULL handle) */
        UCHAR alt = 0;
        BYTE val[8] = { 0 };
        ULONG vlen = sizeof(val), xfer = 0;
        DWORD ovx = 0;
        OVERLAPPED ov;
        sw99_winusb_setup sp;
        memset(&ov, 0, sizeof(ov));
        memset(&sp, 0, sizeof(sp));
        int grp = (int)(a & 1u);
        if (grp == 0) {
            BOOL r1 = p_WinUsb_GetCurrentAlternateSetting ? p_WinUsb_GetCurrentAlternateSetting(NULL, &alt) : -1;
            BOOL r2 = p_WinUsb_SetCurrentAlternateSetting ? p_WinUsb_SetCurrentAlternateSetting(NULL, 0) : -1;
            BOOL r3 = p_WinUsb_GetPipePolicy ? p_WinUsb_GetPipePolicy(NULL, 0x81, 1, &vlen, val) : -1;
            BOOL r4 = p_WinUsb_SetPipePolicy ? p_WinUsb_SetPipePolicy(NULL, 0x81, 1, 4, val) : -1;
            BOOL r5 = p_WinUsb_GetPowerPolicy ? p_WinUsb_GetPowerPolicy(NULL, 1, &vlen, val) : -1;
            BOOL r6 = p_WinUsb_SetPowerPolicy ? p_WinUsb_SetPowerPolicy(NULL, 1, 1, val) : -1;
            snprintf(out, on, "wusb_p1:%d,%d,%d,%d,%d,%d", r1 != 0, r2 != 0, r3 != 0, r4 != 0, r5 != 0, r6 != 0);
        } else {
            BOOL r1 = p_WinUsb_ReadPipe ? p_WinUsb_ReadPipe(NULL, 0x81, val, 8, &xfer, NULL) : -1;
            BOOL r2 = p_WinUsb_WritePipe ? p_WinUsb_WritePipe(NULL, 0x01, val, 8, &xfer, NULL) : -1;
            BOOL r3 = p_WinUsb_ControlTransfer ? p_WinUsb_ControlTransfer(NULL, sp, val, 8, &xfer, NULL) : -1;
            BOOL r4 = p_WinUsb_AbortPipe ? p_WinUsb_AbortPipe(NULL, 0x81) : -1;
            BOOL r5 = p_WinUsb_FlushPipe ? p_WinUsb_FlushPipe(NULL, 0x81) : -1;
            BOOL r6 = p_WinUsb_ResetPipe ? p_WinUsb_ResetPipe(NULL, 0x81) : -1;
            BOOL r7 = p_WinUsb_GetOverlappedResult ? p_WinUsb_GetOverlappedResult(NULL, &ov, &ovx, FALSE) : -1;
            snprintf(out, on, "wusb_p2:%d,%d,%d,%d,%d,%d,%d", r1 != 0, r2 != 0, r3 != 0, r4 != 0, r5 != 0, r6 != 0, r7 != 0);
        }
        break;
    }
    case 3: { /* ninput: Create/Destroy + Property Set/Get + Config Set/Get */
        HANDLE tmp_ic = NULL;
        HRESULT h_cr = p_CreateInteractionContext ? p_CreateInteractionContext((a & 7u) ? &tmp_ic : NULL) : E_NOTIMPL;
        HRESULT h_sp = E_NOTIMPL, h_gp = E_NOTIMPL, h_sc = E_NOTIMPL, h_gc = E_NOTIMPL, h_ds = E_NOTIMPL;
        UINT32 pval = 0;
        HANDLE target = tmp_ic ? tmp_ic : D2.ic;
        if (target) {
            UINT32 prop = 1u + (b % 3u); /* MEASUREMENT_UNITS, INTERACTION_UI_FEEDBACK, FILTER_POINTERS */
            if (p_SetPropertyInteractionContext) h_sp = p_SetPropertyInteractionContext(target, prop, (c & 1u));
            if (p_GetPropertyInteractionContext) h_gp = p_GetPropertyInteractionContext(target, prop, &pval);
            sw99_ic_cfg cfg[2] = { { 1u /* MANIPULATION */, 0x03u }, { 2u /* TAP */, 0x01u } };
            sw99_ic_cfg gcfg[2] = { { 1u, 0 }, { 2u, 0 } };
            if (p_SetInteractionConfigurationInteractionContext) h_sc = p_SetInteractionConfigurationInteractionContext(target, 2, cfg);
            if (p_GetInteractionConfigurationInteractionContext) h_gc = p_GetInteractionConfigurationInteractionContext(target, 2, gcfg);
            if (tmp_ic && p_DestroyInteractionContext) h_ds = p_DestroyInteractionContext(tmp_ic);
            snprintf(out, on, "nin_cfg:%08lX,%08lX,%08lX,pv=%u,%08lX,%08lX,en=%u,%08lX",
                     H(h_cr), H(h_sp), H(h_gp), (unsigned)pval, H(h_sc), H(h_gc), (unsigned)gcfg[0].enable, H(h_ds));
        } else {
            snprintf(out, on, "nin_cfg:%08lX,noic", H(h_cr));
        }
        break;
    }
    case 4: { /* ninput: Inertia, CrossSlide, MouseWheel, Pivot, Callback */
        HANDLE ic = (a & 7u) ? D2.ic : NULL;
        HRESULT h_si = E_NOTIMPL, h_gi = E_NOTIMPL, h_scs = E_NOTIMPL, h_gcs = E_NOTIMPL;
        HRESULT h_smw = E_NOTIMPL, h_gmw = E_NOTIMPL, h_piv = E_NOTIMPL, h_cb = E_NOTIMPL;
        float iv = 0.0f, csv = 0.0f, mwv = 0.0f;
        UINT32 ip = 1u + (b % 6u);
        if (p_SetInertiaParameterInteractionContext) h_si = p_SetInertiaParameterInteractionContext(ic, ip, 0.001f);
        if (p_GetInertiaParameterInteractionContext) h_gi = p_GetInertiaParameterInteractionContext(ic, ip, &iv);
        sw99_cs_param csp[2] = { { 0u, 10.0f }, { 1u, 20.0f } };
        if (p_SetCrossSlideParametersInteractionContext) h_scs = p_SetCrossSlideParametersInteractionContext(ic, 2, csp);
        if (p_GetCrossSlideParameterInteractionContext) h_gcs = p_GetCrossSlideParameterInteractionContext(ic, 0u, &csv);
        if (p_SetMouseWheelParameterInteractionContext) h_smw = p_SetMouseWheelParameterInteractionContext(ic, 1u + (c % 4u), 1.0f);
        if (p_GetMouseWheelParameterInteractionContext) h_gmw = p_GetMouseWheelParameterInteractionContext(ic, 1u + (c % 4u), &mwv);
        if (p_SetPivotInteractionContext) h_piv = p_SetPivotInteractionContext(ic, 10.0f, 20.0f, 5.0f);
        if (p_RegisterOutputCallbackInteractionContext)
            h_cb = p_RegisterOutputCallbackInteractionContext(ic, (d & 1u) ? sw99_ic_cb : NULL, &D2.ic_cb_cnt);
        snprintf(out, on, "nin_par:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,iv=%d",
                 H(h_si), H(h_gi), H(h_scs), H(h_gcs), H(h_smw), H(h_gmw), H(h_piv), H(h_cb), (int)(iv * 1000.0f));
        break;
    }
    case 5: { /* ninput: Add/Remove pointer, GetState, Buffer/Process packets/frames, Inertia, Stop, Reset */
        HANDLE ic = (a & 7u) ? D2.ic : NULL;
        UINT32 pid = 1u + (b & 3u);
        UINT32 st = 0;
        sw99_ptr_info pi;
        memset(&pi, 0, sizeof(pi));
        pi.pointerType = 2u; /* PT_TOUCH */
        pi.pointerId = pid;
        pi.frameId = 1u + (c & 15u);
        pi.pointerFlags = 0x00010006u; /* DOWN | INRANGE | INCONTACT */
        pi.ptPixelLocation.x = (LONG)(100 + (d & 31u));
        pi.ptPixelLocation.y = (LONG)(100 + ((d >> 5) & 31u));
        pi.ptPixelLocationRaw = pi.ptPixelLocation;
        pi.dwTime = 1000u + (c & 255u);
        pi.historyCount = 1;

        HRESULT h_add = p_AddPointerInteractionContext ? p_AddPointerInteractionContext(ic, pid) : E_NOTIMPL;
        HRESULT h_st  = p_GetStateInteractionContext ? p_GetStateInteractionContext(ic, &pi, &st) : E_NOTIMPL;
        HRESULT h_buf = p_BufferPointerPacketsInteractionContext ? p_BufferPointerPacketsInteractionContext(ic, 1, &pi) : E_NOTIMPL;
        HRESULT h_pb  = p_ProcessBufferedPacketsInteractionContext ? p_ProcessBufferedPacketsInteractionContext(ic) : E_NOTIMPL;
        HRESULT h_pf  = p_ProcessPointerFramesInteractionContext ? p_ProcessPointerFramesInteractionContext(ic, 1, 1, &pi) : E_NOTIMPL;
        HRESULT h_in  = p_ProcessInertiaInteractionContext ? p_ProcessInertiaInteractionContext(ic) : E_NOTIMPL;
        HRESULT h_rm  = p_RemovePointerInteractionContext ? p_RemovePointerInteractionContext(ic, pid) : E_NOTIMPL;
        HRESULT h_stp = p_StopInteractionContext ? p_StopInteractionContext(ic) : E_NOTIMPL;
        HRESULT h_rst = p_ResetInteractionContext ? p_ResetInteractionContext(ic) : E_NOTIMPL;
        snprintf(out, on, "nin_pkt:%08lX,%08lX,st=%u,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
                 H(h_add), H(h_st), (unsigned)st, H(h_buf), H(h_pb), H(h_pf), H(h_in), H(h_rm), H(h_stp), H(h_rst));
        break;
    }
    case 6: { /* shcore: DPI/Scale, Containers, ScaleChangeEvent */
        int sf = p_GetScaleFactorForDevice ? p_GetScaleFactorForDevice((int)(a % 3u)) : -1;
        UINT dpi = p_GetDpiForShellUIComponent ? p_GetDpiForShellUIComponent((int)(b % 3u)) : 0;
        BOOL iso = FALSE, wdag = FALSE;
        HRESULT h_iso = p_IsProcessInIsolatedContainer ? p_IsProcessInIsolatedContainer((c & 1u) ? &iso : NULL) : E_NOTIMPL;
        HRESULT h_wd  = p_IsProcessInWDAGContainer ? p_IsProcessInWDAGContainer(NULL, (c & 2u) ? &wdag : NULL) : E_NOTIMPL;
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        DWORD_PTR cookie = 0;
        HRESULT h_reg = E_NOTIMPL, h_unreg = E_NOTIMPL;
        if (p_RegisterScaleChangeEvent && p_UnregisterScaleChangeEvent) {
            h_reg = p_RegisterScaleChangeEvent((d & 1u) ? ev : NULL, &cookie);
            if (SUCCEEDED(h_reg) && cookie) h_unreg = p_UnregisterScaleChangeEvent(cookie);
        }
        if (ev) CloseHandle(ev);
        snprintf(out, on, "shc_env:sf=%d,dpi=%d,%08lX,%d,%08lX,%d,sc=%08lX,%08lX",
                 sf > 0, dpi > 0, H(h_iso), iso != 0, H(h_wd), wdag != 0, H(h_reg), H(h_unreg));
        break;
    }
    case 7: { /* shcore: IStream_WriteStr / IStream_ReadStr / IStream_Copy + RandomAccessStream bridges */
        IStream *s1 = NULL, *s2 = NULL;
        HRESULT h_ws = E_NOTIMPL, h_rs = E_NOTIMPL, h_cp = E_NOTIMPL;
        HRESULT h_rf = E_NOTIMPL, h_ros = E_NOTIMPL, h_sor = E_NOTIMPL;
        int match = 0;
        if (p_CreateStreamOnHGlobal && SUCCEEDED(p_CreateStreamOnHGlobal(NULL, TRUE, &s1)) && s1) {
            LARGE_INTEGER z; z.QuadPart = 0;
            const WCHAR *msg = (a & 1u) ? L"Wave20StreamProbe" : L"";
            if (p_IStream_WriteStr) h_ws = p_IStream_WriteStr(s1, msg);
            IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
            if (p_IStream_ReadStr) {
                PWSTR rd = NULL;
                h_rs = p_IStream_ReadStr(s1, &rd);
                if (SUCCEEDED(h_rs) && rd) {
                    match = (wcscmp(rd, msg) == 0);
                    if (p_CoTaskMemFree) p_CoTaskMemFree(rd);
                }
            }
            IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
            if (SUCCEEDED(p_CreateStreamOnHGlobal(NULL, TRUE, &s2)) && s2) {
                if (p_IStream_Copy) h_cp = p_IStream_Copy(s1, s2, 64);
                IStream_Release(s2);
            }
            if (p_CreateRandomAccessStreamOverStream) {
                IUnknown *ras = NULL;
                h_ros = p_CreateRandomAccessStreamOverStream(s1, 0, &kIID_IUnknown, (void **)&ras);
                if (SUCCEEDED(h_ros) && ras) {
                    if (p_CreateStreamOverRandomAccessStream) {
                        IStream *s3 = NULL;
                        h_sor = p_CreateStreamOverRandomAccessStream(ras, &kIID_IStream, (void **)&s3);
                        if (SUCCEEDED(h_sor) && s3) IStream_Release(s3);
                    }
                    IUnknown_Release(ras);
                }
            }
            IStream_Release(s1);
        }
        if (p_CreateRandomAccessStreamOnFile && D2.ras_file[0]) {
            IUnknown *rasf = NULL;
            h_rf = p_CreateRandomAccessStreamOnFile((b & 1u) ? D2.ras_file : L"Z:\\no_such_w20_file.bin", 0, &kIID_IUnknown, (void **)&rasf);
            if (SUCCEEDED(h_rf) && rasf) IUnknown_Release(rasf);
        }
        snprintf(out, on, "shc_stm:%08lX,%08lX,m=%d,%08lX,ras=%08lX,%08lX,%08lX",
                 H(h_ws), H(h_rs), match, H(h_cp), H(h_ros), H(h_sor), H(h_rf));
        break;
    }
    case 8: { /* shcore: SHRegGetValueFromHKCUHKLM + SetProcessReference/GetProcessReference */
        WCHAR buf[64];
        DWORD cb = sizeof(buf), ty = 0;
        LSTATUS lr = -1;
        if (p_SHRegGetValueFromHKCUHKLM) {
            const WCHAR *k = (a & 1u) ? L"Software\\TitaniaW20NonExistentKey" : L"Software\\Microsoft\\Windows\\CurrentVersion";
            const WCHAR *v = (a & 1u) ? L"NoVal" : L"ProgramFilesDir";
            lr = p_SHRegGetValueFromHKCUHKLM(k, v, 0x0000FFFFu /* SRRF_RT_ANY */, &ty, buf, &cb);
        }
        HRESULT h_g1 = E_NOTIMPL, h_g2 = E_NOTIMPL;
        IUnknown *old_ref = NULL, *cur_ref = NULL;
        if (p_GetProcessReference && p_SetProcessReference) {
            h_g1 = p_GetProcessReference(&old_ref);
            p_SetProcessReference(NULL);
            h_g2 = p_GetProcessReference(&cur_ref);
            if (cur_ref) IUnknown_Release(cur_ref);
            p_SetProcessReference(old_ref);
            if (old_ref) IUnknown_Release(old_ref);
        }
        snprintf(out, on, "shc_reg:lr=%ld,ok=%d,pr=%08lX,%08lX", (long)lr, lr == 0, H(h_g1), H(h_g2));
        break;
    }
    default: { /* shcore: SHCreateThreadWithHandle + SHTaskPool* */
        volatile LONG ran = 0;
        HANDLE th = NULL;
        BOOL th_ok = -1;
        if (p_SHCreateThreadWithHandle && (a & 3u) == 0) {
            th_ok = p_SHCreateThreadWithHandle(sw99_sh_thread_proc, (void *)&ran, 0, NULL, &th);
            if (th_ok && th) {
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
            }
        }
        DWORD uc1 = p_SHTaskPoolGetUniqueContext ? p_SHTaskPoolGetUniqueContext() : 0;
        DWORD uc2 = p_SHTaskPoolGetUniqueContext ? p_SHTaskPoolGetUniqueContext() : 0;
        if (p_SHTaskPoolAllowThreadReuse) p_SHTaskPoolAllowThreadReuse();
        if (p_SHTaskPoolSetThreadReuseAllowed) p_SHTaskPoolSetThreadReuseAllowed(TRUE);
        DWORD lt = p_SHTaskPoolGetCurrentThreadLifetime ? p_SHTaskPoolGetCurrentThreadLifetime() : 0;
        HRESULT h_qt = p_SHTaskPoolQueueTask ? p_SHTaskPoolQueueTask(0, 0, 0, 0, NULL, NULL) : E_NOTIMPL;
        snprintf(out, on, "shc_tp:th=%d,ran=%ld,uc=%d,lt=%d,qt=%08lX",
                 th_ok, (long)ran, uc1 != uc2, lt != 0xFFFFFFFFu, H(h_qt));
        break;
    }
    }
}

static void fuzz_s99_winusb_ninput_shcore(void)
{
    int ok = 0;
    memset(&D2, 0, sizeof(D2));

    GUARD_TRY
    if (p_CoInitializeEx) {
        HRESULT hci = p_CoInitializeEx(NULL, COINIT_MULTITHREADED);
        if (SUCCEEDED(hci)) D2.com_inited = 1;
    }
    D2.m_winusb = LoadLibraryA("winusb.dll");
    D2.m_ninput = LoadLibraryA("ninput.dll");
    D2.m_shcore = LoadLibraryA("shcore.dll");

    LOAD(D2.m_winusb, WinUsb_ParseDescriptors);
    LOAD(D2.m_winusb, WinUsb_ParseConfigurationDescriptor);
    LOAD(D2.m_winusb, WinUsb_Initialize);
    LOAD(D2.m_winusb, WinUsb_Free);
    LOAD(D2.m_winusb, WinUsb_GetDescriptor);
    LOAD(D2.m_winusb, WinUsb_QueryDeviceInformation);
    LOAD(D2.m_winusb, WinUsb_QueryInterfaceSettings);
    LOAD(D2.m_winusb, WinUsb_QueryPipe);
    LOAD(D2.m_winusb, WinUsb_GetAssociatedInterface);
    LOAD(D2.m_winusb, WinUsb_GetCurrentAlternateSetting);
    LOAD(D2.m_winusb, WinUsb_SetCurrentAlternateSetting);
    LOAD(D2.m_winusb, WinUsb_GetPipePolicy);
    LOAD(D2.m_winusb, WinUsb_SetPipePolicy);
    LOAD(D2.m_winusb, WinUsb_GetPowerPolicy);
    LOAD(D2.m_winusb, WinUsb_SetPowerPolicy);
    LOAD(D2.m_winusb, WinUsb_ReadPipe);
    LOAD(D2.m_winusb, WinUsb_WritePipe);
    LOAD(D2.m_winusb, WinUsb_ControlTransfer);
    LOAD(D2.m_winusb, WinUsb_AbortPipe);
    LOAD(D2.m_winusb, WinUsb_FlushPipe);
    LOAD(D2.m_winusb, WinUsb_ResetPipe);
    LOAD(D2.m_winusb, WinUsb_GetOverlappedResult);

    LOAD(D2.m_ninput, CreateInteractionContext);
    LOAD(D2.m_ninput, DestroyInteractionContext);
    LOAD(D2.m_ninput, SetPropertyInteractionContext);
    LOAD(D2.m_ninput, GetPropertyInteractionContext);
    LOAD(D2.m_ninput, SetInteractionConfigurationInteractionContext);
    LOAD(D2.m_ninput, GetInteractionConfigurationInteractionContext);
    LOAD(D2.m_ninput, SetInertiaParameterInteractionContext);
    LOAD(D2.m_ninput, GetInertiaParameterInteractionContext);
    LOAD(D2.m_ninput, SetCrossSlideParametersInteractionContext);
    LOAD(D2.m_ninput, GetCrossSlideParameterInteractionContext);
    LOAD(D2.m_ninput, SetMouseWheelParameterInteractionContext);
    LOAD(D2.m_ninput, GetMouseWheelParameterInteractionContext);
    LOAD(D2.m_ninput, SetPivotInteractionContext);
    LOAD(D2.m_ninput, RegisterOutputCallbackInteractionContext);
    LOAD(D2.m_ninput, GetStateInteractionContext);
    LOAD(D2.m_ninput, AddPointerInteractionContext);
    LOAD(D2.m_ninput, RemovePointerInteractionContext);
    LOAD(D2.m_ninput, ProcessPointerFramesInteractionContext);
    LOAD(D2.m_ninput, BufferPointerPacketsInteractionContext);
    LOAD(D2.m_ninput, ProcessBufferedPacketsInteractionContext);
    LOAD(D2.m_ninput, ProcessInertiaInteractionContext);
    LOAD(D2.m_ninput, ResetInteractionContext);
    LOAD(D2.m_ninput, StopInteractionContext);

    LOAD(D2.m_shcore, GetScaleFactorForDevice);
    LOAD(D2.m_shcore, GetDpiForShellUIComponent);
    LOAD(D2.m_shcore, CreateRandomAccessStreamOnFile);
    LOAD(D2.m_shcore, CreateRandomAccessStreamOverStream);
    LOAD(D2.m_shcore, CreateStreamOverRandomAccessStream);
    LOAD(D2.m_shcore, IStream_ReadStr);
    LOAD(D2.m_shcore, IStream_WriteStr);
    LOAD(D2.m_shcore, IStream_Copy);
    LOAD(D2.m_shcore, SHRegGetValueFromHKCUHKLM);
    LOAD(D2.m_shcore, SetProcessReference);
    LOAD(D2.m_shcore, GetProcessReference);
    LOAD(D2.m_shcore, IsProcessInIsolatedContainer);
    LOAD(D2.m_shcore, IsProcessInWDAGContainer);
    LOAD(D2.m_shcore, SHCreateThreadWithHandle);
    LOAD(D2.m_shcore, SHTaskPoolGetUniqueContext);
    LOAD(D2.m_shcore, SHTaskPoolQueueTask);
    LOAD(D2.m_shcore, SHTaskPoolAllowThreadReuse);
    LOAD(D2.m_shcore, SHTaskPoolSetThreadReuseAllowed);
    LOAD(D2.m_shcore, SHTaskPoolGetCurrentThreadLifetime);
    LOAD(D2.m_shcore, RegisterScaleChangeEvent);
    LOAD(D2.m_shcore, UnregisterScaleChangeEvent);

    if (p_CreateInteractionContext) p_CreateInteractionContext(&D2.ic);
    tmp_pathW(D2.ras_file, MAX_PATH, L"sw99_ras_test.bin");
    if (D2.ras_file[0]) write_temp_file(D2.ras_file, "Wave20RAS", 9);
    GUARD_END

    ok = (D2.m_winusb || D2.m_ninput || D2.m_shcore);
    run_domain("s99_winusb_ninput_shcore", 0x99020202ULL, 10, ok, "nodll", d2_step);

    GUARD_TRY
    if (D2.ic && p_DestroyInteractionContext) p_DestroyInteractionContext(D2.ic);
    if (D2.ras_file[0]) DeleteFileW(D2.ras_file);
    if (D2.com_inited && p_CoUninitialize) p_CoUninitialize();
    GUARD_END
}

/* =========================================================================
 * Domain 3: fuzz.s99_bcp_rsaenh_sspi (200 steps)
 *   bcryptprimitives.dll (11/11), rsaenh.dll (26/26, CRYPT_VERIFYCONTEXT),
 *   sspicli.dll (~23).
 * ========================================================================= */

/* bcryptprimitives.dll (11 exports) */
static BOOL     (WINAPI *p_ProcessPrng)(PBYTE, SIZE_T);
static BOOL     (WINAPI *p_ProcessPrngGuid)(GUID *);
static LONG     (WINAPI *p_GetHashInterface)(LPCWSTR, LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_GetCipherInterface)(LPCWSTR, LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_GetRngInterface)(LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_GetAsymmetricEncryptionInterface)(LPCWSTR, LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_GetSignatureInterface)(LPCWSTR, LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_GetSecretAgreementInterface)(LPCWSTR, LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_GetKeyDerivationInterface)(LPCWSTR, LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_GetKeyEncapsulationInterface)(LPCWSTR, LPCWSTR, void **, ULONG);
static LONG     (WINAPI *p_MSCryptConvertRsaPrivateBlobToFullRsaBlob)(const void *, ULONG, void *, ULONG, ULONG *);

/* rsaenh.dll (26 exports) */
typedef struct sw99_cp_vtable_a_ {
    DWORD Version;
    BOOL (WINAPI *FuncVerifyImage)(LPCSTR, BYTE *);
    FARPROC FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    LPSTR pszProvName;
} sw99_cp_vtable_a;

typedef struct sw99_cp_vtable_w_ {
    DWORD Version;
    BOOL (WINAPI *FuncVerifyImage)(LPCSTR, BYTE *);
    FARPROC FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    LPWSTR pszProvName;
} sw99_cp_vtable_w;

static BOOL WINAPI sw99_cp_verify_img(LPCSTR szImage, BYTE *pbSigData)
{
    (void)szImage; (void)pbSigData;
    return TRUE;
}

static BOOL (WINAPI *p_CPAcquireContext)(HCRYPTPROV *, LPCSTR, DWORD, const sw99_cp_vtable_a *);
static BOOL (WINAPI *p_CPAcquireContextW)(HCRYPTPROV *, LPCWSTR, DWORD, const sw99_cp_vtable_w *);
static BOOL (WINAPI *p_CPReleaseContext)(HCRYPTPROV, DWORD);
static BOOL (WINAPI *p_CPGenRandom)(HCRYPTPROV, DWORD, BYTE *);
static BOOL (WINAPI *p_CPCreateHash)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
static BOOL (WINAPI *p_CPHashData)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD);
static BOOL (WINAPI *p_CPDuplicateHash)(HCRYPTPROV, HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
static BOOL (WINAPI *p_CPGetHashParam)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CPSetHashParam)(HCRYPTPROV, HCRYPTHASH, DWORD, const BYTE *, DWORD);
static BOOL (WINAPI *p_CPDestroyHash)(HCRYPTPROV, HCRYPTHASH);
static BOOL (WINAPI *p_CPGenKey)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CPDeriveKey)(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CPDuplicateKey)(HCRYPTPROV, HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CPGetKeyParam)(HCRYPTPROV, HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CPSetKeyParam)(HCRYPTPROV, HCRYPTKEY, DWORD, const BYTE *, DWORD);
static BOOL (WINAPI *p_CPGetUserKey)(HCRYPTPROV, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CPExportKey)(HCRYPTPROV, HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CPImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
static BOOL (WINAPI *p_CPDestroyKey)(HCRYPTPROV, HCRYPTKEY);
static BOOL (WINAPI *p_CPEncrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CPDecrypt)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CPHashSessionKey)(HCRYPTPROV, HCRYPTHASH, HCRYPTKEY, DWORD);
static BOOL (WINAPI *p_CPSignHash)(HCRYPTPROV, HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);
static BOOL (WINAPI *p_CPVerifySignature)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCWSTR, DWORD);
static BOOL (WINAPI *p_CPGetProvParam)(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
static BOOL (WINAPI *p_CPSetProvParam)(HCRYPTPROV, DWORD, const BYTE *, DWORD);

/* sspicli.dll (~23 exports) + helpers */
typedef struct sw99_cred_target_info_w_ {
    LPWSTR TargetName;
    LPWSTR NetbiosServerName;
    LPWSTR DnsServerName;
    LPWSTR NetbiosDomainName;
    LPWSTR DnsDomainName;
    LPWSTR DnsTreeName;
    LPWSTR PackageName;
    ULONG  Flags;
    DWORD  CredTypeCount;
    LPDWORD CredTypes;
} sw99_cred_target_info_w;

static SECURITY_STATUS (SEC_ENTRY *p_SspiEncodeStringsAsAuthIdentity)(PCWSTR, PCWSTR, PCWSTR, void **);
static void            (SEC_ENTRY *p_SspiFreeAuthIdentity)(void *);
static void            (SEC_ENTRY *p_SspiLocalFree)(void *);
static SECURITY_STATUS (SEC_ENTRY *p_FreeContextBuffer)(void *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiValidateAuthIdentity)(void *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiCopyAuthIdentity)(void *, void **);
static SECURITY_STATUS (SEC_ENTRY *p_SspiCompareAuthIdentities)(void *, void *, PBOOLEAN, PBOOLEAN);
static BOOLEAN         (SEC_ENTRY *p_SspiIsAuthIdentityEncrypted)(void *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiEncryptAuthIdentity)(void *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiDecryptAuthIdentity)(void *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiEncryptAuthIdentityEx)(ULONG, void *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiDecryptAuthIdentityEx)(ULONG, void *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiExcludePackage)(void *, PCWSTR, void **);
static SECURITY_STATUS (SEC_ENTRY *p_SspiGetTargetHostName)(PCWSTR, PWSTR *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiGetComputerNameForSPN)(PCWSTR, PWSTR *);
static SECURITY_STATUS (SEC_ENTRY *p_SspiPrepareForCredRead)(void *, PCWSTR, PULONG, PCWSTR *);
static LONG            (WINAPI    *p_CredMarshalTargetInfo)(sw99_cred_target_info_w *, PUSHORT *, PULONG);
static LONG            (WINAPI    *p_CredUnmarshalTargetInfo)(PUSHORT, ULONG, sw99_cred_target_info_w **, PULONG);
static SECURITY_STATUS (SEC_ENTRY *p_SaslEnumerateProfilesA)(LPSTR *, ULONG *);
static SECURITY_STATUS (SEC_ENTRY *p_SaslEnumerateProfilesW)(LPWSTR *, ULONG *);
static SECURITY_STATUS (SEC_ENTRY *p_SaslIdentifyPackageA)(PSecBufferDesc, PSecPkgInfoA *);
static SECURITY_STATUS (SEC_ENTRY *p_SaslIdentifyPackageW)(PSecBufferDesc, PSecPkgInfoW *);
static SECURITY_STATUS (SEC_ENTRY *p_SaslGetProfilePackageA)(LPSTR, PSecPkgInfoA *);
static SECURITY_STATUS (SEC_ENTRY *p_SaslGetProfilePackageW)(LPWSTR, PSecPkgInfoW *);
static SECURITY_STATUS (SEC_ENTRY *p_SeciAllocateAndSetCallFlags)(ULONG, BOOLEAN *);
static SECURITY_STATUS (SEC_ENTRY *p_SeciAllocateAndSetIPAddress)(PUCHAR, ULONG, BOOLEAN *);
static void            (SEC_ENTRY *p_SeciFreeCallContext)(void);

static struct {
    HMODULE m_bcp, m_rsaenh, m_sspi, m_sec32;
    HCRYPTPROV hprov;
    HCRYPTKEY  hrsa_sign;
} D3;

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    (void)d;
    switch (op) {
    case 0: { /* bcryptprimitives: ProcessPrng, ProcessPrngGuid, MSCryptConvertRsaPrivateBlobToFullRsaBlob */
        BYTE buf[32];
        memset(buf, 0, sizeof(buf));
        SIZE_T sz = (a & 3u) == 0 ? 0 : 32;
        int r1 = p_ProcessPrng ? (p_ProcessPrng(buf, sz) != 0) : -1;
        int nz = 0;
        for (SIZE_T i = 0; i < sz; i++) if (buf[i]) nz = 1;
        GUID g;
        memset(&g, 0, sizeof(g));
        int r2 = p_ProcessPrngGuid ? (p_ProcessPrngGuid((b & 1u) ? &g : NULL) != 0) : -1;
        int v4 = (r2 == 1) && (((g.Data3 >> 12) & 0xFu) == 4u) && (((g.Data4[0] >> 6) & 0x3u) == 2u);
        ULONG res = 0;
        BYTE bad[32];
        memset(bad, 0, sizeof(bad));
        LONG st = p_MSCryptConvertRsaPrivateBlobToFullRsaBlob ?
            p_MSCryptConvertRsaPrivateBlobToFullRsaBlob((c & 1u) ? bad : NULL, (c & 1u) ? 32 : 0, NULL, 0, &res) : (LONG)0xC00000BBu;
        snprintf(out, on, "bcp_prng:r1=%d,nz=%d,r2=%d,v4=%d,rsa=%08lX", r1, sz ? nz : 0, r2, v4, H(st));
        break;
    }
    case 1: { /* bcryptprimitives: all 8 Get*Interface exports */
        void *ifc = NULL;
        LONG st = (LONG)0xC00000BBu;
        uint32_t w = a % 8u;
        const WCHAR *prov = L"Microsoft Primitive Provider";
        int null_out = (b & 3u) == 0;
        switch (w) {
        case 0: if (p_GetHashInterface)                 st = p_GetHashInterface(prov, L"SHA256", null_out ? NULL : &ifc, 0); break;
        case 1: if (p_GetCipherInterface)               st = p_GetCipherInterface(prov, L"AES", null_out ? NULL : &ifc, 0); break;
        case 2: if (p_GetRngInterface)                  st = p_GetRngInterface(prov, null_out ? NULL : &ifc, 0); break;
        case 3: if (p_GetAsymmetricEncryptionInterface) st = p_GetAsymmetricEncryptionInterface(prov, L"RSA", null_out ? NULL : &ifc, 0); break;
        case 4: if (p_GetSignatureInterface)            st = p_GetSignatureInterface(prov, L"RSA", null_out ? NULL : &ifc, 0); break;
        case 5: if (p_GetSecretAgreementInterface)      st = p_GetSecretAgreementInterface(prov, L"ECDH_P256", null_out ? NULL : &ifc, 0); break;
        case 6: if (p_GetKeyDerivationInterface)        st = p_GetKeyDerivationInterface(prov, L"SP800_108_CTR_HMAC", null_out ? NULL : &ifc, 0); break;
        case 7: if (p_GetKeyEncapsulationInterface)     st = p_GetKeyEncapsulationInterface(prov, L"ML-KEM", null_out ? NULL : &ifc, 0); break;
        }
        snprintf(out, on, "bcp_if:w=%u,n=%d,%08lX,o=%d", w, null_out, H(st), ifc != NULL);
        break;
    }
    case 2: { /* rsaenh: CPAcquireContext(A/W) + CPReleaseContext + CPGetProvParam + CPSetProvParam + CPGenRandom */
        HCRYPTPROV hp = 0;
        BOOL ok_a = FALSE, ok_rel = FALSE, ok_gp = FALSE, ok_sp = FALSE, ok_rnd = FALSE;
        BYTE pbuf[64], rnd[16];
        DWORD plen = sizeof(pbuf);
        memset(rnd, 0, sizeof(rnd));
        if ((a & 1u) == 0 && p_CPAcquireContext) {
            sw99_cp_vtable_a vt;
            memset(&vt, 0, sizeof(vt));
            vt.Version = 3;
            vt.FuncVerifyImage = sw99_cp_verify_img;
            vt.dwProvType = PROV_RSA_AES;
            ok_a = p_CPAcquireContext(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt);
        } else if (p_CPAcquireContextW) {
            sw99_cp_vtable_w vt;
            memset(&vt, 0, sizeof(vt));
            vt.Version = 3;
            vt.FuncVerifyImage = sw99_cp_verify_img;
            vt.dwProvType = PROV_RSA_AES;
            ok_a = p_CPAcquireContextW(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt);
        }
        if (ok_a && hp) {
            if (p_CPGetProvParam) ok_gp = p_CPGetProvParam(hp, PP_PROVTYPE, pbuf, &plen, 0);
            if (p_CPSetProvParam) ok_sp = p_CPSetProvParam(hp, PP_CLIENT_HWND, NULL, 0);
            if (p_CPGenRandom)    ok_rnd = p_CPGenRandom(hp, 16, rnd);
            if (p_CPReleaseContext) ok_rel = p_CPReleaseContext(hp, 0);
        }
        int nz = 0;
        for (int i = 0; i < 16; i++) if (rnd[i]) nz = 1;
        snprintf(out, on, "rsa_ctx:a=%d,gp=%d,pt=%lu,sp=%d,rnd=%d/%d,rel=%d",
                 ok_a != 0, ok_gp != 0, ok_gp ? H(*(DWORD *)pbuf) : 0ul, ok_sp != 0, ok_rnd != 0, nz, ok_rel != 0);
        break;
    }
    case 3: { /* rsaenh: CPCreateHash + CPHashData + CPDuplicateHash + CPGetHashParam + CPSetHashParam + CPDestroyHash */
        if (!D3.hprov || !p_CPCreateHash) { snprintf(out, on, "rsa_h:noctx"); break; }
        HCRYPTHASH hh = 0, hh2 = 0;
        ALG_ID alg = (a & 1u) ? CALG_SHA_256 : CALG_SHA1;
        BOOL c1 = p_CPCreateHash(D3.hprov, alg, 0, 0, &hh);
        BOOL h1 = FALSE, dup = FALSE, g1 = FALSE, g2 = FALSE, sh = FALSE;
        BYTE d1[32], d2[32];
        DWORD l1 = sizeof(d1), l2 = sizeof(d2);
        memset(d1, 0, sizeof(d1)); memset(d2, 0, sizeof(d2));
        if (c1 && hh) {
            BYTE msg[12] = "Wave20Hash!";
            if (p_CPHashData) h1 = p_CPHashData(D3.hprov, hh, msg, 11, 0);
            if (p_CPDuplicateHash) dup = p_CPDuplicateHash(D3.hprov, hh, NULL, 0, &hh2);
            if (p_CPGetHashParam) g1 = p_CPGetHashParam(D3.hprov, hh, HP_HASHVAL, d1, &l1, 0);
            if (dup && hh2 && p_CPGetHashParam) g2 = p_CPGetHashParam(D3.hprov, hh2, HP_HASHVAL, d2, &l2, 0);
            if (dup && hh2 && p_CPSetHashParam) sh = p_CPSetHashParam(D3.hprov, hh2, HP_HASHVAL, d1, 0);
            if (hh2 && p_CPDestroyHash) p_CPDestroyHash(D3.hprov, hh2);
            if (p_CPDestroyHash) p_CPDestroyHash(D3.hprov, hh);
        }
        int eq = (g1 && g2 && l1 == l2 && memcmp(d1, d2, l1) == 0);
        snprintf(out, on, "rsa_h:%d,%d,%d,%d,eq=%d,sh=%d,fnv=%08X", c1 != 0, h1 != 0, dup != 0, g1 != 0, eq, sh != 0, afnv(d1, l1));
        break;
    }
    case 4: { /* rsaenh: CPDeriveKey + CPDuplicateKey + CPGetKeyParam + CPSetKeyParam + CPEncrypt + CPDecrypt + CPHashSessionKey */
        if (!D3.hprov || !p_CPCreateHash || !p_CPDeriveKey) { snprintf(out, on, "rsa_k:noctx"); break; }
        HCRYPTHASH hh = 0, hh2 = 0;
        HCRYPTKEY hk = 0, hk2 = 0;
        BOOL ok_d = FALSE, ok_dup = FALSE, ok_gp = FALSE, ok_sp = FALSE, ok_enc = FALSE, ok_dec = FALSE, ok_hsk = FALSE;
        BYTE buf[64];
        DWORD blen = 16;
        memcpy(buf, "Wave20AES128Msg!", 16);
        if (p_CPCreateHash(D3.hprov, CALG_SHA_256, 0, 0, &hh)) {
            BYTE pw[8] = "seedkey";
            if (p_CPHashData) p_CPHashData(D3.hprov, hh, pw, 7, 0);
            ok_d = p_CPDeriveKey(D3.hprov, CALG_AES_128, hh, CRYPT_EXPORTABLE, &hk);
            if (ok_d && hk) {
                DWORD mode = CRYPT_MODE_CBC, mlen = sizeof(mode);
                if (p_CPSetKeyParam) ok_sp = p_CPSetKeyParam(D3.hprov, hk, KP_MODE, (const BYTE *)&mode, 0);
                if (p_CPGetKeyParam) ok_gp = p_CPGetKeyParam(D3.hprov, hk, KP_MODE, (BYTE *)&mode, &mlen, 0);
                if (p_CPDuplicateKey) ok_dup = p_CPDuplicateKey(D3.hprov, hk, NULL, 0, &hk2);
                if (p_CPEncrypt) ok_enc = p_CPEncrypt(D3.hprov, hk, 0, TRUE, 0, buf, &blen, sizeof(buf));
                if (ok_enc && ok_dup && hk2 && p_CPDecrypt)
                    ok_dec = p_CPDecrypt(D3.hprov, hk2, 0, TRUE, 0, buf, &blen);
                if (p_CPCreateHash(D3.hprov, CALG_SHA_256, 0, 0, &hh2)) {
                    if (p_CPHashSessionKey) ok_hsk = p_CPHashSessionKey(D3.hprov, hh2, hk, 0);
                    if (p_CPDestroyHash) p_CPDestroyHash(D3.hprov, hh2);
                }
                if (hk2 && p_CPDestroyKey) p_CPDestroyKey(D3.hprov, hk2);
                if (p_CPDestroyKey) p_CPDestroyKey(D3.hprov, hk);
            }
            if (p_CPDestroyHash) p_CPDestroyHash(D3.hprov, hh);
        }
        int rt = ok_dec && blen == 16 && memcmp(buf, "Wave20AES128Msg!", 16) == 0;
        snprintf(out, on, "rsa_k:d=%d,sp=%d,gp=%d,dup=%d,enc=%d,dec=%d,rt=%d,hsk=%d",
                 ok_d != 0, ok_sp != 0, ok_gp != 0, ok_dup != 0, ok_enc != 0, ok_dec != 0, rt, ok_hsk != 0);
        break;
    }
    case 5: { /* rsaenh: CPGetUserKey + CPExportKey + CPImportKey + CPSignHash + CPVerifySignature (+ CPGenKey) */
        if (!D3.hprov || !D3.hrsa_sign) { snprintf(out, on, "rsa_s:nokey"); break; }
        HCRYPTKEY huk = 0, himp = 0;
        BOOL ok_uk = p_CPGetUserKey ? p_CPGetUserKey(D3.hprov, AT_SIGNATURE, &huk) : FALSE;
        BYTE blob[512];
        DWORD blen = sizeof(blob);
        BOOL ok_exp = p_CPExportKey ? p_CPExportKey(D3.hprov, D3.hrsa_sign, 0, PUBLICKEYBLOB, 0, blob, &blen) : FALSE;
        BOOL ok_imp = (ok_exp && p_CPImportKey) ? p_CPImportKey(D3.hprov, blob, blen, 0, 0, &himp) : FALSE;
        HCRYPTHASH hh = 0;
        BYTE sig[256];
        DWORD slen = sizeof(sig);
        BOOL ok_sig = FALSE, ok_ver = FALSE;
        if (p_CPCreateHash && p_CPCreateHash(D3.hprov, CALG_SHA_256, 0, 0, &hh)) {
            BYTE msg[10] = "SignMeW20";
            if (p_CPHashData) p_CPHashData(D3.hprov, hh, msg, 9, 0);
            if (p_CPSignHash) ok_sig = p_CPSignHash(D3.hprov, hh, AT_SIGNATURE, NULL, 0, sig, &slen);
            if (ok_sig && ok_imp && himp && p_CPVerifySignature)
                ok_ver = p_CPVerifySignature(D3.hprov, hh, sig, slen, himp, NULL, 0);
            if (p_CPDestroyHash) p_CPDestroyHash(D3.hprov, hh);
        }
        if (himp && p_CPDestroyKey) p_CPDestroyKey(D3.hprov, himp);
        if (huk && p_CPDestroyKey) p_CPDestroyKey(D3.hprov, huk);
        snprintf(out, on, "rsa_s:uk=%d,exp=%d,imp=%d,sig=%d,ver=%d,sl=%lu",
                 ok_uk != 0, ok_exp != 0, ok_imp != 0, ok_sig != 0, ok_ver != 0, ok_sig ? H(slen) : 0ul);
        break;
    }
    case 6: { /* sspicli: AuthIdentity lifecycle (Encode, Validate, Copy, Compare, Encrypt/Decrypt(+Ex), ExcludePackage) */
        void *id1 = NULL, *id2 = NULL, *id3 = NULL;
        SECURITY_STATUS s_en = SEC_E_UNSUPPORTED_FUNCTION, s_val = SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s_cp = SEC_E_UNSUPPORTED_FUNCTION, s_cm = SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s_enc = SEC_E_UNSUPPORTED_FUNCTION, s_dec = SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s_ex = SEC_E_UNSUPPORTED_FUNCTION;
        BOOLEAN same_u = FALSE, same_i = FALSE, is_e1 = FALSE, is_e2 = FALSE;
        if (p_SspiEncodeStringsAsAuthIdentity) {
            s_en = p_SspiEncodeStringsAsAuthIdentity(L"w20user", L"W20DOM", L"SecretPass!", &id1);
            if (s_en == SEC_E_OK && id1) {
                if (p_SspiValidateAuthIdentity) s_val = p_SspiValidateAuthIdentity(id1);
                if (p_SspiCopyAuthIdentity) s_cp = p_SspiCopyAuthIdentity(id1, &id2);
                if (id2 && p_SspiCompareAuthIdentities) s_cm = p_SspiCompareAuthIdentities(id1, id2, &same_u, &same_i);
                if (p_SspiIsAuthIdentityEncrypted) is_e1 = p_SspiIsAuthIdentityEncrypted(id1);
                if ((a & 1u) == 0 && p_SspiEncryptAuthIdentity && p_SspiDecryptAuthIdentity) {
                    s_enc = p_SspiEncryptAuthIdentity(id1);
                    if (p_SspiIsAuthIdentityEncrypted) is_e2 = p_SspiIsAuthIdentityEncrypted(id1);
                    s_dec = p_SspiDecryptAuthIdentity(id1);
                } else if (p_SspiEncryptAuthIdentityEx && p_SspiDecryptAuthIdentityEx) {
                    s_enc = p_SspiEncryptAuthIdentityEx(1u /* SEC_WINNT_AUTH_IDENTITY_ENCRYPT_SAME_LOGON */, id1);
                    if (p_SspiIsAuthIdentityEncrypted) is_e2 = p_SspiIsAuthIdentityEncrypted(id1);
                    s_dec = p_SspiDecryptAuthIdentityEx(1u, id1);
                }
                if (p_SspiExcludePackage) {
                    s_ex = p_SspiExcludePackage(id1, L"NTLM", &id3);
                    if (id3 && p_SspiFreeAuthIdentity) p_SspiFreeAuthIdentity(id3);
                }
                if (id2 && p_SspiFreeAuthIdentity) p_SspiFreeAuthIdentity(id2);
                if (p_SspiFreeAuthIdentity) p_SspiFreeAuthIdentity(id1);
            }
        }
        snprintf(out, on, "sspi_id:%08lX,%08lX,%08lX,%08lX,su=%d,si=%d,e=%d/%d,%08lX,%08lX,%08lX",
                 H(s_en), H(s_val), H(s_cp), H(s_cm), same_u != 0, same_i != 0,
                 is_e1 != 0, is_e2 != 0, H(s_enc), H(s_dec), H(s_ex));
        break;
    }
    case 7: { /* sspicli: SspiGetTargetHostName, SspiGetComputerNameForSPN, SspiPrepareForCredRead */
        PWSTR host = NULL, comp = NULL;
        PCWSTR ctgt = NULL;
        ULONG ctype = 0;
        const WCHAR *spn = (a & 1u) ? L"HTTP/app.example.local" : L"HOST/server01";
        SECURITY_STATUS s1 = p_SspiGetTargetHostName ? p_SspiGetTargetHostName((b & 1u) ? spn : NULL, &host) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s2 = p_SspiGetComputerNameForSPN ? p_SspiGetComputerNameForSPN((b & 1u) ? spn : NULL, &comp) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s3 = p_SspiPrepareForCredRead ? p_SspiPrepareForCredRead(NULL, (c & 1u) ? spn : NULL, &ctype, &ctgt) : SEC_E_UNSUPPORTED_FUNCTION;
        uint32_t hfnv = host ? afnv(host, wcslen(host) * sizeof(WCHAR)) : 0;
        uint32_t cfnv = comp ? afnv(comp, wcslen(comp) * sizeof(WCHAR)) : 0;
        if (host) { if (p_SspiLocalFree) p_SspiLocalFree(host); else LocalFree(host); }
        if (comp) { if (p_SspiLocalFree) p_SspiLocalFree(comp); else LocalFree(comp); }
        if (ctgt) { if (p_SspiLocalFree) p_SspiLocalFree((void *)ctgt); else LocalFree((void *)ctgt); }
        snprintf(out, on, "sspi_spn:%08lX,%08X,%08lX,%08X,%08lX,ct=%lu",
                 H(s1), hfnv, H(s2), cfnv, H(s3), H(ctype));
        break;
    }
    case 8: { /* sspicli: CredMarshalTargetInfo / CredUnmarshalTargetInfo + SeciAllocateAndSet* / SeciFreeCallContext */
        sw99_cred_target_info_w ti;
        memset(&ti, 0, sizeof(ti));
        ti.TargetName = (LPWSTR)L"HOST/w20target.local";
        ti.DnsServerName = (LPWSTR)L"w20target.local";
        PUSHORT mbuf = NULL;
        ULONG msz = 0, usz = 0;
        sw99_cred_target_info_w *uti = NULL;
        LONG st_m = p_CredMarshalTargetInfo ? p_CredMarshalTargetInfo((a & 1u) ? &ti : NULL, &mbuf, &msz) : (LONG)0xC00000BBu;
        LONG st_u = (st_m == 0 && mbuf && p_CredUnmarshalTargetInfo) ?
            p_CredUnmarshalTargetInfo(mbuf, msz, &uti, &usz) : (LONG)0xC000000Du;
        int match = (st_u == 0 && uti && uti->TargetName && wcscmp(uti->TargetName, ti.TargetName) == 0);
        if (uti) LocalFree(uti);
        if (mbuf) LocalFree(mbuf);

        BOOLEAN f1 = FALSE, f2 = FALSE;
        SECURITY_STATUS sc1 = SEC_E_UNSUPPORTED_FUNCTION, sc2 = SEC_E_UNSUPPORTED_FUNCTION;
        if (p_SeciAllocateAndSetCallFlags) {
            sc1 = p_SeciAllocateAndSetCallFlags(0, &f1);
            if (f1 && p_SeciFreeCallContext) p_SeciFreeCallContext();
        }
        if (p_SeciAllocateAndSetIPAddress) {
            BYTE ip4[16] = { 2, 0, 0, 80, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0 };
            sc2 = p_SeciAllocateAndSetIPAddress((b & 1u) ? ip4 : NULL, (b & 1u) ? 16 : 0, &f2);
            if (f2 && p_SeciFreeCallContext) p_SeciFreeCallContext();
        }
        snprintf(out, on, "sspi_cm:%08lX,%08lX,m=%d,sc=%08lX,%08lX", H(st_m), H(st_u), match, H(sc1), H(sc2));
        break;
    }
    default: { /* sspicli: SaslEnumerateProfilesA/W, SaslIdentifyPackageA/W, SaslGetProfilePackageA/W */
        LPSTR pa = NULL; LPWSTR pw = NULL;
        ULONG ca = 0, cw = 0;
        SECURITY_STATUS s1 = p_SaslEnumerateProfilesA ? p_SaslEnumerateProfilesA(&pa, &ca) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s2 = p_SaslEnumerateProfilesW ? p_SaslEnumerateProfilesW(&pw, &cw) : SEC_E_UNSUPPORTED_FUNCTION;
        if (pa && p_FreeContextBuffer) p_FreeContextBuffer(pa);
        if (pw && p_FreeContextBuffer) p_FreeContextBuffer(pw);

        PSecPkgInfoA pka = NULL; PSecPkgInfoW pkw = NULL;
        SECURITY_STATUS s3 = p_SaslGetProfilePackageA ? p_SaslGetProfilePackageA((LPSTR)((a & 1u) ? "GSSAPI" : "NO_SUCH_SASL"), &pka) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s4 = p_SaslGetProfilePackageW ? p_SaslGetProfilePackageW((LPWSTR)((a & 1u) ? L"GSSAPI" : L"NO_SUCH_SASL"), &pkw) : SEC_E_UNSUPPORTED_FUNCTION;
        if (pka && p_FreeContextBuffer) p_FreeContextBuffer(pka);
        if (pkw && p_FreeContextBuffer) p_FreeContextBuffer(pkw);

        BYTE tok[8] = { 0x60, 0x06, 0x06, 0x04, 0x2B, 0x06, 0x01, 0x05 };
        SecBuffer sb = { sizeof(tok), SECBUFFER_TOKEN, tok };
        SecBufferDesc sbd = { SECBUFFER_VERSION, 1, &sb };
        PSecPkgInfoA ida = NULL; PSecPkgInfoW idw = NULL;
        SECURITY_STATUS s5 = p_SaslIdentifyPackageA ? p_SaslIdentifyPackageA((b & 1u) ? &sbd : NULL, &ida) : SEC_E_UNSUPPORTED_FUNCTION;
        SECURITY_STATUS s6 = p_SaslIdentifyPackageW ? p_SaslIdentifyPackageW((b & 1u) ? &sbd : NULL, &idw) : SEC_E_UNSUPPORTED_FUNCTION;
        if (ida && p_FreeContextBuffer) p_FreeContextBuffer(ida);
        if (idw && p_FreeContextBuffer) p_FreeContextBuffer(idw);
        snprintf(out, on, "sspi_sasl:%08lX,%d,%08lX,%d,%08lX,%08lX,%08lX,%08lX",
                 H(s1), ca > 0, H(s2), cw > 0, H(s3), H(s4), H(s5), H(s6));
        break;
    }
    }
}

static void fuzz_s99_bcp_rsaenh_sspi(void)
{
    int ok = 0;
    memset(&D3, 0, sizeof(D3));

    GUARD_TRY
    D3.m_bcp    = LoadLibraryA("bcryptprimitives.dll");
    D3.m_rsaenh = LoadLibraryA("rsaenh.dll");
    D3.m_sspi   = LoadLibraryA("sspicli.dll");
    D3.m_sec32  = LoadLibraryA("secur32.dll");

    LOAD(D3.m_bcp, ProcessPrng);
    LOAD(D3.m_bcp, ProcessPrngGuid);
    LOAD(D3.m_bcp, GetHashInterface);
    LOAD(D3.m_bcp, GetCipherInterface);
    LOAD(D3.m_bcp, GetRngInterface);
    LOAD(D3.m_bcp, GetAsymmetricEncryptionInterface);
    LOAD(D3.m_bcp, GetSignatureInterface);
    LOAD(D3.m_bcp, GetSecretAgreementInterface);
    LOAD(D3.m_bcp, GetKeyDerivationInterface);
    LOAD(D3.m_bcp, GetKeyEncapsulationInterface);
    LOAD(D3.m_bcp, MSCryptConvertRsaPrivateBlobToFullRsaBlob);

    LOAD(D3.m_rsaenh, CPAcquireContext);
    LOAD(D3.m_rsaenh, CPAcquireContextW);
    LOAD(D3.m_rsaenh, CPReleaseContext);
    LOAD(D3.m_rsaenh, CPGenRandom);
    LOAD(D3.m_rsaenh, CPCreateHash);
    LOAD(D3.m_rsaenh, CPHashData);
    LOAD(D3.m_rsaenh, CPDuplicateHash);
    LOAD(D3.m_rsaenh, CPGetHashParam);
    LOAD(D3.m_rsaenh, CPSetHashParam);
    LOAD(D3.m_rsaenh, CPDestroyHash);
    LOAD(D3.m_rsaenh, CPGenKey);
    LOAD(D3.m_rsaenh, CPDeriveKey);
    LOAD(D3.m_rsaenh, CPDuplicateKey);
    LOAD(D3.m_rsaenh, CPGetKeyParam);
    LOAD(D3.m_rsaenh, CPSetKeyParam);
    LOAD(D3.m_rsaenh, CPGetUserKey);
    LOAD(D3.m_rsaenh, CPExportKey);
    LOAD(D3.m_rsaenh, CPImportKey);
    LOAD(D3.m_rsaenh, CPDestroyKey);
    LOAD(D3.m_rsaenh, CPEncrypt);
    LOAD(D3.m_rsaenh, CPDecrypt);
    LOAD(D3.m_rsaenh, CPHashSessionKey);
    LOAD(D3.m_rsaenh, CPSignHash);
    LOAD(D3.m_rsaenh, CPVerifySignature);
    LOAD(D3.m_rsaenh, CPGetProvParam);
    LOAD(D3.m_rsaenh, CPSetProvParam);

    LOAD(D3.m_sspi, SspiValidateAuthIdentity);
    LOAD(D3.m_sspi, SspiCopyAuthIdentity);
    LOAD(D3.m_sspi, SspiCompareAuthIdentities);
    LOAD(D3.m_sspi, SspiIsAuthIdentityEncrypted);
    LOAD(D3.m_sspi, SspiEncryptAuthIdentity);
    LOAD(D3.m_sspi, SspiDecryptAuthIdentity);
    LOAD(D3.m_sspi, SspiEncryptAuthIdentityEx);
    LOAD(D3.m_sspi, SspiDecryptAuthIdentityEx);
    LOAD(D3.m_sspi, SspiExcludePackage);
    LOAD(D3.m_sspi, SspiGetTargetHostName);
    LOAD(D3.m_sspi, SspiGetComputerNameForSPN);
    LOAD(D3.m_sspi, SspiPrepareForCredRead);
    LOAD(D3.m_sspi, CredMarshalTargetInfo);
    LOAD(D3.m_sspi, CredUnmarshalTargetInfo);
    LOAD(D3.m_sspi, SaslEnumerateProfilesA);
    LOAD(D3.m_sspi, SaslEnumerateProfilesW);
    LOAD(D3.m_sspi, SaslIdentifyPackageA);
    LOAD(D3.m_sspi, SaslIdentifyPackageW);
    LOAD(D3.m_sspi, SaslGetProfilePackageA);
    LOAD(D3.m_sspi, SaslGetProfilePackageW);
    LOAD(D3.m_sspi, SeciAllocateAndSetCallFlags);
    LOAD(D3.m_sspi, SeciAllocateAndSetIPAddress);
    LOAD(D3.m_sspi, SeciFreeCallContext);
    LOAD(D3.m_sspi, SspiEncodeStringsAsAuthIdentity);
    LOAD(D3.m_sspi, SspiFreeAuthIdentity);
    LOAD(D3.m_sspi, SspiLocalFree);
    LOAD(D3.m_sspi, FreeContextBuffer);
    if (!p_SspiEncodeStringsAsAuthIdentity) LOAD(D3.m_sec32, SspiEncodeStringsAsAuthIdentity);
    if (!p_SspiFreeAuthIdentity)            LOAD(D3.m_sec32, SspiFreeAuthIdentity);
    if (!p_SspiLocalFree)                   LOAD(D3.m_sec32, SspiLocalFree);
    if (!p_FreeContextBuffer)               LOAD(D3.m_sec32, FreeContextBuffer);

    if (p_CPAcquireContext) {
        sw99_cp_vtable_a vt;
        memset(&vt, 0, sizeof(vt));
        vt.Version = 3;
        vt.FuncVerifyImage = sw99_cp_verify_img;
        vt.dwProvType = PROV_RSA_AES;
        if (p_CPAcquireContext(&D3.hprov, NULL, CRYPT_VERIFYCONTEXT, &vt) && D3.hprov && p_CPGenKey) {
            p_CPGenKey(D3.hprov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &D3.hrsa_sign);
        }
    }
    GUARD_END

    ok = (D3.m_bcp || D3.m_rsaenh || D3.m_sspi);
    run_domain("s99_bcp_rsaenh_sspi", 0x99030303ULL, 10, ok, "nodll", d3_step);

    GUARD_TRY
    if (D3.hrsa_sign && D3.hprov && p_CPDestroyKey) p_CPDestroyKey(D3.hprov, D3.hrsa_sign);
    if (D3.hprov && p_CPReleaseContext) p_CPReleaseContext(D3.hprov, 0);
    GUARD_END
}

/* =========================================================================
 * Domain 4: fuzz.s99_sppc_slc_wldp (200 steps)
 *   sppc.dll (~20 read-only), slc.dll (~20 read-only), wldp.dll (~21 read-only).
 *   ZERO mutating/ReArm/Install/Uninstall/Set/Enable/Disable/Reset APIs!
 * ========================================================================= */

typedef struct sw99_sl_api_ {
    HRESULT (WINAPI *SLOpen)(HANDLE *);
    HRESULT (WINAPI *SLClose)(HANDLE);
    HRESULT (WINAPI *SLGetWindowsInformation)(LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetWindowsInformationDWORD)(LPCWSTR, DWORD *);
    HRESULT (WINAPI *SLGetPolicyInformation)(HANDLE, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetPolicyInformationDWORD)(HANDLE, LPCWSTR, DWORD *);
    HRESULT (WINAPI *SLGetApplicationPolicy)(HANDLE, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetLicensingStatusInformation)(HANDLE, const GUID *, const GUID *, LPCWSTR, UINT *, void **);
    HRESULT (WINAPI *SLGetSLIDList)(HANDLE, DWORD, const GUID *, DWORD, UINT *, GUID **);
    HRESULT (WINAPI *SLGetProductSkuInformation)(HANDLE, const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetLicenseInformation)(HANDLE, const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetApplicationInformation)(HANDLE, const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetServiceInformation)(HANDLE, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetPKeyInformation)(HANDLE, const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLGetInstalledProductKeyIds)(HANDLE, const GUID *, UINT *, GUID **);
    HRESULT (WINAPI *SLIsGenuineLocalEx)(const GUID *, const GUID *, DWORD *);
    HRESULT (WINAPI *SLIsWindowsGenuineLocal)(DWORD *);
    HRESULT (WINAPI *SLGetGenuineInformation)(const GUID *, LPCWSTR, DWORD *, UINT *, BYTE **);
    HRESULT (WINAPI *SLConsumeRight)(HANDLE, const GUID *, const GUID *, LPCWSTR, void *);
    HRESULT (WINAPI *SLConsumeWindowsRight)(DWORD);
    HRESULT (WINAPI *SLGenerateOfflineInstallationId)(HANDLE, const GUID *, LPWSTR *);
} sw99_sl_api;

#define LOAD_M(mod, dst, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                                  memcpy(&(dst).fn, &fp_, sizeof(fp_)); } while (0)

typedef struct sw99_wldp_ustr_ {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} sw99_wldp_ustr;

typedef struct sw99_wldp_host_ {
    DWORD dwRevision;
    DWORD dwHostId;
    PCWSTR szSource;
    HANDLE hSource;
} sw99_wldp_host;

static HRESULT (WINAPI *p_WldpGetLockdownPolicy)(const sw99_wldp_host *, DWORD *, DWORD);
static HRESULT (WINAPI *p_WldpIsClassInApprovedList)(const GUID *, const sw99_wldp_host *, BOOL *, ULONG);
static HRESULT (WINAPI *p_WldpQueryDynamicCodeTrust)(HANDLE, void *, ULONG);
static HRESULT (WINAPI *p_WldpIsDynamicCodePolicyEnabled)(BOOL *);
static HRESULT (WINAPI *p_WldpQueryWindowsLockdownMode)(DWORD *);
static HRESULT (WINAPI *p_WldpQueryWindowsLockdownRestriction)(DWORD *);
static HRESULT (WINAPI *p_WldpQuerySecurityPolicy)(const sw99_wldp_ustr *, const sw99_wldp_ustr *, const sw99_wldp_ustr *, DWORD *, void *, DWORD *);
static HRESULT (WINAPI *p_WldpQueryPolicySettingEnabled)(DWORD, BOOL *);
static HRESULT (WINAPI *p_WldpQueryPolicySettingEnabled2)(PCWSTR, BOOL *);
static HRESULT (WINAPI *p_WldpCanExecuteBuffer)(const GUID *, DWORD, const BYTE *, ULONG, PCWSTR, DWORD *);
static HRESULT (WINAPI *p_WldpCanExecuteFile)(const GUID *, DWORD, HANDLE, PCWSTR, DWORD *);
static HRESULT (WINAPI *p_WldpCanExecuteStream)(const GUID *, DWORD, IUnknown *, PCWSTR, DWORD *);
static HRESULT (WINAPI *p_WldpIsProductionConfiguration)(BOOL *);
static HRESULT (WINAPI *p_WldpIsProductionConfigurationInProc)(BOOL *);
static HRESULT (WINAPI *p_WldpIsAppApprovedByPolicy)(PCWSTR, ULONGLONG);
static HRESULT (WINAPI *p_WldpIsAllowedEntryPoint)(const GUID *, PCWSTR, BOOL *);
static HRESULT (WINAPI *p_WldpIsDebugAllowed)(const GUID *, BOOL *);
static HRESULT (WINAPI *p_WldpQueryDeviceSecurityInformation)(void *, DWORD, DWORD *);
static HRESULT (WINAPI *p_WldpGetApplicationSettingBoolean)(PCWSTR, PCWSTR, BOOL *);
static HRESULT (WINAPI *p_WldpGetApplicationSettingStringList)(PCWSTR, PCWSTR, SIZE_T, SIZE_T *, PWSTR);
static HRESULT (WINAPI *p_WldpGetApplicationSettingStringSet)(PCWSTR, PCWSTR, SIZE_T, SIZE_T *, PWSTR);

static const GUID kWindowsAppId =
    { 0x55c92734, 0xd682, 0x4d71, { 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f } };
static const GUID kDummyGuid =
    { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

static struct {
    HMODULE m_sppc, m_slc, m_wldp;
    sw99_sl_api sppc, slc;
    HANDLE hslc_sppc, hslc_slc;
} D4;

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    const sw99_sl_api *api = (a & 1u) ? &D4.sppc : &D4.slc;
    HANDLE hslc = (a & 1u) ? D4.hslc_sppc : D4.hslc_slc;
    const char *tag = (a & 1u) ? "sppc" : "slc";

    switch (op) {
    case 0: { /* SLOpen/SLClose + SLGetWindowsInformation(+DWORD) + SLGetPolicyInformation(+DWORD) + SLGetApplicationPolicy */
        HANDLE htmp = NULL;
        HRESULT h_op = api->SLOpen ? api->SLOpen((b & 1u) ? &htmp : NULL) : E_NOTIMPL;
        HRESULT h_cl = (SUCCEEDED(h_op) && htmp && api->SLClose) ? api->SLClose(htmp) : (api->SLClose ? api->SLClose(NULL) : E_NOTIMPL);
        DWORD dt = 0, dw = 0;
        UINT cb = 0;
        BYTE *pb = NULL;
        const WCHAR *vname = (c & 1u) ? L"Kernel-ProductInfo" : L"Titania-W20-NonExistent-Policy";
        HRESULT h_wi = E_NOTIMPL, h_wd = E_NOTIMPL, h_pi = E_NOTIMPL, h_pd = E_NOTIMPL, h_ap = E_NOTIMPL;
        if (api->SLGetWindowsInformation) {
            h_wi = api->SLGetWindowsInformation(vname, &dt, &cb, &pb);
            if (SUCCEEDED(h_wi) && pb) { LocalFree(pb); pb = NULL; }
        }
        if (api->SLGetWindowsInformationDWORD) h_wd = api->SLGetWindowsInformationDWORD(vname, &dw);
        if (api->SLGetPolicyInformation && hslc) {
            h_pi = api->SLGetPolicyInformation(hslc, vname, &dt, &cb, &pb);
            if (SUCCEEDED(h_pi) && pb) { LocalFree(pb); pb = NULL; }
        }
        if (api->SLGetPolicyInformationDWORD && hslc) h_pd = api->SLGetPolicyInformationDWORD(hslc, vname, &dw);
        if (api->SLGetApplicationPolicy) {
            h_ap = api->SLGetApplicationPolicy(NULL, vname, &dt, &cb, &pb);
            if (SUCCEEDED(h_ap) && pb) { LocalFree(pb); pb = NULL; }
        }
        snprintf(out, on, "%s_wi:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
                 tag, H(h_op), H(h_cl), H(h_wi), H(h_wd), H(h_pi), H(h_pd), H(h_ap));
        break;
    }
    case 1: { /* SLGetLicensingStatusInformation, SLGetSLIDList, SLGetInstalledProductKeyIds */
        UINT cnt1 = 0, cnt2 = 0, cnt3 = 0;
        void *st = NULL;
        GUID *ids = NULL, *pks = NULL;
        const GUID *gid = (b & 1u) ? &kWindowsAppId : &kDummyGuid;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL;
        if (api->SLGetLicensingStatusInformation) {
            h1 = api->SLGetLicensingStatusInformation((c & 1u) ? hslc : NULL, gid, NULL, NULL, &cnt1, &st);
            if (SUCCEEDED(h1) && st) LocalFree(st);
        }
        if (api->SLGetSLIDList) {
            h2 = api->SLGetSLIDList((c & 1u) ? hslc : NULL, 0, gid, 1, &cnt2, &ids);
            if (SUCCEEDED(h2) && ids) LocalFree(ids);
        }
        if (api->SLGetInstalledProductKeyIds) {
            h3 = api->SLGetInstalledProductKeyIds((c & 1u) ? hslc : NULL, &kDummyGuid, &cnt3, &pks);
            if (SUCCEEDED(h3) && pks) LocalFree(pks);
        }
        snprintf(out, on, "%s_ls:%08lX,c=%d,%08lX,c=%d,%08lX,c=%d",
                 tag, H(h1), cnt1 > 0, H(h2), cnt2 > 0, H(h3), cnt3 > 0);
        break;
    }
    case 2: { /* SLGetProductSkuInformation, SLGetLicenseInformation, SLGetApplicationInformation, SLGetServiceInformation, SLGetPKeyInformation */
        DWORD dt = 0; UINT cb = 0; BYTE *pb = NULL;
        const WCHAR *vn = L"Name";
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL, h4 = E_NOTIMPL, h5 = E_NOTIMPL;
        HANDLE hh = (b & 1u) ? hslc : NULL;
        if (api->SLGetProductSkuInformation) {
            h1 = api->SLGetProductSkuInformation(hh, &kDummyGuid, vn, &dt, &cb, &pb);
            if (SUCCEEDED(h1) && pb) { LocalFree(pb); pb = NULL; }
        }
        if (api->SLGetLicenseInformation) {
            h2 = api->SLGetLicenseInformation(hh, &kDummyGuid, vn, &dt, &cb, &pb);
            if (SUCCEEDED(h2) && pb) { LocalFree(pb); pb = NULL; }
        }
        if (api->SLGetApplicationInformation) {
            h3 = api->SLGetApplicationInformation(hh, (c & 1u) ? &kWindowsAppId : &kDummyGuid, vn, &dt, &cb, &pb);
            if (SUCCEEDED(h3) && pb) { LocalFree(pb); pb = NULL; }
        }
        if (api->SLGetServiceInformation) {
            h4 = api->SLGetServiceInformation(hh, (c & 1u) ? L"Version" : L"NonExistentSvcProp", &dt, &cb, &pb);
            if (SUCCEEDED(h4) && pb) { LocalFree(pb); pb = NULL; }
        }
        if (api->SLGetPKeyInformation) {
            h5 = api->SLGetPKeyInformation(hh, &kDummyGuid, vn, &dt, &cb, &pb);
            if (SUCCEEDED(h5) && pb) { LocalFree(pb); pb = NULL; }
        }
        snprintf(out, on, "%s_inf:%08lX,%08lX,%08lX,%08lX,%08lX", tag, H(h1), H(h2), H(h3), H(h4), H(h5));
        break;
    }
    case 3: { /* SLIsGenuineLocalEx, SLIsWindowsGenuineLocal, SLGetGenuineInformation, SLConsumeRight, SLConsumeWindowsRight, SLGenerateOfflineInstallationId */
        DWORD gs1 = 0, gs2 = 0, dt = 0;
        UINT cb = 0; BYTE *pb = NULL; LPWSTR iid = NULL;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL, h4 = E_NOTIMPL, h5 = E_NOTIMPL, h6 = E_NOTIMPL;
        if (api->SLIsGenuineLocalEx) h1 = api->SLIsGenuineLocalEx((b & 1u) ? &kDummyGuid : NULL, NULL, &gs1);
        if (api->SLIsWindowsGenuineLocal) h2 = api->SLIsWindowsGenuineLocal((b & 1u) ? &gs2 : NULL);
        if (api->SLGetGenuineInformation) {
            h3 = api->SLGetGenuineInformation(&kDummyGuid, L"NonExistentGenProp", &dt, &cb, &pb);
            if (SUCCEEDED(h3) && pb) { LocalFree(pb); pb = NULL; }
        }
        if (api->SLConsumeRight) h4 = api->SLConsumeRight((c & 1u) ? hslc : NULL, &kDummyGuid, NULL, L"NonExistentRight", NULL);
        if (api->SLConsumeWindowsRight) h5 = api->SLConsumeWindowsRight(0);
        if (api->SLGenerateOfflineInstallationId) {
            h6 = api->SLGenerateOfflineInstallationId((c & 1u) ? hslc : NULL, &kDummyGuid, &iid);
            if (SUCCEEDED(h6) && iid) { LocalFree(iid); iid = NULL; }
        }
        snprintf(out, on, "%s_gen:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
                 tag, H(h1), H(h2), H(h3), H(h4), H(h5), H(h6));
        break;
    }
    case 4: { /* wldp: LockdownPolicy, IsClassInApprovedList, QueryDynamicCodeTrust, IsDynamicCodePolicyEnabled */
        sw99_wldp_host hi;
        memset(&hi, 0, sizeof(hi));
        hi.dwRevision = 1;
        hi.dwHostId = (a % 3u) + 1u;
        hi.szSource = L"w20_probe.ps1";
        DWORD state = 0;
        BOOL appr = FALSE, dyn = FALSE;
        HRESULT h1 = p_WldpGetLockdownPolicy ? p_WldpGetLockdownPolicy((b & 1u) ? &hi : NULL, (b & 2u) ? &state : NULL, 0) : E_NOTIMPL;
        HRESULT h2 = p_WldpIsClassInApprovedList ? p_WldpIsClassInApprovedList(&kDummyGuid, &hi, (c & 1u) ? &appr : NULL, 0) : E_NOTIMPL;
        HRESULT h3 = p_WldpQueryDynamicCodeTrust ? p_WldpQueryDynamicCodeTrust(NULL, NULL, 0) : E_NOTIMPL;
        HRESULT h4 = p_WldpIsDynamicCodePolicyEnabled ? p_WldpIsDynamicCodePolicyEnabled((d & 1u) ? &dyn : NULL) : E_NOTIMPL;
        snprintf(out, on, "wldp_lp:%08lX,st=%lu,%08lX,ap=%d,%08lX,%08lX,dy=%d",
                 H(h1), H(state), H(h2), appr != 0, H(h3), H(h4), dyn != 0);
        break;
    }
    case 5: { /* wldp: LockdownMode, LockdownRestriction, QueryPolicySettingEnabled(+2), QuerySecurityPolicy */
        DWORD mode = 0, restr = 0, vtype = 0, vsz = 0;
        BOOL en1 = FALSE, en2 = FALSE;
        HRESULT h1 = p_WldpQueryWindowsLockdownMode ? p_WldpQueryWindowsLockdownMode((a & 1u) ? &mode : NULL) : E_NOTIMPL;
        HRESULT h2 = p_WldpQueryWindowsLockdownRestriction ? p_WldpQueryWindowsLockdownRestriction((b & 1u) ? &restr : NULL) : E_NOTIMPL;
        HRESULT h3 = p_WldpQueryPolicySettingEnabled ? p_WldpQueryPolicySettingEnabled(1000u + (c & 3u), &en1) : E_NOTIMPL;
        HRESULT h4 = p_WldpQueryPolicySettingEnabled2 ? p_WldpQueryPolicySettingEnabled2(L"W20NoSuchSetting", &en2) : E_NOTIMPL;
        WCHAR s_p[] = L"W20Prov", s_k[] = L"W20Key", s_v[] = L"W20Val";
        sw99_wldp_ustr up = { sizeof(s_p) - 2, sizeof(s_p), s_p };
        sw99_wldp_ustr uk = { sizeof(s_k) - 2, sizeof(s_k), s_k };
        sw99_wldp_ustr uv = { sizeof(s_v) - 2, sizeof(s_v), s_v };
        HRESULT h5 = p_WldpQuerySecurityPolicy ?
            p_WldpQuerySecurityPolicy((d & 1u) ? &up : NULL, &uk, &uv, &vtype, NULL, &vsz) : E_NOTIMPL;
        snprintf(out, on, "wldp_md:%08lX,m=%lu,%08lX,r=%lu,%08lX,%d,%08lX,%d,%08lX",
                 H(h1), H(mode), H(h2), H(restr), H(h3), en1 != 0, H(h4), en2 != 0, H(h5));
        break;
    }
    case 6: { /* wldp: WldpCanExecuteBuffer, WldpCanExecuteFile, WldpCanExecuteStream */
        BYTE script[] = "Write-Output 1\r\n";
        DWORD res1 = 0, res2 = 0, res3 = 0;
        HRESULT h1 = p_WldpCanExecuteBuffer ?
            p_WldpCanExecuteBuffer(&kDummyGuid, 0, (a & 1u) ? script : NULL, (a & 1u) ? (ULONG)(sizeof(script) - 1) : 0, L"w20.ps1", (b & 1u) ? &res1 : NULL) : E_NOTIMPL;
        HRESULT h2 = p_WldpCanExecuteFile ?
            p_WldpCanExecuteFile(&kDummyGuid, 0, NULL, L"w20.ps1", (c & 1u) ? &res2 : NULL) : E_NOTIMPL;
        HRESULT h3 = p_WldpCanExecuteStream ?
            p_WldpCanExecuteStream(&kDummyGuid, 0, NULL, L"w20.ps1", (d & 1u) ? &res3 : NULL) : E_NOTIMPL;
        snprintf(out, on, "wldp_ex:%08lX,%lu,%08lX,%lu,%08lX,%lu", H(h1), H(res1), H(h2), H(res2), H(h3), H(res3));
        break;
    }
    case 7: { /* wldp: IsProductionConfiguration(+InProc), IsAppApprovedByPolicy, IsAllowedEntryPoint, IsDebugAllowed */
        BOOL p1 = FALSE, p2 = FALSE, al = FALSE, db = FALSE;
        HRESULT h1 = p_WldpIsProductionConfiguration ? p_WldpIsProductionConfiguration((a & 1u) ? &p1 : NULL) : E_NOTIMPL;
        HRESULT h2 = p_WldpIsProductionConfigurationInProc ? p_WldpIsProductionConfigurationInProc((b & 1u) ? &p2 : NULL) : E_NOTIMPL;
        HRESULT h3 = p_WldpIsAppApprovedByPolicy ? p_WldpIsAppApprovedByPolicy((c & 1u) ? L"W20FakePkg_12345" : NULL, 1) : E_NOTIMPL;
        HRESULT h4 = p_WldpIsAllowedEntryPoint ? p_WldpIsAllowedEntryPoint(&kDummyGuid, L"Main", &al) : E_NOTIMPL;
        HRESULT h5 = p_WldpIsDebugAllowed ? p_WldpIsDebugAllowed(&kDummyGuid, &db) : E_NOTIMPL;
        snprintf(out, on, "wldp_pr:%08lX,%d,%08lX,%d,%08lX,%08lX,%d,%08lX,%d",
                 H(h1), p1 != 0, H(h2), p2 != 0, H(h3), H(h4), al != 0, H(h5), db != 0);
        break;
    }
    case 8: { /* wldp: QueryDeviceSecurityInformation + GetApplicationSettingBoolean/StringList/StringSet */
        uint64_t dev_info[16];
        memset(dev_info, 0, sizeof(dev_info));
        DWORD retlen = 0;
        HRESULT h1 = p_WldpQueryDeviceSecurityInformation ?
            p_WldpQueryDeviceSecurityInformation((a & 1u) ? dev_info : NULL, (a & 1u) ? (DWORD)sizeof(dev_info) : 0, &retlen) : E_NOTIMPL;
        BOOL bres = FALSE;
        SIZE_T req1 = 0, req2 = 0;
        WCHAR sbuf[32];
        HRESULT h2 = p_WldpGetApplicationSettingBoolean ?
            p_WldpGetApplicationSettingBoolean((b & 1u) ? L"W20App" : NULL, L"W20Setting", &bres) : E_NOTIMPL;
        HRESULT h3 = p_WldpGetApplicationSettingStringList ?
            p_WldpGetApplicationSettingStringList((c & 1u) ? L"W20App" : NULL, L"W20List", 32, &req1, sbuf) : E_NOTIMPL;
        HRESULT h4 = p_WldpGetApplicationSettingStringSet ?
            p_WldpGetApplicationSettingStringSet((d & 1u) ? L"W20App" : NULL, L"W20Set", 32, &req2, sbuf) : E_NOTIMPL;
        snprintf(out, on, "wldp_as:%08lX,rl=%d,%08lX,%d,%08lX,%08lX", H(h1), retlen > 0, H(h2), bres != 0, H(h3), H(h4));
        break;
    }
    default: { /* sppc vs slc invalid-handle/NULL-arg parity checks */
        DWORD dw = 0;
        HRESULT h1 = D4.sppc.SLGetWindowsInformationDWORD ? D4.sppc.SLGetWindowsInformationDWORD(NULL, &dw) : E_NOTIMPL;
        HRESULT h2 = D4.slc.SLGetWindowsInformationDWORD ? D4.slc.SLGetWindowsInformationDWORD(NULL, &dw) : E_NOTIMPL;
        HRESULT h3 = D4.sppc.SLClose ? D4.sppc.SLClose(NULL) : E_NOTIMPL;
        HRESULT h4 = D4.slc.SLClose ? D4.slc.SLClose(NULL) : E_NOTIMPL;
        snprintf(out, on, "sl_null:%08lX,%08lX,%08lX,%08lX", H(h1), H(h2), H(h3), H(h4));
        break;
    }
    }
}

static void fuzz_s99_sppc_slc_wldp(void)
{
    int ok = 0;
    memset(&D4, 0, sizeof(D4));

    GUARD_TRY
    D4.m_sppc = LoadLibraryA("sppc.dll");
    D4.m_slc  = LoadLibraryA("slc.dll");
    D4.m_wldp = LoadLibraryA("wldp.dll");

    for (int i = 0; i < 2; i++) {
        HMODULE m = (i == 0) ? D4.m_sppc : D4.m_slc;
        sw99_sl_api *s = (i == 0) ? &D4.sppc : &D4.slc;
        LOAD_M(m, *s, SLOpen);
        LOAD_M(m, *s, SLClose);
        LOAD_M(m, *s, SLGetWindowsInformation);
        LOAD_M(m, *s, SLGetWindowsInformationDWORD);
        LOAD_M(m, *s, SLGetPolicyInformation);
        LOAD_M(m, *s, SLGetPolicyInformationDWORD);
        LOAD_M(m, *s, SLGetApplicationPolicy);
        LOAD_M(m, *s, SLGetLicensingStatusInformation);
        LOAD_M(m, *s, SLGetSLIDList);
        LOAD_M(m, *s, SLGetProductSkuInformation);
        LOAD_M(m, *s, SLGetLicenseInformation);
        LOAD_M(m, *s, SLGetApplicationInformation);
        LOAD_M(m, *s, SLGetServiceInformation);
        LOAD_M(m, *s, SLGetPKeyInformation);
        LOAD_M(m, *s, SLGetInstalledProductKeyIds);
        LOAD_M(m, *s, SLIsGenuineLocalEx);
        LOAD_M(m, *s, SLIsWindowsGenuineLocal);
        LOAD_M(m, *s, SLGetGenuineInformation);
        LOAD_M(m, *s, SLConsumeRight);
        LOAD_M(m, *s, SLConsumeWindowsRight);
        LOAD_M(m, *s, SLGenerateOfflineInstallationId);
    }

    LOAD(D4.m_wldp, WldpGetLockdownPolicy);
    LOAD(D4.m_wldp, WldpIsClassInApprovedList);
    LOAD(D4.m_wldp, WldpQueryDynamicCodeTrust);
    LOAD(D4.m_wldp, WldpIsDynamicCodePolicyEnabled);
    LOAD(D4.m_wldp, WldpQueryWindowsLockdownMode);
    LOAD(D4.m_wldp, WldpQueryWindowsLockdownRestriction);
    LOAD(D4.m_wldp, WldpQuerySecurityPolicy);
    LOAD(D4.m_wldp, WldpQueryPolicySettingEnabled);
    LOAD(D4.m_wldp, WldpQueryPolicySettingEnabled2);
    LOAD(D4.m_wldp, WldpCanExecuteBuffer);
    LOAD(D4.m_wldp, WldpCanExecuteFile);
    LOAD(D4.m_wldp, WldpCanExecuteStream);
    LOAD(D4.m_wldp, WldpIsProductionConfiguration);
    LOAD(D4.m_wldp, WldpIsProductionConfigurationInProc);
    LOAD(D4.m_wldp, WldpIsAppApprovedByPolicy);
    LOAD(D4.m_wldp, WldpIsAllowedEntryPoint);
    LOAD(D4.m_wldp, WldpIsDebugAllowed);
    LOAD(D4.m_wldp, WldpQueryDeviceSecurityInformation);
    LOAD(D4.m_wldp, WldpGetApplicationSettingBoolean);
    LOAD(D4.m_wldp, WldpGetApplicationSettingStringList);
    LOAD(D4.m_wldp, WldpGetApplicationSettingStringSet);

    if (D4.sppc.SLOpen) D4.sppc.SLOpen(&D4.hslc_sppc);
    if (D4.slc.SLOpen)  D4.slc.SLOpen(&D4.hslc_slc);
    GUARD_END

    ok = (D4.m_sppc || D4.m_slc || D4.m_wldp);
    run_domain("s99_sppc_slc_wldp", 0x99040404ULL, 10, ok, "nodll", d4_step);

    GUARD_TRY
    if (D4.hslc_sppc && D4.sppc.SLClose) D4.sppc.SLClose(D4.hslc_sppc);
    if (D4.hslc_slc  && D4.slc.SLClose)  D4.slc.SLClose(D4.hslc_slc);
    GUARD_END
}

/* =========================================================================
 * Domain 5: fuzz.s99_sign_sip_cryptnet (200 steps)
 *   mssign32.dll (~18), mssip32.dll (7/7), softpub.dll (19/22, NO dialogs),
 *   cryptnet.dll (14 offline/cache-only, ZERO network).
 * ========================================================================= */

/* mssign32.dll */
static BOOL    (WINAPI *p_PvkPrivateKeySaveToMemory)(HCRYPTPROV, DWORD, HWND, LPCWSTR, DWORD, BYTE *, DWORD *);
static BOOL    (WINAPI *p_PvkPrivateKeySaveToMemoryA)(HCRYPTPROV, DWORD, HWND, LPCSTR, DWORD, BYTE *, DWORD *);
static BOOL    (WINAPI *p_PvkPrivateKeyLoadFromMemory)(HCRYPTPROV, BYTE *, DWORD, HWND, LPCWSTR, DWORD, DWORD *);
static BOOL    (WINAPI *p_PvkPrivateKeyLoadFromMemoryA)(HCRYPTPROV, BYTE *, DWORD, HWND, LPCSTR, DWORD, DWORD *);
static BOOL    (WINAPI *p_PvkPrivateKeyAcquireContextFromMemory)(LPCWSTR, DWORD, BYTE *, DWORD, HWND, LPCWSTR, DWORD *, HCRYPTPROV *, LPWSTR *);
static BOOL    (WINAPI *p_PvkPrivateKeyAcquireContextFromMemoryA)(LPCSTR, DWORD, BYTE *, DWORD, HWND, LPCSTR, DWORD *, HCRYPTPROV *, LPSTR *);
static BOOL    (WINAPI *p_PvkPrivateKeyReleaseContext)(HCRYPTPROV, LPCWSTR, DWORD, LPWSTR);
static BOOL    (WINAPI *p_PvkPrivateKeyReleaseContextA)(HCRYPTPROV, LPCSTR, DWORD, LPSTR);
static HRESULT (WINAPI *p_PvkGetCryptProv)(HWND, LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD *, LPWSTR *, HCRYPTPROV *);
static void    (WINAPI *p_PvkFreeCryptProv)(HCRYPTPROV, LPCWSTR, DWORD, LPWSTR);
static BOOL    (WINAPI *p_GetCryptProvFromCert)(HWND, PCCERT_CONTEXT, HCRYPTPROV *, DWORD *, BOOL *, LPWSTR *, LPWSTR *, DWORD *);
static void    (WINAPI *p_FreeCryptProvFromCert)(BOOL, HCRYPTPROV, LPWSTR, DWORD, LPWSTR);
static HRESULT (WINAPI *p_SignerSign)(void *, void *, void *, void *, LPCWSTR, void *, void *);
static HRESULT (WINAPI *p_SignerSignEx)(DWORD, void *, void *, void *, void *, LPCWSTR, void *, void *, void **);
static HRESULT (WINAPI *p_SignerFreeSignerContext)(void *);
static HRESULT (WINAPI *p_SignerCreateTimeStampRequest)(void *, void *, void *, BYTE *, DWORD *);
static HRESULT (WINAPI *p_SignError)(void);
static PCCERT_CONTEXT (WINAPI *p_SpcGetCertFromKey)(DWORD, HCERTSTORE, HCRYPTPROV, DWORD);

/* mssip32.dll (7 exports) */
static BOOL (WINAPI *p_CryptSIPGetRegWorkingFlags)(DWORD *);
static BOOL (WINAPI *p_CryptSIPGetInfo)(void *);
static BOOL (WINAPI *p_CryptSIPCreateIndirectData)(void *, DWORD *, void *);
static BOOL (WINAPI *p_CryptSIPVerifyIndirectData)(void *, void *);
static BOOL (WINAPI *p_CryptSIPGetSignedDataMsg)(void *, DWORD *, DWORD, DWORD *, BYTE *);
static BOOL (WINAPI *p_CryptSIPPutSignedDataMsg)(void *, DWORD, DWORD *, DWORD, BYTE *);
static BOOL (WINAPI *p_CryptSIPRemoveSignedDataMsg)(void *, DWORD);

/* softpub.dll (19 exports, ZERO dialog exports) */
static HRESULT (WINAPI *p_SoftpubInitialize)(void *);
static HRESULT (WINAPI *p_SoftpubLoadMessage)(void *);
static HRESULT (WINAPI *p_SoftpubLoadSignature)(void *);
static BOOL    (WINAPI *p_SoftpubCheckCert)(void *, DWORD, BOOL, DWORD);
static HRESULT (WINAPI *p_SoftpubAuthenticode)(void *);
static HRESULT (WINAPI *p_SoftpubCleanup)(void *);
static HRESULT (WINAPI *p_SoftpubDefCertInit)(void *);
static BOOL    (WINAPI *p_SoftpubLoadDefUsageCallData)(const char *, void *);
static BOOL    (WINAPI *p_SoftpubFreeDefUsageCallData)(const char *, void *);
static HRESULT (WINAPI *p_GenericChainCertificateTrust)(void *);
static HRESULT (WINAPI *p_GenericChainFinalProv)(void *);
static HRESULT (WINAPI *p_HTTPSCertificateTrust)(void *);
static HRESULT (WINAPI *p_HTTPSFinalProv)(void *);
static HRESULT (WINAPI *p_DriverInitializePolicy)(void *);
static HRESULT (WINAPI *p_DriverFinalPolicy)(void *);
static HRESULT (WINAPI *p_DriverCleanupPolicy)(void *);
static HRESULT (WINAPI *p_OfficeInitializePolicy)(void *);
static HRESULT (WINAPI *p_OfficeCleanupPolicy)(void *);
static HRESULT (WINAPI *p_FindCertsByIssuer)(void *, DWORD *, DWORD *, BYTE *, DWORD, LPCWSTR, DWORD);

/* cryptnet.dll (14 offline/cache-only exports) */
static BOOL (WINAPI *p_I_CryptConvertIriToAsciiOrUnicode)(BOOL, LPCWSTR, DWORD, LPWSTR, DWORD *);
static BOOL (WINAPI *p_I_CryptConvertIriToAsciiOrUnicodeWithFlags)(DWORD, BOOL, LPCWSTR, DWORD, LPWSTR, DWORD *);
static BOOL (WINAPI *p_I_CryptNetGetHostNameFromUrl)(LPCWSTR, DWORD, LPWSTR);
static BOOL (WINAPI *p_I_CryptNetIsConnected)(void);
static BOOL (WINAPI *p_I_CryptNetGetConnectivity)(void *);
static BOOL (WINAPI *p_CryptGetObjectUrl)(LPCSTR, LPVOID, DWORD, void *, DWORD *, void *, DWORD *, LPVOID);
static BOOL (WINAPI *p_CryptRetrieveObjectByUrlA)(LPCSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, void *, LPVOID, LPVOID);
static BOOL (WINAPI *p_CryptRetrieveObjectByUrlW)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, void *, LPVOID, LPVOID);
static BOOL (WINAPI *p_CryptInstallCancelRetrieval)(void *, const void *, DWORD, void *);
static BOOL (WINAPI *p_CryptUninstallCancelRetrieval)(DWORD, void *);
static BOOL (WINAPI *p_CryptCancelAsyncRetrieval)(HCRYPTASYNC);
static BOOL (WINAPI *p_CryptFlushTimeValidObject)(LPCSTR, LPVOID, PCCERT_CONTEXT, DWORD, LPVOID);
static BOOL (WINAPI *p_I_CryptNetEnumUrlCacheEntry)(DWORD, void *, void *, void *);
static BOOL (WINAPI *p_CertDllVerifyRevocation)(DWORD, DWORD, DWORD, void **, DWORD, void *, void *);

static BOOL WINAPI sw99_cancel_cb(DWORD dwFlags, void *pvArg) { (void)dwFlags; (void)pvArg; return FALSE; }
static BOOL WINAPI sw99_enum_cache_cb(const void *pEntry, DWORD dwFlags, void *pvArg)
{
    (void)pEntry; (void)dwFlags; (void)pvArg;
    return FALSE; /* stop immediately after first entry */
}

static struct {
    HMODULE m_sign, m_sip, m_spub, m_cnet;
    HCRYPTPROV hprov;
    HCRYPTKEY hkey;
    HCERTSTORE hstore;
    WCHAR pe_path[MAX_PATH];
    WCHAR txt_path[MAX_PATH];
    char  txt_url_a[MAX_PATH + 16];
    WCHAR txt_url_w[MAX_PATH + 16];
} D5;

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *out, size_t on)
{
    switch (op) {
    case 0: { /* mssign32: PvkPrivateKeySaveToMemory(A/W) + LoadFromMemory(A/W) + AcquireContextFromMemory(A/W) + ReleaseContext(A/W) */
        BYTE pvk[2048];
        DWORD psz = sizeof(pvk), ks = 0;
        BOOL s1 = FALSE, l1 = FALSE, ac = FALSE, rel = FALSE;
        cbt_arm();
        if (D5.hprov && D5.hkey) {
            if ((a & 1u) == 0) {
                if (p_PvkPrivateKeySaveToMemory)
                    s1 = p_PvkPrivateKeySaveToMemory(D5.hprov, AT_SIGNATURE, NULL, NULL, 0, pvk, &psz);
                if (s1 && p_PvkPrivateKeyLoadFromMemory) {
                    HCRYPTPROV hp2 = 0;
                    if (p_CryptAcquireContextW && p_CryptAcquireContextW(&hp2, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                        l1 = p_PvkPrivateKeyLoadFromMemory(hp2, pvk, psz, NULL, NULL, 0, &ks);
                        if (p_CryptReleaseContext) p_CryptReleaseContext(hp2, 0);
                    }
                }
                if (s1 && (b & 1u) && p_PvkPrivateKeyAcquireContextFromMemory) {
                    HCRYPTPROV hp3 = 0; LPWSTR tmpc = NULL; DWORD ks3 = 0;
                    ac = p_PvkPrivateKeyAcquireContextFromMemory(NULL, PROV_RSA_FULL, pvk, psz, NULL, NULL, &ks3, &hp3, &tmpc);
                    if (ac && hp3 && p_PvkPrivateKeyReleaseContext) {
                        rel = p_PvkPrivateKeyReleaseContext(hp3, NULL, PROV_RSA_FULL, tmpc);
                        tmpc = NULL;
                    }
                    if (tmpc) LocalFree(tmpc);
                }
            } else {
                if (p_PvkPrivateKeySaveToMemoryA)
                    s1 = p_PvkPrivateKeySaveToMemoryA(D5.hprov, AT_SIGNATURE, NULL, NULL, 0, pvk, &psz);
                if (s1 && p_PvkPrivateKeyLoadFromMemoryA) {
                    HCRYPTPROV hp2 = 0;
                    if (p_CryptAcquireContextW && p_CryptAcquireContextW(&hp2, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                        l1 = p_PvkPrivateKeyLoadFromMemoryA(hp2, pvk, psz, NULL, NULL, 0, &ks);
                        if (p_CryptReleaseContext) p_CryptReleaseContext(hp2, 0);
                    }
                }
                if (s1 && (b & 1u) && p_PvkPrivateKeyAcquireContextFromMemoryA) {
                    HCRYPTPROV hp3 = 0; LPSTR tmpc = NULL; DWORD ks3 = 0;
                    ac = p_PvkPrivateKeyAcquireContextFromMemoryA(NULL, PROV_RSA_FULL, pvk, psz, NULL, NULL, &ks3, &hp3, &tmpc);
                    if (ac && hp3 && p_PvkPrivateKeyReleaseContextA) {
                        rel = p_PvkPrivateKeyReleaseContextA(hp3, NULL, PROV_RSA_FULL, tmpc);
                        tmpc = NULL;
                    }
                    if (tmpc) LocalFree(tmpc);
                }
            }
        }
        cbt_disarm();
        snprintf(out, on, "sign_pvk:w=%u,s=%d,sz=%d,l=%d,ks=%lu,ac=%d,rel=%d",
                 a & 1u, s1 != 0, psz > 0, l1 != 0, H(ks), ac != 0, rel != 0);
        break;
    }
    case 1: { /* mssign32: PvkGetCryptProv, PvkFreeCryptProv, GetCryptProvFromCert, FreeCryptProvFromCert, Signer*, SignError, SpcGetCertFromKey */
        HCRYPTPROV hp = 0; DWORD ks = 0, ptype = 0, tsz = 0;
        LPWSTR tmpc = NULL, pname = NULL;
        BOOL did = FALSE;
        cbt_arm();
        HRESULT h_gp = p_PvkGetCryptProv ?
            p_PvkGetCryptProv(NULL, NULL, NULL, PROV_RSA_FULL, L"C:\\nonexistent_w20.pvk", NULL, &ks, &tmpc, &hp) : E_NOTIMPL;
        if (SUCCEEDED(h_gp) && hp && p_PvkFreeCryptProv) {
            p_PvkFreeCryptProv(hp, NULL, PROV_RSA_FULL, tmpc);
            tmpc = NULL;
        }
        if (tmpc) { LocalFree(tmpc); tmpc = NULL; }
        BOOL ok_gc = p_GetCryptProvFromCert ?
            p_GetCryptProvFromCert(NULL, NULL, &hp, &ks, &did, &tmpc, &pname, &ptype) : FALSE;
        if (ok_gc && p_FreeCryptProvFromCert) p_FreeCryptProvFromCert(did, hp, pname, ptype, tmpc);
        HRESULT h_ss  = p_SignerSign ? p_SignerSign(NULL, NULL, NULL, NULL, NULL, NULL, NULL) : E_NOTIMPL;
        HRESULT h_ssx = p_SignerSignEx ? p_SignerSignEx(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) : E_NOTIMPL;
        HRESULT h_sf  = p_SignerFreeSignerContext ? p_SignerFreeSignerContext(NULL) : E_NOTIMPL;
        HRESULT h_ts  = p_SignerCreateTimeStampRequest ? p_SignerCreateTimeStampRequest(NULL, NULL, NULL, NULL, &tsz) : E_NOTIMPL;
        SetLastError(ERROR_INVALID_PARAMETER);
        HRESULT h_se  = p_SignError ? p_SignError() : E_NOTIMPL;
        PCCERT_CONTEXT cc = p_SpcGetCertFromKey ? p_SpcGetCertFromKey(X509_ASN_ENCODING, D5.hstore, D5.hprov, AT_SIGNATURE) : NULL;
        if (cc && p_CertFreeCertificateContext) p_CertFreeCertificateContext(cc);
        cbt_disarm();
        snprintf(out, on, "sign_ex:%08lX,gc=%d,%08lX,%08lX,%08lX,%08lX,se=%08lX,cc=%d",
                 H(h_gp), ok_gc != 0, H(h_ss), H(h_ssx), H(h_sf), H(h_ts), H(h_se), cc != NULL);
        break;
    }
    case 2: { /* mssip32: all 7 CryptSIP* exports */
        DWORD wf = 0, enc = 0, idx = 0, cbsig = 0, cbind = 0;
        BOOL r_wf = p_CryptSIPGetRegWorkingFlags ? p_CryptSIPGetRegWorkingFlags((a & 1u) ? &wf : NULL) : -1;
        uint64_t info_buf[32];
        DWORD sz_info = (DWORD)sizeof(info_buf);
        memset(info_buf, 0, sizeof(info_buf));
        memcpy(info_buf, &sz_info, sizeof(sz_info));
        BOOL r_in = p_CryptSIPGetInfo ? p_CryptSIPGetInfo((b & 1u) ? info_buf : NULL) : -1;
        /* SIP_SUBJECTINFO with invalid/NULL GUID for deterministic error checking */
        uint64_t subj[32];
        DWORD sz_subj = 64;
        memset(subj, 0, sizeof(subj));
        memcpy(subj, &sz_subj, sizeof(sz_subj));
        BOOL r_cr = p_CryptSIPCreateIndirectData ? p_CryptSIPCreateIndirectData((c & 1u) ? subj : NULL, &cbind, NULL) : -1;
        BOOL r_vr = p_CryptSIPVerifyIndirectData ? p_CryptSIPVerifyIndirectData((c & 1u) ? subj : NULL, NULL) : -1;
        BOOL r_gm = p_CryptSIPGetSignedDataMsg ? p_CryptSIPGetSignedDataMsg((d & 1u) ? subj : NULL, &enc, 0, &cbsig, NULL) : -1;
        BOOL r_pm = p_CryptSIPPutSignedDataMsg ? p_CryptSIPPutSignedDataMsg((d & 1u) ? subj : NULL, X509_ASN_ENCODING, &idx, 0, NULL) : -1;
        BOOL r_rm = p_CryptSIPRemoveSignedDataMsg ? p_CryptSIPRemoveSignedDataMsg((d & 1u) ? subj : NULL, 0) : -1;
        snprintf(out, on, "sip:%d,%d,%d,%d,%d,%d,%d",
                 r_wf != 0, r_in != 0, r_cr != 0, r_vr != 0, r_gm != 0, r_pm != 0, r_rm != 0);
        break;
    }
    case 3: { /* softpub: Softpub* core policy functions (NULL/zeroed PROV_DATA) */
        uint64_t pd[64];
        DWORD sz_pd = (a & 1u) ? 128u : 0u;
        memset(pd, 0, sizeof(pd));
        memcpy(pd, &sz_pd, sizeof(sz_pd));
        void *arg = (b & 1u) ? (void *)pd : NULL;
        HRESULT h1 = p_SoftpubInitialize ? p_SoftpubInitialize(arg) : E_NOTIMPL;
        HRESULT h2 = p_SoftpubLoadMessage ? p_SoftpubLoadMessage(arg) : E_NOTIMPL;
        HRESULT h3 = p_SoftpubLoadSignature ? p_SoftpubLoadSignature(arg) : E_NOTIMPL;
        BOOL    h4 = p_SoftpubCheckCert ? p_SoftpubCheckCert(arg, 0, FALSE, 0) : -1;
        HRESULT h5 = p_SoftpubAuthenticode ? p_SoftpubAuthenticode(arg) : E_NOTIMPL;
        HRESULT h6 = p_SoftpubDefCertInit ? p_SoftpubDefCertInit(arg) : E_NOTIMPL;
        HRESULT h7 = p_SoftpubCleanup ? p_SoftpubCleanup(arg) : E_NOTIMPL;
        snprintf(out, on, "spub_1:%08lX,%08lX,%08lX,%d,%08lX,%08lX,%08lX",
                 H(h1), H(h2), H(h3), h4 != 0, H(h5), H(h6), H(h7));
        break;
    }
    case 4: { /* softpub: GenericChain*, HTTPS*, Driver*, Office* */
        uint64_t pd[64];
        memset(pd, 0, sizeof(pd));
        void *arg = (a & 1u) ? (void *)pd : NULL;
        HRESULT h1 = p_GenericChainCertificateTrust ? p_GenericChainCertificateTrust(arg) : E_NOTIMPL;
        HRESULT h2 = p_GenericChainFinalProv ? p_GenericChainFinalProv(arg) : E_NOTIMPL;
        HRESULT h3 = p_HTTPSCertificateTrust ? p_HTTPSCertificateTrust(arg) : E_NOTIMPL;
        HRESULT h4 = p_HTTPSFinalProv ? p_HTTPSFinalProv(arg) : E_NOTIMPL;
        HRESULT h5 = p_DriverInitializePolicy ? p_DriverInitializePolicy(arg) : E_NOTIMPL;
        HRESULT h6 = p_DriverFinalPolicy ? p_DriverFinalPolicy(arg) : E_NOTIMPL;
        HRESULT h7 = p_DriverCleanupPolicy ? p_DriverCleanupPolicy(arg) : E_NOTIMPL;
        HRESULT h8 = p_OfficeInitializePolicy ? p_OfficeInitializePolicy(arg) : E_NOTIMPL;
        HRESULT h9 = p_OfficeCleanupPolicy ? p_OfficeCleanupPolicy(arg) : E_NOTIMPL;
        snprintf(out, on, "spub_2:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
                 H(h1), H(h2), H(h3), H(h4), H(h5), H(h6), H(h7), H(h8), H(h9));
        break;
    }
    case 5: { /* softpub: SoftpubLoadDefUsageCallData / FreeDefUsageCallData + FindCertsByIssuer */
        CRYPT_PROVIDER_DEFUSAGE du;
        memset(&du, 0, sizeof(du));
        du.cbStruct = sizeof(du);
        const char *oid = (a & 1u) ? szOID_PKIX_KP_CODE_SIGNING : "1.2.3.4.5.99999";
        BOOL r1 = p_SoftpubLoadDefUsageCallData ? p_SoftpubLoadDefUsageCallData(oid, &du) : -1;
        BOOL r2 = (r1 == TRUE && p_SoftpubFreeDefUsageCallData) ? p_SoftpubFreeDefUsageCallData(oid, &du) : -1;
        DWORD cb = 0, cnt = 0;
        HRESULT h3 = p_FindCertsByIssuer ? p_FindCertsByIssuer(NULL, &cb, &cnt, NULL, 0, L"1.3.6.1.5.5.7.3.3", 0) : E_NOTIMPL;
        snprintf(out, on, "spub_3:ld=%d,fr=%d,fc=%08lX", r1 != 0, r2 != 0, H(h3));
        break;
    }
    case 6: { /* cryptnet: IRI conversion + HostNameFromUrl + Connectivity */
        static const WCHAR *iris[] = { L"http://example.com/a", L"http://xn--bcher-kva.example/", L"http://[::1]:8080/x", L"" };
        const WCHAR *in = iris[a % 4u];
        WCHAR o1[128], o2[128], host[128];
        DWORD l1 = 128, l2 = 128;
        memset(o1, 0, sizeof(o1)); memset(o2, 0, sizeof(o2)); memset(host, 0, sizeof(host));
        BOOL r1 = p_I_CryptConvertIriToAsciiOrUnicode ?
            p_I_CryptConvertIriToAsciiOrUnicode((b & 1u) != 0, in, (DWORD)wcslen(in), o1, &l1) : -1;
        BOOL r2 = p_I_CryptConvertIriToAsciiOrUnicodeWithFlags ?
            p_I_CryptConvertIriToAsciiOrUnicodeWithFlags(0, (b & 1u) != 0, in, (DWORD)wcslen(in), o2, &l2) : -1;
        BOOL r3 = p_I_CryptNetGetHostNameFromUrl ? p_I_CryptNetGetHostNameFromUrl(in, 128, host) : -1;
        BOOL r4 = p_I_CryptNetIsConnected ? p_I_CryptNetIsConnected() : -1;
        DWORD conn[4] = { 0, 0, 0, 0 };
        BOOL r5 = p_I_CryptNetGetConnectivity ? p_I_CryptNetGetConnectivity(conn) : -1;
        snprintf(out, on, "cnet_iri:%d,%08X,%d,%d,%08X,ic=%d,gc=%d",
                 r1 != 0, r1 ? afnv(o1, wcslen(o1) * sizeof(WCHAR)) : 0u,
                 r2 != 0, r3 != 0, r3 ? afnv(host, wcslen(host) * sizeof(WCHAR)) : 0u,
                 r4 != 0, r5 != 0);
        break;
    }
    case 7: { /* cryptnet: CryptRetrieveObjectByUrlA/W (STRICTLY CRYPT_CACHE_ONLY_RETRIEVAL + file:// or invalid URL) */
        void *o1 = NULL, *o2 = NULL;
        DWORD flags = CRYPT_CACHE_ONLY_RETRIEVAL | CRYPT_WIRE_ONLY_RETRIEVAL * 0u; /* STRICTLY cache-only */
        const char  *ua = (a & 1u) ? "invalid://no.network.w20/obj" : (D5.txt_url_a[0] ? D5.txt_url_a : "file:///nonexistent");
        const WCHAR *uw = (a & 1u) ? L"invalid://no.network.w20/obj" : (D5.txt_url_w[0] ? D5.txt_url_w : L"file:///nonexistent");
        BOOL r1 = p_CryptRetrieveObjectByUrlA ?
            p_CryptRetrieveObjectByUrlA(ua, CONTEXT_OID_CERTIFICATE, flags, 500, &o1, NULL, NULL, NULL, NULL) : -1;
        if (r1 == TRUE && o1 && p_CertFreeCertificateContext) p_CertFreeCertificateContext((PCCERT_CONTEXT)o1);
        BOOL r2 = p_CryptRetrieveObjectByUrlW ?
            p_CryptRetrieveObjectByUrlW(uw, CONTEXT_OID_CERTIFICATE, flags, 500, &o2, NULL, NULL, NULL, NULL) : -1;
        if (r2 == TRUE && o2 && p_CertFreeCertificateContext) p_CertFreeCertificateContext((PCCERT_CONTEXT)o2);
        snprintf(out, on, "cnet_url:%d,%d", r1 != 0, r2 != 0);
        break;
    }
    case 8: { /* cryptnet: CryptInstall/UninstallCancelRetrieval, CancelAsync, FlushTimeValid, GetObjectUrl */
        BOOL r1 = p_CryptInstallCancelRetrieval ? p_CryptInstallCancelRetrieval((void *)sw99_cancel_cb, NULL, 0, NULL) : -1;
        BOOL r2 = (r1 == TRUE && p_CryptUninstallCancelRetrieval) ? p_CryptUninstallCancelRetrieval(0, NULL) : -1;
        BOOL r3 = p_CryptCancelAsyncRetrieval ? p_CryptCancelAsyncRetrieval(NULL) : -1;
        BOOL r4 = p_CryptFlushTimeValidObject ? p_CryptFlushTimeValidObject(NULL, NULL, NULL, 0, NULL) : -1;
        DWORD cbu = 0;
        BOOL r5 = p_CryptGetObjectUrl ? p_CryptGetObjectUrl(URL_OID_CERTIFICATE_ISSUER, NULL, 0, NULL, &cbu, NULL, NULL, NULL) : -1;
        snprintf(out, on, "cnet_ctl:%d,%d,%d,%d,%d", r1 != 0, r2 != 0, r3 != 0, r4 != 0, r5 != 0);
        break;
    }
    default: { /* cryptnet: I_CryptNetEnumUrlCacheEntry + CertDllVerifyRevocation (cache-only) */
        BOOL r1 = p_I_CryptNetEnumUrlCacheEntry ? p_I_CryptNetEnumUrlCacheEntry(0, (void *)sw99_enum_cache_cb, NULL, NULL) : -1;
        CERT_REVOCATION_STATUS st;
        memset(&st, 0, sizeof(st));
        st.cbSize = sizeof(st);
        BOOL r2 = p_CertDllVerifyRevocation ?
            p_CertDllVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 0, NULL,
                                      CERT_VERIFY_REV_CHAIN_FLAG | 0x80000000u /* cache only */, NULL, &st) : -1;
        snprintf(out, on, "cnet_rev:en=%d,vr=%d,err=%08lX", r1 != 0, r2 != 0, H(st.dwError));
        break;
    }
    }
}

static void fuzz_s99_sign_sip_cryptnet(void)
{
    int ok = 0;
    memset(&D5, 0, sizeof(D5));

    GUARD_TRY
    D5.m_sign = LoadLibraryA("mssign32.dll");
    D5.m_sip  = LoadLibraryA("mssip32.dll");
    D5.m_spub = LoadLibraryA("softpub.dll");
    D5.m_cnet = LoadLibraryA("cryptnet.dll");

    LOAD(D5.m_sign, PvkPrivateKeySaveToMemory);
    LOAD(D5.m_sign, PvkPrivateKeySaveToMemoryA);
    LOAD(D5.m_sign, PvkPrivateKeyLoadFromMemory);
    LOAD(D5.m_sign, PvkPrivateKeyLoadFromMemoryA);
    LOAD(D5.m_sign, PvkPrivateKeyAcquireContextFromMemory);
    LOAD(D5.m_sign, PvkPrivateKeyAcquireContextFromMemoryA);
    LOAD(D5.m_sign, PvkPrivateKeyReleaseContext);
    LOAD(D5.m_sign, PvkPrivateKeyReleaseContextA);
    LOAD(D5.m_sign, PvkGetCryptProv);
    LOAD(D5.m_sign, PvkFreeCryptProv);
    LOAD(D5.m_sign, GetCryptProvFromCert);
    LOAD(D5.m_sign, FreeCryptProvFromCert);
    LOAD(D5.m_sign, SignerSign);
    LOAD(D5.m_sign, SignerSignEx);
    LOAD(D5.m_sign, SignerFreeSignerContext);
    LOAD(D5.m_sign, SignerCreateTimeStampRequest);
    LOAD(D5.m_sign, SignError);
    LOAD(D5.m_sign, SpcGetCertFromKey);

    LOAD(D5.m_sip, CryptSIPGetRegWorkingFlags);
    LOAD(D5.m_sip, CryptSIPGetInfo);
    LOAD(D5.m_sip, CryptSIPCreateIndirectData);
    LOAD(D5.m_sip, CryptSIPVerifyIndirectData);
    LOAD(D5.m_sip, CryptSIPGetSignedDataMsg);
    LOAD(D5.m_sip, CryptSIPPutSignedDataMsg);
    LOAD(D5.m_sip, CryptSIPRemoveSignedDataMsg);

    LOAD(D5.m_spub, SoftpubInitialize);
    LOAD(D5.m_spub, SoftpubLoadMessage);
    LOAD(D5.m_spub, SoftpubLoadSignature);
    LOAD(D5.m_spub, SoftpubCheckCert);
    LOAD(D5.m_spub, SoftpubAuthenticode);
    LOAD(D5.m_spub, SoftpubCleanup);
    LOAD(D5.m_spub, SoftpubDefCertInit);
    LOAD(D5.m_spub, SoftpubLoadDefUsageCallData);
    LOAD(D5.m_spub, SoftpubFreeDefUsageCallData);
    LOAD(D5.m_spub, GenericChainCertificateTrust);
    LOAD(D5.m_spub, GenericChainFinalProv);
    LOAD(D5.m_spub, HTTPSCertificateTrust);
    LOAD(D5.m_spub, HTTPSFinalProv);
    LOAD(D5.m_spub, DriverInitializePolicy);
    LOAD(D5.m_spub, DriverFinalPolicy);
    LOAD(D5.m_spub, DriverCleanupPolicy);
    LOAD(D5.m_spub, OfficeInitializePolicy);
    LOAD(D5.m_spub, OfficeCleanupPolicy);
    LOAD(D5.m_spub, FindCertsByIssuer);

    LOAD(D5.m_cnet, I_CryptConvertIriToAsciiOrUnicode);
    LOAD(D5.m_cnet, I_CryptConvertIriToAsciiOrUnicodeWithFlags);
    LOAD(D5.m_cnet, I_CryptNetGetHostNameFromUrl);
    LOAD(D5.m_cnet, I_CryptNetIsConnected);
    LOAD(D5.m_cnet, I_CryptNetGetConnectivity);
    LOAD(D5.m_cnet, CryptGetObjectUrl);
    LOAD(D5.m_cnet, CryptRetrieveObjectByUrlA);
    LOAD(D5.m_cnet, CryptRetrieveObjectByUrlW);
    LOAD(D5.m_cnet, CryptInstallCancelRetrieval);
    LOAD(D5.m_cnet, CryptUninstallCancelRetrieval);
    LOAD(D5.m_cnet, CryptCancelAsyncRetrieval);
    LOAD(D5.m_cnet, CryptFlushTimeValidObject);
    LOAD(D5.m_cnet, I_CryptNetEnumUrlCacheEntry);
    LOAD(D5.m_cnet, CertDllVerifyRevocation);

    if (p_CryptAcquireContextW && p_CryptAcquireContextW(&D5.hprov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (p_CryptGenKey) p_CryptGenKey(D5.hprov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &D5.hkey);
    }
    if (p_CertOpenStore) D5.hstore = p_CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);

    tmp_pathW(D5.pe_path, MAX_PATH, L"sw99_pe_copy.exe");
    if (D5.pe_path[0]) copy_self_pe(D5.pe_path);
    tmp_pathW(D5.txt_path, MAX_PATH, L"sw99_cnet_dummy.cer");
    if (D5.txt_path[0] && write_temp_file(D5.txt_path, "NOTADER", 7)) {
        _snwprintf(D5.txt_url_w, MAX_PATH + 16, L"file:///%ls", D5.txt_path);
        D5.txt_url_w[MAX_PATH + 15] = 0;
        WideCharToMultiByte(CP_ACP, 0, D5.txt_url_w, -1, D5.txt_url_a, sizeof(D5.txt_url_a), NULL, NULL);
    }
    GUARD_END

    ok = (D5.m_sign || D5.m_sip || D5.m_spub || D5.m_cnet);
    run_domain("s99_sign_sip_cryptnet", 0x99050505ULL, 10, ok, "nodll", d5_step);

    GUARD_TRY
    if (D5.hstore && p_CertCloseStore) p_CertCloseStore(D5.hstore, 0);
    if (D5.hkey && p_CryptDestroyKey) p_CryptDestroyKey(D5.hkey);
    if (D5.hprov && p_CryptReleaseContext) p_CryptReleaseContext(D5.hprov, 0);
    if (D5.pe_path[0]) DeleteFileW(D5.pe_path);
    if (D5.txt_path[0]) DeleteFileW(D5.txt_path);
    GUARD_END
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep99_oracle: 5 stateful Wave #20 P1/P2 domains x 200 steps = 1000 transitions\n");
    fuzz_s99_rtwq_evr_media();
    fuzz_s99_winusb_ninput_shcore();
    fuzz_s99_bcp_rsaenh_sspi();
    fuzz_s99_sppc_slc_wldp();
    fuzz_s99_sign_sip_cryptnet();
    common_cleanup();
    fflush(stdout);
    return 0;
}
